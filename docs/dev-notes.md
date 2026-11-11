# EnvDoctor 开发约定

EnvDoctor 是一个在客户 Windows 机器上运行的只读诊断工具：盘点安全软件、驱动、网络管控和注入情况，并做若干主动探测。与任何具体产品无关，目标进程、目录、网址都由操作者在命令行指定。

数据格式见 [schema.md](schema.md)。所有模块的输出必须与它一致，报告页面和分析逻辑都按它取字段。

## 目录

```
src/core/            可移植代码（JSON、zip、分析、报告），不得包含任何 Windows 头文件
src/platform/win/    Windows 实现
src/report/          报告的 HTML 模板，构建时内嵌进可执行文件
src/main.cpp         命令行入口
tests/               在 Mac/Linux 上原生编译运行的核心库测试
tools/               构建检查脚本
docs/                本文档和数据格式
```

头文件已经写好，是各模块之间的契约：

- `src/core/json.h`、`src/core/core.h`
- `src/platform/win/win_common.h`：字符串、错误、路径、注册表
- `src/platform/win/infra.h`：文件身份（签名、版本、厂商）、已安装软件、WMI、分段执行
- `src/platform/win/collectors.h`：各盘点、进程检查、探测函数

**不要修改头文件。** 发现契约有问题或不够用，在你自己的 .cpp 里用 `static` 函数解决，并在最终汇报里说明，由负责人统一改。

## 编译检查

开发机是 Mac，没有 MSVC，用 Zig 自带的 clang 和 mingw-w64 头文件做交叉编译检查：

```bash
export ZIG=<zig 可执行文件路径>
tools/check.sh src/platform/win/你的文件.cpp     # 只编译，查语法和类型
tools/check.sh --link                            # 全部编译并链接（需要所有模块都已就位）
tools/test-core.sh                               # 原生编译并运行 tests/ 下的核心库测试
```

交付前你负责的每个 .cpp 都必须通过 `tools/check.sh`，且没有警告。Windows 代码在 Mac 上无法运行，所以要格外仔细地核对每个 API 的参数、返回值和缓冲区长度单位（字节还是字符）。

## 代码约定

- C++17。正式构建用 MSVC（`/W4 /permissive- /utf-8`，静态链接运行库），所以不要用 GCC/clang 扩展：不用 `__attribute__`、变长数组、指定初始化器、语句表达式、`typeof`。
- 字符串字面量不能赋给非 const 的 `wchar_t*`（MSVC 在 `/permissive-` 下报错）。API 需要 `LPWSTR` 时用可写缓冲区。
- 最低支持 Windows 7（`_WIN32_WINNT=0x0601`）。只在 Windows 8 及以上才有的 API 必须用 `GetProcAddress` 动态获取并处理缺失，否则程序在 Win7 上无法启动。
- 只构建 64 位。被检查的目标进程可能是 32 位（WOW64），进程检查要能处理。
- Windows API 一律显式调用 W 版本（`CreateFileW`、`RegOpenKeyExW`），不依赖 `UNICODE` 宏。
- 系统路径用 `std::wstring`，写进 JSON 前用 `ed::utf8()` 转成 UTF-8。`Json` 只接受 UTF-8 的 `std::string`。
- 内存地址在 JSON 里一律用 `ed::hexAddr()` 生成的十六进制字符串，不用数字。
- 所有代码放在 `namespace ed` 里。文件内部的辅助函数用 `static` 或匿名命名空间。
- 源文件 UTF-8 无 BOM，注释和面向用户的字符串用中文，标识符用英文。
- 包含顺序：先 `platform/win/win_common.h`（它负责以正确顺序包含 winsock2 和 windows.h），再包含其他 Windows 头文件。
- 用 RAII 管理句柄（`ed::UniqueHandle`，或文件内的小型守卫类）。不要泄漏句柄、注册表键、COM 指针。
- 不引入任何第三方库。

## 错误处理

- 采集函数（`collectXxx`、`probeXxx`）返回本段的 `data`。整段无法进行时抛 `std::runtime_error`，由 `runSection` 记为该段失败。
- 局部失败不要抛异常：跳过该项，在 `data.notes`（字符串数组）里追加一句中文说明，继续做其余部分。
- 因权限不足拿不到的数据，设 `data.needs_admin = true`。
- 记录错误时同时给出错误码和 `ed::winErrorMessage()` 的文本。
- 工具必须只读。唯一允许的写入是：输出报告文件；文件探测在指定目录下自建的临时子目录；诱饵进程写到临时目录的结果文件。用完即删。
- 不做任何对抗性操作：不结束别的进程，不修改别的进程内存，不改系统设置，不卸载或停用任何东西。

## 命令行

```
envdoctor <命令> [选项]

命令：
  scan                 全机盘点：system products drivers minifilters network certs injection policy
  proc                 指定进程检查，需要 --name 或 --pid
  probe canary         诱饵进程自检
  probe file           文件探测，需要 --dir 或 --sample
  probe net            网络探测，需要 --url
  probe ipc            本机通信探测
  all                  scan + probe canary + probe ipc；给了 --name/--pid 则加 proc，
                       给了 --dir/--sample 则加 probe file，给了 --url 则加 probe net
  help, version

选项：
  --out <路径>         输出位置。目录：在其中生成文件。以 .zip 结尾：生成 zip。默认当前目录
  --all-drivers        盘点时包含微软签名的驱动和服务
  --name <进程名>      可多次
  --pid <N>            可多次
  --no-hooks           进程检查时跳过钩子检测
  --dir <目录>         文件探测的目录
  --sample <文件>      要检查文件头的现有文件，可多次
  --ext <.扩展名>      文件探测额外使用的扩展名，可多次
  --url <网址>         可多次
  --timeout <秒>       单个分段的超时，默认 180

隐藏子命令（工具自己调用）：
  __canary <kind> <outfile>     kind 为 console / gui / net / noop
```

输出文件名为 `envdoctor-<计算机名>-<yyyyMMdd-HHmmss>.json` 和同名 `.html`。`all` 命令或 `--out` 以 `.zip` 结尾时，把两者打成一个 zip。

退出码：0 成功，1 用法错误，2 运行失败。
