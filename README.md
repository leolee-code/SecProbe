# EnvDoctor

在客户 Windows 机器上运行的只读诊断工具，由我方 IT 支持人员操作。用来查清一台机器上有哪些安全软件、驱动和网络管控，它们往进程里注入了什么、挂了哪些钩子，并做几项主动探测。

工具与具体产品无关：要检查的进程、目录、网址都在命令行里指定。

## 当前状态

第一版（0.1.0）代码已写完，**还没有在 Windows 上运行过**。

| 项目 | 状态 |
|---|---|
| 全部源文件交叉编译并链接出 `envdoctor.exe` | 已通过（Mac 上用 Zig + mingw-w64） |
| 核心库（JSON、zip、分析规则、报告页面） | 已在 Mac 上实际运行验证 |
| Windows 平台代码的运行行为 | 未验证，需要在 Windows 上实测 |
| 用 MSVC 构建 | 未验证 |
| libcurl 网络探测（可选） | 未做过编译检查 |
| `scripts/collect.ps1` | 未运行过 |

第一次在 Windows 上构建和运行时，预期会遇到需要修的问题。

## 构建（Windows）

需要 Visual Studio 2019 或更新版本（含 C++ 桌面开发组件）和 CMake 3.20 以上。只支持 64 位。

```bat
cmake -S . -B build -A x64
cmake --build build --config Release
```

产物是 `build\Release\envdoctor.exe`，静态链接运行库，单个文件即可拷到客户机器上运行。

可选：网络探测额外用 libcurl 再测一遍（与使用 libcurl 的产品对照）。需要 CMake 能找到 libcurl：

```bat
cmake -S . -B build -A x64 -DENVDOCTOR_WITH_CURL=ON
```

### 发布前要做的事

- 把 `src/platform/win/app.rc` 里的 `YOUR COMPANY NAME` 换成真实的公司名。
- 有代码签名证书的话给 `envdoctor.exe` 签名。没有签名的程序更容易被安全软件拦截。
- 记录每个发布版本的 SHA-256，到客户现场前可以请对方安全管理员按哈希放行。

## 使用

建议在管理员命令提示符里运行。不是管理员也能跑，但文件过滤驱动的挂载信息、WFP 规则等拿不到，报告里会标明。

```bat
:: 全机盘点
envdoctor scan

:: 检查指定进程加载的模块和被挂的钩子
envdoctor proc --name foo.exe

:: 诱饵进程：看这台机器会往任何新进程里注入什么
envdoctor probe canary

:: 文件探测：在指定目录里做一轮创建、读回、改名、替换保存、删除
envdoctor probe file --dir D:\work

:: 检查一个现有文件是否疑似被加密
envdoctor probe file --sample "D:\work\打不开的文件.docx"

:: 网络分层探测：DNS、TCP、TLS、HTTP，以及证书是否被替换
envdoctor probe net --url https://example.com/api

:: 本机通信探测：回环端口、命名管道、共享内存、进程创建
envdoctor probe ipc

:: 一次全做并打成一个 zip
envdoctor all --name foo.exe --dir D:\work --url https://example.com/api --out D:\report.zip
```

完整选项见 `envdoctor help`。

### 输出

每次运行生成一个 JSON 文件和一个同名的 HTML 报告，文件名为 `envdoctor-<计算机名>-<时间>`。`all` 命令会把两者打成一个 zip。

HTML 报告是单个文件，不依赖任何外部资源，拿回来双击即可打开。报告顶部是按严重程度排序的发现列表，下面是各段的明细。JSON 的格式见 [docs/schema.md](docs/schema.md)。

### 工具会做什么、不会做什么

- 只读。唯一的写入是：报告文件；`probe file` 在指定目录下自建的临时子目录（结束后删除）；诱饵进程写到临时目录的结果文件（读完即删）。
- 对被检查的进程只读内存，不写入、不挂起、不注入。
- 不修改系统设置，不卸载或停用任何东西，不结束别的进程。
- 不联网，除非执行 `probe net`，且只访问命令行里给出的网址。
- 不自动提权。

报告里包含计算机名、用户名、已安装软件、网络配置、根证书等信息。带离客户现场前请确认已得到客户同意。

## 主程序被拦截时

`scripts/collect.ps1` 是备用手段，只用系统自带的命令和 cmdlet 采集基础盘点数据，兼容 PowerShell 2.0：

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File collect.ps1 -OutDir D:\out -ProcessName foo
```

## 已知限制

- 内核回调（进程、镜像加载通知等）无法从用户态枚举，只能从驱动清单推断。
- 钩子检测只识别函数入口处的常见跳转形式，入口之后的改写、以及不常见的跳转写法只计数、不解析目标。
- 进程检查里"映射为镜像但不在模块表里"的区域会包含系统以资源方式加载的 DLL，目前一律报警告，偏吵。
- `probe net` 用的是系统网络栈（WinHTTP），行为与使用 libcurl 的产品不完全相同，例如 libcurl 默认不读系统代理、可能不信任系统证书库。
- "疑似 HTTPS 解密"的判断依据是根证书不在微软根证书计划里。访问使用企业自建 CA 的内网站点时也会命中，需要结合根证书主题判断。
- 文件探测用内存映射读回时，如果目标是网络盘且中途断连，进程会崩溃而不是报错。
- 最低支持 Windows 7。在 Win7 上能否运行还取决于所用 MSVC 工具集是否仍支持 Win7。

## 开发

约定见 [docs/dev-notes.md](docs/dev-notes.md)。

```
src/core/            可移植代码：JSON、zip、分析规则、报告生成
src/platform/win/    Windows 实现
src/report/          报告页面模板，构建时内嵌进可执行文件
tests/               核心库测试，可在 Mac/Linux 上原生运行
tools/               非 Windows 开发机上的检查脚本
scripts/             PowerShell 降级采集脚本
```

在 Mac 或 Linux 上开发时：

```bash
tools/test-core.sh                 # 原生编译并运行核心库测试，生成样例报告
ZIG=/path/to/zig tools/check.sh --link    # 用 Zig 交叉编译并链接，检查 Windows 代码
```

`tools/check.sh` 需要 [Zig](https://ziglang.org/download/)（用它自带的 clang 和 mingw-w64 头文件），只做编译和链接检查，产物不用于发布。
