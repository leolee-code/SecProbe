# Windows 真机实测与发布阶段后续建议

本文档记录在 macOS 交叉编译代码走查阶段识别出、但**不适合在看到 Windows 真机实测数据或搭好 MSVC 构建环境前盲改**的三项后续改进与发版准备建议（对应分析报告中的第 5～7 项）。

---

## 一、WFP `displayData.name` 间接资源字符串解析与系统内置项过滤联动

- **涉及文件**：
  - `src/platform/win/scan_network.cpp`（`collectWfp`）
  - `src/core/analyze.cpp`（`anNetwork`）
  - 可选同步更新：`docs/schema.md`、`src/report/report_template.html`、`tests/core_test.cpp`

### 1. 现状与潜在风险

- Windows Filtering Platform（WFP）中，系统内置以及部分第三方 Provider / Callout 的 `displayData.name` 常以间接资源字符串形式存储（例如 `@%SystemRoot%\system32\FirewallAPI.dll,-23000`）。
- 目前 `scan_network.cpp` 直接记录原始字符串，而 `analyze.cpp` 第 317 行使用：
  ```cpp
  if (startsWithNoCase(name, "Microsoft")) continue;
  ```
  来过滤系统内置 WFP Provider。
- **为什么不能直接用 `SHLoadIndirectString` 替换**：虽然 `CMakeLists.txt` 已经链接了 `shlwapi`，但如果在**中文 Windows** 上直接把 `@...` 解析成系统本地化文本，微软内置项会变成 `"Windows 防火墙"` 等中文名称，不再以 `"Microsoft"` 开头，导致 `analyze.cpp` 将大量系统内置 WFP Provider 误报为第三方提供者。

### 2. 真机验证与改造方案

1. **先采集真机基线样本**
   - 在中文版 Windows 10/11 上以管理员权限运行 `envdoctor scan`，检查生成的 JSON 中 `sections.network.data.wfp.providers` 和 `callouts` 里的原始 `name`、`description`、`service_name` 字段形态。
2. **如需解析显示名提升报告可读性，按以下联动方式改造**
   - 在 `scan_network.cpp` 中引入 `<shlwapi.h>`，对以 `@` 开头的 `displayData.name` / `displayData.description` 调用 `SHLoadIndirectString` 解析为可读文本（解析失败则保留原串）。
   - **在采集侧判定并输出 `is_ms` 布尔字段**（与同文件 `ndis` 段风格保持一致），判定依据建议综合以下几点：
     - 原始间接字符串指向 `%SystemRoot%\System32\` 下的微软系统签名文件（如 `FirewallAPI.dll`、`mpssvc.dll`、`tcpip.sys` 等），或先保留原始字符串判断前缀；
     - 原始 `name` 以 `"Microsoft"` 开头；
     - 关联的 `service_name` 通过 `serviceImagePath` 查得的文件满足 `file.is_microsoft == true`。
   - 更新 `analyze.cpp` 中的 `anNetwork`：优先依据 `p.at("is_ms")`（若字段缺失再回退 `startsWithNoCase(name, "Microsoft")`），避免中文系统误报。
   - 同步更新 `docs/schema.md` 的 `network.wfp` 字段说明、`src/report/report_template.html` 的 WFP 表格筛选逻辑，以及 `tests/core_test.cpp` 单测。

---

## 二、`probe canary` 中 `console` 诱饵进程与 `user32.dll` 静态导入隔离

- **涉及文件**：
  - `src/platform/win/probe_canary.cpp`
  - `src/platform/win/win_common.cpp`
  - `CMakeLists.txt`

### 1. 现状与实际影响评估

- `envdoctor.exe` 是单文件工具，由于 `win_common.cpp` 中的 `lowerW` 调用了 `CharLowerBuffW`（`user32.dll`）、`scan_system.cpp` 调用了 `GetSystemMetrics`（`user32.dll`），且 `probe_canary.cpp` 的 `gui` 诱饵调用了窗口相关 API，PE 导入表静态链接了 `USER32.dll`。
- 因此 `envdoctor __canary console` 子进程在进程初始化加载 PE 导入表时就会载入 `user32.dll`（及 `gdi32.dll`）。如果目标机器配置了 `AppInit_DLLs`（在 `user32.dll` 的 `DllMain` 时触发加载），`console` 诱饵也会被注入。
- **当前影响较小**：
  - 内核回调（进程/线程/映像加载通知）与 APC 注入对所有新建进程均生效，不受是否加载 `user32.dll` 影响；
  - 全局消息钩子（`SetWindowsHookEx`）仍只会在 `gui` 诱饵创建窗口并运行消息循环（`pumpMessages`）时触发；
  - `AppInit_DLLs` 已由 `scan_injection` 单独盘点并直接报 `high` 风险（且 Windows 8+ 开启 Secure Boot 后默认禁用）。

### 2. 按需实施方案（若真机实测需要区分“纯控制台进程”与“加载了 user32 的进程”）

1. **移除公共路径上的 `user32.dll` 调用**
   - 将 `src/platform/win/win_common.cpp` 中的 `lowerW` 从 `CharLowerBuffW`（`USER32.dll`）替换为 `LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE, ...)`（`KERNEL32.dll`，Windows 7 原生支持）。
   - 核查 `__canary console` 及其随后调用的 `inspectProcess(GetCurrentProcessId(), true)` 路径（`procinspect.cpp`、`modules.cpp`、`hooks.cpp`、`fileident.cpp`、`installed.cpp`、`registry.cpp`），确认不触发任何 `user32.dll` 或 `gdi32.dll` API。
2. **在 MSVC 构建中启用延迟加载**
   - 在 `CMakeLists.txt` 的 `if(MSVC)` 分支为 `envdoctor` 添加：
     - 链接库：`delayimp`
     - 链接选项：`/DELAYLOAD:user32.dll`、`/DELAYLOAD:gdi32.dll`
   - （注意：MinGW/Zig 交叉检查工具链的延迟加载支持与 MSVC 不同，该能力主要针对 MSVC 正式产物验证。）
3. **真机验证**
   - 在 Windows 7 与 Windows 10/11 上运行 `envdoctor probe canary`，核对输出 JSON 中：
     - `children[kind="console"].process.modules` 不再包含 `user32.dll`；
     - `children[kind="gui"].process.modules` 正常包含 `user32.dll` 且窗口与消息循环正常完成。

---

## 三、`libcurl` 可选探测补全与正式发布前准备清单

- **涉及文件**：
  - `src/platform/win/probe_net_curl.cpp`
  - `CMakeLists.txt`
  - `src/platform/win/app.rc`
  - `scripts/collect.ps1`

### 1. `ENVDOCTOR_WITH_CURL` 编译验证与字段补全

当前 `probe_net_curl.cpp` 尚未在 Windows 上做过编译检查，且返回的 `HttpResult` 中 `headers` 为空对象、`tls` 固定为 `null`。在启用 `-DENVDOCTOR_WITH_CURL=ON` 时建议注意以下几点：

1. **保持单文件静态形态**
   - `CMakeLists.txt` 配置了 `/MT`（`MultiThreaded`）静态链接运行库。引入 `libcurl` 时应使用与之匹配的静态库（定义 `CURL_STATICLIB` 及对应的加密/系统依赖库），避免运行时依赖外部 `libcurl.dll` 破坏“单文件拷入客户现场即可运行”的设计目标。
2. **对齐待排查产品的 TLS 后端**
   - `probe_net` 增加 `curl` 对照项的核心价值在于：观察“WinHTTP 正常但使用 `libcurl` 的业务产品报证书错误”的差异。
   - 若业务产品使用的 `libcurl` 基于 OpenSSL 等自带 CA bundle（不自动读取 Windows 系统根证书库），则 EnvDoctor 集成的 `libcurl` 也应选用相同类型的 TLS 后端，才能真实复现客户安全网关/HTTPS 审计根证书引发的 `CURLE_PEER_FAILED_VERIFICATION (60)` 现象；若链接 Windows Schannel 后端，则默认行为会与 WinHTTP 趋同（信任系统证书库）。
3. **补齐 `headers` 与 `tls` 信息**
   - 响应头：可通过 `CURLOPT_HEADERFUNCTION` 回调提取 `server`、`via`、`content-type` 写入 `headers`（不区分大小写匹配）。
   - 证书链与 HTTPS 解密判断：若所用 `libcurl` 后端支持 `CURLOPT_CERTINFO`（`1L`）与 `CURLINFO_CERTINFO`，可解析 `curl_certinfo` 中的证书（或通过 `X509`/系统接口构造证书上下文）填充 `HttpResult.tls`，从而直接复用 `analyze.cpp` 现有的 `intercept_suspected` 与 `validated` 告警规则。

### 2. 正式构建、真机回归与发布前清单

在正式向客户现场交付 `envdoctor.exe` 前，按以下顺序完成检查：

1. **完善版本与版权元数据**
   - 修改 `src/platform/win/app.rc`，将 `CompanyName` 与 `LegalCopyright` 中的 `YOUR COMPANY NAME` 替换为真实公司名称（版本信息完整且与签名一致的二进制更不容易被终端安全软件误报拦截）。
2. **MSVC 正式编译验证**
   - 使用 Visual Studio 2019 或更新版本（x64）执行：
     ```bat
     cmake -S . -B build -A x64
     cmake --build build --config Release
     ```
   - 排查并消除可能出现的 MSVC `/W4 /permissive-` 警告，确认 `app.rc` 与 `app.manifest` 已正确内嵌进 `build\Release\envdoctor.exe`（且无重复清单报错）。
3. **多系统与权限矩阵实测**
   - **Windows 10 / 11 x64**：分别在「管理员权限」与「普通用户权限」下运行 `envdoctor all`（同时带上 `--name` 包含 64 位与 32 位 WOW64 目标进程、`--dir`、`--sample`、`--url`），核对：
     - 控制台中文显示与退出后原 `cmd.exe` 代码页（`chcp`）是否保持不变；
     - 非管理员下带自保护的安全驱动是否通过注册表回退被正确采集；
     - 32 位 WOW64 进程的 `SysWOW64` 模块路径修正与内联钩子检测是否准确；
     - 生成的单个 `.html` 报告在离线浏览器中打开是否渲染正常。
   - **Windows 7 SP1 x64**：验证 MSVC 静态链接 UCRT 产物在目标 Win7 补丁基线上能否正常启动并完成全流程（重点检查 `scan_minifilters`、`scan_certs`、`probe_net` 中 TLS 协商以及 `procinspect` 的命令回退）。
   - **降级脚本验证**：在 Windows 10/11（PowerShell 5.1）和 Windows 7（PowerShell 2.0）下运行 `scripts/collect.ps1`，确认无语法或兼容性报错。
4. **代码签名与哈希留档**
   - 使用企业 Authenticode 代码签名证书对正式版 `envdoctor.exe` 进行签名（附带时间戳）。
   - 计算并记录发布版 `envdoctor.exe` 的 SHA-256 哈希值；前往管控严格的客户现场前，可提前发给对方安全管理员按哈希加白放行。
