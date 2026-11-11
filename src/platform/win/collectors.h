// 盘点、进程检查、探测各模块的入口。每个函数返回对应段的 data，格式见 docs/schema.md。
// 整段无法进行时抛 std::runtime_error；局部失败写进 data.notes。
#pragma once

#include "platform/win/win_common.h"

#include <string>
#include <vector>

namespace ed {

// ---- 全机盘点 ----
Json collectSystem();                           // scan_system.cpp
Json collectProducts();                         // scan_products.cpp
Json collectDrivers(bool includeMicrosoft);     // scan_drivers.cpp
Json collectMinifilters();                      // scan_minifilters.cpp
Json collectNetwork();                          // scan_network.cpp
Json collectCerts();                            // scan_certs.cpp
Json collectInjection();                        // scan_injection.cpp
Json collectPolicy();                           // scan_policy.cpp

// ---- 进程检查 ----
struct ModuleEntry {
    std::wstring path;      // 完整路径（DOS 路径）
    uint64_t base = 0;
    uint32_t size = 0;
};
// 列出进程已加载的模块（32 位和 64 位都列）。process 至少要有查询和读内存权限。
// 失败返回空数组并写 error。modules.cpp
std::vector<ModuleEntry> listModules(HANDLE process, std::string* error = nullptr);

// 对关键系统 DLL 的导出函数做内联钩子检测，返回 schema 里的 Hooks 对象。
// 只读取目标进程内存，绝不写入。target32 表示目标是 32 位（WOW64）进程。hooks.cpp
Json scanHooks(HANDLE process, const std::vector<ModuleEntry>& modules, bool target32);

// 检查单个进程，返回 ProcessRecord。打不开进程时仍返回记录，access_error 写明原因。
// 可以传当前进程自己的 pid。procinspect.cpp
Json inspectProcess(DWORD pid, bool withHooks);

// proc 命令：按进程名（不区分大小写，可带或不带 .exe）和 pid 找出进程并逐个检查。procinspect.cpp
Json collectProcesses(const std::vector<std::wstring>& names, const std::vector<DWORD>& pids, bool withHooks);

// ---- 探测 ----
// 诱饵进程：以隐藏子命令重新启动工具自身，子进程自查后把 ProcessRecord 写到临时文件。probe_canary.cpp
Json probeCanary();
// 隐藏子命令 "__canary <kind> <outfile>" 的入口，返回进程退出码。
//   console / gui / net：做对应的准备动作，稍等片刻让注入完成，自查并把 ProcessRecord 的 JSON 写到 outfile；
//   noop：立刻返回 0，不写文件（probe_ipc 用它测进程创建耗时）。
int canaryChildMain(const std::vector<std::wstring>& args);

// dir 为空表示不做读写探测，只检查 samples。probe_file.cpp
Json probeFile(const std::wstring& dir, const std::vector<std::wstring>& samples,
               const std::vector<std::wstring>& extraExts);
Json probeNet(const std::vector<std::wstring>& urls);       // probe_net.cpp
Json probeIpc();                                            // probe_ipc.cpp

}  // namespace ed
