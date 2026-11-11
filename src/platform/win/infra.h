// Windows 平台的公共设施：文件身份（签名、版本、厂商归属）、已安装软件、服务路径、WMI、分段执行。
#pragma once

#include "platform/win/win_common.h"

#include <functional>
#include <string>
#include <vector>

namespace ed {

// ---- 文件身份 ----
struct SigInfo {
    std::string status = "error";   // "valid" | "invalid" | "unsigned" | "error"
    std::string signer;             // 签名证书的显示名；无签名为空
    bool catalog = false;           // 通过系统编录（catalog）签名
    long code = 0;                  // WinVerifyTrust 的返回值
};
// 先验内嵌签名，没有再查系统编录。不做吊销检查，不触发联网。
// 结果按路径缓存，线程安全。
SigInfo getSignature(const std::wstring& path);

struct VersionInfo {
    std::string company, product, description, version;   // 取不到为空串；version 取自 VS_FIXEDFILEINFO
};
VersionInfo getVersionInfo(const std::wstring& path);

// 签名者是否是微软自己的系统/产品签名（"Microsoft Windows"、"Microsoft Corporation"、
// "Microsoft Windows Publisher"）。微软代第三方签的（如 "Microsoft Windows Hardware
// Compatibility Publisher"、"Microsoft Windows Early Launch Anti-malware Publisher"、
// "Microsoft Windows Third Party Component CA 20xx" 系列）不算。
bool isMicrosoftSigner(const std::string& signer);
// 是否是微软代第三方签的那几类签名者。
bool isMicrosoftThirdPartySigner(const std::string& signer);

// 在文本里查找已知安全厂商关键字（不区分大小写），命中返回厂商显示名，否则返回空串。
std::string matchSecurityVendor(const std::string& text);

// 生成 docs/schema.md 里的 FileRecord。结果按路径缓存，线程安全。
Json describeFile(const std::wstring& path);

// ---- 已安装软件（卸载注册表项）----
struct InstalledProduct {
    std::wstring name, publisher, version, installLocation, installDate;
    std::string scope;              // "machine64" | "machine32" | "user"
};
// 首次调用时读取并缓存，线程安全。跳过没有 DisplayName 的项和系统组件。
const std::vector<InstalledProduct>& installedProducts();
// 按安装目录做前缀匹配（不区分大小写，取最长匹配），找不到返回 nullptr。
// 安装目录为空或过短（如盘符根目录）的项不参与匹配。
const InstalledProduct* findProductByPath(const std::wstring& path);

// ---- 服务 ----
// 读取服务或驱动的 ImagePath 并归一化成完整路径；查不到返回空串。
std::wstring serviceImagePath(const std::wstring& serviceName);

// ---- WMI ----
// 执行 WQL 查询，每行返回一个对象，成员按 props 的顺序。
// 支持的属性类型：字符串、整数、布尔，以及它们的数组；null 或不支持的类型给 null。
// 连接或查询失败抛 std::runtime_error（消息含 HRESULT）。调用线程必须已初始化 COM。
std::vector<Json> wmiQuery(const std::wstring& ns, const std::wstring& wql,
                           const std::vector<std::wstring>& props);

// ---- COM 与分段执行 ----
// 进程启动时在主线程调用一次：CoInitializeEx(多线程套间) 和 CoInitializeSecurity。
void initCom();

// 在工作线程里执行 fn（该线程已初始化 COM），返回 docs/schema.md 里的 Section：
//   fn 正常返回：status "ok"，data 为返回值；
//   fn 抛异常：  status "error"，error 为异常文本；
//   超时：       status "timeout"，工作线程被放弃（不强杀），进程退出时由系统回收。
// 同时用 logInfo 输出该段的开始和结束。
Json runSection(const std::string& name, const std::function<Json()>& fn, unsigned timeoutMs = 180000);

}  // namespace ed
