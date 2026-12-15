// 驱动和服务盘点：通过服务控制管理器枚举，取启动类型和映像路径，描述文件身份。
#include "platform/win/win_common.h"
#include "platform/win/infra.h"
#include "platform/win/collectors.h"

#include <string>
#include <vector>

namespace ed {

namespace {

// 服务控制管理器句柄的守卫。
class ScHandle {
public:
    ScHandle() = default;
    explicit ScHandle(SC_HANDLE h) : h_(h) {}
    ~ScHandle() {
        if (h_) CloseServiceHandle(h_);
    }
    ScHandle(const ScHandle&) = delete;
    ScHandle& operator=(const ScHandle&) = delete;
    SC_HANDLE get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }

private:
    SC_HANDLE h_ = nullptr;
};

struct ServiceEntry {
    std::wstring name, display;
    DWORD type = 0;
    DWORD state = 0;
    DWORD pid = 0;
};

const char* kindName(DWORD type) {
    if (type & SERVICE_KERNEL_DRIVER) return "kernel_driver";
    if (type & (SERVICE_FILE_SYSTEM_DRIVER | SERVICE_RECOGNIZER_DRIVER)) return "fs_driver";
    return "service";
}

const char* stateName(DWORD s) {
    switch (s) {
        case SERVICE_RUNNING: return "running";
        case SERVICE_STOPPED: return "stopped";
        case SERVICE_START_PENDING: return "start_pending";
        case SERVICE_STOP_PENDING: return "stop_pending";
        case SERVICE_PAUSED: return "paused";
        default: return "unknown";
    }
}

const char* startName(DWORD s) {
    switch (s) {
        case SERVICE_BOOT_START: return "boot";
        case SERVICE_SYSTEM_START: return "system";
        case SERVICE_AUTO_START: return "auto";
        case SERVICE_DEMAND_START: return "demand";
        case SERVICE_DISABLED: return "disabled";
        default: return "unknown";
    }
}

// 枚举全部驱动和 Win32 服务。失败抛异常。
std::vector<ServiceEntry> enumerateAll(SC_HANDLE scm) {
    std::vector<ServiceEntry> all;
    std::vector<BYTE> buf(256 * 1024);
    DWORD resume = 0;
    for (;;) {
        DWORD needed = 0, returned = 0;
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER | SERVICE_WIN32,
                                        SERVICE_STATE_ALL, buf.data(), static_cast<DWORD>(buf.size()), &needed,
                                        &returned, &resume, nullptr);
        DWORD err = ok ? 0 : GetLastError();
        if (!ok && err != ERROR_MORE_DATA) throwWinError("枚举服务失败", err);
        const ENUM_SERVICE_STATUS_PROCESSW* arr = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
        for (DWORD i = 0; i < returned; ++i) {
            ServiceEntry e;
            e.name = arr[i].lpServiceName ? arr[i].lpServiceName : L"";
            e.display = arr[i].lpDisplayName ? arr[i].lpDisplayName : L"";
            e.type = arr[i].ServiceStatusProcess.dwServiceType;
            e.state = arr[i].ServiceStatusProcess.dwCurrentState;
            e.pid = arr[i].ServiceStatusProcess.dwProcessId;
            all.push_back(e);
        }
        if (ok) break;
        // ERROR_MORE_DATA：needed 是下一批所需字节数。保证缓冲区增长，避免死循环。
        size_t want = needed;
        if (want <= buf.size()) {
            if (returned == 0) want = buf.size() * 2;
        }
        if (want > buf.size()) {
            if (want > 64u * 1024u * 1024u) throwWinError("枚举服务失败", ERROR_MORE_DATA);
            buf.resize(want);
        }
    }
    return all;
}

// 查询服务配置，成功返回 true。失败时 *err 为错误码。
bool queryConfig(SC_HANDLE scm, const std::wstring& name, DWORD& startType, std::wstring& rawPath, DWORD* err) {
    ScHandle svc(OpenServiceW(scm, name.c_str(), SERVICE_QUERY_CONFIG));
    if (!svc) {
        *err = GetLastError();
        return false;
    }
    std::vector<BYTE> buf(8192);
    for (int attempt = 0; attempt < 3; ++attempt) {
        DWORD needed = 0;
        if (QueryServiceConfigW(svc.get(), reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(buf.data()),
                                static_cast<DWORD>(buf.size()), &needed)) {
            const QUERY_SERVICE_CONFIGW* cfg = reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(buf.data());
            startType = cfg->dwStartType;
            rawPath = cfg->lpBinaryPathName ? cfg->lpBinaryPathName : L"";
            return true;
        }
        DWORD e = GetLastError();
        if (e != ERROR_INSUFFICIENT_BUFFER || needed <= buf.size()) {
            *err = e;
            return false;
        }
        buf.resize(needed);
    }
    *err = ERROR_INSUFFICIENT_BUFFER;
    return false;
}

// OpenServiceW / QueryServiceConfigW 被拒绝时，退回读取服务注册表项下的 Start 与 ImagePath。
bool queryConfigFromRegistry(const std::wstring& name, bool isDriver, DWORD& startType, std::wstring& rawPath) {
    if (name.empty()) return false;
    const std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\" + name;
    if (!regKeyExists(HKEY_LOCAL_MACHINE, key, KEY_WOW64_64KEY)) return false;
    DWORD st = static_cast<DWORD>(-1);
    const bool hasStart = regReadDword(HKEY_LOCAL_MACHINE, key, L"Start", st, KEY_WOW64_64KEY);
    std::wstring img;
    const bool hasImg = regReadString(HKEY_LOCAL_MACHINE, key, L"ImagePath", img, KEY_WOW64_64KEY);
    if (!hasStart && !hasImg && !isDriver) return false;
    startType = st;
    rawPath = img;
    return true;
}

std::wstring resolveServiceDll(const std::wstring& dll) {
    std::wstring p = expandEnv(dll);
    // 去掉可能的引号
    if (p.size() >= 2 && p.front() == L'"' && p.back() == L'"') p = p.substr(1, p.size() - 2);
    if (p.find(L'\\') == std::wstring::npos && p.find(L'/') == std::wstring::npos &&
        p.find(L':') == std::wstring::npos && !p.empty())
        p = systemDir() + L"\\" + p;
    return p;
}

// 没有路径时的占位 FileRecord，字段与 describeFile 的"文件不存在"形式一致。
Json emptyFileRecord(const std::wstring& path) {
    Json f = Json::object();
    f["path"] = utf8(path);
    f["exists"] = false;
    f["company"] = "";
    f["product"] = "";
    f["description"] = "";
    f["version"] = "";
    Json sig = Json::object();
    sig["status"] = "error";
    sig["signer"] = "";
    sig["catalog"] = false;
    sig["code"] = 0;
    f["sig"] = sig;
    f["vendor"] = "";
    f["is_microsoft"] = false;
    f["security_vendor"] = nullptr;
    f["installed_product"] = nullptr;
    return f;
}

}  // namespace

Json collectDrivers(bool includeMicrosoft) {
    ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT));
    if (!scm) throwLastError("打开服务控制管理器失败");

    const std::vector<ServiceEntry> all = enumerateAll(scm.get());

    Json data = Json::object();
    Json notes = Json::array();
    Json items = Json::array();
    uint64_t totalDrivers = 0, totalServices = 0, hidden = 0;
    size_t skipped = 0, denied = 0, regFallback = 0;
    DWORD firstErr = 0;
    std::wstring firstSkippedName;

    for (const ServiceEntry& e : all) {
        const char* kind = kindName(e.type);
        const bool isDriver = std::string(kind) != "service";
        if (isDriver)
            ++totalDrivers;
        else
            ++totalServices;

        DWORD startType = 0;
        std::wstring raw;
        DWORD err = 0;
        if (!queryConfig(scm.get(), e.name, startType, raw, &err)) {
            if (err == ERROR_ACCESS_DENIED) ++denied;
            if (queryConfigFromRegistry(e.name, isDriver, startType, raw)) {
                ++regFallback;
            } else {
                if (skipped == 0) {
                    firstErr = err;
                    firstSkippedName = e.name;
                }
                ++skipped;
                continue;
            }
        }

        std::wstring path = normalizeImagePath(raw, isDriver, e.name);
        if (!isDriver && equalsNoCase(baseName(path), L"svchost.exe")) {
            // 宿主服务：真正的代码在 Parameters\ServiceDll 里（少数写在服务键本身）
            const std::wstring svcKey = L"SYSTEM\\CurrentControlSet\\Services\\" + e.name;
            std::wstring dll;
            if (!regReadString(HKEY_LOCAL_MACHINE, svcKey + L"\\Parameters", L"ServiceDll", dll,
                               KEY_WOW64_64KEY) ||
                dll.empty()) {
                dll.clear();
                regReadString(HKEY_LOCAL_MACHINE, svcKey, L"ServiceDll", dll, KEY_WOW64_64KEY);
            }
            if (!dll.empty()) path = resolveServiceDll(dll);
        }

        Json file = path.empty() ? emptyFileRecord(path) : describeFile(path);
        if (!includeMicrosoft && file.at("is_microsoft").boolean()) {
            ++hidden;
            continue;
        }

        Json item = Json::object();
        item["name"] = utf8(e.name);
        item["display_name"] = utf8(e.display);
        item["kind"] = kind;
        item["start"] = startName(startType);
        item["state"] = stateName(e.state);
        item["pid"] = e.pid;
        item["raw_image_path"] = utf8(raw);
        item["file"] = file;
        items.push(item);
    }

    if (regFallback > 0) {
        notes.push("有 " + std::to_string(regFallback) +
                   " 个服务或驱动无法通过服务控制管理器读取配置，已改从注册表读取。");
    }
    if (skipped > 0) {
        std::string msg = "有 " + std::to_string(skipped) + " 个服务或驱动无法打开配置，已跳过（首个：" +
                          utf8(firstSkippedName) + "，" + winErrorMessage(firstErr) + " (" +
                          std::to_string(firstErr) + ")）。";
        notes.push(msg);
    }
    if (denied > 0) data["needs_admin"] = true;

    data["total_drivers"] = totalDrivers;
    data["total_services"] = totalServices;
    data["microsoft_hidden"] = hidden;
    data["items"] = items;
    data["notes"] = notes;
    return data;
}

}  // namespace ed
