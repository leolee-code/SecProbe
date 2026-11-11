// 系统信息盘点：系统版本、域、安全启动、硬件概况、卷。
#include "platform/win/win_common.h"
#include "platform/win/collectors.h"

#include <lmcons.h>
#include <lmerr.h>
#include <lmjoin.h>
#include <lmapibuf.h>

#include <cmath>
#include <cwchar>
#include <string>
#include <vector>

#ifndef PROCESSOR_ARCHITECTURE_ARM64
#define PROCESSOR_ARCHITECTURE_ARM64 12
#endif

namespace ed {

namespace {

const wchar_t kCurVer[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

std::wstring trimW(const std::wstring& s) {
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == L' ' || s[b] == L'\t' || s[b] == L'\r' || s[b] == L'\n')) ++b;
    while (e > b && (s[e - 1] == L' ' || s[e - 1] == L'\t' || s[e - 1] == L'\r' || s[e - 1] == L'\n' ||
                     s[e - 1] == L'\0'))
        --e;
    return s.substr(b, e - b);
}

double round2(double v) { return std::floor(v * 100.0 + 0.5) / 100.0; }

typedef LONG(WINAPI* RtlGetVersionFn)(OSVERSIONINFOW*);

// 通过 ntdll 的 RtlGetVersion 取真实版本号（GetVersionEx 会被兼容性清单欺骗）。
bool getRealVersion(DWORD& major, DWORD& minor, DWORD& build) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    FARPROC p = GetProcAddress(ntdll, "RtlGetVersion");
    if (!p) return false;
    RtlGetVersionFn fn = reinterpret_cast<RtlGetVersionFn>(reinterpret_cast<void*>(p));
    OSVERSIONINFOW vi;
    ZeroMemory(&vi, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (fn(&vi) != 0) return false;  // STATUS_SUCCESS 为 0
    major = vi.dwMajorVersion;
    minor = vi.dwMinorVersion;
    build = vi.dwBuildNumber;
    return true;
}

const char* archName(WORD arch) {
    switch (arch) {
        case PROCESSOR_ARCHITECTURE_AMD64: return "x64";
        case PROCESSOR_ARCHITECTURE_INTEL: return "x86";
        case PROCESSOR_ARCHITECTURE_ARM64: return "arm64";
        case PROCESSOR_ARCHITECTURE_ARM: return "arm";
        default: return "unknown";
    }
}

const char* driveTypeName(UINT t) {
    switch (t) {
        case DRIVE_FIXED: return "fixed";
        case DRIVE_REMOVABLE: return "removable";
        case DRIVE_REMOTE: return "remote";
        case DRIVE_CDROM: return "cdrom";
        case DRIVE_RAMDISK: return "ramdisk";
        default: return "unknown";
    }
}

Json collectOs(const SYSTEM_INFO& si) {
    Json os = Json::object();
    std::wstring s;
    std::wstring productName, displayVersion, edition;
    if (regReadString(HKEY_LOCAL_MACHINE, kCurVer, L"ProductName", s, KEY_WOW64_64KEY)) productName = trimW(s);
    if (regReadString(HKEY_LOCAL_MACHINE, kCurVer, L"DisplayVersion", s, KEY_WOW64_64KEY)) displayVersion = trimW(s);
    if (displayVersion.empty() &&
        regReadString(HKEY_LOCAL_MACHINE, kCurVer, L"ReleaseId", s, KEY_WOW64_64KEY))
        displayVersion = trimW(s);
    if (regReadString(HKEY_LOCAL_MACHINE, kCurVer, L"EditionID", s, KEY_WOW64_64KEY)) edition = trimW(s);

    DWORD major = 0, minor = 0, build = 0;
    if (!getRealVersion(major, minor, build)) {
        // 退回注册表里的版本号
        DWORD d = 0;
        if (regReadDword(HKEY_LOCAL_MACHINE, kCurVer, L"CurrentMajorVersionNumber", d, KEY_WOW64_64KEY)) major = d;
        if (regReadDword(HKEY_LOCAL_MACHINE, kCurVer, L"CurrentMinorVersionNumber", d, KEY_WOW64_64KEY)) minor = d;
        if (regReadString(HKEY_LOCAL_MACHINE, kCurVer, L"CurrentBuildNumber", s, KEY_WOW64_64KEY))
            build = static_cast<DWORD>(wcstoul(s.c_str(), nullptr, 10));
    }
    // Windows 11 的注册表里 ProductName 仍然写着 "Windows 10 ..."，按内部版本号纠正。
    if (major == 10 && build >= 22000 && productName.compare(0, 10, L"Windows 10") == 0)
        productName.replace(0, 10, L"Windows 11");

    DWORD ubr = 0;
    bool hasUbr = regReadDword(HKEY_LOCAL_MACHINE, kCurVer, L"UBR", ubr, KEY_WOW64_64KEY);

    os["product_name"] = utf8(productName);
    os["display_version"] = utf8(displayVersion);
    os["edition"] = utf8(edition);
    os["major"] = major;
    os["minor"] = minor;
    os["build_number"] = build;
    if (hasUbr)
        os["ubr"] = ubr;
    else
        os["ubr"] = nullptr;
    os["arch"] = archName(si.wProcessorArchitecture);
    return os;
}

void fillDomain(Json& data, Json& notes) {
    LPWSTR name = nullptr;
    NETSETUP_JOIN_STATUS status = NetSetupUnknownStatus;
    NET_API_STATUS rc = NetGetJoinInformation(nullptr, &name, &status);
    if (rc != NERR_Success) {
        data["domain"] = "";
        data["domain_joined"] = false;
        notes.push("查询域信息失败：" + winErrorMessage(rc) + " (" + std::to_string(rc) + ")");
        return;
    }
    data["domain"] = utf8(name);
    data["domain_joined"] = (status == NetSetupDomainName);
    if (name) NetApiBufferFree(name);
}

std::wstring timeZoneName() {
    TIME_ZONE_INFORMATION tz;
    ZeroMemory(&tz, sizeof(tz));
    DWORD r = GetTimeZoneInformation(&tz);
    if (r == TIME_ZONE_ID_INVALID) return std::wstring();
    const wchar_t* n = (r == TIME_ZONE_ID_DAYLIGHT) ? tz.DaylightName : tz.StandardName;
    // 名称缓冲区固定 32 个宽字符，不保证有结尾零
    std::wstring out;
    for (int i = 0; i < 32 && n[i] != L'\0'; ++i) out.push_back(n[i]);
    return out;
}

std::wstring dosDeviceOf(const std::wstring& root) {
    // root 形如 "C:\"，QueryDosDevice 需要 "C:"
    if (root.size() < 2 || root[1] != L':') return std::wstring();
    std::wstring dev = root.substr(0, 2);
    std::vector<wchar_t> buf(1024, L'\0');
    DWORD n = QueryDosDeviceW(dev.c_str(), buf.data(), static_cast<DWORD>(buf.size()));  // 长度单位：字符
    if (n == 0) return std::wstring();
    return std::wstring(buf.data());  // 多字符串里的第一项
}

Json collectVolumes(Json& notes) {
    Json arr = Json::array();
    DWORD need = GetLogicalDriveStringsW(0, nullptr);  // 返回所需字符数（含末尾双零之一）
    if (need == 0) {
        notes.push("枚举逻辑驱动器失败：" + winErrorMessage(GetLastError()));
        return arr;
    }
    std::vector<wchar_t> buf(static_cast<size_t>(need) + 2, L'\0');
    DWORD got = GetLogicalDriveStringsW(static_cast<DWORD>(buf.size() - 1), buf.data());
    if (got == 0 || got > buf.size() - 1) {
        notes.push("枚举逻辑驱动器失败：" + winErrorMessage(GetLastError()));
        return arr;
    }
    for (const wchar_t* p = buf.data(); *p != L'\0'; p += wcslen(p) + 1) {
        std::wstring root(p);
        UINT type = GetDriveTypeW(root.c_str());
        Json v = Json::object();
        v["root"] = utf8(root);
        v["type"] = driveTypeName(type);
        std::wstring fs, label;
        double total = 0.0, freeGb = 0.0;
        // 只对本地盘和内存盘取详情，避免断开的网络盘或空光驱卡住
        if (type == DRIVE_FIXED || type == DRIVE_RAMDISK) {
            wchar_t volName[MAX_PATH + 1] = {0};
            wchar_t fsName[MAX_PATH + 1] = {0};
            if (GetVolumeInformationW(root.c_str(), volName, MAX_PATH + 1, nullptr, nullptr, nullptr, fsName,
                                      MAX_PATH + 1)) {
                label = volName;
                fs = fsName;
            }
            ULARGE_INTEGER avail, tot, totFree;
            avail.QuadPart = tot.QuadPart = totFree.QuadPart = 0;
            if (GetDiskFreeSpaceExW(root.c_str(), &avail, &tot, &totFree)) {
                const double gb = 1024.0 * 1024.0 * 1024.0;
                total = round2(static_cast<double>(tot.QuadPart) / gb);
                freeGb = round2(static_cast<double>(avail.QuadPart) / gb);
            }
        }
        v["fs"] = utf8(fs);
        v["label"] = utf8(label);
        v["total_gb"] = total;
        v["free_gb"] = freeGb;
        v["device"] = utf8(dosDeviceOf(root));
        arr.push(v);
    }
    return arr;
}

}  // namespace

Json collectSystem() {
    Json data = Json::object();
    Json notes = Json::array();

    // 计算机名、用户名
    {
        wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1] = {0};
        DWORD n = MAX_COMPUTERNAME_LENGTH + 1;  // 输入为字符数（含结尾零）
        if (GetComputerNameW(buf, &n))
            data["computer_name"] = utf8(std::wstring(buf, n));
        else {
            data["computer_name"] = "";
            notes.push("取计算机名失败：" + winErrorMessage(GetLastError()));
        }
    }
    {
        wchar_t buf[UNLEN + 1] = {0};
        DWORD n = UNLEN + 1;
        if (GetUserNameW(buf, &n))
            data["user_name"] = utf8(buf);
        else {
            data["user_name"] = "";
            notes.push("取用户名失败：" + winErrorMessage(GetLastError()));
        }
    }
    fillDomain(data, notes);

    SYSTEM_INFO si;
    ZeroMemory(&si, sizeof(si));
    GetNativeSystemInfo(&si);
    data["os"] = collectOs(si);

    data["elevated"] = isElevated();
    data["remote_session"] = GetSystemMetrics(SM_REMOTESESSION) != 0;

    DWORD sb = 0;
    if (regReadDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                     L"UEFISecureBootEnabled", sb, KEY_WOW64_64KEY))
        data["secure_boot"] = (sb != 0);
    else
        data["secure_boot"] = nullptr;

    data["acp"] = GetACP();
    {
        wchar_t loc[LOCALE_NAME_MAX_LENGTH] = {0};
        if (GetUserDefaultLocaleName(loc, LOCALE_NAME_MAX_LENGTH) > 0)
            data["locale"] = utf8(loc);
        else
            data["locale"] = "";
    }
    data["timezone"] = utf8(timeZoneName());
    data["uptime_minutes"] = static_cast<uint64_t>(GetTickCount64() / 60000ULL);

    MEMORYSTATUSEX ms;
    ZeroMemory(&ms, sizeof(ms));
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms))
        data["memory_mb"] = static_cast<uint64_t>(ms.ullTotalPhys / (1024ULL * 1024ULL));
    else {
        data["memory_mb"] = 0;
        notes.push("取内存容量失败：" + winErrorMessage(GetLastError()));
    }
    data["cpu_count"] = si.dwNumberOfProcessors;
    {
        std::wstring cpu;
        if (regReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                          L"ProcessorNameString", cpu, KEY_WOW64_64KEY))
            data["cpu_name"] = utf8(trimW(cpu));
        else
            data["cpu_name"] = "";
    }
    data["tool_path"] = utf8(selfPath());
    data["volumes"] = collectVolumes(notes);
    data["notes"] = notes;
    return data;
}

}  // namespace ed
