// 已安装软件（卸载注册表项）、按路径归属软件、服务 ImagePath。
#include "platform/win/win_common.h"

#include "platform/win/infra.h"

namespace ed {

namespace {

const wchar_t kUninstallKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

std::wstring trimW(const std::wstring& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && (s[b] == L' ' || s[b] == L'\t' || s[b] == L'\0')) ++b;
    while (e > b && (s[e - 1] == L' ' || s[e - 1] == L'\t' || s[e - 1] == L'\0')) --e;
    return s.substr(b, e - b);
}

// 归一化路径用于比较：展开环境变量、去两端引号、'/' 换成 '\'、去结尾反斜杠、转小写。
std::wstring normalizeDir(const std::wstring& raw) {
    std::wstring s = trimW(expandEnv(trimW(raw)));
    while (!s.empty() && s.front() == L'"') s.erase(0, 1);
    while (!s.empty() && s.back() == L'"') s.pop_back();
    s = trimW(s);
    for (wchar_t& c : s) {
        if (c == L'/') c = L'\\';
    }
    if (startsWithNoCase(s, L"\\\\?\\") && s.size() > 6 && s[5] == L':') s = s.substr(4);
    while (!s.empty() && s.back() == L'\\') s.pop_back();
    return lowerW(s);
}

struct ProductDb {
    std::vector<InstalledProduct> items;
    std::vector<std::wstring> matchDirs;   // 与 items 一一对应；不参与匹配的为空
};

ProductDb loadProducts() {
    ProductDb db;
    struct Source {
        HKEY root;
        REGSAM view;
        const char* scope;
    };
    const Source sources[] = {
        {HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, "machine64"},
        {HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, "machine32"},
        {HKEY_CURRENT_USER, 0, "user"},
    };
    for (const Source& src : sources) {
        for (const std::wstring& sub : regEnumSubkeys(src.root, kUninstallKey, src.view)) {
            const std::wstring key = std::wstring(kUninstallKey) + L"\\" + sub;
            std::wstring name;
            if (!regReadString(src.root, key, L"DisplayName", name, src.view)) continue;
            name = trimW(name);
            if (name.empty()) continue;
            DWORD systemComponent = 0;
            if (regReadDword(src.root, key, L"SystemComponent", systemComponent, src.view) && systemComponent == 1) {
                continue;
            }
            InstalledProduct p;
            p.name = name;
            regReadString(src.root, key, L"Publisher", p.publisher, src.view);
            regReadString(src.root, key, L"DisplayVersion", p.version, src.view);
            regReadString(src.root, key, L"InstallLocation", p.installLocation, src.view);
            regReadString(src.root, key, L"InstallDate", p.installDate, src.view);
            p.publisher = trimW(p.publisher);
            p.version = trimW(p.version);
            p.installLocation = trimW(p.installLocation);
            p.installDate = trimW(p.installDate);
            p.scope = src.scope;
            db.items.push_back(std::move(p));
        }
    }

    // 安装目录写成系统公共目录的项（填错的不少）不参与匹配，否则大量系统文件会被误归属。
    std::vector<std::wstring> excluded;
    const wchar_t* const commonDirs[] = {
        L"%ProgramFiles%",       L"%ProgramFiles(x86)%",  L"%ProgramW6432%", L"%CommonProgramFiles%",
        L"%CommonProgramFiles(x86)%", L"%ProgramData%",   L"%SystemDrive%\\Users", L"%APPDATA%",
        L"%LOCALAPPDATA%",       L"%USERPROFILE%",
    };
    for (const wchar_t* d : commonDirs) {
        const std::wstring n = normalizeDir(d);
        if (n.find(L'%') == std::wstring::npos && !n.empty()) excluded.push_back(n);
    }
    excluded.push_back(normalizeDir(windowsDir()));
    excluded.push_back(normalizeDir(systemDir()));
    excluded.push_back(normalizeDir(windowsDir() + L"\\SysWOW64"));
    excluded.push_back(normalizeDir(systemDir() + L"\\drivers"));

    db.matchDirs.reserve(db.items.size());
    for (const InstalledProduct& p : db.items) {
        std::wstring d = normalizeDir(p.installLocation);
        if (d.size() < 4) d.clear();
        for (const std::wstring& ex : excluded) {
            if (!d.empty() && d == ex) d.clear();
        }
        db.matchDirs.push_back(d);
    }
    return db;
}

const ProductDb& productDb() {
    // C++11 起局部静态变量的初始化是线程安全的。
    static const ProductDb db = loadProducts();
    return db;
}

}  // namespace

const std::vector<InstalledProduct>& installedProducts() {
    return productDb().items;
}

const InstalledProduct* findProductByPath(const std::wstring& path) {
    if (path.empty()) return nullptr;
    const ProductDb& db = productDb();
    const std::wstring p = normalizeDir(path);
    const InstalledProduct* best = nullptr;
    size_t bestLen = 0;
    for (size_t i = 0; i < db.items.size(); ++i) {
        const std::wstring& d = db.matchDirs[i];
        if (d.empty() || d.size() <= bestLen || p.size() < d.size()) continue;
        if (p.compare(0, d.size(), d) != 0) continue;
        if (p.size() != d.size() && p[d.size()] != L'\\') continue;   // 必须落在分隔符边界上
        best = &db.items[i];
        bestLen = d.size();
    }
    return best;
}

std::wstring serviceImagePath(const std::wstring& serviceName) {
    if (serviceName.empty()) return std::wstring();
    const std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\" + serviceName;
    if (!regKeyExists(HKEY_LOCAL_MACHINE, key)) return std::wstring();
    DWORD type = 0;
    const bool isDriver = regReadDword(HKEY_LOCAL_MACHINE, key, L"Type", type) &&
                          (type & (SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER)) != 0;
    std::wstring raw;
    regReadString(HKEY_LOCAL_MACHINE, key, L"ImagePath", raw);
    if (trimW(raw).empty() && !isDriver) return std::wstring();
    return normalizeImagePath(raw, isDriver, serviceName);
}

}  // namespace ed
