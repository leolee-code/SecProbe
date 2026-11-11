// DLL 注入相关的注册表入口盘点：AppInit_DLLs、AppCertDlls、IFEO、Shim。
#include "platform/win/win_common.h"
#include "platform/win/infra.h"
#include "platform/win/collectors.h"

#include <cstdio>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ed {

namespace {

const wchar_t kCurVer[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

struct View {
    const char* label;
    REGSAM sam;
};
const View kViews[] = {{"64", KEY_WOW64_64KEY}, {"32", KEY_WOW64_32KEY}};

// 按空格或逗号拆分，并去掉可能的引号。
std::vector<std::wstring> splitDllList(const std::wstring& s) {
    std::vector<std::wstring> out;
    std::wstring cur;
    auto flush = [&]() {
        std::wstring t;
        for (wchar_t ch : cur)
            if (ch != L'"') t.push_back(ch);
        if (!t.empty()) out.push_back(t);
        cur.clear();
    };
    for (wchar_t ch : s) {
        if (ch == L' ' || ch == L',' || ch == L'\t' || ch == L'\r' || ch == L'\n' || ch == L'\0')
            flush();
        else
            cur.push_back(ch);
    }
    flush();
    return out;
}

// 展开环境变量；不带目录的名字按所在视图补上系统目录。
std::wstring resolveDllPath(const std::wstring& raw, bool view32) {
    std::wstring p = expandEnv(raw);
    if (p.find(L'\\') == std::wstring::npos && p.find(L'/') == std::wstring::npos &&
        p.find(L':') == std::wstring::npos) {
        if (view32)
            p = windowsDir() + L"\\SysWOW64\\" + p;
        else
            p = systemDir() + L"\\" + p;
    }
    return p;
}

std::string dwordHex(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%08llx", static_cast<unsigned long long>(v));
    return std::string(buf);
}

// 取 IFEO 项里某个值的文本；DWORD 用十六进制。返回值是否"有意义"（非空串、非零）。
bool ifeoValue(const std::vector<RegValue>& values, const wchar_t* name, std::string& out) {
    for (const RegValue& v : values) {
        if (!equalsNoCase(v.name, name)) continue;
        if (v.type == REG_DWORD || v.type == REG_QWORD) {
            out = dwordHex(v.number);
            return v.number != 0;
        }
        out = utf8(v.text);
        return !v.text.empty();
    }
    return false;
}

Json collectAppInit() {
    Json arr = Json::array();
    const std::wstring key = std::wstring(kCurVer) + L"\\Windows";
    for (const View& v : kViews) {
        std::wstring dlls;
        regReadString(HKEY_LOCAL_MACHINE, key, L"AppInit_DLLs", dlls, v.sam);
        DWORD load = 0, req = 0;
        regReadDword(HKEY_LOCAL_MACHINE, key, L"LoadAppInit_DLLs", load, v.sam);
        regReadDword(HKEY_LOCAL_MACHINE, key, L"RequireSignedAppInit_DLLs", req, v.sam);
        Json item = Json::object();
        item["view"] = v.label;
        item["dlls"] = utf8(dlls);
        item["load_enabled"] = (load != 0);
        item["require_signed"] = (req != 0);
        Json files = Json::array();
        const bool v32 = (v.sam == KEY_WOW64_32KEY);
        for (const std::wstring& d : splitDllList(dlls)) files.push(describeFile(resolveDllPath(d, v32)));
        item["files"] = files;
        arr.push(item);
    }
    return arr;
}

Json collectAppCert() {
    Json arr = Json::array();
    const std::vector<RegValue> values = regEnumValues(
        HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls", KEY_WOW64_64KEY);
    for (const RegValue& rv : values) {
        Json item = Json::object();
        item["name"] = utf8(rv.name);
        if (rv.text.empty())
            item["file"] = nullptr;
        else
            item["file"] = describeFile(resolveDllPath(rv.text, false));
        arr.push(item);
    }
    return arr;
}

Json collectIfeo() {
    Json arr = Json::array();
    const std::wstring key = std::wstring(kCurVer) + L"\\Image File Execution Options";
    for (const View& v : kViews) {
        const std::vector<std::wstring> subs = regEnumSubkeys(HKEY_LOCAL_MACHINE, key, v.sam);
        for (const std::wstring& sub : subs) {
            const std::vector<RegValue> values = regEnumValues(HKEY_LOCAL_MACHINE, key + L"\\" + sub, v.sam);
            if (values.empty()) continue;
            std::string dbg, ver, flag;
            const bool a = ifeoValue(values, L"Debugger", dbg);
            const bool b = ifeoValue(values, L"VerifierDlls", ver);
            const bool c = ifeoValue(values, L"GlobalFlag", flag);
            if (!a && !b && !c) continue;
            Json item = Json::object();
            item["image"] = utf8(sub);
            item["view"] = v.label;
            item["debugger"] = a ? dbg : std::string();
            item["verifier_dlls"] = b ? ver : std::string();
            item["global_flag"] = c ? flag : std::string();
            arr.push(item);
        }
    }
    return arr;
}

Json collectShims() {
    Json shims = Json::object();
    Json custom = Json::array();
    Json sdbs = Json::array();
    const std::wstring flags = std::wstring(kCurVer) + L"\\AppCompatFlags";
    std::set<std::wstring> seenCustom;
    std::set<std::pair<std::wstring, std::wstring>> seenSdb;
    for (const View& v : kViews) {
        for (const std::wstring& name : regEnumSubkeys(HKEY_LOCAL_MACHINE, flags + L"\\Custom", v.sam)) {
            if (seenCustom.insert(lowerW(name)).second) custom.push(utf8(name));
        }
        const std::wstring sdbKey = flags + L"\\InstalledSDB";
        for (const std::wstring& guid : regEnumSubkeys(HKEY_LOCAL_MACHINE, sdbKey, v.sam)) {
            std::wstring path, desc;
            regReadString(HKEY_LOCAL_MACHINE, sdbKey + L"\\" + guid, L"DatabasePath", path, v.sam);
            regReadString(HKEY_LOCAL_MACHINE, sdbKey + L"\\" + guid, L"DatabaseDescription", desc, v.sam);
            if (!seenSdb.insert(std::make_pair(lowerW(guid), lowerW(path))).second) continue;
            Json item = Json::object();
            item["guid"] = utf8(guid);
            item["path"] = utf8(path);
            item["description"] = utf8(desc);
            sdbs.push(item);
        }
    }
    shims["custom"] = custom;
    shims["installed_sdb"] = sdbs;
    return shims;
}

}  // namespace

Json collectInjection() {
    Json data = Json::object();
    data["appinit"] = collectAppInit();
    data["appcert_dlls"] = collectAppCert();
    data["ifeo"] = collectIfeo();
    data["shims"] = collectShims();
    data["notes"] = Json::array();
    return data;
}

}  // namespace ed
