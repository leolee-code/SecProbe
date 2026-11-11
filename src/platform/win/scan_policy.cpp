// 策略盘点：Defender、AppLocker、Device Guard、软件限制策略（SRP）、UAC。
#include "platform/win/win_common.h"
#include "platform/win/infra.h"
#include "platform/win/collectors.h"

#include <cstdio>
#include <exception>
#include <string>
#include <vector>

namespace ed {

namespace {

// WMI 报告访问被拒绝：WBEM_E_ACCESS_DENIED 0x80041003 或 E_ACCESSDENIED 0x80070005。
bool looksLikeAccessDenied(const std::string& msg) {
    return containsNoCase(msg, "80041003") || containsNoCase(msg, "80070005");
}

std::vector<std::wstring> propList(const wchar_t* const* names, size_t n) {
    std::vector<std::wstring> v;
    for (size_t i = 0; i < n; ++i) v.push_back(names[i]);
    return v;
}

// 查询单对象类（取第一行）。失败抛异常；没有行返回 null。
Json queryFirst(const std::wstring& ns, const std::wstring& cls, const std::vector<std::wstring>& props) {
    std::vector<Json> rows = wmiQuery(ns, L"SELECT * FROM " + cls, props);
    if (rows.empty()) return Json();
    return rows[0];
}

Json collectDefender(Json& notes, bool& needsAdmin) {
    static const wchar_t* const kStatusProps[] = {
        L"AMRunningMode",           L"AMServiceEnabled",         L"AntivirusEnabled",
        L"RealTimeProtectionEnabled", L"BehaviorMonitorEnabled", L"IoavProtectionEnabled",
        L"OnAccessProtectionEnabled", L"IsTamperProtected",      L"AMProductVersion",
        L"AMEngineVersion",         L"AntivirusSignatureVersion", L"AntispywareEnabled",
        L"NISEnabled",              L"AMServiceVersion"};
    static const wchar_t* const kPrefProps[] = {
        L"ExclusionPath",
        L"ExclusionProcess",
        L"ExclusionExtension",
        L"EnableControlledFolderAccess",
        L"ControlledFolderAccessProtectedFolders",
        L"ControlledFolderAccessAllowedApplications",
        L"AttackSurfaceReductionRules_Ids",
        L"AttackSurfaceReductionRules_Actions",
        L"EnableNetworkProtection",
        L"DisableRealtimeMonitoring"};
    const std::wstring ns = L"root\\Microsoft\\Windows\\Defender";

    Json d = Json::object();
    Json status;
    Json prefs;
    bool ok = true;
    try {
        status = queryFirst(ns, L"MSFT_MpComputerStatus",
                            propList(kStatusProps, sizeof(kStatusProps) / sizeof(kStatusProps[0])));
        if (status.isNull()) notes.push("Defender 的 MSFT_MpComputerStatus 没有返回任何对象。");
    } catch (const std::exception& e) {
        ok = false;
        status = Json();
        notes.push(std::string("无法查询 Defender 状态（root\\Microsoft\\Windows\\Defender）：") + e.what());
        if (looksLikeAccessDenied(e.what())) needsAdmin = true;
    }
    if (ok) {
        try {
            prefs = queryFirst(ns, L"MSFT_MpPreference",
                               propList(kPrefProps, sizeof(kPrefProps) / sizeof(kPrefProps[0])));
            if (prefs.isNull()) notes.push("Defender 的 MSFT_MpPreference 没有返回任何对象。");
        } catch (const std::exception& e) {
            prefs = Json();
            notes.push(std::string("查询 Defender 配置失败：") + e.what());
            if (looksLikeAccessDenied(e.what())) needsAdmin = true;
        }
    } else {
        prefs = Json();
    }
    d["available"] = ok;
    d["status"] = status;
    d["preferences"] = prefs;
    return d;
}

Json collectAppLocker(Json& notes) {
    static const wchar_t* const kTypes[] = {L"Exe", L"Dll", L"Script", L"Msi", L"Appx"};
    const std::wstring base = L"SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2";
    Json cols = Json::array();
    bool configured = false;
    for (const wchar_t* t : kTypes) {
        const std::wstring key = base + L"\\" + t;
        std::string mode = "not_configured";
        size_t rules = 0;
        if (regKeyExists(HKEY_LOCAL_MACHINE, key, KEY_WOW64_64KEY)) {
            DWORD em = 0;
            if (regReadDword(HKEY_LOCAL_MACHINE, key, L"EnforcementMode", em, KEY_WOW64_64KEY)) {
                if (em == 0)
                    mode = "audit";
                else if (em == 1)
                    mode = "enforce";
                else
                    notes.push(std::string("AppLocker ") + utf8(t) + " 的 EnforcementMode 值异常：" +
                               std::to_string(em) + "，按未配置处理。");
            }
            rules = regEnumSubkeys(HKEY_LOCAL_MACHINE, key, KEY_WOW64_64KEY).size();
        }
        if (mode != "not_configured" || rules > 0) configured = true;
        Json item = Json::object();
        item["type"] = utf8(t);
        item["enforcement"] = mode;
        item["rule_count"] = static_cast<uint64_t>(rules);
        cols.push(item);
    }
    Json a = Json::object();
    a["configured"] = configured;
    a["collections"] = cols;
    return a;
}

Json collectDeviceGuard(Json& notes, bool& needsAdmin) {
    static const wchar_t* const kProps[] = {
        L"CodeIntegrityPolicyEnforcementStatus", L"UsermodeCodeIntegrityPolicyEnforcementStatus",
        L"VirtualizationBasedSecurityStatus", L"SecurityServicesRunning", L"SecurityServicesConfigured"};
    try {
        Json r = queryFirst(L"root\\Microsoft\\Windows\\DeviceGuard", L"Win32_DeviceGuard",
                            propList(kProps, sizeof(kProps) / sizeof(kProps[0])));
        if (r.isNull()) notes.push("Win32_DeviceGuard 没有返回任何对象。");
        return r;
    } catch (const std::exception& e) {
        notes.push(std::string("无法查询 Device Guard（该功能需要 Windows 10 及以上）：") + e.what());
        if (looksLikeAccessDenied(e.what())) needsAdmin = true;
        return Json();
    }
}

std::string srpLevelName(DWORD v) {
    switch (v) {
        case 0x00000: return "disallowed";
        case 0x01000: return "untrusted";
        case 0x10000: return "constrained";
        case 0x20000: return "basic_user";
        case 0x40000: return "unrestricted";
        default: break;
    }
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%x", static_cast<unsigned>(v));
    return std::string(buf);
}

Json collectSrp() {
    const std::wstring key = L"SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers";
    Json s = Json::object();
    s["configured"] = regKeyExists(HKEY_LOCAL_MACHINE, key, KEY_WOW64_64KEY);
    DWORD lvl = 0;
    if (regReadDword(HKEY_LOCAL_MACHINE, key, L"DefaultLevel", lvl, KEY_WOW64_64KEY))
        s["default_level"] = srpLevelName(lvl);
    else
        s["default_level"] = "";
    return s;
}

Json collectUac() {
    const std::wstring key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
    Json u = Json::object();
    DWORD v = 0;
    if (regReadDword(HKEY_LOCAL_MACHINE, key, L"EnableLUA", v, KEY_WOW64_64KEY))
        u["enable_lua"] = (v != 0);
    else
        u["enable_lua"] = nullptr;
    if (regReadDword(HKEY_LOCAL_MACHINE, key, L"ConsentPromptBehaviorAdmin", v, KEY_WOW64_64KEY))
        u["consent_admin"] = v;
    else
        u["consent_admin"] = nullptr;
    return u;
}

}  // namespace

Json collectPolicy() {
    Json data = Json::object();
    Json notes = Json::array();
    bool needsAdmin = false;

    data["defender"] = collectDefender(notes, needsAdmin);
    data["applocker"] = collectAppLocker(notes);
    data["device_guard"] = collectDeviceGuard(notes, needsAdmin);
    data["srp"] = collectSrp();
    data["uac"] = collectUac();
    data["notes"] = notes;
    if (needsAdmin) data["needs_admin"] = true;
    return data;
}

}  // namespace ed
