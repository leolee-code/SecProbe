// 网络管控盘点：WFP、LSP、NDIS 过滤驱动、防火墙、代理、网卡、hosts。
#include "platform/win/win_common.h"

#include <fwpmu.h>
#include <iphlpapi.h>
#include <winhttp.h>
#include <ws2spi.h>

#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "platform/win/collectors.h"
#include "platform/win/infra.h"

#ifndef RPC_C_AUTHN_WINNT
#define RPC_C_AUTHN_WINNT 10
#endif
#ifndef FWPM_PROVIDER_FLAG_PERSISTENT
#define FWPM_PROVIDER_FLAG_PERSISTENT 0x00000001
#endif

namespace ed {

namespace {

std::string errText(DWORD code) {
    return winErrorMessage(code) + " (" + std::to_string(code) + ")";
}

std::string guidStr(const GUID& g) {
    char buf[64];
    snprintf(buf, sizeof(buf), "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             static_cast<unsigned long>(g.Data1), static_cast<unsigned>(g.Data2), static_cast<unsigned>(g.Data3),
             static_cast<unsigned>(g.Data4[0]), static_cast<unsigned>(g.Data4[1]),
             static_cast<unsigned>(g.Data4[2]), static_cast<unsigned>(g.Data4[3]),
             static_cast<unsigned>(g.Data4[4]), static_cast<unsigned>(g.Data4[5]),
             static_cast<unsigned>(g.Data4[6]), static_cast<unsigned>(g.Data4[7]));
    return buf;
}

// ---- WFP ----

// 常见 WFP 层的 GUID。mingw 头文件没有声明 FWPM_LAYER_* 常量，这里按 SDK fwpmu.h 的值写死，
// 都是 Windows 7 起就有的层。
struct LayerName {
    GUID key;
    const char* name;
};
const LayerName kLayers[] = {
    {{0xc38d57d1, 0x05a7, 0x4c33, {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}, "ALE_AUTH_CONNECT_V4"},
    {{0x4a72393b, 0x319f, 0x44bc, {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}, "ALE_AUTH_CONNECT_V6"},
    {{0xe1cd9fe7, 0xf4b5, 0x4273, {0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}, "ALE_AUTH_RECV_ACCEPT_V4"},
    {{0xa3b42c97, 0x9f04, 0x4672, {0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}, "ALE_AUTH_RECV_ACCEPT_V6"},
    {{0xaf80470a, 0x5596, 0x4c13, {0x99, 0x92, 0x53, 0x9e, 0x6f, 0xe5, 0x79, 0x67}}, "ALE_FLOW_ESTABLISHED_V4"},
    {{0x7021d2b3, 0xdfa4, 0x406e, {0xaf, 0xeb, 0x6a, 0xfa, 0xf7, 0xe7, 0x0e, 0xfd}}, "ALE_FLOW_ESTABLISHED_V6"},
    {{0xc6e63c8c, 0xb784, 0x4562, {0xaa, 0x7d, 0x0a, 0x67, 0xcf, 0xca, 0xf9, 0xa3}}, "ALE_CONNECT_REDIRECT_V4"},
    {{0x587e54a7, 0x8046, 0x42ba, {0xa0, 0xaa, 0xb7, 0x16, 0x25, 0x0f, 0xc7, 0xfd}}, "ALE_CONNECT_REDIRECT_V6"},
    {{0x1247d66d, 0x0b60, 0x4a15, {0x8d, 0x44, 0x71, 0x55, 0xd0, 0xf5, 0x3a, 0x0c}}, "ALE_RESOURCE_ASSIGNMENT_V4"},
    {{0x55a650e1, 0x5f0a, 0x4eca, {0xa6, 0x53, 0x88, 0xf5, 0x3b, 0x26, 0xaa, 0x8c}}, "ALE_RESOURCE_ASSIGNMENT_V6"},
    {{0x3b89653c, 0xc170, 0x49e4, {0xb1, 0xcd, 0xe0, 0xee, 0xee, 0xe1, 0x9a, 0x3e}}, "STREAM_V4"},
    {{0x47c9137a, 0x7ec4, 0x46b3, {0xb6, 0xe4, 0x48, 0xe9, 0x26, 0xb1, 0xed, 0xa4}}, "STREAM_V6"},
    {{0x3d08bf4e, 0x45f6, 0x4930, {0xa9, 0x22, 0x41, 0x70, 0x98, 0xe2, 0x00, 0x27}}, "DATAGRAM_DATA_V4"},
    {{0xfa45fe2f, 0x3cba, 0x4427, {0x87, 0xfc, 0x57, 0xb9, 0xa4, 0xb1, 0x0d, 0x00}}, "DATAGRAM_DATA_V6"},
    {{0x5926dfc8, 0xe3cf, 0x4426, {0xa2, 0x83, 0xdc, 0x39, 0x3f, 0x5d, 0x0f, 0x9d}}, "INBOUND_TRANSPORT_V4"},
    {{0x634a869f, 0xfc23, 0x4b90, {0xb0, 0xc1, 0xbf, 0x62, 0x0a, 0x36, 0xae, 0x6f}}, "INBOUND_TRANSPORT_V6"},
    {{0x09e61aea, 0xd214, 0x46e2, {0x9b, 0x21, 0xb2, 0x6b, 0x0b, 0x2f, 0x28, 0xc8}}, "OUTBOUND_TRANSPORT_V4"},
    {{0xe1735bde, 0x013f, 0x4655, {0xb3, 0x51, 0xa4, 0x9e, 0x15, 0x76, 0x2d, 0xf0}}, "OUTBOUND_TRANSPORT_V6"},
    {{0xc86fd1bf, 0x21cd, 0x497e, {0xa0, 0xbb, 0x17, 0x42, 0x5c, 0x88, 0x5c, 0x58}}, "INBOUND_IPPACKET_V4"},
    {{0xf52032cb, 0x991c, 0x46e7, {0x97, 0x1d, 0x26, 0x01, 0x45, 0x9a, 0x91, 0xca}}, "INBOUND_IPPACKET_V6"},
    {{0x1e5c9fae, 0x8a84, 0x4135, {0xa3, 0x31, 0x95, 0x0b, 0x54, 0x22, 0x9e, 0xcd}}, "OUTBOUND_IPPACKET_V4"},
    {{0xa3b3ab6b, 0x3564, 0x488c, {0x91, 0x17, 0xf3, 0x4e, 0x82, 0x14, 0x27, 0x63}}, "OUTBOUND_IPPACKET_V6"},
};

Json layerName(const GUID& g) {
    for (const LayerName& l : kLayers) {
        if (IsEqualGUID(l.key, g)) return Json(l.name);
    }
    return Json();
}

class EngineGuard {
public:
    HANDLE h = nullptr;
    ~EngineGuard() {
        if (h) FwpmEngineClose0(h);
    }
};

void wfpError(Json& data, Json& notes, const char* what, DWORD code) {
    if (code == ERROR_ACCESS_DENIED) data["needs_admin"] = true;
    notes.push(std::string(what) + "失败：" + errText(code));
}

Json collectWfp(Json& data, Json& notes) {
    Json wfp = Json::object();
    Json providers = Json::array();
    Json callouts = Json::array();
    Json byProvider = Json::array();
    int64_t filterCount = 0;

    EngineGuard engine;
    DWORD rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine.h);
    if (rc != ERROR_SUCCESS) {
        engine.h = nullptr;
        data["needs_admin"] = true;
        notes.push("打开 WFP 引擎失败（通常需要管理员权限）：" + errText(rc));
    } else {
        std::map<std::string, std::string> providerNames;

        // Provider
        HANDLE eh = nullptr;
        rc = FwpmProviderCreateEnumHandle0(engine.h, nullptr, &eh);
        if (rc != ERROR_SUCCESS) {
            wfpError(data, notes, "枚举 WFP Provider", rc);
        } else {
            for (;;) {
                FWPM_PROVIDER0** entries = nullptr;
                UINT32 n = 0;
                rc = FwpmProviderEnum0(engine.h, eh, 256, &entries, &n);
                if (rc != ERROR_SUCCESS) {
                    wfpError(data, notes, "枚举 WFP Provider", rc);
                    break;
                }
                for (UINT32 i = 0; i < n; ++i) {
                    const FWPM_PROVIDER0* p = entries[i];
                    Json o = Json::object();
                    std::string key = guidStr(p->providerKey);
                    std::string name = utf8(p->displayData.name);
                    o["key"] = key;
                    o["name"] = name;
                    o["description"] = utf8(p->displayData.description);
                    o["service_name"] = utf8(p->serviceName);
                    o["persistent"] = (p->flags & FWPM_PROVIDER_FLAG_PERSISTENT) != 0;
                    providers.push(std::move(o));
                    providerNames[key] = name;
                }
                if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
                if (n < 256) break;
            }
            FwpmProviderDestroyEnumHandle0(engine.h, eh);
        }

        // Callout
        eh = nullptr;
        rc = FwpmCalloutCreateEnumHandle0(engine.h, nullptr, &eh);
        if (rc != ERROR_SUCCESS) {
            wfpError(data, notes, "枚举 WFP Callout", rc);
        } else {
            for (;;) {
                FWPM_CALLOUT0** entries = nullptr;
                UINT32 n = 0;
                rc = FwpmCalloutEnum0(engine.h, eh, 256, &entries, &n);
                if (rc != ERROR_SUCCESS) {
                    wfpError(data, notes, "枚举 WFP Callout", rc);
                    break;
                }
                for (UINT32 i = 0; i < n; ++i) {
                    const FWPM_CALLOUT0* c = entries[i];
                    Json o = Json::object();
                    o["key"] = guidStr(c->calloutKey);
                    o["name"] = utf8(c->displayData.name);
                    o["description"] = utf8(c->displayData.description);
                    o["provider_key"] = c->providerKey ? Json(guidStr(*c->providerKey)) : Json();
                    o["layer"] = guidStr(c->applicableLayer);
                    o["layer_name"] = layerName(c->applicableLayer);
                    callouts.push(std::move(o));
                }
                if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
                if (n < 256) break;
            }
            FwpmCalloutDestroyEnumHandle0(engine.h, eh);
        }

        // Filter：只统计总数和按 providerKey 的分布。
        std::map<std::string, int64_t> counts;   // 空串表示没有 providerKey
        eh = nullptr;
        rc = FwpmFilterCreateEnumHandle0(engine.h, nullptr, &eh);
        if (rc != ERROR_SUCCESS) {
            wfpError(data, notes, "枚举 WFP 过滤规则", rc);
        } else {
            const UINT32 batch = 1000;
            for (;;) {
                FWPM_FILTER0** entries = nullptr;
                UINT32 n = 0;
                rc = FwpmFilterEnum0(engine.h, eh, batch, &entries, &n);
                if (rc != ERROR_SUCCESS) {
                    wfpError(data, notes, "枚举 WFP 过滤规则", rc);
                    break;
                }
                for (UINT32 i = 0; i < n; ++i) {
                    const FWPM_FILTER0* f = entries[i];
                    ++filterCount;
                    ++counts[f->providerKey ? guidStr(*f->providerKey) : std::string()];
                }
                if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
                if (n < batch) break;
            }
            FwpmFilterDestroyEnumHandle0(engine.h, eh);
        }
        for (const auto& kv : counts) {
            Json o = Json::object();
            o["provider_key"] = kv.first.empty() ? Json() : Json(kv.first);
            auto it = providerNames.find(kv.first);
            o["provider_name"] = it != providerNames.end() ? it->second : std::string();
            o["count"] = kv.second;
            byProvider.push(std::move(o));
        }
    }

    wfp["providers"] = std::move(providers);
    wfp["callouts"] = std::move(callouts);
    wfp["filter_count"] = filterCount;
    wfp["filters_by_provider"] = std::move(byProvider);
    return wfp;
}

// ---- LSP ----

Json collectLsp(Json& notes) {
    Json lsp = Json::object();
    Json entries = Json::array();
    int64_t nonMs = 0;

    DWORD len = 0;
    int err = 0;
    std::vector<WSAPROTOCOL_INFOW> buf;
    int n = WSCEnumProtocols(nullptr, nullptr, &len, &err);
    if (n == SOCKET_ERROR && err == WSAENOBUFS && len > 0) {
        buf.resize(len / sizeof(WSAPROTOCOL_INFOW) + 1);
        len = static_cast<DWORD>(buf.size() * sizeof(WSAPROTOCOL_INFOW));
        n = WSCEnumProtocols(nullptr, buf.data(), &len, &err);
    }
    if (n == SOCKET_ERROR) {
        notes.push("枚举 Winsock 协议目录失败：" + errText(static_cast<DWORD>(err)));
        n = 0;
    }
    for (int i = 0; i < n; ++i) {
        const WSAPROTOCOL_INFOW& p = buf[static_cast<size_t>(i)];
        GUID id = p.ProviderId;
        wchar_t path[MAX_PATH + 1] = {0};
        int pathLen = MAX_PATH;
        int perr = 0;
        std::wstring dll;
        if (WSCGetProviderPath(&id, path, &pathLen, &perr) == 0) {
            path[MAX_PATH] = L'\0';
            dll = expandEnv(path);
        } else {
            notes.push("取 Winsock 提供者路径失败（目录项 " + std::to_string(p.dwCatalogEntryId) + "）：" +
                       errText(static_cast<DWORD>(perr)));
        }
        int chainLen = p.ProtocolChain.ChainLen;
        Json o = Json::object();
        o["catalog_id"] = static_cast<int64_t>(p.dwCatalogEntryId);
        o["protocol"] = utf8(p.szProtocol);
        o["chain_len"] = chainLen;
        o["kind"] = chainLen == 0 ? "layered" : (chainLen == 1 ? "base" : "chain");
        Json file = describeFile(dll);
        if (!file.at("is_microsoft").boolean(false)) ++nonMs;
        o["file"] = std::move(file);
        entries.push(std::move(o));
    }
    lsp["entries"] = std::move(entries);
    lsp["non_microsoft"] = nonMs;
    return lsp;
}

// ---- NDIS ----

Json collectNdis() {
    const std::wstring netService =
        L"SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E974-E325-11CE-BFC1-08002BE10318}";
    const std::wstring netTrans =
        L"SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E975-E325-11CE-BFC1-08002BE10318}";

    Json ndis = Json::object();
    Json filters = Json::array();
    for (const std::wstring& sub : regEnumSubkeys(HKEY_LOCAL_MACHINE, netService)) {
        std::wstring key = netService + L"\\" + sub;
        std::wstring compId, desc, inf, filterClass, service;
        if (!regReadString(HKEY_LOCAL_MACHINE, key, L"ComponentId", compId)) continue;
        regReadString(HKEY_LOCAL_MACHINE, key, L"Description", desc);
        regReadString(HKEY_LOCAL_MACHINE, key, L"InfPath", inf);
        regReadString(HKEY_LOCAL_MACHINE, key + L"\\Ndi", L"FilterClass", filterClass);
        regReadString(HKEY_LOCAL_MACHINE, key + L"\\Ndi", L"Service", service);
        if (filterClass.empty()) continue;
        Json o = Json::object();
        o["component_id"] = utf8(compId);
        o["description"] = utf8(desc);
        o["filter_class"] = utf8(filterClass);
        o["service"] = utf8(service);
        o["inf"] = utf8(inf);
        o["is_ms"] = startsWithNoCase(compId, L"ms_");
        filters.push(std::move(o));
    }
    Json protocols = Json::array();
    for (const std::wstring& sub : regEnumSubkeys(HKEY_LOCAL_MACHINE, netTrans)) {
        std::wstring key = netTrans + L"\\" + sub;
        std::wstring compId, desc;
        if (!regReadString(HKEY_LOCAL_MACHINE, key, L"ComponentId", compId)) continue;
        regReadString(HKEY_LOCAL_MACHINE, key, L"Description", desc);
        Json o = Json::object();
        o["component_id"] = utf8(compId);
        o["description"] = utf8(desc);
        o["is_ms"] = startsWithNoCase(compId, L"ms_");
        protocols.push(std::move(o));
    }
    ndis["filters"] = std::move(filters);
    ndis["protocols"] = std::move(protocols);
    return ndis;
}

// ---- 防火墙 ----

Json collectFirewall() {
    const std::wstring local = L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\";
    const std::wstring policy = L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\";
    struct Profile {
        const char* field;
        const wchar_t* localName;
        const wchar_t* policyName;
    };
    const Profile profiles[] = {{"domain", L"DomainProfile", L"DomainProfile"},
                                {"private", L"StandardProfile", L"PrivateProfile"},
                                {"public", L"PublicProfile", L"PublicProfile"}};
    Json fw = Json::object();
    for (const Profile& p : profiles) {
        DWORD v = 0;
        if (regReadDword(HKEY_LOCAL_MACHINE, policy + p.policyName, L"EnableFirewall", v) ||
            regReadDword(HKEY_LOCAL_MACHINE, local + p.localName, L"EnableFirewall", v)) {
            fw[p.field] = v != 0;
        } else {
            fw[p.field] = nullptr;
        }
    }
    return fw;
}

// ---- 代理 ----

std::string takeGlobalStr(LPWSTR s) {
    if (!s) return std::string();
    std::string r = utf8(s);
    GlobalFree(s);
    return r;
}

Json collectProxy(Json& notes) {
    Json proxy = Json::object();

    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie;
    ZeroMemory(&ie, sizeof(ie));
    if (WinHttpGetIEProxyConfigForCurrentUser(&ie)) {
        Json o = Json::object();
        o["auto_detect"] = ie.fAutoDetect != FALSE;
        o["pac_url"] = takeGlobalStr(ie.lpszAutoConfigUrl);
        o["proxy"] = takeGlobalStr(ie.lpszProxy);
        o["bypass"] = takeGlobalStr(ie.lpszProxyBypass);
        proxy["wininet"] = std::move(o);
    } else {
        DWORD e = GetLastError();
        notes.push("读取当前用户的 IE 代理设置失败：" + errText(e));
        proxy["wininet"] = nullptr;
    }

    WINHTTP_PROXY_INFO wh;
    ZeroMemory(&wh, sizeof(wh));
    if (WinHttpGetDefaultProxyConfiguration(&wh)) {
        Json o = Json::object();
        o["access_type"] = wh.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY ? "named" : "direct";
        o["proxy"] = takeGlobalStr(wh.lpszProxy);
        o["bypass"] = takeGlobalStr(wh.lpszProxyBypass);
        proxy["winhttp"] = std::move(o);
    } else {
        DWORD e = GetLastError();
        notes.push("读取 WinHTTP 默认代理设置失败：" + errText(e));
        proxy["winhttp"] = nullptr;
    }

    Json env = Json::object();
    const wchar_t* names[] = {L"HTTP_PROXY", L"HTTPS_PROXY", L"ALL_PROXY", L"NO_PROXY"};
    for (const wchar_t* name : names) {
        DWORD n = GetEnvironmentVariableW(name, nullptr, 0);   // 含结尾 0 的字符数
        if (n <= 1) continue;
        std::vector<wchar_t> buf(n + 1, L'\0');
        DWORD got = GetEnvironmentVariableW(name, buf.data(), static_cast<DWORD>(buf.size()));
        if (got == 0 || got >= buf.size()) continue;
        env[utf8(name)] = utf8(std::wstring(buf.data(), got));
    }
    proxy["env"] = std::move(env);
    return proxy;
}

// ---- 网卡 ----

std::string sockaddrToStr(const SOCKADDR* sa) {
    if (!sa) return std::string();
    wchar_t buf[INET6_ADDRSTRLEN + 1] = {0};
    const void* addr = nullptr;
    if (sa->sa_family == AF_INET) {
        addr = &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr;
    } else if (sa->sa_family == AF_INET6) {
        addr = &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr;
    } else {
        return std::string();
    }
    if (!InetNtopW(sa->sa_family, addr, buf, INET6_ADDRSTRLEN)) return std::string();
    return utf8(buf);
}

const char* adapterType(DWORD ifType) {
    switch (ifType) {
        case IF_TYPE_ETHERNET_CSMACD: return "ethernet";
        case IF_TYPE_IEEE80211: return "wifi";
        case IF_TYPE_TUNNEL: return "tunnel";
        case IF_TYPE_PPP: return "ppp";
        case IF_TYPE_SOFTWARE_LOOPBACK: return "loopback";
        default: return "other";
    }
}

Json collectAdapters(Json& notes) {
    Json list = Json::array();
    const ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG size = 32 * 1024;
    std::vector<ULONGLONG> buf;   // 用 8 字节元素保证对齐
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 5 && rc == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buf.assign(size / sizeof(ULONGLONG) + 1, 0);
        size = static_cast<ULONG>(buf.size() * sizeof(ULONGLONG));
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                  reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &size);
    }
    if (rc == ERROR_NO_DATA) return list;
    if (rc != ERROR_SUCCESS) {
        notes.push("枚举网卡失败：" + errText(rc));
        return list;
    }
    for (PIP_ADAPTER_ADDRESSES a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a; a = a->Next) {
        Json o = Json::object();
        o["name"] = utf8(a->FriendlyName);
        o["description"] = utf8(a->Description);
        o["status"] = a->OperStatus == IfOperStatusUp ? "up" : "down";
        o["type"] = adapterType(a->IfType);
        Json v4 = Json::array(), v6 = Json::array(), dns = Json::array(), gw = Json::array();
        for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u; u = u->Next) {
            const SOCKADDR* sa = u->Address.lpSockaddr;
            std::string s = sockaddrToStr(sa);
            if (s.empty()) continue;
            if (sa->sa_family == AF_INET) v4.push(s);
            else v6.push(s);
        }
        for (PIP_ADAPTER_DNS_SERVER_ADDRESS d = a->FirstDnsServerAddress; d; d = d->Next) {
            std::string s = sockaddrToStr(d->Address.lpSockaddr);
            if (!s.empty()) dns.push(s);
        }
        for (PIP_ADAPTER_GATEWAY_ADDRESS g = a->FirstGatewayAddress; g; g = g->Next) {
            std::string s = sockaddrToStr(g->Address.lpSockaddr);
            if (!s.empty()) gw.push(s);
        }
        o["ipv4"] = std::move(v4);
        o["ipv6"] = std::move(v6);
        o["dns"] = std::move(dns);
        o["gateway"] = std::move(gw);
        list.push(std::move(o));
    }
    return list;
}

// ---- hosts ----

Json collectHosts(Json& notes) {
    Json hosts = Json::object();
    std::wstring path = systemDir() + L"\\drivers\\etc\\hosts";
    hosts["path"] = utf8(path);
    Json entries = Json::array();
    int64_t count = 0;
    std::string text;
    if (!readFileBytes(path, text, 8u * 1024 * 1024)) {
        notes.push("读取 hosts 文件失败：" + utf8(path));
    } else {
        if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
            static_cast<unsigned char>(text[1]) == 0xBB && static_cast<unsigned char>(text[2]) == 0xBF) {
            text.erase(0, 3);
        }
        size_t pos = 0;
        while (pos <= text.size()) {
            size_t eol = text.find('\n', pos);
            if (eol == std::string::npos) eol = text.size();
            std::string line = text.substr(pos, eol - pos);
            pos = eol + 1;
            size_t hash = line.find('#');
            if (hash != std::string::npos) line.erase(hash);
            // 把连续空白压成一个空格并去掉首尾空白。
            std::string norm;
            bool space = false;
            for (char c : line) {
                if (c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f') {
                    space = true;
                } else {
                    if (space && !norm.empty()) norm.push_back(' ');
                    space = false;
                    norm.push_back(c);
                }
            }
            if (norm.empty()) continue;
            ++count;
            if (entries.size() < 200) entries.push(norm);
        }
    }
    hosts["count"] = count;
    hosts["entries"] = std::move(entries);
    return hosts;
}

class WsaGuard {
public:
    WsaGuard() {
        WSADATA wd;
        ok_ = WSAStartup(MAKEWORD(2, 2), &wd) == 0;
    }
    ~WsaGuard() {
        if (ok_) WSACleanup();
    }
    bool ok() const { return ok_; }

private:
    bool ok_ = false;
};

}  // namespace

Json collectNetwork() {
    WsaGuard wsa;
    Json data = Json::object();
    Json notes = Json::array();
    if (!wsa.ok()) notes.push("WSAStartup 失败：" + errText(static_cast<DWORD>(WSAGetLastError())));

    data["wfp"] = collectWfp(data, notes);
    data["lsp"] = collectLsp(notes);
    data["ndis"] = collectNdis();
    data["firewall"] = collectFirewall();
    data["proxy"] = collectProxy(notes);
    data["adapters"] = collectAdapters(notes);
    data["hosts"] = collectHosts(notes);
    data["notes"] = std::move(notes);
    return data;
}

}  // namespace ed
