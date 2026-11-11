// 网络探测：对每个网址依次做 URL 解析、系统代理判定、DNS、TCP、WinHTTP 直连和走代理的请求。
#include "platform/win/win_common.h"

#include <wincrypt.h>
#include <winhttp.h>

#include <cstdio>
#include <cstring>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "platform/win/collectors.h"
#include "platform/win/infra.h"

#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1 0x00000200
#endif
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 0x00000800
#endif

namespace ed {

#ifdef ENVDOCTOR_WITH_CURL
// probe_net_curl.cpp：用 libcurl 不走代理发一次 GET，返回 HttpResult。
Json probeNetCurl(const std::string& urlUtf8);
#endif

namespace {

const DWORD kHttpTimeoutMs = 10000;
const DWORD kTcpTimeoutSec = 5;
const uint64_t kMaxBody = 1024 * 1024;

// ---- 小工具 ----

class HInet {
public:
    explicit HInet(HINTERNET h = nullptr) : h_(h) {}
    ~HInet() {
        if (h_) WinHttpCloseHandle(h_);
    }
    HInet(const HInet&) = delete;
    HInet& operator=(const HInet&) = delete;
    HINTERNET get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }

private:
    HINTERNET h_;
};

class CertGuard {
public:
    CertGuard() = default;
    ~CertGuard() { reset(); }
    CertGuard(const CertGuard&) = delete;
    CertGuard& operator=(const CertGuard&) = delete;
    void reset(PCCERT_CONTEXT c = nullptr) {
        if (c_) CertFreeCertificateContext(c_);
        c_ = c;
    }
    PCCERT_CONTEXT get() const { return c_; }
    PCCERT_CONTEXT release() {
        PCCERT_CONTEXT c = c_;
        c_ = nullptr;
        return c;
    }

private:
    PCCERT_CONTEXT c_ = nullptr;
};

class StoreGuard {
public:
    explicit StoreGuard(HCERTSTORE s) : s_(s) {}
    ~StoreGuard() {
        if (s_) CertCloseStore(s_, 0);
    }
    StoreGuard(const StoreGuard&) = delete;
    StoreGuard& operator=(const StoreGuard&) = delete;
    HCERTSTORE get() const { return s_; }

private:
    HCERTSTORE s_;
};

class WsaGuard {
public:
    WsaGuard() {
        WSADATA wd;
        rc_ = WSAStartup(MAKEWORD(2, 2), &wd);
    }
    ~WsaGuard() {
        if (rc_ == 0) WSACleanup();
    }
    int rc() const { return rc_; }

private:
    int rc_ = -1;
};

// WinHTTP 的错误码（12xxx）文本在 winhttp.dll 里，系统消息表里查不到。
std::string httpErrText(DWORD code) {
    if (code >= 12000 && code < 13000) {
        HMODULE mod = GetModuleHandleW(L"winhttp.dll");
        if (mod) {
            wchar_t buf[512] = {0};
            DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, mod, code, 0, buf,
                                     static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])), nullptr);
            while (n > 0 && (buf[n - 1] == L'\r' || buf[n - 1] == L'\n' || buf[n - 1] == L' ')) buf[--n] = L'\0';
            if (n > 0) return utf8(std::wstring(buf, n));
        }
    }
    return winErrorMessage(code);
}

std::string errWithCode(DWORD code) { return httpErrText(code) + " (" + std::to_string(code) + ")"; }

std::string nameToStr(const CERT_NAME_BLOB* blob) {
    CERT_NAME_BLOB copy = *blob;
    DWORD n = CertNameToStrW(X509_ASN_ENCODING, &copy, CERT_X500_NAME_STR, nullptr, 0);
    if (n <= 1) return std::string();
    std::vector<wchar_t> buf(n);
    n = CertNameToStrW(X509_ASN_ENCODING, &copy, CERT_X500_NAME_STR, buf.data(), n);
    if (n <= 1) return std::string();
    return utf8(std::wstring(buf.data()));
}

bool certHash(PCCERT_CONTEXT ctx, const wchar_t* alg, std::vector<BYTE>& out) {
    BYTE hash[64] = {0};
    DWORD cb = sizeof(hash);
    if (!CryptHashCertificate2(alg, 0, nullptr, ctx->pbCertEncoded, ctx->cbCertEncoded, hash, &cb)) return false;
    out.assign(hash, hash + cb);
    return true;
}

std::string hashHex(PCCERT_CONTEXT ctx, const wchar_t* alg, std::vector<BYTE>* raw = nullptr) {
    std::vector<BYTE> h;
    if (!certHash(ctx, alg, h) || h.empty()) return std::string();
    if (raw) *raw = h;
    return hexBytes(h.data(), h.size(), false);
}

std::string fileTimeDate(const FILETIME& ft) {
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&ft, &st)) return std::string();
    char buf[16];
    snprintf(buf, sizeof(buf), "%04u-%02u-%02u", static_cast<unsigned>(st.wYear),
             static_cast<unsigned>(st.wMonth), static_cast<unsigned>(st.wDay));
    return buf;
}

// ---- URL ----

struct ParsedUrl {
    bool ok = false;
    DWORD err = 0;
    std::wstring full;      // 补上协议头后的完整网址
    std::wstring scheme, host, path;
    INTERNET_PORT port = 0;
    bool secure = false;
};

ParsedUrl parseUrl(const std::wstring& input) {
    ParsedUrl p;
    p.full = input;
    if (input.find(L"://") == std::wstring::npos) p.full = L"https://" + input;
    URL_COMPONENTS uc;
    ZeroMemory(&uc, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.dwSchemeLength = static_cast<DWORD>(-1);
    uc.dwHostNameLength = static_cast<DWORD>(-1);
    uc.dwUrlPathLength = static_cast<DWORD>(-1);
    uc.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(p.full.c_str(), 0, 0, &uc)) {
        p.err = GetLastError();
        return p;
    }
    if (uc.nScheme == INTERNET_SCHEME_HTTPS) {
        p.scheme = L"https";
        p.secure = true;
    } else {
        p.scheme = L"http";
    }
    if (uc.lpszHostName) p.host.assign(uc.lpszHostName, uc.dwHostNameLength);
    if (uc.lpszUrlPath) p.path.assign(uc.lpszUrlPath, uc.dwUrlPathLength);
    if (uc.lpszExtraInfo) p.path.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (p.path.empty()) p.path = L"/";
    p.port = uc.nPort;
    p.ok = !p.host.empty();
    if (!p.ok) p.err = ERROR_WINHTTP_INVALID_URL;
    return p;
}

// ---- 代理判定 ----

struct ProxyDecision {
    Json json;
    std::wstring proxy;     // 非空表示要走代理
};

std::wstring takeGlobal(LPWSTR s) {
    if (!s) return std::wstring();
    std::wstring r(s);
    GlobalFree(s);
    return r;
}

ProxyDecision resolveProxy(HINTERNET session, const std::wstring& url) {
    ProxyDecision d;
    Stopwatch sw;
    std::string mode = "direct", source = "none";
    Json error;

    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie;
    ZeroMemory(&ie, sizeof(ie));
    if (!WinHttpGetIEProxyConfigForCurrentUser(&ie)) {
        DWORD e = GetLastError();
        mode = "error";
        error = "读取当前用户的代理设置失败：" + errWithCode(e);
    } else {
        bool autoDetect = ie.fAutoDetect != FALSE;
        std::wstring pac = takeGlobal(ie.lpszAutoConfigUrl);
        std::wstring manual = takeGlobal(ie.lpszProxy);
        takeGlobal(ie.lpszProxyBypass);

        bool resolved = false;
        if (!pac.empty() || autoDetect) {
            WINHTTP_AUTOPROXY_OPTIONS opt;
            ZeroMemory(&opt, sizeof(opt));
            if (autoDetect) {
                opt.dwFlags |= WINHTTP_AUTOPROXY_AUTO_DETECT;
                opt.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
            }
            if (!pac.empty()) {
                opt.dwFlags |= WINHTTP_AUTOPROXY_CONFIG_URL;
                opt.lpszAutoConfigUrl = pac.c_str();
            }
            opt.fAutoLogonIfChallenged = TRUE;
            WINHTTP_PROXY_INFO pi;
            ZeroMemory(&pi, sizeof(pi));
            const char* src = pac.empty() ? "auto_detect" : "pac";
            if (WinHttpGetProxyForUrl(session, url.c_str(), &opt, &pi)) {
                std::wstring p = takeGlobal(pi.lpszProxy);
                takeGlobal(pi.lpszProxyBypass);
                source = src;
                if (pi.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && !p.empty()) {
                    mode = "proxy";
                    d.proxy = p;
                } else {
                    mode = "direct";
                }
                resolved = true;
            } else {
                DWORD e = GetLastError();
                if (pac.empty() && e == ERROR_WINHTTP_AUTODETECTION_FAILED) {
                    // 只开了自动检测而网络里没有 WPAD：浏览器会退回手动代理或直连，这里也一样，只记下错误。
                    error = "自动检测代理失败，按手动设置处理：" + errWithCode(e);
                } else {
                    mode = "error";
                    source = src;
                    error = std::string(pac.empty() ? "自动检测代理失败：" : "按 PAC 解析代理失败：") +
                            errWithCode(e);
                    resolved = true;
                }
            }
        }
        if (!resolved) {
            if (!manual.empty()) {
                mode = "proxy";
                source = "manual";
                d.proxy = manual;
            } else {
                mode = "direct";
                source = "none";
            }
        }
    }

    Json j = Json::object();
    j["mode"] = mode;
    j["proxy"] = utf8(d.proxy);
    j["source"] = source;
    j["ms"] = sw.ms();
    j["error"] = std::move(error);
    d.json = std::move(j);
    return d;
}

// ---- DNS 与 TCP ----

struct Resolved {
    std::string ip;
    int family = 4;
    sockaddr_storage addr;
    int addrLen = 0;
};

std::string addrToStr(const sockaddr* sa) {
    wchar_t buf[INET6_ADDRSTRLEN + 1] = {0};
    const void* a = nullptr;
    if (sa->sa_family == AF_INET) a = &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr;
    else if (sa->sa_family == AF_INET6) a = &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr;
    else return std::string();
    if (!InetNtopW(sa->sa_family, a, buf, INET6_ADDRSTRLEN)) return std::string();
    return utf8(buf);
}

Json reservedNote(const sockaddr* sa) {
    if (sa->sa_family != AF_INET) return Json();
    uint32_t ip = ntohl(reinterpret_cast<const sockaddr_in*>(sa)->sin_addr.s_addr);
    struct Range {
        uint32_t net, mask;
        const char* note;
    };
    static const Range ranges[] = {
        {0x7F000000u, 0xFF000000u, "保留地址段 127.0.0.0/8（回环），常见于 hosts 改写或本机代理"},
        {0x0A000000u, 0xFF000000u, "保留地址段 10.0.0.0/8（私有），若目标是公网服务，可能被内网 DNS 或代理改写"},
        {0xAC100000u, 0xFFF00000u, "保留地址段 172.16.0.0/12（私有），若目标是公网服务，可能被内网 DNS 或代理改写"},
        {0xC0A80000u, 0xFFFF0000u, "保留地址段 192.168.0.0/16（私有），若目标是公网服务，可能被内网 DNS 或代理改写"},
        {0x64400000u, 0xFFC00000u, "保留地址段 100.64.0.0/10（运营商级 NAT），也常见于代理或 VPN 的虚拟地址"},
        {0xC6120000u, 0xFFFE0000u, "保留地址段 198.18.0.0/15，常见于代理或安全网关的虚拟地址"},
    };
    for (const Range& r : ranges) {
        if ((ip & r.mask) == r.net) return Json(r.note);
    }
    return Json();
}

Json probeDns(const std::wstring& host, std::vector<Resolved>& out) {
    Json j = Json::object();
    ADDRINFOW hints;
    ZeroMemory(&hints, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    PADDRINFOW res = nullptr;
    Stopwatch sw;
    int rc = GetAddrInfoW(host.c_str(), nullptr, &hints, &res);
    double ms = sw.ms();
    Json addrs = Json::array();
    if (rc == 0) {
        std::set<std::string> seen;
        for (PADDRINFOW ai = res; ai; ai = ai->ai_next) {
            if (!ai->ai_addr || ai->ai_addrlen > sizeof(sockaddr_storage)) continue;
            std::string ip = addrToStr(ai->ai_addr);
            if (ip.empty() || !seen.insert(ip).second) continue;
            Resolved r;
            ZeroMemory(&r.addr, sizeof(r.addr));
            memcpy(&r.addr, ai->ai_addr, ai->ai_addrlen);
            r.addrLen = static_cast<int>(ai->ai_addrlen);
            r.ip = ip;
            r.family = ai->ai_family == AF_INET6 ? 6 : 4;
            Json a = Json::object();
            a["ip"] = ip;
            a["family"] = r.family;
            a["note"] = reservedNote(ai->ai_addr);
            addrs.push(std::move(a));
            out.push_back(r);
        }
        FreeAddrInfoW(res);
    }
    j["ok"] = rc == 0 && !out.empty();
    j["ms"] = ms;
    j["error_code"] = rc;
    j["error"] = rc == 0 ? (out.empty() ? std::string("没有解析到地址") : std::string())
                         : winErrorMessage(static_cast<DWORD>(rc));
    j["addresses"] = std::move(addrs);
    return j;
}

Json probeTcp(const Resolved& r, INTERNET_PORT port) {
    Json j = Json::object();
    j["ip"] = r.ip;
    j["port"] = static_cast<int>(port);
    int err = 0;
    Stopwatch sw;
    SOCKET s = socket(r.addr.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        err = WSAGetLastError();
    } else {
        u_long nb = 1;
        ioctlsocket(s, static_cast<long>(FIONBIO), &nb);
        sockaddr_storage addr = r.addr;
        if (addr.ss_family == AF_INET) reinterpret_cast<sockaddr_in*>(&addr)->sin_port = htons(port);
        else reinterpret_cast<sockaddr_in6*>(&addr)->sin6_port = htons(port);
        sw.reset();
        if (connect(s, reinterpret_cast<const sockaddr*>(&addr), r.addrLen) != 0) {
            err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                fd_set wr, ex;
                wr.fd_count = 1;
                wr.fd_array[0] = s;
                ex.fd_count = 1;
                ex.fd_array[0] = s;
                timeval tv;
                tv.tv_sec = static_cast<long>(kTcpTimeoutSec);
                tv.tv_usec = 0;
                int sel = select(0, nullptr, &wr, &ex, &tv);
                if (sel == 0) {
                    err = WSAETIMEDOUT;
                } else if (sel == SOCKET_ERROR) {
                    err = WSAGetLastError();
                } else {
                    int soErr = 0;
                    int len = static_cast<int>(sizeof(soErr));
                    if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len) != 0)
                        soErr = WSAGetLastError();
                    if (soErr == 0 && ex.fd_count > 0) soErr = WSAECONNREFUSED;
                    err = soErr;
                }
            }
        }
        closesocket(s);
    }
    j["ok"] = err == 0;
    j["ms"] = sw.ms();
    j["error_code"] = err;
    j["error"] = err == 0 ? std::string() : winErrorMessage(static_cast<DWORD>(err));
    return j;
}

// ---- HTTP ----

thread_local DWORD t_secureFlags = 0;

void CALLBACK secureFailureCallback(HINTERNET, DWORD_PTR, DWORD status, LPVOID info, DWORD infoLen) {
    if (status == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE && info && infoLen >= sizeof(DWORD)) {
        t_secureFlags |= *static_cast<const DWORD*>(info);
    }
}

std::string secureFlagsText(DWORD f) {
    struct Item {
        DWORD flag;
        const char* text;
    };
    static const Item items[] = {
        {WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA, "根证书不受信任"},
        {WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID, "证书与主机名不匹配"},
        {WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID, "证书已过期或尚未生效"},
        {WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED, "证书已吊销"},
        {WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED, "吊销检查失败"},
        {WINHTTP_CALLBACK_STATUS_FLAG_CERT_WRONG_USAGE, "证书用途不符"},
        {WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CERT, "证书无效"},
        {WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR, "安全通道错误"},
    };
    std::string s;
    for (const Item& it : items) {
        if (f & it.flag) {
            if (!s.empty()) s += "；";
            s += it.text;
        }
    }
    return s;
}

std::string chainErrorText(DWORD e) {
    struct Item {
        DWORD flag;
        const char* text;
    };
    static const Item items[] = {
        {CERT_TRUST_IS_UNTRUSTED_ROOT, "根证书不受信任"},
        {CERT_TRUST_IS_PARTIAL_CHAIN, "证书链不完整"},
        {CERT_TRUST_IS_NOT_TIME_VALID, "证书不在有效期内"},
        {CERT_TRUST_IS_REVOKED, "证书已吊销"},
        {CERT_TRUST_IS_NOT_SIGNATURE_VALID, "证书签名无效"},
        {CERT_TRUST_IS_NOT_VALID_FOR_USAGE, "证书用途不符"},
    };
    std::string s;
    for (const Item& it : items) {
        if (e & it.flag) {
            if (!s.empty()) s += "；";
            s += it.text;
        }
    }
    return s;
}

struct Attempt {
    DWORD err = 0;
    DWORD status = 0;
    uint64_t bytes = 0;
    double ms = 0.0;
    DWORD secureFlags = 0;
    Json headers = Json::object();
    CertGuard cert;
};

std::string queryHeader(HINTERNET req, DWORD id) {
    DWORD len = 0;   // 字节数
    WinHttpQueryHeaders(req, id, WINHTTP_HEADER_NAME_BY_INDEX, WINHTTP_NO_OUTPUT_BUFFER, &len,
                        WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0) return std::string();
    std::vector<wchar_t> buf(len / sizeof(wchar_t) + 1, L'\0');
    len = static_cast<DWORD>(buf.size() * sizeof(wchar_t));
    if (!WinHttpQueryHeaders(req, id, WINHTTP_HEADER_NAME_BY_INDEX, buf.data(), &len, WINHTTP_NO_HEADER_INDEX))
        return std::string();
    size_t chars = len / sizeof(wchar_t);
    if (chars >= buf.size()) chars = buf.size() - 1;
    return utf8(std::wstring(buf.data(), chars));
}

void sendOnce(HINTERNET connect, const ParsedUrl& u, bool ignoreCertErrors, Attempt& a) {
    t_secureFlags = 0;
    Stopwatch sw;
    HInet req(WinHttpOpenRequest(connect, L"GET", u.path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES, u.secure ? WINHTTP_FLAG_SECURE : 0));
    if (!req) {
        a.err = GetLastError();
        a.ms = sw.ms();
        return;
    }
    DWORD feature = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(req.get(), WINHTTP_OPTION_DISABLE_FEATURE, &feature, sizeof(feature));
    if (ignoreCertErrors) {
        DWORD sf = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                   SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        WinHttpSetOption(req.get(), WINHTTP_OPTION_SECURITY_FLAGS, &sf, sizeof(sf));
    }

    BOOL ok = WinHttpSendRequest(req.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    if (ok) ok = WinHttpReceiveResponse(req.get(), nullptr);
    if (!ok) a.err = GetLastError();

    if (u.secure) {
        PCCERT_CONTEXT ctx = nullptr;
        DWORD len = sizeof(ctx);
        if (WinHttpQueryOption(req.get(), WINHTTP_OPTION_SERVER_CERT_CONTEXT, &ctx, &len) && ctx) a.cert.reset(ctx);
    }

    if (ok) {
        DWORD status = 0;
        DWORD len = sizeof(status);
        if (WinHttpQueryHeaders(req.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &len, WINHTTP_NO_HEADER_INDEX)) {
            a.status = status;
        }
        struct H {
            DWORD id;
            const char* name;
        };
        const H hs[] = {{WINHTTP_QUERY_SERVER, "server"},
                        {WINHTTP_QUERY_VIA, "via"},
                        {WINHTTP_QUERY_CONTENT_TYPE, "content-type"}};
        for (const H& h : hs) {
            std::string v = queryHeader(req.get(), h.id);
            if (!v.empty()) a.headers[h.name] = v;
        }
        std::vector<char> buf(64 * 1024);
        while (a.bytes < kMaxBody) {
            DWORD got = 0;
            if (!WinHttpReadData(req.get(), buf.data(), static_cast<DWORD>(buf.size()), &got)) {
                a.err = GetLastError();
                break;
            }
            if (got == 0) break;
            a.bytes += got;
        }
    }
    a.secureFlags = t_secureFlags;
    a.ms = sw.ms();
}

bool inAuthRoot(HCERTSTORE store, std::vector<BYTE>& sha1) {
    CRYPT_HASH_BLOB blob;
    blob.cbData = static_cast<DWORD>(sha1.size());
    blob.pbData = sha1.data();
    PCCERT_CONTEXT found = CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                                      CERT_FIND_SHA1_HASH, &blob, nullptr);
    if (!found) return false;
    CertFreeCertificateContext(found);
    return true;
}

Json certEntry(PCCERT_CONTEXT c) {
    Json e = Json::object();
    e["subject"] = nameToStr(&c->pCertInfo->Subject);
    e["issuer"] = nameToStr(&c->pCertInfo->Issuer);
    e["sha1"] = hashHex(c, L"SHA1");
    e["sha256"] = hashHex(c, L"SHA256");
    e["not_before"] = fileTimeDate(c->pCertInfo->NotBefore);
    e["not_after"] = fileTimeDate(c->pCertInfo->NotAfter);
    return e;
}

// 由服务器证书构建 tls 对象。validationError 为空且未通过校验时用链的错误状态补充原因。
Json buildTls(PCCERT_CONTEXT cert, bool validated, std::string validationError, HCERTSTORE authRoot) {
    Json chainJson = Json::array();
    std::string rootSubject;
    Json rootInAuth;
    if (cert) {
        CERT_CHAIN_PARA para;
        ZeroMemory(&para, sizeof(para));
        para.cbSize = sizeof(para);
        PCCERT_CHAIN_CONTEXT chain = nullptr;
        // 不触发根证书自动更新，只看本机已有的信任状态。
        if (CertGetCertificateChain(nullptr, cert, nullptr, cert->hCertStore, &para,
                                    CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, nullptr, &chain) &&
            chain && chain->cChain > 0 && chain->rgpChain[0]->cElement > 0) {
            PCERT_SIMPLE_CHAIN simple = chain->rgpChain[0];
            for (DWORD i = 0; i < simple->cElement; ++i) chainJson.push(certEntry(simple->rgpElement[i]->pCertContext));
            PCERT_CHAIN_ELEMENT last = simple->rgpElement[simple->cElement - 1];
            if (last->TrustStatus.dwInfoStatus & CERT_TRUST_IS_SELF_SIGNED) {
                rootSubject = nameToStr(&last->pCertContext->pCertInfo->Subject);
                std::vector<BYTE> sha1;
                if (authRoot && certHash(last->pCertContext, L"SHA1", sha1)) rootInAuth = inAuthRoot(authRoot, sha1);
            }
            if (!validated && validationError.empty())
                validationError = chainErrorText(chain->TrustStatus.dwErrorStatus);
        } else {
            chainJson.push(certEntry(cert));
        }
        if (chain) CertFreeCertificateChain(chain);
    }
    if (!validated && validationError.empty()) validationError = "证书校验失败";

    Json tls = Json::object();
    tls["validated"] = validated;
    tls["validation_error"] = validated ? std::string() : validationError;
    tls["chain"] = std::move(chainJson);
    tls["root_subject"] = rootSubject;
    bool intercept = validated && rootInAuth.isBool() && !rootInAuth.boolean(true) &&
                     !containsNoCase(rootSubject, "Microsoft");
    tls["root_in_authroot"] = std::move(rootInAuth);
    tls["intercept_suspected"] = intercept;
    return tls;
}

Json httpResult(const std::wstring& viaProxy) {
    Json r = Json::object();
    r["ok"] = false;
    r["status"] = 0;
    r["ms"] = 0.0;
    r["error_code"] = 0;
    r["error"] = "";
    r["bytes"] = 0;
    r["via_proxy"] = utf8(viaProxy);
    r["headers"] = Json::object();
    r["tls"] = nullptr;
    return r;
}

void setError(Json& r, DWORD code, const std::string& prefix) {
    r["ok"] = false;
    r["error_code"] = static_cast<int64_t>(code);
    r["error"] = prefix + httpErrText(code);
}

// 打开 WinHTTP 会话并做通用设置。proxy 为空表示不走代理。
HINTERNET openSession(const std::wstring& proxy, Json& notes, bool& protoNoted) {
    HINTERNET h = proxy.empty()
                      ? WinHttpOpen(L"EnvDoctor/0.1", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0)
                      : WinHttpOpen(L"EnvDoctor/0.1", WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy.c_str(),
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!h) return nullptr;
    WinHttpSetTimeouts(h, static_cast<int>(kHttpTimeoutMs), static_cast<int>(kHttpTimeoutMs),
                       static_cast<int>(kHttpTimeoutMs), static_cast<int>(kHttpTimeoutMs));
    // Windows 7 默认不启用 TLS 1.1/1.2，显式打开；未装 KB3140245 的 Win7 会设置失败，继续用默认协议。
    DWORD protos = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1 |
                   WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    if (!WinHttpSetOption(h, WINHTTP_OPTION_SECURE_PROTOCOLS, &protos, sizeof(protos))) {
        DWORD e = GetLastError();
        if (!protoNoted) {
            notes.push("WinHTTP 无法启用 TLS 1.0–1.2，沿用系统默认协议：" + errWithCode(e));
            protoNoted = true;
        }
    }
    WinHttpSetStatusCallback(h, secureFailureCallback, WINHTTP_CALLBACK_FLAG_SECURE_FAILURE, 0);
    return h;
}

Json probeHttp(const ParsedUrl& u, const std::wstring& proxy, HCERTSTORE authRoot, Json& notes, bool& protoNoted) {
    Json r = httpResult(proxy);
    Stopwatch total;
    HInet session(openSession(proxy, notes, protoNoted));
    if (!session) {
        DWORD e = GetLastError();
        setError(r, e, "WinHttpOpen 失败：");
        r["ms"] = total.ms();
        return r;
    }
    HInet connect(WinHttpConnect(session.get(), u.host.c_str(), u.port, 0));
    if (!connect) {
        DWORD e = GetLastError();
        setError(r, e, "WinHttpConnect 失败：");
        r["ms"] = total.ms();
        return r;
    }

    Attempt a;
    sendOnce(connect.get(), u, false, a);
    r["ok"] = a.err == 0;
    r["status"] = static_cast<int64_t>(a.status);
    r["ms"] = a.ms;
    r["error_code"] = static_cast<int64_t>(a.err);
    r["error"] = a.err == 0 ? std::string() : httpErrText(a.err);
    r["bytes"] = static_cast<int64_t>(a.bytes);
    r["headers"] = a.headers;

    if (u.secure) {
        const bool secureFail = a.err == ERROR_WINHTTP_SECURE_FAILURE;
        std::string reason = secureFail ? secureFlagsText(a.secureFlags) : std::string();
        CertGuard cert;
        cert.reset(a.cert.release());
        if (secureFail) {
            // 只为取下对方出示的证书链：忽略证书错误重发一次，结果本身不计入。
            Attempt b;
            sendOnce(connect.get(), u, true, b);
            if (b.cert.get()) cert.reset(b.cert.release());
        }
        if (cert.get() || secureFail) r["tls"] = buildTls(cert.get(), !secureFail, reason, authRoot);
    }
    return r;
}

Json failedDns(const std::string& why) {
    Json j = Json::object();
    j["ok"] = false;
    j["ms"] = 0.0;
    j["error_code"] = 0;
    j["error"] = why;
    j["addresses"] = Json::array();
    return j;
}

}  // namespace

Json probeNet(const std::vector<std::wstring>& urls) {
    WsaGuard wsa;
    if (wsa.rc() != 0) throwWinError("WSAStartup 失败", static_cast<DWORD>(wsa.rc()));

    Json data = Json::object();
    Json notes = Json::array();
    Json targets = Json::array();

    StoreGuard authRoot(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                      CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG |
                                          CERT_STORE_OPEN_EXISTING_FLAG,
                                      L"AuthRoot"));
    if (!authRoot.get()) {
        DWORD e = GetLastError();
        notes.push("打开 LocalMachine\\AuthRoot 存储失败，root_in_authroot 将为 null：" + errWithCode(e));
    }
    bool protoNoted = false;

    for (const std::wstring& url : urls) {
        ParsedUrl u = parseUrl(url);
        Json t = Json::object();
        t["url"] = utf8(url);
        t["scheme"] = utf8(u.scheme);
        t["host"] = utf8(u.host);
        t["port"] = static_cast<int>(u.port);
        t["path"] = utf8(u.path);

        if (!u.ok) {
            std::string why = "网址解析失败：" + errWithCode(u.err);
            notes.push(utf8(url) + " " + why);
            Json p = Json::object();
            p["mode"] = "error";
            p["proxy"] = "";
            p["source"] = "none";
            p["ms"] = 0.0;
            p["error"] = why;
            t["proxy_for_url"] = std::move(p);
            t["dns"] = failedDns(why);
            t["tcp"] = Json::array();
            Json h = httpResult(std::wstring());
            setError(h, u.err, "网址解析失败：");
            t["http_direct"] = std::move(h);
            t["http_proxy"] = nullptr;
        } else {
            // 2. 系统代理判定（用一个不走代理的会话执行 PAC/WPAD）
            ProxyDecision pd;
            {
                HInet ps(openSession(std::wstring(), notes, protoNoted));
                if (ps) {
                    pd = resolveProxy(ps.get(), u.full);
                } else {
                    DWORD e = GetLastError();
                    Json p = Json::object();
                    p["mode"] = "error";
                    p["proxy"] = "";
                    p["source"] = "none";
                    p["ms"] = 0.0;
                    p["error"] = "WinHttpOpen 失败：" + errWithCode(e);
                    pd.json = std::move(p);
                }
            }
            t["proxy_for_url"] = pd.json;

            // 3. DNS
            std::vector<Resolved> addrs;
            t["dns"] = probeDns(u.host, addrs);

            // 4. TCP：前 4 个地址
            Json tcp = Json::array();
            for (size_t i = 0; i < addrs.size() && i < 4; ++i) tcp.push(probeTcp(addrs[i], u.port));
            t["tcp"] = std::move(tcp);

            // 5. 直连
            t["http_direct"] = probeHttp(u, std::wstring(), authRoot.get(), notes, protoNoted);

            // 6. 走代理
            if (!pd.proxy.empty()) t["http_proxy"] = probeHttp(u, pd.proxy, authRoot.get(), notes, protoNoted);
            else t["http_proxy"] = nullptr;
        }

        // 7. libcurl
#ifdef ENVDOCTOR_WITH_CURL
        t["curl"] = probeNetCurl(utf8(u.full));
#else
        t["curl"] = nullptr;
#endif
        targets.push(std::move(t));
    }

    data["targets"] = std::move(targets);
    if (notes.size() > 0) data["notes"] = std::move(notes);
    return data;
}

}  // namespace ed
