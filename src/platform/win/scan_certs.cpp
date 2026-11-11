// 根证书盘点：LocalMachine 和 CurrentUser 的 Root 存储，对照 LocalMachine 的 AuthRoot。
#include "platform/win/win_common.h"

#include <wincrypt.h>

#include <cstdio>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "platform/win/collectors.h"
#include "platform/win/infra.h"

namespace ed {

namespace {

const DWORD kEncoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

// HCERTSTORE 守卫。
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

// 以只读方式打开系统存储。失败返回 nullptr，错误码写到 err。
HCERTSTORE openSystemStore(DWORD location, const wchar_t* name, DWORD& err) {
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                 location | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, name);
    err = s ? 0 : GetLastError();
    return s;
}

std::string nameToStr(const CERT_NAME_BLOB* blob) {
    CERT_NAME_BLOB copy = *blob;   // CertNameToStrW 需要非 const 指针
    DWORD n = CertNameToStrW(X509_ASN_ENCODING, &copy, CERT_X500_NAME_STR, nullptr, 0);
    if (n <= 1) return std::string();
    std::vector<wchar_t> buf(n);
    n = CertNameToStrW(X509_ASN_ENCODING, &copy, CERT_X500_NAME_STR, buf.data(), n);
    if (n <= 1) return std::string();
    return utf8(std::wstring(buf.data()));
}

// 证书 DER 的 SHA1，小写十六进制无空格；失败返回空串。
std::string sha1Hex(PCCERT_CONTEXT ctx, std::vector<BYTE>* raw = nullptr) {
    BYTE hash[20] = {0};
    DWORD cb = sizeof(hash);
    if (!CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, hash, &cb) || cb != sizeof(hash))
        return std::string();
    if (raw) raw->assign(hash, hash + cb);
    return hexBytes(hash, cb, false);
}

std::string fileTimeDate(const FILETIME& ft) {
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&ft, &st)) return std::string();
    char buf[16];
    snprintf(buf, sizeof(buf), "%04u-%02u-%02u", static_cast<unsigned>(st.wYear),
             static_cast<unsigned>(st.wMonth), static_cast<unsigned>(st.wDay));
    return buf;
}

bool inStoreBySha1(HCERTSTORE store, std::vector<BYTE>& sha1) {
    if (!store || sha1.empty()) return false;
    CRYPT_HASH_BLOB blob;
    blob.cbData = static_cast<DWORD>(sha1.size());
    blob.pbData = sha1.data();
    PCCERT_CONTEXT found = CertFindCertificateInStore(store, kEncoding, 0, CERT_FIND_SHA1_HASH, &blob, nullptr);
    if (!found) return false;
    CertFreeCertificateContext(found);
    return true;
}

}  // namespace

Json collectCerts() {
    Json data = Json::object();
    Json notes = Json::array();

    DWORD err = 0;
    StoreGuard authRoot(openSystemStore(CERT_SYSTEM_STORE_LOCAL_MACHINE, L"AuthRoot", err));
    if (!authRoot.get()) {
        notes.push("打开 LocalMachine\\AuthRoot 存储失败：" + winErrorMessage(err) + " (" +
                   std::to_string(err) + ")，in_authroot 一律按 false 处理");
    }

    struct StoreSpec {
        DWORD location;
        const char* label;
    };
    const StoreSpec specs[] = {{CERT_SYSTEM_STORE_LOCAL_MACHINE, "LocalMachine"},
                               {CERT_SYSTEM_STORE_CURRENT_USER, "CurrentUser"}};

    std::set<std::string> machineSha1;   // LocalMachine Root 里出现过的 SHA1
    int64_t total = 0;
    int opened = 0;
    Json roots = Json::array();

    for (const StoreSpec& spec : specs) {
        const bool isUser = spec.location == CERT_SYSTEM_STORE_CURRENT_USER;
        StoreGuard store(openSystemStore(spec.location, L"Root", err));
        if (!store.get()) {
            notes.push(std::string("打开 ") + spec.label + "\\Root 存储失败：" + winErrorMessage(err) + " (" +
                       std::to_string(err) + ")");
            continue;
        }
        ++opened;
        std::set<std::string> seen;
        PCCERT_CONTEXT ctx = nullptr;
        // CertEnumCertificatesInStore 会释放传入的上一个上下文。
        while ((ctx = CertEnumCertificatesInStore(store.get(), ctx)) != nullptr) {
            std::vector<BYTE> raw;
            std::string sha1 = sha1Hex(ctx, &raw);
            if (sha1.empty()) continue;
            if (!seen.insert(sha1).second) continue;
            if (isUser) {
                // CurrentUser 的 Root 视图包含 LocalMachine 的证书，只保留用户级独有的。
                if (machineSha1.count(sha1)) continue;
            } else {
                machineSha1.insert(sha1);
            }
            ++total;

            std::string subject = nameToStr(&ctx->pCertInfo->Subject);
            std::string issuer = nameToStr(&ctx->pCertInfo->Issuer);
            bool inAuth = inStoreBySha1(authRoot.get(), raw);
            bool isMs = containsNoCase(subject, "Microsoft");
            if (inAuth || isMs) continue;

            std::string vendor = matchSecurityVendor(subject);
            if (vendor.empty()) vendor = matchSecurityVendor(issuer);

            Json r = Json::object();
            r["store"] = spec.label;
            r["subject"] = subject;
            r["issuer"] = issuer;
            r["sha1"] = sha1;
            r["not_before"] = fileTimeDate(ctx->pCertInfo->NotBefore);
            r["not_after"] = fileTimeDate(ctx->pCertInfo->NotAfter);
            r["in_authroot"] = inAuth;
            r["is_microsoft"] = isMs;
            r["security_vendor"] = vendor.empty() ? Json() : Json(vendor);
            roots.push(std::move(r));
        }
    }

    if (opened == 0) throw std::runtime_error("无法打开任何根证书存储");

    data["total_roots"] = total;
    data["extra_count"] = static_cast<int64_t>(roots.size());
    data["roots"] = std::move(roots);
    if (notes.size() > 0) data["notes"] = std::move(notes);
    return data;
}

}  // namespace ed
