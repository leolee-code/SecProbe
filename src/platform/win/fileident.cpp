// 文件身份：签名（内嵌签名 + 系统编录）、版本资源、微软签名判定、安全厂商关键字、FileRecord。
#include "platform/win/win_common.h"

#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <cstddef>
#include <cstring>
#include <cwchar>
#include <unordered_map>

#include "platform/win/infra.h"

namespace ed {

namespace {

// ---------------------------------------------------------------------------
// 签名
// ---------------------------------------------------------------------------

// 与 SDK 的 WINTRUST_CATALOG_INFO 布局一致，并带上 Windows 8 新增的 hCatAdmin 字段。
// 旧版 SDK（按 _WIN32_WINNT=0x0601 编译时）可能不声明该字段，所以自己定义。
// cbStruct 比旧系统认识的大是允许的，wintrust 按 cbStruct 判断字段是否存在。
struct CatalogInfoV2 {
    DWORD cbStruct;
    DWORD dwCatalogVersion;
    LPCWSTR pcwszCatalogFilePath;
    LPCWSTR pcwszMemberTag;
    LPCWSTR pcwszMemberFilePath;
    HANDLE hMemberFile;
    BYTE* pbCalculatedFileHash;
    DWORD cbCalculatedFileHash;
    PCCTL_CONTEXT pcCatalogContext;
    HCATADMIN hCatAdmin;
};
static_assert(offsetof(CatalogInfoV2, pcCatalogContext) == offsetof(WINTRUST_CATALOG_INFO, pcCatalogContext),
              "CatalogInfoV2 布局必须与 WINTRUST_CATALOG_INFO 一致");
static_assert(offsetof(CatalogInfoV2, cbCalculatedFileHash) ==
                  offsetof(WINTRUST_CATALOG_INFO, cbCalculatedFileHash),
              "CatalogInfoV2 布局必须与 WINTRUST_CATALOG_INFO 一致");

// Windows 8 才有的编录接口，动态获取。第四个参数原型是 PCCERT_STRONG_SIGN_PARA，这里只传 nullptr。
using AcquireContext2Fn = BOOL(WINAPI*)(HCATADMIN*, const GUID*, PCWSTR, const void*, DWORD);
using CalcHash2Fn = BOOL(WINAPI*)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);

struct CatApi {
    AcquireContext2Fn acquire2 = nullptr;
    CalcHash2Fn calcHash2 = nullptr;
};

template <class Fn>
Fn procAs(HMODULE mod, const char* name) {
    FARPROC p = GetProcAddress(mod, name);
    if (p == nullptr) return nullptr;
    return reinterpret_cast<Fn>(reinterpret_cast<void*>(p));
}

const CatApi& catApi() {
    static const CatApi api = [] {
        CatApi a;
        // 程序静态链接了 wintrust.lib，模块已加载。
        HMODULE mod = GetModuleHandleW(L"wintrust.dll");
        if (mod != nullptr) {
            a.acquire2 = procAs<AcquireContext2Fn>(mod, "CryptCATAdminAcquireContext2");
            a.calcHash2 = procAs<CalcHash2Fn>(mod, "CryptCATAdminCalcHashFromFileHandle2");
        }
        return a;
    }();
    return api;
}

std::string certDisplayName(PCCERT_CONTEXT cert) {
    if (cert == nullptr) return std::string();
    // 返回值是字符数（含结尾 0），取不到名称时返回 1（空串）。
    const DWORD n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
    if (n <= 1) return std::string();
    std::vector<wchar_t> buf(static_cast<size_t>(n) + 1, L'\0');
    const DWORD got = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, buf.data(), n);
    if (got <= 1) return std::string();
    return utf8(std::wstring(buf.data(), wcsnlen(buf.data(), buf.size())));
}

// 从 WinVerifyTrust 的状态数据里取第一个签名者证书的显示名。
std::string signerFromState(HANDLE state) {
    if (state == nullptr) return std::string();
    CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(state);
    if (pd == nullptr) return std::string();
    CRYPT_PROVIDER_SGNR* sg = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
    if (sg == nullptr) return std::string();
    CRYPT_PROVIDER_CERT* pc = WTHelperGetProvCertFromChain(sg, 0);
    if (pc != nullptr && pc->pCert != nullptr) return certDisplayName(pc->pCert);

    // 校验失败时证书链可能没有建立，退而按签名者信息里的颁发者和序列号在消息的证书库里找。
    if (sg->psSigner == nullptr || pd->pahStores == nullptr) return std::string();
    CERT_INFO id = {};
    id.Issuer = sg->psSigner->Issuer;
    id.SerialNumber = sg->psSigner->SerialNumber;
    for (DWORD i = 0; i < pd->chStores; ++i) {
        if (pd->pahStores[i] == nullptr) continue;
        PCCERT_CONTEXT c =
            CertGetSubjectCertificateFromStore(pd->pahStores[i], X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &id);
        if (c != nullptr) {
            std::string name = certDisplayName(c);
            CertFreeCertificateContext(c);
            return name;
        }
    }
    return std::string();
}

// 执行一次 WTD_STATEACTION_VERIFY，取签名者，然后必定执行 WTD_STATEACTION_CLOSE。
LONG runWinVerifyTrust(WINTRUST_DATA& wd, std::string& signer) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    HWND noUi = static_cast<HWND>(INVALID_HANDLE_VALUE);
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    const LONG r = WinVerifyTrust(noUi, &action, &wd);
    try {
        signer = signerFromState(wd.hWVTStateData);
    } catch (...) {
        signer.clear();
    }
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(noUi, &action, &wd);
    wd.hWVTStateData = nullptr;
    return r;
}

void fillCommonTrustData(WINTRUST_DATA& wd) {
    wd.cbStruct = sizeof(wd);
    wd.pPolicyCallbackData = nullptr;
    wd.pSIPClientData = nullptr;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.hWVTStateData = nullptr;
    wd.pwszURLReference = nullptr;
    // 不做吊销检查，只用本地缓存，不触发联网。
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    wd.dwUIContext = 0;
}

LONG verifyEmbedded(const std::wstring& path, HANDLE file, std::string& signer) {
    WINTRUST_FILE_INFO fi = {};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();
    fi.hFile = file;
    fi.pgKnownSubject = nullptr;

    WINTRUST_DATA wd = {};
    fillCommonTrustData(wd);
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    return runWinVerifyTrust(wd, signer);
}

void rewindFile(HANDLE file) {
    LARGE_INTEGER zero = {};
    SetFilePointerEx(file, zero, nullptr, FILE_BEGIN);
}

// admin 非空且 calcHash2 可用时用新接口（哈希算法由 admin 决定），否则用旧的 SHA1 接口。
bool calcFileHash(HANDLE file, HCATADMIN admin, CalcHash2Fn calcHash2, std::vector<BYTE>& hash) {
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (hash.size() < 64) hash.assign(64, 0);
        DWORD cb = static_cast<DWORD>(hash.size());   // 输入：缓冲区字节数；输出：哈希字节数
        rewindFile(file);
        BOOL ok = calcHash2 != nullptr ? calcHash2(admin, file, &cb, hash.data(), 0)
                                       : CryptCATAdminCalcHashFromFileHandle(file, &cb, hash.data(), 0);
        if (ok && cb > 0 && cb <= hash.size()) {
            hash.resize(cb);
            return true;
        }
        if (ok || GetLastError() != ERROR_INSUFFICIENT_BUFFER || cb <= hash.size() || cb > 4096) return false;
        hash.assign(cb, 0);
    }
    return false;
}

std::wstring upperHex(const std::vector<BYTE>& bytes) {
    static const wchar_t digits[] = L"0123456789ABCDEF";
    std::wstring s;
    s.reserve(bytes.size() * 2);
    for (BYTE b : bytes) {
        s.push_back(digits[(b >> 4) & 0xF]);
        s.push_back(digits[b & 0xF]);
    }
    return s;
}

// 在 admin 对应的编录库里按哈希找编录，找到则用 WTD_CHOICE_CATALOG 校验。
// 返回是否找到编录；找到时 code 为校验结果。
bool verifyInCatalog(HCATADMIN admin, bool passAdmin, std::vector<BYTE>& hash, const std::wstring& path,
                     HANDLE file, LONG& code, std::string& signer) {
    HCATINFO catInfo =
        CryptCATAdminEnumCatalogFromHash(admin, hash.data(), static_cast<DWORD>(hash.size()), 0, nullptr);
    if (catInfo == nullptr) return false;

    struct CatInfoGuard {
        HCATADMIN admin;
        HCATINFO info;
        ~CatInfoGuard() { CryptCATAdminReleaseCatalogContext(admin, info, 0); }
    } guard{admin, catInfo};

    CATALOG_INFO ci = {};
    ci.cbStruct = sizeof(ci);
    if (!CryptCATCatalogInfoFromContext(catInfo, &ci, 0)) return false;
    const std::wstring catalogPath(ci.wszCatalogFile, wcsnlen(ci.wszCatalogFile, MAX_PATH));
    if (catalogPath.empty()) return false;

    const std::wstring tag = upperHex(hash);
    CatalogInfoV2 wci = {};
    wci.cbStruct = passAdmin ? static_cast<DWORD>(sizeof(CatalogInfoV2))
                             : static_cast<DWORD>(offsetof(CatalogInfoV2, hCatAdmin));
    wci.dwCatalogVersion = 0;
    wci.pcwszCatalogFilePath = catalogPath.c_str();
    wci.pcwszMemberTag = tag.c_str();
    wci.pcwszMemberFilePath = path.c_str();
    wci.hMemberFile = file;
    wci.pbCalculatedFileHash = hash.data();
    wci.cbCalculatedFileHash = static_cast<DWORD>(hash.size());
    wci.pcCatalogContext = nullptr;
    wci.hCatAdmin = passAdmin ? admin : nullptr;

    WINTRUST_DATA wd = {};
    fillCommonTrustData(wd);
    wd.dwUnionChoice = WTD_CHOICE_CATALOG;
    wd.pCatalog = reinterpret_cast<WINTRUST_CATALOG_INFO*>(&wci);
    rewindFile(file);
    code = runWinVerifyTrust(wd, signer);
    return true;
}

struct CatAdminGuard {
    HCATADMIN h = nullptr;
    ~CatAdminGuard() {
        if (h != nullptr) CryptCATAdminReleaseContext(h, 0);
    }
};

// 先用 SHA256（Windows 8+），找不到再用 SHA1。
bool catalogLookup(HANDLE file, const std::wstring& path, LONG& code, std::string& signer) {
    GUID subsystem = DRIVER_ACTION_VERIFY;
    const CatApi& api = catApi();
    if (api.acquire2 != nullptr && api.calcHash2 != nullptr) {
        CatAdminGuard admin;
        if (api.acquire2(&admin.h, &subsystem, L"SHA256", nullptr, 0) && admin.h != nullptr) {
            std::vector<BYTE> hash;
            if (calcFileHash(file, admin.h, api.calcHash2, hash) &&
                verifyInCatalog(admin.h, true, hash, path, file, code, signer)) {
                return true;
            }
        }
    }
    CatAdminGuard admin;
    if (!CryptCATAdminAcquireContext(&admin.h, &subsystem, 0) || admin.h == nullptr) return false;
    std::vector<BYTE> hash;
    if (!calcFileHash(file, nullptr, nullptr, hash)) return false;
    return verifyInCatalog(admin.h, false, hash, path, file, code, signer);
}

// 与签名本身无关的失败（文件读不了等）。
bool isFileLevelError(LONG r) {
    return HRESULT_FACILITY(r) == FACILITY_WIN32 || r == CRYPT_E_FILE_ERROR;
}

SigInfo computeSignature(const std::wstring& path) {
    SigInfo si;
    UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.valid()) {
        si.status = "error";
        si.code = static_cast<long>(HRESULT_FROM_WIN32(GetLastError()));
        return si;
    }

    std::string signer;
    const LONG r = verifyEmbedded(path, file.get(), signer);
    si.code = r;
    if (r == ERROR_SUCCESS) {
        si.status = "valid";
        si.signer = signer;
        return si;
    }
    if (r == TRUST_E_NOSIGNATURE || r == TRUST_E_SUBJECT_FORM_UNKNOWN || r == TRUST_E_PROVIDER_UNKNOWN) {
        LONG catCode = 0;
        std::string catSigner;
        if (catalogLookup(file.get(), path, catCode, catSigner)) {
            si.catalog = true;
            si.code = catCode;
            si.signer = catSigner;
            si.status = catCode == ERROR_SUCCESS ? "valid" : (isFileLevelError(catCode) ? "error" : "invalid");
        } else {
            si.status = "unsigned";
            si.signer.clear();
        }
        return si;
    }
    si.status = isFileLevelError(r) ? "error" : "invalid";
    si.signer = signer;
    return si;
}

// ---------------------------------------------------------------------------
// 缓存
// ---------------------------------------------------------------------------

template <class V>
class PathCache {
public:
    bool get(const std::wstring& key, V& out) {
        AcquireSRWLockShared(&lock_);
        auto it = map_.find(key);
        const bool found = it != map_.end();
        if (found) out = it->second;
        ReleaseSRWLockShared(&lock_);
        return found;
    }
    void put(const std::wstring& key, const V& v) {
        AcquireSRWLockExclusive(&lock_);
        try {
            map_.emplace(key, v);
        } catch (...) {
            // 缓存失败不影响结果。
        }
        ReleaseSRWLockExclusive(&lock_);
    }

private:
    SRWLOCK lock_ = SRWLOCK_INIT;
    std::unordered_map<std::wstring, V> map_;
};

PathCache<SigInfo>& sigCache() {
    static PathCache<SigInfo> c;
    return c;
}

PathCache<Json>& fileCache() {
    static PathCache<Json> c;
    return c;
}

// ---------------------------------------------------------------------------
// 版本资源
// ---------------------------------------------------------------------------

std::string trimUtf8(const std::wstring& w) {
    size_t b = 0;
    size_t e = w.size();
    while (b < e && (w[b] == L' ' || w[b] == L'\t' || w[b] == L'\0' || w[b] == L'\r' || w[b] == L'\n')) ++b;
    while (e > b && (w[e - 1] == L' ' || w[e - 1] == L'\t' || w[e - 1] == L'\0' || w[e - 1] == L'\r' ||
                     w[e - 1] == L'\n'))
        --e;
    return utf8(w.substr(b, e - b));
}

std::wstring hex4(unsigned v) {
    static const wchar_t digits[] = L"0123456789abcdef";
    std::wstring s(4, L'0');
    for (int i = 3; i >= 0; --i) {
        s[static_cast<size_t>(i)] = digits[v & 0xF];
        v >>= 4;
    }
    return s;
}

std::string queryVersionString(const std::vector<BYTE>& block, const std::vector<std::pair<WORD, WORD>>& langs,
                               const wchar_t* name) {
    for (const auto& lc : langs) {
        const std::wstring sub = L"\\StringFileInfo\\" + hex4(lc.first) + hex4(lc.second) + L"\\" + name;
        void* p = nullptr;
        UINT len = 0;   // 字符串值时为字符数（含结尾 0）
        if (!VerQueryValueW(block.data(), sub.c_str(), &p, &len) || p == nullptr || len == 0) continue;
        const wchar_t* s = static_cast<const wchar_t*>(p);
        std::string v = trimUtf8(std::wstring(s, wcsnlen(s, len)));
        if (!v.empty()) return v;
    }
    return std::string();
}

// ---------------------------------------------------------------------------
// 安全厂商关键字
// ---------------------------------------------------------------------------

enum Boundary {
    kAnywhere = 0,   // 任意子串
    kWord = 1,       // 前后都不能是 ASCII 字母数字
    kLeft = 2,       // 前面不能是 ASCII 字母数字
};

struct VendorKeyword {
    const char* keyword;
    const char* vendor;
    int boundary;
    const char* exclude;   // 文本里含这些词（'|' 分隔，不区分大小写）时不算命中；nullptr 表示无
};

// 宁可漏报不要误报：关键字要足够特异，短词要求整词匹配。按表的顺序取第一个命中。
const VendorKeyword kVendorKeywords[] = {
    // 360
    {"Qihoo", "360", kLeft, nullptr},
    {"Qihu", "360", kLeft, nullptr},
    {"奇虎", "360", kAnywhere, nullptr},
    {"360安全", "360", kAnywhere, nullptr},
    {"360.cn", "360", kLeft, nullptr},
    // 火绒
    {"Huorong", "火绒", kLeft, nullptr},
    {"火绒", "火绒", kAnywhere, nullptr},
    // 腾讯电脑管家（"电脑管家"也是华为、联想等自带软件的名字，排除它们）
    {"电脑管家", "腾讯电脑管家", kAnywhere, "华为|Huawei|荣耀|Honor|联想|Lenovo|小米|Xiaomi"},
    {"Tencent PC Manager", "腾讯电脑管家", kLeft, nullptr},
    {"QQPCMgr", "腾讯电脑管家", kLeft, nullptr},
    // 金山毒霸
    {"Kingsoft Security", "金山毒霸", kLeft, nullptr},
    {"金山毒霸", "金山毒霸", kAnywhere, nullptr},
    {"Duba", "金山毒霸", kWord, nullptr},
    // 奇安信
    {"QIANXIN", "奇安信", kLeft, nullptr},
    {"Qi An Xin", "奇安信", kWord, nullptr},
    {"QAX", "奇安信", kWord, nullptr},
    {"奇安信", "奇安信", kAnywhere, nullptr},
    {"天擎", "奇安信", kAnywhere, nullptr},
    // 深信服、亚信安全、瑞星、江民
    {"Sangfor", "深信服", kLeft, nullptr},
    {"深信服", "深信服", kAnywhere, nullptr},
    {"Asiainfo", "亚信安全", kLeft, nullptr},
    {"亚信安全", "亚信安全", kAnywhere, nullptr},
    {"Rising", "瑞星", kWord, nullptr},
    {"瑞星", "瑞星", kAnywhere, nullptr},
    {"Jiangmin", "江民", kLeft, nullptr},
    {"江民", "江民", kAnywhere, nullptr},
    // 北信源、联软、亿赛通、天锐绿盾
    {"VRV", "北信源", kWord, nullptr},
    {"北信源", "北信源", kAnywhere, nullptr},
    {"Leagsoft", "联软", kLeft, nullptr},
    {"联软科技", "联软", kAnywhere, nullptr},   // 裸的"联软"会命中"关联软件"
    {"Esafenet", "亿赛通", kLeft, nullptr},
    {"E-SafeNet", "亿赛通", kLeft, nullptr},
    {"亿赛通", "亿赛通", kAnywhere, nullptr},
    {"Tipray", "天锐绿盾", kLeft, nullptr},
    {"天锐", "天锐绿盾", kAnywhere, nullptr},
    {"绿盾", "天锐绿盾", kAnywhere, nullptr},
    // IP-guard
    {"IP-guard", "IP-guard", kWord, nullptr},
    {"TEC Solutions", "IP-guard", kWord, nullptr},
    {"溢信", "IP-guard", kAnywhere, nullptr},
    // 启明星辰、绿盟、安恒、天融信、安天
    {"Venustech", "启明星辰", kLeft, nullptr},
    {"启明星辰", "启明星辰", kAnywhere, nullptr},
    {"NSFOCUS", "绿盟", kLeft, nullptr},
    {"绿盟", "绿盟", kAnywhere, nullptr},
    {"DBAPP", "安恒", kLeft, nullptr},
    {"安恒", "安恒", kAnywhere, nullptr},
    {"Topsec", "天融信", kLeft, nullptr},       // 不加边界会命中 "DesktopSecurity"
    {"天融信", "天融信", kAnywhere, nullptr},
    {"Antiy", "安天", kLeft, nullptr},
    {"安天", "安天", kAnywhere, nullptr},
    // 国外厂商
    {"Kaspersky", "Kaspersky", kLeft, nullptr},
    {"卡巴斯基", "Kaspersky", kAnywhere, nullptr},
    {"Symantec", "Symantec", kLeft, nullptr},
    {"McAfee", "McAfee/Trellix", kLeft, nullptr},
    {"Trellix", "McAfee/Trellix", kLeft, nullptr},
    {"Trend Micro", "Trend Micro", kLeft, nullptr},
    {"趋势科技", "Trend Micro", kAnywhere, nullptr},
    {"ESET", "ESET", kWord, nullptr},
    {"Sophos", "Sophos", kLeft, nullptr},
    {"CrowdStrike", "CrowdStrike", kLeft, nullptr},
    {"SentinelOne", "SentinelOne", kLeft, nullptr},
    {"Sentinel Labs", "SentinelOne", kLeft, nullptr},
    {"Bitdefender", "Bitdefender", kLeft, nullptr},
    {"Avast", "Avast", kLeft, nullptr},
    {"AVG Technologies", "AVG", kWord, nullptr},
    {"Avira", "Avira", kLeft, nullptr},
    {"Malwarebytes", "Malwarebytes", kLeft, nullptr},
    {"Carbon Black", "Carbon Black", kWord, nullptr},
    {"Palo Alto Networks", "Palo Alto Networks", kWord, nullptr},
    {"Fortinet", "Fortinet", kLeft, nullptr},
    {"Check Point", "Check Point", kWord, nullptr},
    {"Zscaler", "Zscaler", kLeft, nullptr},
    {"Netskope", "Netskope", kLeft, nullptr},
    {"Forcepoint", "Forcepoint", kLeft, nullptr},
    {"Cylance", "Cylance", kLeft, nullptr},
    {"Cybereason", "Cybereason", kLeft, nullptr},
    {"F-Secure", "F-Secure/WithSecure", kWord, nullptr},
    {"WithSecure", "F-Secure/WithSecure", kLeft, nullptr},
    {"G DATA", "G DATA", kWord, nullptr},       // 不加边界会命中 "Big Data"
    {"Doctor Web", "Doctor Web", kWord, nullptr},
    {"AhnLab", "AhnLab", kLeft, nullptr},
    {"Webroot", "Webroot", kLeft, nullptr},
    {"Panda Security", "Panda Security", kWord, nullptr},
    {"Comodo", "Comodo", kWord, nullptr},
    // 微软
    {"Windows Defender", "Microsoft Defender", kWord, nullptr},
    {"Microsoft Defender", "Microsoft Defender", kWord, nullptr},
};

bool isAsciiAlnum(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool matchesExclude(const std::string& text, const char* exclude) {
    if (exclude == nullptr) return false;
    std::string list(exclude);
    size_t pos = 0;
    while (pos <= list.size()) {
        const size_t bar = list.find('|', pos);
        const size_t end = bar == std::string::npos ? list.size() : bar;
        const std::string word = list.substr(pos, end - pos);
        if (!word.empty() && containsNoCase(text, word)) return true;
        if (bar == std::string::npos) break;
        pos = bar + 1;
    }
    return false;
}

bool keywordMatches(const std::string& lowerText, const std::string& lowerKey, int boundary) {
    if (lowerKey.empty()) return false;
    size_t pos = lowerText.find(lowerKey);
    while (pos != std::string::npos) {
        const size_t end = pos + lowerKey.size();
        bool ok = true;
        if (boundary == kWord || boundary == kLeft) {
            if (pos > 0 && isAsciiAlnum(static_cast<unsigned char>(lowerText[pos - 1]))) ok = false;
        }
        if (ok && boundary == kWord) {
            if (end < lowerText.size() && isAsciiAlnum(static_cast<unsigned char>(lowerText[end]))) ok = false;
        }
        if (ok) return true;
        pos = lowerText.find(lowerKey, pos + 1);
    }
    return false;
}

// ---------------------------------------------------------------------------
// FileRecord
// ---------------------------------------------------------------------------

Json emptySig() {
    Json sig = Json::object();
    sig["status"] = "error";
    sig["signer"] = "";
    sig["catalog"] = false;
    sig["code"] = 0;
    return sig;
}

Json buildFileRecord(const std::wstring& path) {
    Json rec = Json::object();
    rec["path"] = utf8(path);
    const bool exists = fileExists(path);
    rec["exists"] = exists;
    if (!exists) {
        rec["company"] = "";
        rec["product"] = "";
        rec["description"] = "";
        rec["version"] = "";
        rec["sig"] = emptySig();
        rec["vendor"] = "";
        rec["is_microsoft"] = false;
        rec["security_vendor"] = nullptr;
        rec["installed_product"] = nullptr;
        return rec;
    }

    const VersionInfo vi = getVersionInfo(path);
    const SigInfo si = getSignature(path);
    rec["company"] = vi.company;
    rec["product"] = vi.product;
    rec["description"] = vi.description;
    rec["version"] = vi.version;

    Json sig = Json::object();
    sig["status"] = si.status;
    sig["signer"] = si.signer;
    sig["catalog"] = si.catalog;
    sig["code"] = static_cast<int64_t>(si.code);
    rec["sig"] = sig;

    std::string vendor;
    if (!si.signer.empty()) {
        vendor = isMicrosoftThirdPartySigner(si.signer) ? vi.company : si.signer;
    } else {
        vendor = vi.company;
    }
    rec["vendor"] = vendor;
    rec["is_microsoft"] = si.status == "valid" && isMicrosoftSigner(si.signer);

    const InstalledProduct* prod = findProductByPath(path);
    std::string sv;
    const std::string candidates[] = {
        si.signer,
        vi.company,
        vi.product,
        prod != nullptr ? utf8(prod->name) : std::string(),
        prod != nullptr ? utf8(prod->publisher) : std::string(),
    };
    for (const std::string& c : candidates) {
        if (c.empty()) continue;
        sv = matchSecurityVendor(c);
        if (!sv.empty()) break;
    }
    if (sv.empty()) {
        rec["security_vendor"] = nullptr;
    } else {
        rec["security_vendor"] = sv;
    }
    if (prod != nullptr) {
        rec["installed_product"] = utf8(prod->name);
    } else {
        rec["installed_product"] = nullptr;
    }
    return rec;
}

std::string trimAscii(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t')) --e;
    return s.substr(b, e - b);
}

}  // namespace

// ---- 签名 ----

SigInfo getSignature(const std::wstring& path) {
    const std::wstring key = lowerW(path);
    SigInfo cached;
    if (sigCache().get(key, cached)) return cached;
    // 验证过程不持锁；并发重复计算同一路径是允许的，结果相同。
    const SigInfo si = computeSignature(path);
    sigCache().put(key, si);
    return si;
}

VersionInfo getVersionInfo(const std::wstring& path) {
    VersionInfo vi;
    DWORD handle = 0;
    const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &handle);   // 字节数
    if (size == 0) return vi;
    std::vector<BYTE> block(static_cast<size_t>(size) + 16, 0);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, block.data())) return vi;

    void* p = nullptr;
    UINT len = 0;
    if (VerQueryValueW(block.data(), L"\\", &p, &len) && p != nullptr && len >= sizeof(VS_FIXEDFILEINFO)) {
        VS_FIXEDFILEINFO ffi;
        std::memcpy(&ffi, p, sizeof(ffi));
        if (ffi.dwSignature == 0xFEEF04BDu) {
            vi.version = std::to_string(HIWORD(ffi.dwFileVersionMS)) + "." + std::to_string(LOWORD(ffi.dwFileVersionMS)) +
                         "." + std::to_string(HIWORD(ffi.dwFileVersionLS)) + "." +
                         std::to_string(LOWORD(ffi.dwFileVersionLS));
        }
    }

    std::vector<std::pair<WORD, WORD>> langs;
    p = nullptr;
    len = 0;
    if (VerQueryValueW(block.data(), L"\\VarFileInfo\\Translation", &p, &len) && p != nullptr) {
        const size_t count = len / (2 * sizeof(WORD));   // len 是字节数，每项为 {语言, 代码页}
        const BYTE* b = static_cast<const BYTE*>(p);
        for (size_t i = 0; i < count && i < 32; ++i) {
            WORD pair[2] = {0, 0};
            std::memcpy(pair, b + i * sizeof(pair), sizeof(pair));
            langs.emplace_back(pair[0], pair[1]);
        }
    }
    const std::pair<WORD, WORD> fallbacks[] = {
        {static_cast<WORD>(0x0409), static_cast<WORD>(0x04B0)}, {static_cast<WORD>(0x0409), static_cast<WORD>(0x04E4)},
        {static_cast<WORD>(0x0804), static_cast<WORD>(0x04B0)}, {static_cast<WORD>(0x0804), static_cast<WORD>(0x03A8)},
        {static_cast<WORD>(0x0409), static_cast<WORD>(0x0000)}, {static_cast<WORD>(0x0000), static_cast<WORD>(0x04B0)},
    };
    for (const auto& f : fallbacks) langs.push_back(f);

    vi.company = queryVersionString(block, langs, L"CompanyName");
    vi.product = queryVersionString(block, langs, L"ProductName");
    vi.description = queryVersionString(block, langs, L"FileDescription");
    return vi;
}

bool isMicrosoftThirdPartySigner(const std::string& signer) {
    const std::string s = toLowerAscii(trimAscii(signer));
    static const char* const prefixes[] = {
        "microsoft windows hardware compatibility",     // ...Publisher（WHQL）
        "microsoft windows early launch anti-malware",  // ELAM
        "microsoft windows third party",                // Third Party Component CA 20xx / Application Component
    };
    for (const char* p : prefixes) {
        if (s.compare(0, std::strlen(p), p) == 0) return true;
    }
    return false;
}

bool isMicrosoftSigner(const std::string& signer) {
    if (isMicrosoftThirdPartySigner(signer)) return false;
    const std::string s = toLowerAscii(trimAscii(signer));
    static const char* const names[] = {
        "microsoft windows",
        "microsoft corporation",
        "microsoft windows publisher",
        // 下面两个也是微软自己的系统组件签名者（hal.dll、Windows Kits 工具）。
        "microsoft windows hardware abstraction layer publisher",
        "microsoft windows kits publisher",
    };
    for (const char* n : names) {
        if (s == n) return true;
    }
    return false;
}

std::string matchSecurityVendor(const std::string& text) {
    if (text.empty()) return std::string();
    const std::string lowerText = toLowerAscii(text);
    for (const VendorKeyword& k : kVendorKeywords) {
        if (!keywordMatches(lowerText, toLowerAscii(k.keyword), k.boundary)) continue;
        if (matchesExclude(text, k.exclude)) continue;
        return k.vendor;
    }
    return std::string();
}

Json describeFile(const std::wstring& path) {
    const std::wstring key = lowerW(path);
    Json cached;
    if (fileCache().get(key, cached)) return cached;
    Json rec = buildFileRecord(path);
    fileCache().put(key, rec);
    return rec;
}

}  // namespace ed
