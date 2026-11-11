// 文件探测：在指定目录下的临时子目录里做读写、映射、改名、替换保存等操作，
// 并只读检查现有样本文件的文件头、熵、属性和备用数据流。
#include "platform/win/win_common.h"
#include "platform/win/collectors.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <functional>
#include <stdexcept>

namespace ed {
namespace {

constexpr size_t kProbeSize = 64 * 1024;
constexpr int kSmallCount = 200;
constexpr size_t kSmallSize = 4096;
constexpr size_t kSampleMax = 64 * 1024;
constexpr DWORD kAttrRecallOnOpen = 0x00040000;
constexpr DWORD kAttrRecallOnDataAccess = 0x00400000;

double round3(double v) { return std::floor(v * 1000.0 + 0.5) / 1000.0; }

std::wstring joinPath(const std::wstring& a, const std::wstring& b) {
    if (!a.empty() && (a.back() == L'\\' || a.back() == L'/')) return a + b;
    return a + L"\\" + b;
}

// ---------------------------------------------------------------- 步骤

struct StepOut {
    bool ok = true;
    DWORD code = 0;
    std::string detail;
};

StepOut okOut(const std::string& detail = std::string()) {
    StepOut r;
    r.detail = detail;
    return r;
}

StepOut failOut(DWORD code, const std::string& detail) {
    StepOut r;
    r.ok = false;
    r.code = code;
    r.detail = detail;
    return r;
}

Json runStep(const char* name, const std::function<StepOut()>& fn) {
    Stopwatch sw;
    StepOut r;
    try {
        r = fn();
    } catch (const std::exception& e) {
        r = failOut(0, std::string("内部异常：") + e.what());
    }
    double ms = sw.ms();
    Json j = Json::object();
    j["step"] = name;
    j["ok"] = r.ok;
    j["error_code"] = static_cast<int64_t>(r.ok ? 0 : r.code);
    std::string err;
    if (!r.ok) err = r.code != 0 ? winErrorMessage(r.code) : r.detail;
    j["error"] = err;
    j["ms"] = round3(ms);
    j["detail"] = r.detail;
    return j;
}

// ---------------------------------------------------------------- 内容生成与比对

std::string makeContent(const std::string& ext, uint32_t seed) {
    std::string s;
    if (ext == ".docx" || ext == ".xlsx") {
        s.assign("PK\x03\x04", 4);
    } else if (ext == ".pdf") {
        s = "%PDF-1.7\n";
    } else {
        s = "EnvDoctor probe file\r\n";
    }
    s.reserve(kProbeSize);
    uint32_t x = seed != 0 ? seed : 0x9E3779B9u;
    while (s.size() < kProbeSize) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        s.push_back(static_cast<char>(static_cast<unsigned char>((x >> 24) & 0xFF)));
    }
    return s;
}

// 一致返回空串，否则返回说明。
std::string diffDetail(const std::string& expect, const unsigned char* data, size_t n) {
    char buf[160];
    if (n != expect.size()) {
        std::snprintf(buf, sizeof(buf), "长度不一致：期望 %llu 字节，实际 %llu 字节",
                      static_cast<unsigned long long>(expect.size()), static_cast<unsigned long long>(n));
        return buf;
    }
    for (size_t i = 0; i < n; ++i) {
        if (data[i] != static_cast<unsigned char>(expect[i])) {
            std::snprintf(buf, sizeof(buf), "偏移 %llu 处不一致：期望 0x%02x，实际 0x%02x",
                          static_cast<unsigned long long>(i), static_cast<unsigned>(static_cast<unsigned char>(expect[i])),
                          static_cast<unsigned>(data[i]));
            return buf;
        }
    }
    return std::string();
}

// ---------------------------------------------------------------- 文件读写

bool writeAllToHandle(HANDLE h, const char* data, size_t len, DWORD& err) {
    size_t done = 0;
    while (done < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(h, data + done, chunk, &written, nullptr)) {
            err = GetLastError();
            return false;
        }
        if (written == 0) {
            err = ERROR_WRITE_FAULT;
            return false;
        }
        done += written;
    }
    return true;
}

// 新建文件（已存在则失败）、写入、刷盘、关闭。
bool createAndWrite(const std::wstring& path, const std::string& data, bool flush, DWORD& err, std::string& stage) {
    UniqueHandle h(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h.valid()) {
        err = GetLastError();
        stage = "CreateFileW";
        return false;
    }
    if (!writeAllToHandle(h.get(), data.data(), data.size(), err)) {
        stage = "WriteFile";
        return false;
    }
    if (flush && !FlushFileBuffers(h.get())) {
        err = GetLastError();
        stage = "FlushFileBuffers";
        return false;
    }
    h.reset();
    return true;
}

// 读到文件结尾。
bool readWhole(const std::wstring& path, std::string& out, DWORD& err) {
    out.clear();
    UniqueHandle h(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h.valid()) {
        err = GetLastError();
        return false;
    }
    std::vector<char> buf(64 * 1024);
    for (;;) {
        DWORD n = 0;
        if (!ReadFile(h.get(), buf.data(), static_cast<DWORD>(buf.size()), &n, nullptr)) {
            err = GetLastError();
            return false;
        }
        if (n == 0) break;
        out.append(buf.data(), n);
    }
    return true;
}

struct ViewGuard {
    const void* p = nullptr;
    ~ViewGuard() {
        if (p) UnmapViewOfFile(p);
    }
};

const char* attrNameOf(DWORD flag) {
    switch (flag) {
        case FILE_ATTRIBUTE_ENCRYPTED: return "encrypted_efs";
        case FILE_ATTRIBUTE_COMPRESSED: return "compressed";
        case FILE_ATTRIBUTE_SPARSE_FILE: return "sparse";
        case FILE_ATTRIBUTE_OFFLINE: return "offline";
        case FILE_ATTRIBUTE_REPARSE_POINT: return "reparse_point";
        case FILE_ATTRIBUTE_READONLY: return "readonly";
        case FILE_ATTRIBUTE_HIDDEN: return "hidden";
        case FILE_ATTRIBUTE_SYSTEM: return "system";
        default: return "";
    }
}

std::vector<std::string> attributeNames(DWORD attrs) {
    static const DWORD order[] = {FILE_ATTRIBUTE_ENCRYPTED,  FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_SPARSE_FILE,
                                  FILE_ATTRIBUTE_OFFLINE,    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_READONLY,
                                  FILE_ATTRIBUTE_HIDDEN,     FILE_ATTRIBUTE_SYSTEM};
    std::vector<std::string> v;
    for (DWORD f : order) {
        if (attrs & f) v.push_back(attrNameOf(f));
    }
    return v;
}

// ---------------------------------------------------------------- 单个扩展名的探测

Json runExtension(const std::wstring& work, const std::wstring& extW, int index) {
    const std::string ext = utf8(extW);
    const std::wstring stem = L"probe_" + std::to_wstring(index);
    const std::wstring path0 = joinPath(work, stem + extW);
    const std::wstring renamed = joinPath(work, stem + L"_renamed" + extW);
    const std::wstring tmp = joinPath(work, stem + L"_save.~tmp");
    const uint32_t seed = 0x1000193u + static_cast<uint32_t>(index) * 7919u;

    std::string content = makeContent(ext, seed);
    std::wstring cur = path0;

    Json steps = Json::array();

    steps.push(runStep("create_write", [&]() -> StepOut {
        DWORD err = 0;
        std::string stage;
        if (!createAndWrite(cur, content, true, err, stage)) return failOut(err, "失败于 " + stage);
        return okOut("写入 " + std::to_string(content.size()) + " 字节并刷盘");
    }));

    steps.push(runStep("read_back", [&]() -> StepOut {
        DWORD err = 0;
        std::string got;
        if (!readWhole(cur, got, err)) return failOut(err, "读取失败");
        std::string d = diffDetail(content, reinterpret_cast<const unsigned char*>(got.data()), got.size());
        if (!d.empty()) return failOut(0, d);
        return okOut("读回 " + std::to_string(got.size()) + " 字节，逐字节一致");
    }));

    steps.push(runStep("mmap_read", [&]() -> StepOut {
        UniqueHandle f(CreateFileW(cur.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!f.valid()) return failOut(GetLastError(), "失败于 CreateFileW");
        LARGE_INTEGER sz;
        sz.QuadPart = 0;
        if (!GetFileSizeEx(f.get(), &sz)) return failOut(GetLastError(), "失败于 GetFileSizeEx");
        if (sz.QuadPart <= 0) return failOut(0, "文件长度为 0，无法映射");
        UniqueHandle m(CreateFileMappingW(f.get(), nullptr, PAGE_READONLY, 0, 0, nullptr));
        if (!m.valid()) return failOut(GetLastError(), "失败于 CreateFileMappingW");
        ViewGuard view;
        view.p = MapViewOfFile(m.get(), FILE_MAP_READ, 0, 0, 0);
        if (!view.p) return failOut(GetLastError(), "失败于 MapViewOfFile");
        std::string d = diffDetail(content, static_cast<const unsigned char*>(view.p), static_cast<size_t>(sz.QuadPart));
        if (!d.empty()) return failOut(0, d);
        return okOut("映射读取 " + std::to_string(sz.QuadPart) + " 字节，逐字节一致");
    }));

    steps.push(runStep("rename", [&]() -> StepOut {
        if (!MoveFileExW(cur.c_str(), renamed.c_str(), MOVEFILE_WRITE_THROUGH)) {
            return failOut(GetLastError(), "改名失败");
        }
        cur = renamed;
        if (!MoveFileExW(cur.c_str(), path0.c_str(), MOVEFILE_WRITE_THROUGH)) {
            return failOut(GetLastError(), "改回原名失败");
        }
        cur = path0;
        return okOut("改名并改回成功");
    }));

    steps.push(runStep("replace_save", [&]() -> StepOut {
        std::string content2 = makeContent(ext, seed + 1);
        DWORD err = 0;
        std::string stage;
        if (!createAndWrite(tmp, content2, true, err, stage)) return failOut(err, "写临时文件失败于 " + stage);
        if (!ReplaceFileW(cur.c_str(), tmp.c_str(), nullptr, 0, nullptr, nullptr)) {
            DWORD e = GetLastError();
            DeleteFileW(tmp.c_str());
            return failOut(e, "ReplaceFileW 失败");
        }
        content = content2;
        std::string got;
        if (!readWhole(cur, got, err)) return failOut(err, "替换后读取失败");
        std::string d = diffDetail(content, reinterpret_cast<const unsigned char*>(got.data()), got.size());
        if (!d.empty()) return failOut(0, "替换后内容不是新内容：" + d);
        return okOut("替换后读回内容为新内容");
    }));

    steps.push(runStep("attributes", [&]() -> StepOut {
        DWORD attrs = GetFileAttributesW(cur.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) return failOut(GetLastError(), "失败于 GetFileAttributesW");
        DWORD high = 0;
        SetLastError(NO_ERROR);
        DWORD low = GetCompressedFileSizeW(cur.c_str(), &high);
        if (low == INVALID_FILE_SIZE) {
            DWORD e = GetLastError();
            if (e != NO_ERROR) return failOut(e, "失败于 GetCompressedFileSizeW");
        }
        unsigned long long disk = (static_cast<unsigned long long>(high) << 32) | low;
        char buf[64];
        std::snprintf(buf, sizeof(buf), "0x%08lx", static_cast<unsigned long>(attrs));
        std::string names;
        for (const std::string& n : attributeNames(attrs)) {
            if (!names.empty()) names += ",";
            names += n;
        }
        std::string d = std::string("属性标志 ") + buf;
        if (!names.empty()) d += " [" + names + "]";
        d += "，磁盘占用 " + std::to_string(disk) + " 字节";
        return okOut(d);
    }));

    steps.push(runStep("delete", [&]() -> StepOut {
        if (!DeleteFileW(cur.c_str())) return failOut(GetLastError(), "DeleteFileW 失败");
        if (GetFileAttributesW(cur.c_str()) != INVALID_FILE_ATTRIBUTES) return failOut(0, "删除后文件仍然存在");
        return okOut("已删除");
    }));

    Json j = Json::object();
    j["ext"] = ext;
    j["steps"] = steps;
    return j;
}

// ---------------------------------------------------------------- 小文件

Json runSmallFiles(const std::wstring& work, Json& notes) {
    std::string block(kSmallSize, '\0');
    uint32_t x = 0x2545F491u;
    for (size_t i = 0; i < block.size(); ++i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        block[i] = static_cast<char>(static_cast<unsigned char>((x >> 24) & 0xFF));
    }
    int errors = 0;
    bool noted = false;
    Stopwatch sw;
    for (int i = 0; i < kSmallCount; ++i) {
        const std::wstring p = joinPath(work, L"small_" + std::to_wstring(i) + L".bin");
        bool bad = false;
        DWORD err = 0;
        std::string stage;
        {
            UniqueHandle h(CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (!h.valid()) {
                err = GetLastError();
                stage = "CreateFileW";
                bad = true;
            } else if (!writeAllToHandle(h.get(), block.data(), block.size(), err)) {
                stage = "WriteFile";
                bad = true;
            }
        }
        if (!DeleteFileW(p.c_str())) {
            if (!bad) {
                err = GetLastError();
                stage = "DeleteFileW";
            }
            bad = true;
        }
        if (bad) {
            ++errors;
            if (!noted) {
                noted = true;
                notes.push("小文件测试首个错误（第 " + std::to_string(i) + " 个，" + stage + "）：" +
                           winErrorMessage(err) + " (" + std::to_string(err) + ")");
            }
        }
    }
    double total = sw.ms();
    Json j = Json::object();
    j["count"] = kSmallCount;
    j["size"] = static_cast<int64_t>(kSmallSize);
    j["total_ms"] = round3(total);
    j["avg_ms"] = round3(total / kSmallCount);
    j["errors"] = errors;
    return j;
}

// ---------------------------------------------------------------- 卷信息

Json probeVolume(const std::wstring& dir, Json& notes) {
    wchar_t root[MAX_PATH + 1] = {0};
    if (!GetVolumePathNameW(dir.c_str(), root, MAX_PATH + 1)) {
        notes.push("GetVolumePathNameW 失败：" + winErrorMessage(GetLastError()));
        return Json();
    }
    wchar_t fs[MAX_PATH + 1] = {0};
    std::string fsName;
    if (GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, fs, MAX_PATH + 1)) {
        fsName = utf8(fs);
    } else {
        notes.push("GetVolumeInformationW 失败：" + winErrorMessage(GetLastError()));
    }
    const char* type = "unknown";
    switch (GetDriveTypeW(root)) {
        case DRIVE_FIXED: type = "fixed"; break;
        case DRIVE_REMOVABLE: type = "removable"; break;
        case DRIVE_REMOTE: type = "remote"; break;
        case DRIVE_CDROM: type = "cdrom"; break;
        case DRIVE_RAMDISK: type = "ramdisk"; break;
        default: break;
    }
    Json j = Json::object();
    j["fs"] = fsName;
    j["type"] = type;
    return j;
}

// ---------------------------------------------------------------- 清理

bool cleanupDir(const std::wstring& work) {
    for (int attempt = 0; attempt < 5; ++attempt) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(joinPath(work, L"*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (std::wcscmp(fd.cFileName, L".") == 0 || std::wcscmp(fd.cFileName, L"..") == 0) continue;
                const std::wstring p = joinPath(work, fd.cFileName);
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    RemoveDirectoryW(p.c_str());
                } else if (!DeleteFileW(p.c_str())) {
                    SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
                    DeleteFileW(p.c_str());
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        if (RemoveDirectoryW(work.c_str())) return true;
        if (!dirExists(work)) return true;
        Sleep(100);
    }
    return false;
}

// ---------------------------------------------------------------- 扩展名列表

std::vector<std::wstring> buildExts(const std::vector<std::wstring>& extra, Json& notes) {
    std::vector<std::wstring> v = {L".txt", L".docx", L".xlsx", L".pdf", L".tmp"};
    for (const std::wstring& raw : extra) {
        size_t b = 0, e = raw.size();
        while (b < e && iswspace(raw[b])) ++b;
        while (e > b && iswspace(raw[e - 1])) --e;
        std::wstring s = raw.substr(b, e - b);
        if (s.empty()) continue;
        if (s[0] != L'.') s.insert(s.begin(), L'.');
        if (s.size() < 2 || s.size() > 32 || s.find_first_of(L"\\/:*?\"<>|") != std::wstring::npos) {
            notes.push("忽略无效的扩展名：" + utf8(raw));
            continue;
        }
        s = lowerW(s);
        if (std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
    }
    return v;
}

// ---------------------------------------------------------------- 样本检查

struct MagicRule {
    const char* ext;
    std::vector<uint8_t> magic;
};

const std::vector<MagicRule>& magicTable() {
    static const std::vector<MagicRule> t = {
        {"docx", {0x50, 0x4b, 0x03, 0x04}},
        {"xlsx", {0x50, 0x4b, 0x03, 0x04}},
        {"pptx", {0x50, 0x4b, 0x03, 0x04}},
        {"zip", {0x50, 0x4b, 0x03, 0x04}},
        {"jar", {0x50, 0x4b, 0x03, 0x04}},
        {"odt", {0x50, 0x4b, 0x03, 0x04}},
        {"ods", {0x50, 0x4b, 0x03, 0x04}},
        {"doc", {0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}},
        {"xls", {0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}},
        {"ppt", {0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}},
        {"wps", {0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}},
        {"et", {0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}},
        {"dps", {0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}},
        {"msi", {0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}},
        {"pdf", {0x25, 0x50, 0x44, 0x46}},
        {"png", {0x89, 0x50, 0x4e, 0x47}},
        {"jpg", {0xff, 0xd8, 0xff}},
        {"jpeg", {0xff, 0xd8, 0xff}},
        {"gif", {0x47, 0x49, 0x46, 0x38}},
        {"rtf", {0x7b, 0x5c, 0x72, 0x74, 0x66}},
        {"7z", {0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}},
        {"rar", {0x52, 0x61, 0x72, 0x21}},
        {"exe", {0x4d, 0x5a}},
        {"dll", {0x4d, 0x5a}},
    };
    return t;
}

Json listStreams(const std::wstring& path) {
    Json arr = Json::array();
    WIN32_FIND_STREAM_DATA fsd;
    std::memset(&fsd, 0, sizeof(fsd));
    HANDLE h = FindFirstStreamW(path.c_str(), FindStreamInfoStandard, &fsd, 0);
    if (h == INVALID_HANDLE_VALUE) return arr;
    do {
        if (std::wcscmp(fsd.cStreamName, L"::$DATA") != 0) arr.push(utf8(fsd.cStreamName));
    } while (FindNextStreamW(h, &fsd));
    FindClose(h);
    return arr;
}

Json inspectSample(const std::wstring& path) {
    Json j = Json::object();
    j["path"] = utf8(path);
    j["size"] = 0;

    std::string ext;
    {
        size_t dot = path.rfind(L'.');
        size_t sep = path.find_last_of(L"\\/");
        if (dot != std::wstring::npos && (sep == std::wstring::npos || dot > sep)) ext = toLowerAscii(utf8(path.substr(dot)));
    }
    j["ext"] = ext;

    const std::vector<uint8_t>* magic = nullptr;
    if (ext.size() > 1) {
        const std::string bare = ext.substr(1);
        for (const MagicRule& r : magicTable()) {
            if (bare == r.ext) {
                magic = &r.magic;
                break;
            }
        }
    }
    j["expected_magic"] = magic ? Json(hexBytes(magic->data(), magic->size())) : Json();
    j["magic_ok"] = Json();
    j["head_hex"] = "";
    j["head_text"] = "";
    j["entropy"] = 0.0;
    j["attributes"] = Json::array();
    j["streams"] = Json::array();

    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        Json arr = Json::array();
        for (const std::string& n : attributeNames(attrs)) arr.push(n);
        j["attributes"] = arr;
        j["streams"] = listStreams(path);
    }

    auto fail = [&](const std::string& why) {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) {
            j["size"] = static_cast<int64_t>((static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow);
        }
        j["verdict"] = "error";
        j["verdict_zh"] = "无法读取文件：" + why;
        j["error"] = why;
        return j;
    };

    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & (FILE_ATTRIBUTE_OFFLINE | kAttrRecallOnOpen | kAttrRecallOnDataAccess))) {
        return fail("文件是脱机或云端占位文件，为避免触发下载未读取内容");
    }

    UniqueHandle h(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h.valid()) {
        DWORD e = GetLastError();
        return fail("打开失败：" + winErrorMessage(e) + " (" + std::to_string(e) + ")");
    }
    std::vector<unsigned char> buf(kSampleMax);
    size_t total = 0;
    while (total < buf.size()) {
        DWORD n = 0;
        if (!ReadFile(h.get(), buf.data() + total, static_cast<DWORD>(buf.size() - total), &n, nullptr)) {
            DWORD e = GetLastError();
            return fail("读取失败：" + winErrorMessage(e) + " (" + std::to_string(e) + ")");
        }
        if (n == 0) break;
        total += n;
    }
    LARGE_INTEGER sz;
    sz.QuadPart = static_cast<LONGLONG>(total);
    if (!GetFileSizeEx(h.get(), &sz)) sz.QuadPart = static_cast<LONGLONG>(total);
    j["size"] = static_cast<int64_t>(sz.QuadPart);

    j["head_hex"] = hexBytes(buf.data(), std::min<size_t>(total, 16));
    j["head_text"] = printablePreview(buf.data(), std::min<size_t>(total, 64));
    double entropy = shannonEntropy(buf.data(), total);
    j["entropy"] = round3(entropy);
    j["error"] = Json();

    char eb[32];
    std::snprintf(eb, sizeof(eb), "%.2f", entropy);
    if (!magic) {
        j["verdict"] = "unknown";
        j["verdict_zh"] = "该扩展名没有已知的文件头，无法判断（熵 " + std::string(eb) + "）。";
        return j;
    }
    bool ok = total >= magic->size() && std::memcmp(buf.data(), magic->data(), magic->size()) == 0;
    j["magic_ok"] = ok;
    if (ok) {
        j["verdict"] = "match";
        j["verdict_zh"] = "文件头与扩展名相符。";
    } else if (entropy > 7.5) {
        j["verdict"] = "mismatch_random";
        j["verdict_zh"] = "文件头与扩展名不符，且内容熵很高（" + std::string(eb) + "），疑似已被加密。";
    } else {
        j["verdict"] = "mismatch";
        j["verdict_zh"] = "文件头与扩展名不符，但内容熵不高（" + std::string(eb) + "），可能是扩展名与实际格式不一致。";
    }
    return j;
}

}  // namespace

Json probeFile(const std::wstring& dir, const std::vector<std::wstring>& samples,
               const std::vector<std::wstring>& extraExts) {
    Json data = Json::object();
    Json notes = Json::array();
    data["dir"] = utf8(dir);
    data["work_dir"] = "";
    data["volume"] = Json();
    data["extensions"] = Json::array();
    data["small_files"] = Json();
    data["samples"] = Json::array();
    data["cleanup_ok"] = true;

    if (!dir.empty()) {
        std::vector<std::wstring> exts = buildExts(extraExts, notes);
        const std::wstring name = L"envdoctor_probe_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
                                  std::to_wstring(static_cast<unsigned long long>(GetTickCount64()));
        const std::wstring work = joinPath(dir, name);
        if (!CreateDirectoryW(work.c_str(), nullptr)) throwLastError("无法在指定目录下创建临时子目录");
        data["work_dir"] = utf8(work);
        try {
            data["volume"] = probeVolume(work, notes);
            Json extArr = Json::array();
            int idx = 0;
            for (const std::wstring& e : exts) extArr.push(runExtension(work, e, idx++));
            data["extensions"] = extArr;
            data["small_files"] = runSmallFiles(work, notes);
        } catch (...) {
            cleanupDir(work);
            throw;
        }
        bool clean = cleanupDir(work);
        data["cleanup_ok"] = clean;
        if (!clean) notes.push("临时目录未能完全删除，请手动清理：" + utf8(work));
    }

    Json sampArr = Json::array();
    for (const std::wstring& s : samples) {
        try {
            sampArr.push(inspectSample(s));
        } catch (const std::exception& e) {
            Json j = Json::object();
            j["path"] = utf8(s);
            j["size"] = 0;
            j["ext"] = "";
            j["expected_magic"] = Json();
            j["magic_ok"] = Json();
            j["head_hex"] = "";
            j["head_text"] = "";
            j["entropy"] = 0.0;
            j["attributes"] = Json::array();
            j["streams"] = Json::array();
            j["verdict"] = "error";
            j["verdict_zh"] = std::string("检查时发生内部异常：") + e.what();
            j["error"] = std::string(e.what());
            sampArr.push(j);
        }
    }
    data["samples"] = sampArr;
    data["notes"] = notes;
    return data;
}

}  // namespace ed
