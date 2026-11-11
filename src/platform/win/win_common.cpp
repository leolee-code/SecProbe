// win_common.h 中除注册表以外的全部实现：字符串、错误、计时、环境、路径与文件、控制台输出。
#include "platform/win/win_common.h"

#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <stdexcept>
#include <utility>

namespace ed {

namespace {

// 字符数超过 int 范围时截断（实际不会出现）。
int clampToInt(size_t n) {
    return n > static_cast<size_t>(INT_MAX) ? INT_MAX : static_cast<int>(n);
}

std::string utf8N(const wchar_t* w, size_t n) {
    if (w == nullptr || n == 0) return std::string();
    const int cch = clampToInt(n);
    const int len = WideCharToMultiByte(CP_UTF8, 0, w, cch, nullptr, 0, nullptr, nullptr);
    if (len <= 0) return std::string();
    std::string out(static_cast<size_t>(len), '\0');
    const int written = WideCharToMultiByte(CP_UTF8, 0, w, cch, &out[0], len, nullptr, nullptr);
    if (written <= 0) return std::string();
    out.resize(static_cast<size_t>(written));
    return out;
}

bool isSpaceW(wchar_t c) {
    return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n' || c == L'\0';
}

std::wstring trimW(const std::wstring& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && isSpaceW(s[b])) ++b;
    while (e > b && isSpaceW(s[e - 1])) --e;
    return s.substr(b, e - b);
}

bool isSep(wchar_t c) {
    return c == L'\\' || c == L'/';
}

std::string formatV(const char* fmt, va_list ap) {
    va_list ap2;
    va_copy(ap2, ap);
    const int n = vsnprintf(nullptr, 0, fmt, ap2);
    va_end(ap2);
    if (n < 0) return std::string(fmt);
    std::string s(static_cast<size_t>(n) + 1, '\0');
    vsnprintf(&s[0], s.size(), fmt, ap);
    s.resize(static_cast<size_t>(n));
    return s;
}

std::string formatA(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    std::string s = formatV(fmt, ap);
    va_end(ap);
    return s;
}

// FormatMessageW 取消息文本；module 非空时先查该模块的消息表再查系统。去掉结尾的空白和换行。
std::string formatMessageText(DWORD code, HMODULE module) {
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    if (module != nullptr) flags |= FORMAT_MESSAGE_FROM_HMODULE;
    wchar_t* buf = nullptr;
    // FORMAT_MESSAGE_ALLOCATE_BUFFER 时 lpBuffer 实际接收的是指针的地址。
    const DWORD n = FormatMessageW(flags, module, code, 0, reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
    std::string text;
    if (n != 0 && buf != nullptr) {
        text = utf8(trimW(std::wstring(buf, n)));
    }
    if (buf != nullptr) LocalFree(buf);
    return text;
}

// 带缓冲区重试的"取路径"类 API（GetSystemDirectoryW 等）：成功返回不含结尾 0 的长度，
// 缓冲区不够时返回所需大小（含结尾 0），失败返回 0。
template <class Fn>
std::wstring getPathWith(Fn fn) {
    std::vector<wchar_t> buf(MAX_PATH + 1);
    for (int attempt = 0; attempt < 6; ++attempt) {
        const UINT n = fn(buf.data(), static_cast<UINT>(buf.size()));
        if (n == 0) return std::wstring();
        if (n < buf.size()) return std::wstring(buf.data(), n);
        buf.assign(static_cast<size_t>(n) + 1, L'\0');
    }
    return std::wstring();
}

std::wstring stripTrailingSep(std::wstring s) {
    while (s.size() > 1 && isSep(s.back())) {
        if (s.size() == 3 && s[1] == L':') break;   // 保留 "C:\"
        s.pop_back();
    }
    return s;
}

// ---- normalizeImagePath 的辅助 ----

std::wstring fixPathPrefix(std::wstring s) {
    if (startsWithNoCase(s, L"\\??\\UNC\\")) {
        s = L"\\\\" + s.substr(8);
    } else if (startsWithNoCase(s, L"\\??\\")) {
        s = s.substr(4);
    } else if (startsWithNoCase(s, L"\\\\?\\UNC\\")) {
        s = L"\\\\" + s.substr(8);
    } else if (startsWithNoCase(s, L"\\\\?\\")) {
        s = s.substr(4);
    }

    if (startsWithNoCase(s, L"\\SystemRoot\\")) {
        s = windowsDir() + s.substr(11);          // 保留 "\SystemRoot" 后面的反斜杠
    } else if (startsWithNoCase(s, L"SystemRoot\\")) {
        s = windowsDir() + s.substr(10);
    } else if (startsWithNoCase(s, L"System32\\") || startsWithNoCase(s, L"SysWOW64\\")) {
        s = windowsDir() + L"\\" + s;
    }
    return s;
}

// 不带引号的命令行：只保留可执行文件路径。
std::wstring stripUnquotedArgs(const std::wstring& s) {
    if (s.find_first_of(L" \t") == std::wstring::npos) return s;
    if (fileExists(s)) return s;   // 整串就是一个含空格的路径

    // 按第一个后面是结尾或空白的 ".exe" 截断。
    const std::wstring lower = lowerW(s);
    size_t pos = lower.find(L".exe");
    while (pos != std::wstring::npos) {
        const size_t end = pos + 4;
        if (end == lower.size() || lower[end] == L' ' || lower[end] == L'\t') {
            return trimW(s.substr(0, end));
        }
        pos = lower.find(L".exe", pos + 1);
    }

    // 没有 .exe：依次尝试每个空白之前的部分，取第一个存在的文件。
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L' ' || s[i] == L'\t') {
            const std::wstring candidate = trimW(s.substr(0, i));
            if (!candidate.empty() && fileExists(candidate)) return candidate;
        }
    }
    return s;
}

// ---- 设备路径映射缓存 ----

struct DriveMap {
    SRWLOCK lock = SRWLOCK_INIT;
    ULONGLONG tick = 0;
    bool loaded = false;
    std::vector<std::pair<std::wstring, std::wstring>> entries;   // ("C:", "\Device\HarddiskVolume3")
};

DriveMap& driveMap() {
    static DriveMap m;
    return m;
}

std::vector<std::pair<std::wstring, std::wstring>> loadDriveMap() {
    std::vector<std::pair<std::wstring, std::wstring>> out;
    const DWORD mask = GetLogicalDrives();
    std::vector<wchar_t> buf(1024);
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        wchar_t drive[3] = {static_cast<wchar_t>(L'A' + i), L':', L'\0'};
        const DWORD n = QueryDosDeviceW(drive, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) continue;
        // 结果是多字符串，只取第一个。
        const size_t len = wcsnlen(buf.data(), buf.size());
        if (len == 0) continue;
        out.emplace_back(std::wstring(drive), std::wstring(buf.data(), len));
    }
    return out;
}

SRWLOCK g_logLock = SRWLOCK_INIT;

}  // namespace

// ---- 字符串 ----

std::string utf8(const std::wstring& w) {
    return utf8N(w.data(), w.size());
}

std::string utf8(const wchar_t* w) {
    if (w == nullptr) return std::string();
    return utf8N(w, wcslen(w));
}

std::wstring wide(const std::string& utf8Text) {
    if (utf8Text.empty()) return std::wstring();
    const int cb = clampToInt(utf8Text.size());
    const int len = MultiByteToWideChar(CP_UTF8, 0, utf8Text.data(), cb, nullptr, 0);
    if (len <= 0) return std::wstring();
    std::wstring out(static_cast<size_t>(len), L'\0');
    const int written = MultiByteToWideChar(CP_UTF8, 0, utf8Text.data(), cb, &out[0], len);
    if (written <= 0) return std::wstring();
    out.resize(static_cast<size_t>(written));
    return out;
}

std::wstring lowerW(std::wstring s) {
    if (s.empty()) return s;
    const size_t n = s.size() > static_cast<size_t>(MAXDWORD) ? static_cast<size_t>(MAXDWORD) : s.size();
    CharLowerBuffW(&s[0], static_cast<DWORD>(n));
    return s;
}

bool startsWithNoCase(const std::wstring& s, const std::wstring& prefix) {
    if (prefix.size() > s.size()) return false;
    if (prefix.empty()) return true;
    const int n = clampToInt(prefix.size());
    return CompareStringOrdinal(s.data(), n, prefix.data(), n, TRUE) == CSTR_EQUAL;
}

bool endsWithNoCase(const std::wstring& s, const std::wstring& suffix) {
    if (suffix.size() > s.size()) return false;
    if (suffix.empty()) return true;
    const int n = clampToInt(suffix.size());
    return CompareStringOrdinal(s.data() + (s.size() - suffix.size()), n, suffix.data(), n, TRUE) == CSTR_EQUAL;
}

bool equalsNoCase(const std::wstring& a, const std::wstring& b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    const int n = clampToInt(a.size());
    return CompareStringOrdinal(a.data(), n, b.data(), n, TRUE) == CSTR_EQUAL;
}

// ---- 错误 ----

std::string winErrorMessage(DWORD code) {
    std::string text = formatMessageText(code, nullptr);
    if (text.empty()) text = "错误码 " + std::to_string(code);
    return text;
}

std::string hresultMessage(HRESULT hr) {
    const DWORD code = static_cast<DWORD>(hr);
    std::string text = formatMessageText(code, nullptr);
    if (text.empty() && HRESULT_FACILITY(hr) == FACILITY_WIN32) {
        text = formatMessageText(static_cast<DWORD>(HRESULT_CODE(hr)), nullptr);
    }
    if (text.empty() && (code & 0xFFFF0000u) == 0x80040000u) {
        // WMI 错误（0x8004xxxx）的文本在 wmiutils.dll 的消息表里。
        const std::wstring dll = systemDir() + L"\\wbem\\wmiutils.dll";
        HMODULE mod = LoadLibraryExW(dll.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE);
        if (mod != nullptr) {
            text = formatMessageText(code, mod);
            FreeLibrary(mod);
        }
    }
    std::string out = formatA("0x%08lx", static_cast<unsigned long>(code));
    if (!text.empty()) out += " " + text;
    return out;
}

void throwLastError(const char* what) {
    const DWORD code = GetLastError();
    throwWinError(what, code);
}

void throwWinError(const char* what, DWORD code) {
    std::string msg = what != nullptr ? what : "";
    msg += "：";
    msg += winErrorMessage(code);
    msg += " (" + std::to_string(code) + ")";
    throw std::runtime_error(msg);
}

// ---- 计时 ----

static LONGLONG qpcFrequency() {
    static const LONGLONG freq = [] {
        LARGE_INTEGER li;
        if (!QueryPerformanceFrequency(&li) || li.QuadPart <= 0) return static_cast<LONGLONG>(1000);
        return li.QuadPart;
    }();
    return freq;
}

Stopwatch::Stopwatch() {
    reset();
}

void Stopwatch::reset() {
    QueryPerformanceCounter(&start_);
}

double Stopwatch::ms() const {
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return static_cast<double>(now.QuadPart - start_.QuadPart) * 1000.0 / static_cast<double>(qpcFrequency());
}

// ---- 环境 ----

bool isElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    UniqueHandle guard(token);
    TOKEN_ELEVATION elevation = {};
    DWORD ret = 0;
    if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &ret)) return false;
    return elevation.TokenIsElevated != 0;
}

std::wstring windowsDir() {
    // 用 GetSystemWindowsDirectoryW：终端服务环境下 GetWindowsDirectoryW 可能返回每用户目录。
    std::wstring d = getPathWith([](wchar_t* b, UINT n) { return GetSystemWindowsDirectoryW(b, n); });
    if (d.empty()) d = L"C:\\Windows";
    while (d.size() > 3 && isSep(d.back())) d.pop_back();
    return d;
}

std::wstring systemDir() {
    std::wstring d = getPathWith([](wchar_t* b, UINT n) { return GetSystemDirectoryW(b, n); });
    if (d.empty()) d = windowsDir() + L"\\System32";
    while (d.size() > 3 && isSep(d.back())) d.pop_back();
    return d;
}

std::wstring selfPath() {
    std::vector<wchar_t> buf(MAX_PATH + 1);
    for (int attempt = 0; attempt < 8; ++attempt) {
        const DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) return std::wstring();
        if (n < buf.size()) return std::wstring(buf.data(), n);   // n == size 表示被截断
        buf.assign(buf.size() * 2, L'\0');
    }
    return std::wstring();
}

std::wstring tempDir() {
    // GetTempPathW 的参数顺序是（长度，缓冲区）。
    std::wstring t = getPathWith([](wchar_t* b, UINT n) { return static_cast<UINT>(GetTempPathW(n, b)); });
    if (t.empty()) return t;
    // 尽量换成长路径名（临时目录常以 8.3 短名给出）。
    std::wstring longName = getPathWith(
        [&t](wchar_t* b, UINT n) { return static_cast<UINT>(GetLongPathNameW(t.c_str(), b, n)); });
    if (!longName.empty()) t = longName;
    return stripTrailingSep(t);
}

std::string nowIso8601() {
    FILETIME ftUtc;
    GetSystemTimeAsFileTime(&ftUtc);
    SYSTEMTIME stUtc = {};
    SYSTEMTIME stLocal = {};
    FileTimeToSystemTime(&ftUtc, &stUtc);
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &stUtc, &stLocal)) stLocal = stUtc;

    FILETIME ftUtc2 = {};
    FILETIME ftLocal = {};
    long long offsetMin = 0;
    if (SystemTimeToFileTime(&stUtc, &ftUtc2) && SystemTimeToFileTime(&stLocal, &ftLocal)) {
        ULARGE_INTEGER u;
        u.LowPart = ftUtc2.dwLowDateTime;
        u.HighPart = ftUtc2.dwHighDateTime;
        ULARGE_INTEGER l;
        l.LowPart = ftLocal.dwLowDateTime;
        l.HighPart = ftLocal.dwHighDateTime;
        const long long diff = static_cast<long long>(l.QuadPart) - static_cast<long long>(u.QuadPart);   // 100ns
        const long long unit = 600000000LL;   // 一分钟
        offsetMin = diff >= 0 ? (diff + unit / 2) / unit : -((-diff + unit / 2) / unit);
    }
    const char sign = offsetMin < 0 ? '-' : '+';
    const long long absMin = offsetMin < 0 ? -offsetMin : offsetMin;
    return formatA("%04u-%02u-%02uT%02u:%02u:%02u%c%02u:%02u", static_cast<unsigned>(stLocal.wYear),
                   static_cast<unsigned>(stLocal.wMonth), static_cast<unsigned>(stLocal.wDay),
                   static_cast<unsigned>(stLocal.wHour), static_cast<unsigned>(stLocal.wMinute),
                   static_cast<unsigned>(stLocal.wSecond), sign, static_cast<unsigned>(absMin / 60),
                   static_cast<unsigned>(absMin % 60));
}

std::string fileTimeToLocalString(const FILETIME& ft) {
    if (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0) return std::string();
    SYSTEMTIME utc = {};
    SYSTEMTIME local = {};
    if (!FileTimeToSystemTime(&ft, &utc)) return std::string();
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &utc, &local)) local = utc;
    return formatA("%04u-%02u-%02u %02u:%02u:%02u", static_cast<unsigned>(local.wYear),
                   static_cast<unsigned>(local.wMonth), static_cast<unsigned>(local.wDay),
                   static_cast<unsigned>(local.wHour), static_cast<unsigned>(local.wMinute),
                   static_cast<unsigned>(local.wSecond));
}

// ---- 路径与文件 ----

std::wstring expandEnv(const std::wstring& s) {
    if (s.empty() || s.find(L'%') == std::wstring::npos) return s;
    // 返回值是所需字符数（含结尾 0），失败为 0。
    DWORD need = ExpandEnvironmentStringsW(s.c_str(), nullptr, 0);
    if (need == 0) return s;
    for (int attempt = 0; attempt < 4; ++attempt) {
        std::vector<wchar_t> buf(static_cast<size_t>(need) + 1, L'\0');
        const DWORD n = ExpandEnvironmentStringsW(s.c_str(), buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) return s;
        if (n <= buf.size()) return std::wstring(buf.data(), wcsnlen(buf.data(), buf.size()));
        need = n;
    }
    return s;
}

std::wstring normalizeImagePath(const std::wstring& raw, bool isDriver, const std::wstring& serviceName) {
    std::wstring s = trimW(raw);
    if (s.empty()) {
        if (isDriver && !serviceName.empty()) return systemDir() + L"\\drivers\\" + serviceName + L".sys";
        return std::wstring();
    }
    s = trimW(expandEnv(s));

    bool quoted = false;
    if (!s.empty() && s[0] == L'"') {
        const size_t close = s.find(L'"', 1);
        s = close == std::wstring::npos ? s.substr(1) : s.substr(1, close - 1);
        s = trimW(s);
        quoted = true;
    }
    s = fixPathPrefix(s);
    if (!quoted) s = stripUnquotedArgs(s);
    return s;
}

std::wstring devicePathToDosPath(const std::wstring& devicePath) {
    if (devicePath.empty()) return devicePath;

    if (startsWithNoCase(devicePath, L"\\SystemRoot\\")) return windowsDir() + devicePath.substr(11);
    if (startsWithNoCase(devicePath, L"\\??\\UNC\\")) return L"\\\\" + devicePath.substr(8);
    if (startsWithNoCase(devicePath, L"\\??\\")) return devicePath.substr(4);
    if (startsWithNoCase(devicePath, L"\\Device\\Mup\\")) return L"\\\\" + devicePath.substr(12);
    if (startsWithNoCase(devicePath, L"\\Device\\LanmanRedirector\\")) {
        std::wstring rest = devicePath.substr(25);
        if (!rest.empty() && rest[0] == L';') {
            // 形如 ";Z:0000000000012345\server\share\..."
            const size_t pos = rest.find(L'\\');
            if (pos == std::wstring::npos) return devicePath;
            rest = rest.substr(pos + 1);
        }
        return L"\\\\" + rest;
    }
    if (!startsWithNoCase(devicePath, L"\\Device\\")) return devicePath;

    std::vector<std::pair<std::wstring, std::wstring>> entries;
    {
        DriveMap& m = driveMap();
        const ULONGLONG now = GetTickCount64();
        AcquireSRWLockShared(&m.lock);
        const bool fresh = m.loaded && now - m.tick < 10000;
        if (fresh) entries = m.entries;
        ReleaseSRWLockShared(&m.lock);
        if (!fresh) {
            entries = loadDriveMap();
            AcquireSRWLockExclusive(&m.lock);
            m.entries = entries;
            m.tick = now;
            m.loaded = true;
            ReleaseSRWLockExclusive(&m.lock);
        }
    }

    size_t bestLen = 0;
    const std::wstring* bestDrive = nullptr;
    for (const auto& e : entries) {
        const std::wstring& dev = e.second;
        if (dev.size() <= bestLen) continue;
        if (!startsWithNoCase(devicePath, dev)) continue;
        if (devicePath.size() != dev.size() && devicePath[dev.size()] != L'\\') continue;
        bestLen = dev.size();
        bestDrive = &e.first;
    }
    if (bestDrive == nullptr) return devicePath;
    std::wstring rest = devicePath.substr(bestLen);
    if (rest.empty()) rest = L"\\";
    return *bestDrive + rest;
}

bool fileExists(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool dirExists(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

std::wstring parentDir(const std::wstring& path) {
    const std::wstring p = stripTrailingSep(path);
    const size_t pos = p.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return std::wstring();
    if (pos + 1 == p.size()) return std::wstring();      // "C:\" 或 "\" 这样的根
    std::wstring parent = p.substr(0, pos);
    while (!parent.empty() && isSep(parent.back())) parent.pop_back();
    return parent;                                       // "C:\foo" 的父目录为 "C:"
}

std::wstring baseName(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

bool readFileBytes(const std::wstring& path, std::string& out, size_t maxBytes) {
    out.clear();
    UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file.valid()) return false;

    LARGE_INTEGER size = {};
    if (GetFileSizeEx(file.get(), &size) && size.QuadPart > 0) {
        const unsigned long long want = static_cast<unsigned long long>(size.QuadPart);
        const unsigned long long cap = 64ull * 1024 * 1024;
        unsigned long long reserveBytes = want < cap ? want : cap;
        if (reserveBytes > maxBytes) reserveBytes = maxBytes;
        out.reserve(static_cast<size_t>(reserveBytes));
    }

    const size_t chunk = 1u << 20;
    while (out.size() < maxBytes) {
        const size_t remaining = maxBytes - out.size();
        const size_t toRead = remaining < chunk ? remaining : chunk;
        const size_t old = out.size();
        out.resize(old + toRead);
        DWORD got = 0;
        if (!ReadFile(file.get(), &out[old], static_cast<DWORD>(toRead), &got, nullptr)) {
            const DWORD err = GetLastError();
            out.resize(old);
            SetLastError(err);
            return false;
        }
        out.resize(old + got);
        if (got == 0) break;
    }
    return true;
}

bool writeFileBytes(const std::wstring& path, const std::string& data) {
    UniqueHandle file(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                                  FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.valid()) return false;
    size_t done = 0;
    while (done < data.size()) {
        const size_t remaining = data.size() - done;
        const DWORD toWrite = remaining > (1u << 20) ? static_cast<DWORD>(1u << 20) : static_cast<DWORD>(remaining);
        DWORD written = 0;
        if (!WriteFile(file.get(), data.data() + done, toWrite, &written, nullptr)) return false;
        if (written == 0) {
            SetLastError(ERROR_WRITE_FAULT);
            return false;
        }
        done += written;
    }
    return true;
}

// ---- 控制台 ----

void logInfo(const char* fmt, ...) {
    if (fmt == nullptr) return;
    std::string msg;
    try {
        va_list ap;
        va_start(ap, fmt);
        msg = formatV(fmt, ap);
        va_end(ap);
        if (msg.empty() || msg.back() != '\n') msg += '\n';
    } catch (...) {
        return;
    }

    const DWORD savedError = GetLastError();
    AcquireSRWLockExclusive(&g_logLock);
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    if (h != nullptr && h != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(h, &mode)) {
            std::wstring w;
            try {
                w = wide(msg);
            } catch (...) {
                w.clear();
            }
            size_t pos = 0;
            while (pos < w.size()) {
                size_t n = w.size() - pos;
                if (n > 8192) {
                    n = 8192;
                    // 不要把代理对拆到两次写入里。
                    if (w[pos + n - 1] >= 0xD800 && w[pos + n - 1] <= 0xDBFF) --n;
                }
                DWORD written = 0;
                if (!WriteConsoleW(h, w.data() + pos, static_cast<DWORD>(n), &written, nullptr) || written == 0) break;
                pos += written;
            }
        } else {
            size_t pos = 0;
            while (pos < msg.size()) {
                const size_t remaining = msg.size() - pos;
                const DWORD n = remaining > 65536 ? 65536u : static_cast<DWORD>(remaining);
                DWORD written = 0;
                if (!WriteFile(h, msg.data() + pos, n, &written, nullptr) || written == 0) break;
                pos += written;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_logLock);
    SetLastError(savedError);
}

}  // namespace ed
