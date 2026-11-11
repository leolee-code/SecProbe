// Windows 平台代码的公共基础：头文件包含顺序、字符串转换、错误、路径、注册表。
// 所有 Windows 源文件都应最先包含本文件。
#pragma once

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "core/core.h"
#include "core/json.h"

namespace ed {

// ---- 字符串 ----
std::string utf8(const std::wstring& w);
std::string utf8(const wchar_t* w);                  // nullptr 返回空串
std::wstring wide(const std::string& utf8Text);
std::wstring lowerW(std::wstring s);                 // 按系统规则转小写（CharLowerBuffW）
bool startsWithNoCase(const std::wstring& s, const std::wstring& prefix);
bool endsWithNoCase(const std::wstring& s, const std::wstring& suffix);
bool equalsNoCase(const std::wstring& a, const std::wstring& b);

// ---- 错误 ----
std::string winErrorMessage(DWORD code);             // 系统错误文本，去掉结尾换行；取不到时返回 "错误码 N"
std::string hresultMessage(HRESULT hr);              // "0x80070005 拒绝访问。"
[[noreturn]] void throwLastError(const char* what);  // 抛 std::runtime_error("what：系统文本 (N)")
[[noreturn]] void throwWinError(const char* what, DWORD code);

// ---- 句柄 ----
// 管理 CloseHandle 类句柄。nullptr 和 INVALID_HANDLE_VALUE 都视为无效。
class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : h_(h) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& o) noexcept : h_(o.h_) { o.h_ = nullptr; }
    UniqueHandle& operator=(UniqueHandle&& o) noexcept {
        if (this != &o) {
            reset();
            h_ = o.h_;
            o.h_ = nullptr;
        }
        return *this;
    }
    bool valid() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const { return h_; }
    HANDLE release() {
        HANDLE h = h_;
        h_ = nullptr;
        return h;
    }
    void reset(HANDLE h = nullptr) {
        if (valid()) CloseHandle(h_);
        h_ = h;
    }

private:
    HANDLE h_ = nullptr;
};

// ---- 计时 ----
class Stopwatch {
public:
    Stopwatch();
    void reset();
    double ms() const;      // 自构造或 reset 以来的毫秒数（QueryPerformanceCounter）

private:
    LARGE_INTEGER start_;
};

// ---- 环境 ----
bool isElevated();                         // 当前进程令牌是否已提升
std::wstring windowsDir();                 // C:\Windows，不带结尾反斜杠
std::wstring systemDir();                  // C:\Windows\System32
std::wstring selfPath();                   // 当前可执行文件的完整路径
std::wstring tempDir();                    // 当前用户临时目录，不带结尾反斜杠
std::string nowIso8601();                  // 本地时间带时区偏移："2026-11-10T15:04:05+08:00"
std::string fileTimeToLocalString(const FILETIME& ft);   // "2026-11-10 15:04:05"，全零返回空串

// ---- 路径与文件 ----
std::wstring expandEnv(const std::wstring& s);           // ExpandEnvironmentStringsW
// 把服务注册表里的 ImagePath 归一化成普通完整路径：
//   展开环境变量；去掉 \??\ 前缀；\SystemRoot\ 换成 Windows 目录；
//   以 System32\ 或 SysWOW64\ 开头的相对路径补上 Windows 目录；
//   带参数的服务命令行只保留可执行文件路径（处理带引号和不带引号两种写法）；
//   raw 为空且 isDriver 时返回 System32\drivers\<serviceName>.sys。
std::wstring normalizeImagePath(const std::wstring& raw, bool isDriver,
                                const std::wstring& serviceName = std::wstring());
// \Device\HarddiskVolume3\foo 转成 C:\foo；无法转换时原样返回。
std::wstring devicePathToDosPath(const std::wstring& devicePath);
bool fileExists(const std::wstring& path);               // 存在且不是目录
bool dirExists(const std::wstring& path);
std::wstring parentDir(const std::wstring& path);        // 不带结尾反斜杠；没有父目录返回空串
std::wstring baseName(const std::wstring& path);         // 最后一个 \ 或 / 之后的部分
// 读取文件开头最多 maxBytes 字节。以共享读写删除方式打开，尽量不干扰别的进程。
bool readFileBytes(const std::wstring& path, std::string& out, size_t maxBytes = static_cast<size_t>(-1));
bool writeFileBytes(const std::wstring& path, const std::string& data);   // 覆盖写入

// ---- 注册表（只读；失败返回 false 或空，不抛异常）----
// view：0 表示默认视图，或 KEY_WOW64_64KEY / KEY_WOW64_32KEY。
bool regKeyExists(HKEY root, const std::wstring& subkey, REGSAM view = 0);
// REG_SZ 或 REG_EXPAND_SZ，不展开环境变量。
bool regReadString(HKEY root, const std::wstring& subkey, const std::wstring& name, std::wstring& out,
                   REGSAM view = 0);
bool regReadDword(HKEY root, const std::wstring& subkey, const std::wstring& name, DWORD& out,
                  REGSAM view = 0);
bool regReadMultiString(HKEY root, const std::wstring& subkey, const std::wstring& name,
                        std::vector<std::wstring>& out, REGSAM view = 0);
std::vector<std::wstring> regEnumSubkeys(HKEY root, const std::wstring& subkey, REGSAM view = 0);
struct RegValue {
    std::wstring name;
    DWORD type = 0;         // REG_SZ 等
    std::wstring text;      // 字符串类取原文；MULTI_SZ 用 '\n' 连接；DWORD/QWORD 取十进制文本；BINARY 取小写十六进制
    uint64_t number = 0;    // DWORD/QWORD 的数值，其他类型为 0
};
std::vector<RegValue> regEnumValues(HKEY root, const std::wstring& subkey, REGSAM view = 0);

// ---- 控制台 ----
// 进度和提示信息，UTF-8 写到 stderr，自动补换行。线程安全。
void logInfo(const char* fmt, ...);

}  // namespace ed
