// 列出进程已加载的模块：优先 EnumProcessModulesEx，失败时退回 Toolhelp 快照。
// 只做查询和读取，不修改目标进程。
#include "platform/win/win_common.h"

#include <psapi.h>
#include <tlhelp32.h>

#include <set>
#include <string>
#include <vector>

#include "platform/win/collectors.h"

namespace ed {

namespace {

std::string errText(const char* what, DWORD code) {
    return std::string(what) + "：" + winErrorMessage(code) + " (" + std::to_string(code) + ")";
}

// 32 位进程的加载器表里，系统 DLL 的路径常常写成 System32（文件系统重定向前的名字），
// 实际映射的却是 SysWOW64 下的文件。用映射文件名纠正这种情况，其余情况保持原样。
std::wstring fixWow64Path(HANDLE process, uint64_t base, const std::wstring& path) {
    const std::wstring sys32 = systemDir() + L"\\";
    if (!startsWithNoCase(path, sys32)) return path;
    std::vector<wchar_t> buf(32768, L'\0');
    DWORD n = GetMappedFileNameW(process, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(base)),
                                 buf.data(), static_cast<DWORD>(buf.size()));
    if (n == 0 || n >= buf.size()) return path;
    std::wstring dos = devicePathToDosPath(std::wstring(buf.data(), n));
    const std::wstring wow = windowsDir() + L"\\SysWOW64\\";
    if (startsWithNoCase(dos, wow) && equalsNoCase(baseName(dos), baseName(path))) return dos;
    return path;
}

bool viaPsapi(HANDLE process, std::vector<ModuleEntry>& out, std::string& err) {
    std::vector<HMODULE> mods(512);
    bool ok = false;
    for (int attempt = 0; attempt < 8; ++attempt) {
        DWORD needed = 0;
        DWORD cb = static_cast<DWORD>(mods.size() * sizeof(HMODULE));
        if (EnumProcessModulesEx(process, mods.data(), cb, &needed, LIST_MODULES_ALL)) {
            if (needed > cb) {
                // 缓冲区不够：扩大后重来（模块数可能在两次调用之间变化）。
                mods.resize(needed / sizeof(HMODULE) + 64);
                continue;
            }
            mods.resize(needed / sizeof(HMODULE));
            ok = true;
            break;
        }
        DWORD e = GetLastError();
        err = errText("EnumProcessModulesEx 失败", e);
        // 进程刚启动、加载器数据还没准备好时会返回 ERROR_PARTIAL_COPY，稍等重试。
        if (e != ERROR_PARTIAL_COPY) return false;
        Sleep(50);
    }
    if (!ok) return false;

    std::vector<wchar_t> name(32768, L'\0');
    for (HMODULE h : mods) {
        if (h == nullptr) continue;
        ModuleEntry m;
        m.base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(h));
        MODULEINFO mi;
        ZeroMemory(&mi, sizeof(mi));
        if (GetModuleInformation(process, h, &mi, sizeof(mi))) {
            m.base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mi.lpBaseOfDll));
            m.size = static_cast<uint32_t>(mi.SizeOfImage);
        }
        // nSize 和返回值都以字符计。
        DWORD n = GetModuleFileNameExW(process, h, name.data(), static_cast<DWORD>(name.size()));
        if (n > 0 && n < name.size()) m.path.assign(name.data(), n);
        if (m.path.empty()) continue;
        m.path = fixWow64Path(process, m.base, m.path);
        out.push_back(std::move(m));
    }
    if (out.empty()) {
        err = "EnumProcessModulesEx 没有返回任何可用模块";
        return false;
    }
    return true;
}

bool viaToolhelp(HANDLE process, std::vector<ModuleEntry>& out, std::string& err) {
    DWORD pid = GetProcessId(process);
    if (pid == 0) {
        err = errText("GetProcessId 失败", GetLastError());
        return false;
    }
    UniqueHandle snap;
    for (int attempt = 0; attempt < 8; ++attempt) {
        snap.reset(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
        if (snap.valid()) break;
        DWORD e = GetLastError();
        err = errText("CreateToolhelp32Snapshot 失败", e);
        if (e != ERROR_BAD_LENGTH && e != ERROR_PARTIAL_COPY) return false;
        Sleep(50);
    }
    if (!snap.valid()) return false;

    MODULEENTRY32W me;
    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);
    if (!Module32FirstW(snap.get(), &me)) {
        err = errText("Module32FirstW 失败", GetLastError());
        return false;
    }
    std::set<uint64_t> seen;
    do {
        ModuleEntry m;
        m.base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(me.modBaseAddr));
        m.size = static_cast<uint32_t>(me.modBaseSize);
        me.szExePath[MAX_PATH - 1] = L'\0';
        m.path = me.szExePath;
        if (!m.path.empty() && seen.insert(m.base).second) {
            m.path = fixWow64Path(process, m.base, m.path);
            out.push_back(std::move(m));
        }
        me.dwSize = sizeof(me);
    } while (Module32NextW(snap.get(), &me));
    return !out.empty();
}

}  // namespace

std::vector<ModuleEntry> listModules(HANDLE process, std::string* error) {
    std::vector<ModuleEntry> out;
    std::string err1;
    if (viaPsapi(process, out, err1)) {
        if (error) error->clear();
        return out;
    }
    out.clear();
    std::string err2;
    if (viaToolhelp(process, out, err2)) {
        if (error) error->clear();
        return out;
    }
    out.clear();
    if (error) *error = err1 + "；" + err2;
    return out;
}

}  // namespace ed
