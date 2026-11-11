// 进程检查：基本信息、模块分类、未登记镜像、私有可执行内存、内联钩子。
// 对目标进程只做查询和读取。
#include "platform/win/win_common.h"

#include <psapi.h>
#include <tlhelp32.h>

#include <cstring>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "platform/win/collectors.h"
#include "platform/win/infra.h"

namespace ed {

namespace {

std::string errText(const char* what, DWORD code) {
    return std::string(what) + "：" + winErrorMessage(code) + " (" + std::to_string(code) + ")";
}

struct ProcInfo {
    DWORD pid = 0;
    DWORD ppid = 0;
    std::wstring name;
};

// Toolhelp 进程快照。失败返回 false 并写 err。
bool snapshotProcesses(std::vector<ProcInfo>& out, std::string& err) {
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.valid()) {
        err = errText("创建进程快照失败", GetLastError());
        return false;
    }
    PROCESSENTRY32W pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap.get(), &pe)) {
        err = errText("枚举进程失败", GetLastError());
        return false;
    }
    do {
        ProcInfo p;
        p.pid = pe.th32ProcessID;
        p.ppid = pe.th32ParentProcessID;
        pe.szExeFile[MAX_PATH - 1] = L'\0';
        p.name = pe.szExeFile;
        out.push_back(std::move(p));
        pe.dwSize = sizeof(pe);
    } while (Process32NextW(snap.get(), &pe));
    return true;
}

std::wstring queryImagePath(HANDLE h) {
    std::vector<wchar_t> buf(32768, L'\0');
    DWORD size = static_cast<DWORD>(buf.size());   // 输入输出都以字符计，不含结尾 0
    if (!QueryFullProcessImageNameW(h, 0, buf.data(), &size)) return std::wstring();
    if (size >= buf.size()) return std::wstring();
    return std::wstring(buf.data(), size);
}

// 用 NtQueryInformationProcess(ProcessCommandLineInformation = 60) 取命令行，
// Windows 8.1 以下没有这个信息类，失败返回空串。
std::wstring queryCommandLine(HANDLE h) {
    typedef LONG(WINAPI * NtQipFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return std::wstring();
    FARPROC raw = GetProcAddress(ntdll, "NtQueryInformationProcess");
    if (!raw) return std::wstring();
    NtQipFn fn = reinterpret_cast<NtQipFn>(reinterpret_cast<void*>(raw));

    struct UStr {
        USHORT Length;          // 字节数，不含结尾 0
        USHORT MaximumLength;
        PWSTR Buffer;
    };
    const ULONG kProcessCommandLineInformation = 60;
    const LONG kInfoLengthMismatch = static_cast<LONG>(0xC0000004L);
    const LONG kBufferTooSmall = static_cast<LONG>(0xC0000023L);

    ULONG bytes = 2048;
    for (int attempt = 0; attempt < 4; ++attempt) {
        // 用 uint64_t 数组保证对齐。
        std::vector<uint64_t> buf((bytes + sizeof(uint64_t) - 1) / sizeof(uint64_t) + 1, 0);
        ULONG cb = static_cast<ULONG>(buf.size() * sizeof(uint64_t));
        ULONG ret = 0;
        LONG st = fn(h, kProcessCommandLineInformation, buf.data(), cb, &ret);
        if (st == kInfoLengthMismatch || st == kBufferTooSmall) {
            if (ret <= cb) bytes = cb * 2; else bytes = ret;
            if (bytes > 1024 * 1024) return std::wstring();
            continue;
        }
        if (st < 0) return std::wstring();
        if (cb < sizeof(UStr)) return std::wstring();
        UStr us;
        std::memcpy(&us, buf.data(), sizeof(us));
        if (us.Length == 0 || us.Buffer == nullptr) return std::wstring();
        // Buffer 必须指向我们自己的缓冲区之内。
        const uint8_t* lo = reinterpret_cast<const uint8_t*>(buf.data());
        const uint8_t* hi = lo + cb;
        const uint8_t* p = reinterpret_cast<const uint8_t*>(us.Buffer);
        if (p < lo || p > hi || static_cast<size_t>(hi - p) < us.Length) return std::wstring();
        std::wstring s(us.Length / sizeof(wchar_t), L'\0');
        std::memcpy(&s[0], p, s.size() * sizeof(wchar_t));
        return s;
    }
    return std::wstring();
}

std::string categorize(const std::wstring& path, const std::wstring& selfDir, const Json& file) {
    if (!selfDir.empty() && startsWithNoCase(path, selfDir + L"\\")) return "self";
    if (file.at("is_microsoft").boolean()) return "microsoft";
    const Json& sig = file.at("sig");
    if (sig.at("status").str() == "valid") return "third_party";   // 有效且非微软系统签名
    if (!file.at("company").str().empty()) return "third_party";
    return "unknown";
}

bool isExecProtect(DWORD protect) {
    if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    DWORD p = protect & 0xFF;
    return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

// 遍历地址空间，找映射为镜像但不在模块表里的区域，统计私有可执行内存。
void scanAddressSpace(HANDLE h, const std::vector<ModuleEntry>& modules, Json& unlisted, Json& privExec) {
    std::set<uint64_t> known;
    for (const ModuleEntry& m : modules) known.insert(m.base);
    std::set<uint64_t> reported;
    int64_t regions = 0;
    uint64_t bytes = 0;
    uint64_t addr = 0;
    std::vector<wchar_t> name(32768, L'\0');
    for (int guard = 0; guard < 2000000; ++guard) {
        MEMORY_BASIC_INFORMATION mbi;
        ZeroMemory(&mbi, sizeof(mbi));
        if (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(addr)), &mbi, sizeof(mbi)) !=
            sizeof(mbi))
            break;
        uint64_t rbase = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mbi.BaseAddress));
        uint64_t next = rbase + mbi.RegionSize;
        if (mbi.State != MEM_FREE && mbi.Type == MEM_IMAGE) {
            uint64_t ab = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mbi.AllocationBase));
            if (known.find(ab) == known.end() && reported.insert(ab).second) {
                // nSize 和返回值以字符计。
                DWORD n = GetMappedFileNameW(h, mbi.AllocationBase, name.data(), static_cast<DWORD>(name.size()));
                std::wstring path;
                if (n > 0 && n < name.size()) path = devicePathToDosPath(std::wstring(name.data(), n));
                Json u = Json::object();
                u["base"] = hexAddr(ab);
                u["path"] = utf8(path);
                unlisted.push(std::move(u));
            }
        } else if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && isExecProtect(mbi.Protect)) {
            ++regions;
            bytes += mbi.RegionSize;
        }
        if (next <= addr) break;
        addr = next;
    }
    privExec = Json::object();
    privExec["regions"] = regions;
    privExec["bytes"] = static_cast<int64_t>(bytes);
}

Json inspectImpl(DWORD pid, bool withHooks, const ProcInfo* info) {
    Json r = Json::object();
    r["pid"] = static_cast<int64_t>(pid);
    r["ppid"] = info ? Json(static_cast<int64_t>(info->ppid)) : Json(nullptr);
    r["name"] = info ? utf8(info->name) : std::string();
    r["path"] = "";
    r["command_line"] = "";
    r["bitness"] = nullptr;
    r["session"] = nullptr;
    r["start_time"] = nullptr;
    r["file"] = nullptr;
    r["access_error"] = nullptr;
    r["modules"] = Json::array();
    Json summary = Json::object();
    summary["total"] = 0;
    summary["self"] = 0;
    summary["microsoft"] = 0;
    summary["third_party"] = 0;
    summary["unknown"] = 0;
    r["module_summary"] = summary;
    r["unlisted_images"] = Json::array();
    r["private_exec"] = nullptr;
    r["hooks"] = nullptr;

    DWORD sid = 0;
    if (ProcessIdToSessionId(pid, &sid)) r["session"] = static_cast<int64_t>(sid);

    bool full = true;
    UniqueHandle h(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!h.valid()) {
        DWORD e = GetLastError();
        r["access_error"] = errText("打开进程失败", e);
        full = false;
        h.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
        if (!h.valid()) return r;
    }

    std::wstring path = queryImagePath(h.get());
    r["path"] = utf8(path);
    if (r.at("name").str().empty() && !path.empty()) r["name"] = utf8(baseName(path));
    r["command_line"] = utf8(queryCommandLine(h.get()));

    BOOL wow = FALSE;
    if (IsWow64Process(h.get(), &wow)) r["bitness"] = wow ? 32 : 64;

    FILETIME c, e, k, u;
    if (GetProcessTimes(h.get(), &c, &e, &k, &u)) {
        std::string t = fileTimeToLocalString(c);
        if (!t.empty()) r["start_time"] = t;
    }
    if (!path.empty()) r["file"] = describeFile(path);

    if (!full) return r;

    std::string merr;
    std::vector<ModuleEntry> modules = listModules(h.get(), &merr);
    if (modules.empty()) {
        r["access_error"] = "列举模块失败：" + (merr.empty() ? std::string("没有返回任何模块") : merr);
    }

    std::wstring selfDir = path.empty() ? std::wstring() : parentDir(path);
    Json mods = Json::array();
    int64_t nSelf = 0, nMs = 0, nThird = 0, nUnknown = 0;
    for (const ModuleEntry& m : modules) {
        Json file = describeFile(m.path);
        std::string cat = categorize(m.path, selfDir, file);
        if (cat == "self") ++nSelf;
        else if (cat == "microsoft") ++nMs;
        else if (cat == "third_party") ++nThird;
        else ++nUnknown;
        Json mj = Json::object();
        mj["base"] = hexAddr(m.base);
        mj["size"] = static_cast<int64_t>(m.size);
        mj["category"] = cat;
        mj["file"] = std::move(file);
        mods.push(std::move(mj));
    }
    r["modules"] = std::move(mods);
    summary = Json::object();
    summary["total"] = static_cast<int64_t>(modules.size());
    summary["self"] = nSelf;
    summary["microsoft"] = nMs;
    summary["third_party"] = nThird;
    summary["unknown"] = nUnknown;
    r["module_summary"] = std::move(summary);

    Json unlisted = Json::array();
    Json privExec;
    scanAddressSpace(h.get(), modules, unlisted, privExec);
    r["unlisted_images"] = std::move(unlisted);
    r["private_exec"] = std::move(privExec);

    if (withHooks && !modules.empty()) {
        bool target32 = r.at("bitness").i64(64) == 32;
        try {
            r["hooks"] = scanHooks(h.get(), modules, target32);
        } catch (const std::exception& ex) {
            Json hk = Json::object();
            hk["scanned_modules"] = Json::array();
            hk["functions_checked"] = 0;
            hk["hooked"] = Json::array();
            hk["modified_unknown"] = 0;
            hk["error"] = std::string(ex.what());
            r["hooks"] = std::move(hk);
        }
    }
    return r;
}

}  // namespace

Json inspectProcess(DWORD pid, bool withHooks) {
    std::vector<ProcInfo> procs;
    std::string err;
    const ProcInfo* info = nullptr;
    if (snapshotProcesses(procs, err)) {
        for (const ProcInfo& p : procs) {
            if (p.pid == pid) {
                info = &p;
                break;
            }
        }
    }
    return inspectImpl(pid, withHooks, info);
}

Json collectProcesses(const std::vector<std::wstring>& names, const std::vector<DWORD>& pids, bool withHooks) {
    Json data = Json::object();
    Json query = Json::object();
    Json qn = Json::array();
    for (const std::wstring& n : names) qn.push(utf8(n));
    Json qp = Json::array();
    for (DWORD p : pids) qp.push(static_cast<int64_t>(p));
    query["names"] = std::move(qn);
    query["pids"] = std::move(qp);
    data["query"] = std::move(query);

    std::vector<ProcInfo> procs;
    std::string err;
    if (!snapshotProcesses(procs, err)) throw std::runtime_error(err);

    Json notes = Json::array();
    std::vector<const ProcInfo*> selected;
    std::set<DWORD> chosen;
    for (const ProcInfo& p : procs) {
        bool hit = false;
        for (const std::wstring& n : names) {
            if (n.empty()) continue;
            if (equalsNoCase(p.name, n) || equalsNoCase(p.name, n + L".exe")) {
                hit = true;
                break;
            }
        }
        for (DWORD id : pids) {
            if (p.pid == id) hit = true;
        }
        if (hit && chosen.insert(p.pid).second) selected.push_back(&p);
    }
    for (DWORD id : pids) {
        if (chosen.find(id) == chosen.end()) notes.push("没有找到 pid 为 " + std::to_string(id) + " 的进程");
    }

    Json list = Json::array();
    bool accessProblem = false;
    for (const ProcInfo* p : selected) {
        Json rec = inspectImpl(p->pid, withHooks, p);
        if (!rec.at("access_error").isNull()) accessProblem = true;
        list.push(std::move(rec));
    }
    data["matched"] = static_cast<int64_t>(selected.size());
    data["processes"] = std::move(list);
    if (selected.empty()) notes.push("没有找到匹配的进程");
    if (accessProblem && !isElevated()) {
        data["needs_admin"] = true;
        notes.push("部分进程无法完整读取，可以用管理员身份重新运行");
    }
    if (notes.size() > 0) data["notes"] = std::move(notes);
    return data;
}

}  // namespace ed
