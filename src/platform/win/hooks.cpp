// 内联钩子检测：把关键系统 DLL 的磁盘文件按镜像方式映射进本进程作为基准，
// 与目标进程里同一模块的导出函数入口逐个比较，识别被改写成跳转的函数并沿跳转链找到落点。
// 对目标进程只做 ReadProcessMemory，绝不写入。
#include "platform/win/win_common.h"

#include <psapi.h>

#include <algorithm>
#include <cstring>
#include <exception>
#include <map>
#include <string>
#include <vector>

#include "platform/win/collectors.h"
#include "platform/win/infra.h"

namespace ed {

namespace {

constexpr size_t kCompareLen = 16;
constexpr size_t kMaxHooked = 500;
constexpr int kMaxHops = 4;
constexpr uint32_t kMaxImageSize = 256u * 1024u * 1024u;
constexpr size_t kPage = 0x1000;

const wchar_t* const kTargetDlls[] = {
    L"ntdll.dll",   L"kernel32.dll", L"kernelbase.dll", L"user32.dll",  L"win32u.dll",
    L"gdi32.dll",   L"advapi32.dll", L"sechost.dll",    L"ws2_32.dll",  L"mswsock.dll",
    L"wininet.dll", L"winhttp.dll",  L"ole32.dll",      L"combase.dll", L"crypt32.dll",
    L"bcrypt.dll",  L"sspicli.dll",  L"dnsapi.dll",     L"iphlpapi.dll",
};

std::string errText(const char* what, DWORD code) {
    return std::string(what) + "：" + winErrorMessage(code) + " (" + std::to_string(code) + ")";
}

LPCVOID toPtr(uint64_t a) { return reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(a)); }

// ---------------------------------------------------------------------------
// 带边界检查的小工具：所有对镜像副本的读取都经过这里。

bool inRange(uint64_t off, uint64_t len, uint64_t total) { return off <= total && len <= total - off; }

template <class T>
bool readAt(const std::vector<uint8_t>& buf, uint64_t off, T& out) {
    if (!inRange(off, sizeof(T), buf.size())) return false;
    std::memcpy(&out, buf.data() + static_cast<size_t>(off), sizeof(T));
    return true;
}

template <class T>
void writeAt(std::vector<uint8_t>& buf, uint64_t off, const T& v) {
    if (!inRange(off, sizeof(T), buf.size())) return;
    std::memcpy(buf.data() + static_cast<size_t>(off), &v, sizeof(T));
}

uint32_t rd32(const uint8_t* p) {
    uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}
uint64_t rd64(const uint8_t* p) {
    uint64_t v;
    std::memcpy(&v, p, 8);
    return v;
}

// ---------------------------------------------------------------------------
// 基准镜像：SEC_IMAGE 映射后按页复制到本地缓冲区，之后只在副本上操作。

class MappedImage {
public:
    ~MappedImage() {
        if (view_) UnmapViewOfFile(view_);
    }
    bool open(const std::wstring& path, std::string& err) {
        file_.reset(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!file_.valid()) {
            err = errText("打开磁盘文件失败", GetLastError());
            return false;
        }
        mapping_.reset(CreateFileMappingW(file_.get(), nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr));
        if (!mapping_.valid()) {
            err = errText("按镜像方式映射磁盘文件失败", GetLastError());
            return false;
        }
        view_ = MapViewOfFile(mapping_.get(), FILE_MAP_READ, 0, 0, 0);
        if (!view_) {
            err = errText("MapViewOfFile 失败", GetLastError());
            return false;
        }
        return true;
    }
    const uint8_t* base() const { return static_cast<const uint8_t*>(view_); }

private:
    UniqueHandle file_;
    UniqueHandle mapping_;
    void* view_ = nullptr;
};

bool protReadable(DWORD protect) {
    if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    DWORD p = protect & 0xFF;
    return p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY || p == PAGE_EXECUTE_READ ||
           p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

// 把本进程里 [src, src+len) 中可读的部分复制到 out，readable 按页标记。
void copyLocal(const uint8_t* src, size_t len, std::vector<uint8_t>& out, std::vector<bool>& readable) {
    out.assign(len, 0);
    readable.assign((len + kPage - 1) / kPage, false);
    size_t off = 0;
    while (off < len) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(src + off, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        uintptr_t cur = reinterpret_cast<uintptr_t>(src + off);
        if (regionEnd <= cur) break;
        size_t n = std::min(static_cast<size_t>(regionEnd - cur), len - off);
        if (mbi.State == MEM_COMMIT && protReadable(mbi.Protect)) {
            std::memcpy(out.data() + off, src + off, n);
            for (size_t p = off / kPage; p < readable.size() && p * kPage < off + n; ++p) readable[p] = true;
        }
        off += n;
    }
}

// ---------------------------------------------------------------------------
// PE 解析（只基于基准副本）

struct Section {
    uint32_t rva = 0, size = 0;
    bool exec = false;
};

struct PeInfo {
    bool is64 = false;
    uint16_t machine = 0;
    uint64_t imageBase = 0;
    uint32_t sizeOfImage = 0;
    uint32_t exportRva = 0, exportSize = 0;
    uint32_t relocRva = 0, relocSize = 0;
    std::vector<Section> sections;
};

bool parseHeaders(const std::vector<uint8_t>& img, PeInfo& pe, std::string& err) {
    IMAGE_DOS_HEADER dos;
    if (!readAt(img, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) {
        err = "DOS 头无效";
        return false;
    }
    uint64_t nt = static_cast<uint64_t>(dos.e_lfanew);
    DWORD sig = 0;
    IMAGE_FILE_HEADER fh;
    if (!readAt(img, nt, sig) || sig != IMAGE_NT_SIGNATURE || !readAt(img, nt + 4, fh)) {
        err = "NT 头无效";
        return false;
    }
    pe.machine = fh.Machine;
    uint64_t opt = nt + 4 + sizeof(IMAGE_FILE_HEADER);
    WORD magic = 0;
    if (!readAt(img, opt, magic)) {
        err = "可选头无效";
        return false;
    }
    DWORD numDirs = 0;
    const IMAGE_DATA_DIRECTORY* dirs = nullptr;
    IMAGE_OPTIONAL_HEADER64 oh64;
    IMAGE_OPTIONAL_HEADER32 oh32;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (fh.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) - sizeof(oh64.DataDirectory) ||
            !readAt(img, opt, oh64)) {
            err = "PE32+ 可选头无效";
            return false;
        }
        pe.is64 = true;
        pe.imageBase = oh64.ImageBase;
        pe.sizeOfImage = oh64.SizeOfImage;
        numDirs = oh64.NumberOfRvaAndSizes;
        dirs = oh64.DataDirectory;
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (fh.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32) - sizeof(oh32.DataDirectory) ||
            !readAt(img, opt, oh32)) {
            err = "PE32 可选头无效";
            return false;
        }
        pe.is64 = false;
        pe.imageBase = oh32.ImageBase;
        pe.sizeOfImage = oh32.SizeOfImage;
        numDirs = oh32.NumberOfRvaAndSizes;
        dirs = oh32.DataDirectory;
    } else {
        err = "未知的可选头类型";
        return false;
    }
    // 数据目录项数以 NumberOfRvaAndSizes 和可选头实际大小两者中较小者为准。
    uint64_t dirBytesAvail = 0;
    uint64_t fixedPart = pe.is64 ? sizeof(IMAGE_OPTIONAL_HEADER64) - sizeof(oh64.DataDirectory)
                                 : sizeof(IMAGE_OPTIONAL_HEADER32) - sizeof(oh32.DataDirectory);
    dirBytesAvail = fh.SizeOfOptionalHeader - fixedPart;
    uint64_t maxDirs = std::min<uint64_t>(dirBytesAvail / sizeof(IMAGE_DATA_DIRECTORY), IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
    maxDirs = std::min<uint64_t>(maxDirs, numDirs);
    if (maxDirs > IMAGE_DIRECTORY_ENTRY_EXPORT) {
        pe.exportRva = dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        pe.exportSize = dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    }
    if (maxDirs > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        pe.relocRva = dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        pe.relocSize = dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
    }

    uint64_t secOff = opt + fh.SizeOfOptionalHeader;
    for (WORD i = 0; i < fh.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh;
        if (!readAt(img, secOff + static_cast<uint64_t>(i) * sizeof(IMAGE_SECTION_HEADER), sh)) {
            err = "节表越界";
            return false;
        }
        Section s;
        s.rva = sh.VirtualAddress;
        s.size = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        s.exec = (sh.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        pe.sections.push_back(s);
    }
    return true;
}

const Section* execSectionFor(const PeInfo& pe, uint32_t rva) {
    for (const Section& s : pe.sections) {
        if (s.exec && rva >= s.rva && static_cast<uint64_t>(rva) < static_cast<uint64_t>(s.rva) + s.size) return &s;
    }
    return nullptr;
}

// 把基准副本重定位到目标进程里的实际基址，消除重定位造成的合法差异。
void applyRelocations(std::vector<uint8_t>& img, const PeInfo& pe, uint64_t newBase) {
    if (pe.relocRva == 0 || pe.relocSize == 0 || newBase == pe.imageBase) return;
    uint64_t delta = newBase - pe.imageBase;   // 按模算术，回绕即可表示负数
    uint64_t pos = pe.relocRva;
    uint64_t end = static_cast<uint64_t>(pe.relocRva) + pe.relocSize;
    if (end > img.size()) end = img.size();
    while (pos + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        IMAGE_BASE_RELOCATION blk;
        if (!readAt(img, pos, blk)) break;
        if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || pos + blk.SizeOfBlock > end) break;
        uint64_t count = (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        for (uint64_t i = 0; i < count; ++i) {
            WORD e = 0;
            if (!readAt(img, pos + sizeof(IMAGE_BASE_RELOCATION) + i * sizeof(WORD), e)) break;
            unsigned type = e >> 12;
            uint64_t at = static_cast<uint64_t>(blk.VirtualAddress) + (e & 0x0FFF);
            if (type == IMAGE_REL_BASED_HIGHLOW) {
                uint32_t v = 0;
                if (readAt(img, at, v)) writeAt(img, at, static_cast<uint32_t>(v + static_cast<uint32_t>(delta)));
            } else if (type == IMAGE_REL_BASED_DIR64) {
                uint64_t v = 0;
                if (readAt(img, at, v)) writeAt(img, at, static_cast<uint64_t>(v + delta));
            }
            // IMAGE_REL_BASED_ABSOLUTE 是填充；其他类型在 x86/x64 系统 DLL 里不出现，忽略。
        }
        pos += blk.SizeOfBlock;
    }
}

struct ExportFn {
    uint32_t rva = 0;
    std::string name;
};

// 取有名字、落在可执行节里、不是转发的导出。同一 RVA 只保留第一个名字。
bool parseExports(const std::vector<uint8_t>& img, const PeInfo& pe, std::vector<ExportFn>& out, std::string& err) {
    if (pe.exportRva == 0 || pe.exportSize == 0) return true;   // 没有导出表
    IMAGE_EXPORT_DIRECTORY expDir;
    if (!readAt(img, pe.exportRva, expDir)) {
        err = "导出目录越界";
        return false;
    }
    uint64_t nFuncs = expDir.NumberOfFunctions, nNames = expDir.NumberOfNames;
    if (nFuncs > 0x100000 || nNames > 0x100000 || !inRange(expDir.AddressOfFunctions, nFuncs * 4, img.size()) ||
        !inRange(expDir.AddressOfNames, nNames * 4, img.size()) ||
        !inRange(expDir.AddressOfNameOrdinals, nNames * 2, img.size())) {
        err = "导出表越界";
        return false;
    }
    uint64_t expBegin = pe.exportRva, expEnd = static_cast<uint64_t>(pe.exportRva) + pe.exportSize;
    std::map<uint32_t, std::string> byRva;
    for (uint64_t i = 0; i < nNames; ++i) {
        uint32_t nameRva = 0;
        WORD ord = 0;
        if (!readAt(img, expDir.AddressOfNames + i * 4, nameRva) || !readAt(img, expDir.AddressOfNameOrdinals + i * 2, ord))
            continue;
        if (ord >= nFuncs) continue;
        uint32_t fnRva = 0;
        if (!readAt(img, expDir.AddressOfFunctions + static_cast<uint64_t>(ord) * 4, fnRva) || fnRva == 0) continue;
        if (fnRva >= expBegin && fnRva < expEnd) continue;   // 转发导出
        if (!execSectionFor(pe, fnRva)) continue;
        if (!inRange(fnRva, kCompareLen, img.size())) continue;
        if (nameRva >= img.size()) continue;
        // 名字以 0 结尾，最长取 512 字节，不得越过缓冲区。
        size_t maxLen = std::min<size_t>(512, img.size() - nameRva);
        const char* p = reinterpret_cast<const char*>(img.data() + nameRva);
        size_t len = 0;
        while (len < maxLen && p[len] != '\0') ++len;
        if (len == 0 || len == maxLen) continue;
        auto it = byRva.find(fnRva);
        if (it == byRva.end()) byRva.emplace(fnRva, std::string(p, len));
    }
    for (auto& kv : byRva) {
        ExportFn f;
        f.rva = kv.first;
        f.name = kv.second;
        out.push_back(std::move(f));
    }
    return true;
}

// ---------------------------------------------------------------------------
// 目标进程内存读取

// 读取目标进程 [addr, addr+want)，失败时退到页边界内的部分。返回实际读到的字节数。
size_t readRemote(HANDLE process, uint64_t addr, uint8_t* buf, size_t want) {
    SIZE_T got = 0;
    if (ReadProcessMemory(process, toPtr(addr), buf, want, &got) && got == want) return want;
    size_t toPageEnd = kPage - static_cast<size_t>(addr & (kPage - 1));
    if (toPageEnd < want) {
        got = 0;
        if (ReadProcessMemory(process, toPtr(addr), buf, toPageEnd, &got) && got == toPageEnd) return toPageEnd;
    }
    return 0;
}

// 把目标模块的若干 RVA 区间按块读进 out（大小与基准相同），readable 按页标记。
void readRemoteRanges(HANDLE process, uint64_t base, const std::vector<std::pair<uint64_t, uint64_t>>& ranges,
                      std::vector<uint8_t>& out, std::vector<bool>& readable) {
    const size_t kChunk = 64 * 1024;
    for (const auto& r : ranges) {
        uint64_t begin = r.first & ~static_cast<uint64_t>(kPage - 1);
        uint64_t end = std::min<uint64_t>(r.second, out.size());
        for (uint64_t off = begin; off < end; off += kChunk) {
            size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk, end - off));
            SIZE_T got = 0;
            if (ReadProcessMemory(process, toPtr(base + off), out.data() + off, n, &got) && got == n) {
                for (uint64_t p = off / kPage; p < readable.size() && p * kPage < off + n; ++p) readable[p] = true;
                continue;
            }
            // 整块读失败（通常是其中有不可读的页）：逐页读，读不到的页跳过。
            for (uint64_t pg = off; pg < off + n; pg += kPage) {
                size_t pn = static_cast<size_t>(std::min<uint64_t>(kPage, off + n - pg));
                got = 0;
                if (ReadProcessMemory(process, toPtr(base + pg), out.data() + pg, pn, &got) && got == pn)
                    readable[pg / kPage] = true;
            }
        }
    }
}

bool rangeReadable(const std::vector<bool>& readable, uint64_t off, uint64_t len) {
    if (len == 0) return true;
    for (uint64_t p = off / kPage; p <= (off + len - 1) / kPage; ++p) {
        if (p >= readable.size() || !readable[p]) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// 跳转解码

enum class JumpKind { None, Rel32, Short, Indirect, MovJmp, PushRet };

const char* kindName(JumpKind k) {
    switch (k) {
        case JumpKind::Rel32: return "jmp_rel32";
        case JumpKind::Short: return "short_jmp";
        case JumpKind::Indirect: return "jmp_indirect";
        case JumpKind::MovJmp: return "mov_jmp";
        case JumpKind::PushRet: return "push_ret";
        default: return "";
    }
}

struct Decoded {
    JumpKind kind = JumpKind::None;
    size_t len = 0;              // 指令字节数
    uint64_t next = 0;           // 直接跳转的落点
    bool needPtr = false;        // jmp_indirect：落点要从 ptrAddr 读取
    uint64_t ptrAddr = 0;
};

uint64_t addrMask(bool is64) { return is64 ? ~static_cast<uint64_t>(0) : 0xFFFFFFFFull; }

// code 至少 avail 字节，addr 是这些字节在目标进程里的地址。
Decoded decodeJump(const uint8_t* code, size_t avail, uint64_t addr, bool is64) {
    Decoded d;
    const uint64_t mask = addrMask(is64);
    if (avail >= 5 && code[0] == 0xE9) {
        int32_t rel = static_cast<int32_t>(rd32(code + 1));
        d.kind = JumpKind::Rel32;
        d.len = 5;
        d.next = (addr + 5 + static_cast<uint64_t>(static_cast<int64_t>(rel))) & mask;
    } else if (avail >= 2 && code[0] == 0xEB) {
        int8_t rel = static_cast<int8_t>(code[1]);
        d.kind = JumpKind::Short;
        d.len = 2;
        d.next = (addr + 2 + static_cast<uint64_t>(static_cast<int64_t>(rel))) & mask;
    } else if (avail >= 6 && code[0] == 0xFF && code[1] == 0x25) {
        uint32_t disp = rd32(code + 2);
        d.kind = JumpKind::Indirect;
        d.len = 6;
        d.needPtr = true;
        if (is64)   // RIP 相对：指针地址 = 下一条指令地址 + disp32（有符号）
            d.ptrAddr = addr + 6 + static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(disp)));
        else        // 32 位：disp32 就是指针的绝对地址
            d.ptrAddr = disp;
    } else if (is64 && avail >= 12 && code[0] == 0x48 && code[1] == 0xB8 && code[10] == 0xFF && code[11] == 0xE0) {
        d.kind = JumpKind::MovJmp;
        d.len = 12;
        d.next = rd64(code + 2);
    } else if (avail >= 6 && code[0] == 0x68 && code[5] == 0xC3) {
        uint32_t imm = rd32(code + 1);
        d.kind = JumpKind::PushRet;
        d.len = 6;
        // 64 位下 push imm32 压入的是符号扩展后的 64 位值。
        d.next = is64 ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(imm))) : imm;
    }
    return d;
}

// 解出 d 的落点；jmp_indirect 需要从目标进程读指针。失败返回 false。
bool resolveNext(HANDLE process, const Decoded& d, bool is64, uint64_t& next) {
    if (!d.needPtr) {
        next = d.next;
        return true;
    }
    uint8_t buf[8] = {0};
    size_t want = is64 ? 8 : 4;
    if (!is64 && d.ptrAddr > 0xFFFFFFFFull) return false;
    if (readRemote(process, d.ptrAddr, buf, want) != want) return false;
    next = is64 ? rd64(buf) : rd32(buf);
    return true;
}

const ModuleEntry* findModule(const std::vector<ModuleEntry>& modules, uint64_t addr) {
    for (const ModuleEntry& m : modules) {
        if (m.size != 0 && addr >= m.base && addr - m.base < m.size) return &m;
    }
    return nullptr;
}

// 用目标进程里映射的真实文件名纠正 WOW64 下 System32/SysWOW64 的混淆。
std::wstring mappedPath(HANDLE process, const ModuleEntry& m) {
    std::vector<wchar_t> buf(32768, L'\0');
    DWORD n = GetMappedFileNameW(process, const_cast<LPVOID>(toPtr(m.base)), buf.data(),
                                 static_cast<DWORD>(buf.size()));
    if (n == 0 || n >= buf.size()) return m.path;
    std::wstring dos = devicePathToDosPath(std::wstring(buf.data(), n));
    if (dos.size() >= 3 && dos[1] == L':' && dos[2] == L'\\' && equalsNoCase(baseName(dos), baseName(m.path)))
        return dos;
    return m.path;
}

bool isTargetModule(const std::wstring& path) {
    std::wstring dir = parentDir(path);
    if (!equalsNoCase(dir, systemDir()) && !equalsNoCase(dir, windowsDir() + L"\\SysWOW64")) return false;
    std::wstring name = baseName(path);
    for (const wchar_t* t : kTargetDlls) {
        if (equalsNoCase(name, t)) return true;
    }
    return false;
}

struct ScanState {
    HANDLE process = nullptr;
    const std::vector<ModuleEntry>* modules = nullptr;
    Json hooked = Json::array();
    size_t hookedCount = 0;
    int64_t functionsChecked = 0;
    int64_t modifiedUnknown = 0;
};

// 扫描单个模块。失败时返回 false 并写 err。
bool scanModule(ScanState& st, const ModuleEntry& mod, const std::wstring& filePath, const std::string& modName,
                std::string& err) {
    MappedImage mi;
    if (!mi.open(filePath, err)) return false;

    // 先读头所在的区域，拿到 SizeOfImage 后再复制整个镜像。
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(mi.base(), &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.State != MEM_COMMIT ||
        !protReadable(mbi.Protect)) {
        err = "映射视图的头部不可读";
        return false;
    }
    std::vector<uint8_t> img;
    std::vector<bool> imgOk;
    size_t headLen = std::min<size_t>(mbi.RegionSize, 64 * 1024);
    copyLocal(mi.base(), headLen, img, imgOk);
    PeInfo pe;
    if (!parseHeaders(img, pe, err)) return false;
    if (pe.sizeOfImage == 0 || pe.sizeOfImage > kMaxImageSize) {
        err = "SizeOfImage 异常";
        return false;
    }
    if (pe.machine != IMAGE_FILE_MACHINE_I386 && pe.machine != IMAGE_FILE_MACHINE_AMD64) {
        err = "不支持的机器类型 " + std::to_string(pe.machine);
        return false;
    }
    if ((pe.machine == IMAGE_FILE_MACHINE_AMD64) != pe.is64) {
        err = "机器类型与可选头类型不一致";
        return false;
    }
    if (mod.size != 0 && mod.size != pe.sizeOfImage) {
        err = "内存中的模块大小与磁盘文件不一致，可能不是同一个文件";
        return false;
    }
    copyLocal(mi.base(), pe.sizeOfImage, img, imgOk);
    // 头已经解析过；重新解析一遍，保证节表等数据来自完整副本。
    PeInfo pe2;
    if (!parseHeaders(img, pe2, err)) return false;
    pe2.sizeOfImage = pe.sizeOfImage;
    applyRelocations(img, pe2, mod.base);

    std::vector<ExportFn> fns;
    if (!parseExports(img, pe2, fns, err)) return false;
    if (fns.empty()) return true;

    // 只读可执行节（加上末尾的比较长度余量）。
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    for (const Section& s : pe2.sections) {
        if (!s.exec || s.size == 0) continue;
        uint64_t b = s.rva, e = static_cast<uint64_t>(s.rva) + s.size + kCompareLen;
        if (b >= img.size()) continue;
        if (e > img.size()) e = img.size();
        ranges.emplace_back(b, e);
    }
    std::vector<uint8_t> remote(img.size(), 0);
    std::vector<bool> remoteOk(imgOk.size(), false);
    readRemoteRanges(st.process, mod.base, ranges, remote, remoteOk);

    const bool is64 = pe2.is64;
    for (size_t i = 0; i < fns.size(); ++i) {
        const uint32_t rva = fns[i].rva;
        // 比较窗口到下一个导出函数为止，避免把相邻函数的改动算到本函数头上。
        size_t window = kCompareLen;
        if (i + 1 < fns.size()) window = std::min<size_t>(window, fns[i + 1].rva - rva);
        if (!inRange(rva, kCompareLen, img.size())) continue;
        if (!rangeReadable(imgOk, rva, kCompareLen) || !rangeReadable(remoteOk, rva, kCompareLen)) continue;
        ++st.functionsChecked;

        const uint8_t* cur = remote.data() + rva;
        const uint8_t* ref = img.data() + rva;
        if (std::memcmp(cur, ref, window) == 0) continue;

        uint64_t entry = mod.base + rva;
        Decoded d = decodeJump(cur, kCompareLen, entry, is64);
        // 只有入口那条跳转指令本身被改动过才算钩子（原本就是跳转且未变的不算）。
        bool hooked = d.kind != JumpKind::None &&
                      std::memcmp(cur, ref, std::min(d.len, std::max<size_t>(window, 1))) != 0;
        // 原本就是 jmp [指针] 的转发桩（32 位 kernel32 里很多）：与基准的差异只可能来自重定位，
        // 不当作钩子，避免基准重定位判断有偏差时成片误报。
        if (hooked && d.kind == JumpKind::Indirect && ref[0] == 0xFF && ref[1] == 0x25) hooked = false;
        if (!hooked) {
            if (is64) ++st.modifiedUnknown;
            continue;
        }

        // 沿跳转链走，最多 kMaxHops 跳。
        uint64_t final = entry;
        Decoded step = d;
        for (int hop = 0; hop < kMaxHops; ++hop) {
            uint64_t next = 0;
            if (!resolveNext(st.process, step, is64, next)) break;
            final = next & addrMask(is64);
            if (hop + 1 >= kMaxHops) break;
            uint8_t buf[kCompareLen] = {0};
            size_t got = readRemote(st.process, final, buf, kCompareLen);
            if (got == 0) break;
            step = decodeJump(buf, got, final, is64);
            if (step.kind == JumpKind::None) break;
        }

        if (st.hookedCount >= kMaxHooked) continue;
        Json h = Json::object();
        h["module"] = modName;
        h["function"] = fns[i].name;
        h["kind"] = kindName(d.kind);
        h["bytes"] = hexBytes(cur, d.len);
        h["target"] = hexAddr(final);
        const ModuleEntry* tm = findModule(*st.modules, final);
        if (tm) {
            h["target_module"] = utf8(tm->path);
            h["target_file"] = describeFile(tm->path);
        } else {
            h["target_module"] = nullptr;
            h["target_file"] = nullptr;
        }
        st.hooked.push(std::move(h));
        ++st.hookedCount;
    }
    return true;
}

}  // namespace

Json scanHooks(HANDLE process, const std::vector<ModuleEntry>& modules, bool target32) {
    (void)target32;   // 每个模块按它自己的 PE 机器类型解析，不依赖目标进程位数。
    ScanState st;
    st.process = process;
    st.modules = &modules;
    Json scanned = Json::array();
    std::vector<std::string> errors;

    for (const ModuleEntry& m : modules) {
        if (!isTargetModule(m.path)) continue;
        std::wstring file = mappedPath(process, m);
        if (!isTargetModule(file)) file = m.path;
        std::string name = utf8(lowerW(baseName(file)));
        // 32 位进程里同时有 64 位和 32 位的同名系统 DLL，给 32 位的那份加上标记以便区分。
        if (equalsNoCase(parentDir(file), windowsDir() + L"\\SysWOW64")) name += " (SysWOW64)";
        std::string err;
        bool ok = false;
        try {
            ok = scanModule(st, m, file, name, err);
        } catch (const std::exception& ex) {
            err = ex.what();
        }
        if (ok) {
            scanned.push(name);
        } else {
            errors.push_back(utf8(file) + "：" + (err.empty() ? std::string("未知错误") : err));
        }
    }

    Json out = Json::object();
    out["scanned_modules"] = std::move(scanned);
    out["functions_checked"] = st.functionsChecked;
    out["hooked"] = std::move(st.hooked);
    out["modified_unknown"] = st.modifiedUnknown;
    if (errors.empty()) {
        out["error"] = nullptr;
    } else {
        std::string e;
        for (size_t i = 0; i < errors.size(); ++i) {
            if (i) e += "；";
            e += errors[i];
        }
        out["error"] = e;
    }
    return out;
}

}  // namespace ed
