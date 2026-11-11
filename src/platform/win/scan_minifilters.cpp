// 文件系统过滤驱动盘点：通过 Filter Manager 用户态接口枚举 minifilter 和 legacy 过滤驱动，
// 没有管理员权限时退回注册表里登记的信息。
#include "platform/win/win_common.h"
#include "platform/win/infra.h"
#include "platform/win/collectors.h"

#include <fltuser.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <exception>
#include <string>
#include <vector>

namespace ed {

namespace {

const HRESULT kHrNoMore = HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS);
const HRESULT kHrInsufficient = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
const HRESULT kHrDenied = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);

// ---- 高度值分类（微软公布的已分配区间）----
struct AltRange {
    unsigned long lo, hi;
    const char* en;
    const char* zh;
};
const AltRange kRanges[] = {
    {420000, 429999, "Filter", "其他"},
    {400000, 409999, "FSFilter Top", "其他"},
    {360000, 389999, "FSFilter Activity Monitor", "行为监控"},
    {340000, 349999, "FSFilter Undelete", "其他"},
    {320000, 329999, "FSFilter Anti-Virus", "杀毒"},
    {300000, 309999, "FSFilter Replication", "其他"},
    {280000, 289999, "FSFilter Continuous Backup", "持续备份"},
    {260000, 269999, "FSFilter Content Screener", "内容筛选"},
    {240000, 249999, "FSFilter Quota Management", "其他"},
    {220000, 229999, "FSFilter System Recovery", "其他"},
    {200000, 209999, "FSFilter Cluster File System", "其他"},
    {180000, 189999, "FSFilter HSM", "分层存储"},
    {170000, 174999, "FSFilter Imaging", "其他"},
    {160000, 169999, "FSFilter Compression", "压缩"},
    {140000, 149999, "FSFilter Encryption", "加密"},
    {130000, 139999, "FSFilter Virtualization", "虚拟化"},
    {120000, 129999, "FSFilter Physical Quota Management", "其他"},
    {100000, 109999, "FSFilter Open File", "其他"},
    {80000, 89999, "FSFilter Security Enhancer", "安全增强"},
    {60000, 69999, "FSFilter Copy Protection", "其他"},
    {40000, 49999, "FSFilter Bottom", "底层"},
    {20000, 29999, "FSFilter System", "其他"},
};

// 取高度值的整数部分（高度值可能带小数，如 "385201.5"）。解析失败返回 false。
bool parseAltitude(const std::wstring& alt, unsigned long& out) {
    if (alt.empty()) return false;
    unsigned long v = 0;
    size_t i = 0;
    for (; i < alt.size() && alt[i] >= L'0' && alt[i] <= L'9'; ++i) {
        v = v * 10 + static_cast<unsigned long>(alt[i] - L'0');
        if (v > 100000000UL) return false;
    }
    if (i == 0) return false;
    if (i < alt.size() && alt[i] != L'.') return false;
    out = v;
    return true;
}

void classifyAltitude(const std::wstring& alt, std::string& en, std::string& zh) {
    unsigned long v = 0;
    if (parseAltitude(alt, v)) {
        for (const AltRange& r : kRanges) {
            if (v >= r.lo && v <= r.hi) {
                en = r.en;
                zh = r.zh;
                return;
            }
        }
    }
    en = "Unknown";
    zh = "其他";
}

// ---- 缓冲区读取 ----
// 读取缓冲区内的计数字符串：offset 相对于条目起点，length 为字节数且不带结尾零。
std::wstring readCounted(const BYTE* entry, const BYTE* end, size_t offset, size_t lengthBytes) {
    if (lengthBytes == 0) return std::wstring();
    const BYTE* p = entry + offset;
    if (p < entry || p > end || static_cast<size_t>(end - p) < lengthBytes) return std::wstring();
    std::wstring s(lengthBytes / sizeof(wchar_t), L'\0');
    std::memcpy(&s[0], p, (lengthBytes / sizeof(wchar_t)) * sizeof(wchar_t));
    return s;
}

// 调用 fn(buf, size, &bytes)，缓冲区不够时扩容重试。
template <class Fn>
HRESULT callWithGrowth(std::vector<BYTE>& buf, Fn fn) {
    HRESULT hr = S_OK;
    for (int i = 0; i < 8; ++i) {
        DWORD bytes = 0;
        hr = fn(buf.data(), static_cast<DWORD>(buf.size()), &bytes);
        if (hr != kHrInsufficient) return hr;
        size_t want = std::max<size_t>(bytes, buf.size() * 2);
        if (want > 16u * 1024u * 1024u) return hr;
        buf.resize(want);
    }
    return hr;
}

struct FilterRec {
    std::wstring name, altitude;
    bool legacy = false;
    ULONG frame = 0;
    ULONG instances = 0;
};

// 取某个 minifilter 挂载的卷名（去重）。失败返回错误 HRESULT，没有实例返回 S_OK 和空列表。
HRESULT enumVolumes(const std::wstring& filterName, std::vector<std::wstring>& vols) {
    std::vector<BYTE> buf(4096);
    HANDLE h = INVALID_HANDLE_VALUE;
    HRESULT hr = callWithGrowth(buf, [&](BYTE* b, DWORD size, DWORD* bytes) {
        return FilterInstanceFindFirst(filterName.c_str(), InstanceFullInformation, b, size, bytes, &h);
    });
    if (hr == kHrNoMore) return S_OK;
    if (FAILED(hr)) return hr;

    for (;;) {
        // callWithGrowth 不回传实际返回长度，以整个缓冲区为界（每轮调用前已清零），
        // 并依赖偏移和长度的边界检查。
        const BYTE* base = buf.data();
        const BYTE* end = buf.data() + buf.size();
        const BYTE* p = base;
        for (int guard = 0; guard < 4096; ++guard) {
            if (static_cast<size_t>(end - p) < sizeof(INSTANCE_FULL_INFORMATION)) break;
            INSTANCE_FULL_INFORMATION info;
            std::memcpy(&info, p, sizeof(info));
            std::wstring v = readCounted(p, end, info.VolumeNameBufferOffset, info.VolumeNameLength);
            if (!v.empty() && std::find(vols.begin(), vols.end(), v) == vols.end()) vols.push_back(v);
            if (info.NextEntryOffset == 0) break;
            p += info.NextEntryOffset;
        }
        std::fill(buf.begin(), buf.end(), static_cast<BYTE>(0));
        hr = callWithGrowth(buf, [&](BYTE* b, DWORD size, DWORD* bytes) {
            return FilterInstanceFindNext(h, InstanceFullInformation, b, size, bytes);
        });
        if (hr == kHrNoMore) {
            hr = S_OK;
            break;
        }
        if (FAILED(hr)) break;
    }
    FilterInstanceFindClose(h);
    return hr;
}

// 用 Filter Manager 枚举。返回 FindFirst 阶段的 HRESULT（S_OK 表示成功枚举完）。
HRESULT enumFilters(std::vector<FilterRec>& out) {
    std::vector<BYTE> buf(8192);
    HANDLE h = INVALID_HANDLE_VALUE;
    HRESULT hr = callWithGrowth(buf, [&](BYTE* b, DWORD size, DWORD* bytes) {
        return FilterFindFirst(FilterAggregateStandardInformation, b, size, bytes, &h);
    });
    if (hr == kHrNoMore) return S_OK;
    if (FAILED(hr)) return hr;

    for (;;) {
        const BYTE* base = buf.data();
        const BYTE* end = buf.data() + buf.size();
        const BYTE* p = base;
        for (int guard = 0; guard < 4096; ++guard) {
            if (static_cast<size_t>(end - p) < sizeof(FILTER_AGGREGATE_STANDARD_INFORMATION)) break;
            FILTER_AGGREGATE_STANDARD_INFORMATION info;
            std::memcpy(&info, p, sizeof(info));
            FilterRec r;
            if (info.Flags & FLTFL_ASI_IS_MINIFILTER) {
                r.legacy = false;
                r.frame = info.Type.MiniFilter.FrameID;
                r.instances = info.Type.MiniFilter.NumberOfInstances;
                r.name = readCounted(p, end, info.Type.MiniFilter.FilterNameBufferOffset,
                                     info.Type.MiniFilter.FilterNameLength);
                r.altitude = readCounted(p, end, info.Type.MiniFilter.FilterAltitudeBufferOffset,
                                         info.Type.MiniFilter.FilterAltitudeLength);
            } else if (info.Flags & FLTFL_ASI_IS_LEGACYFILTER) {
                r.legacy = true;
                r.name = readCounted(p, end, info.Type.LegacyFilter.FilterNameBufferOffset,
                                     info.Type.LegacyFilter.FilterNameLength);
                r.altitude = readCounted(p, end, info.Type.LegacyFilter.FilterAltitudeBufferOffset,
                                         info.Type.LegacyFilter.FilterAltitudeLength);
            } else {
                r.name.clear();
            }
            if (!r.name.empty()) out.push_back(r);
            if (info.NextEntryOffset == 0) break;
            p += info.NextEntryOffset;
        }
        std::fill(buf.begin(), buf.end(), static_cast<BYTE>(0));
        hr = callWithGrowth(buf, [&](BYTE* b, DWORD size, DWORD* bytes) {
            return FilterFindNext(h, FilterAggregateStandardInformation, b, size, bytes);
        });
        if (hr == kHrNoMore) {
            hr = S_OK;
            break;
        }
        if (FAILED(hr)) break;
    }
    FilterFindClose(h);
    return hr;
}

Json fileFor(const std::wstring& name) {
    std::wstring path = serviceImagePath(name);
    if (path.empty()) return Json();
    return describeFile(path);
}

Json makeFilter(const FilterRec& r, const std::vector<std::wstring>& vols) {
    std::string en, zh;
    classifyAltitude(r.altitude, en, zh);
    Json f = Json::object();
    f["name"] = utf8(r.name);
    f["altitude"] = utf8(r.altitude);
    f["altitude_class"] = en;
    f["altitude_class_zh"] = zh;
    f["legacy"] = r.legacy;
    f["frame"] = r.frame;
    f["instances"] = r.instances;
    Json va = Json::array();
    for (const std::wstring& v : vols) va.push(utf8(v));
    f["volumes"] = va;
    f["file"] = fileFor(r.name);
    return f;
}

// 注册表方式：枚举带 Instances 子键的服务，读各实例的 Altitude。
void registryFallback(Json& filters) {
    const std::wstring svcRoot = L"SYSTEM\\CurrentControlSet\\Services";
    std::vector<FilterRec> recs;
    for (const std::wstring& svc : regEnumSubkeys(HKEY_LOCAL_MACHINE, svcRoot, KEY_WOW64_64KEY)) {
        const std::wstring instKey = svcRoot + L"\\" + svc + L"\\Instances";
        if (!regKeyExists(HKEY_LOCAL_MACHINE, instKey, KEY_WOW64_64KEY)) continue;
        std::wstring defInst;
        regReadString(HKEY_LOCAL_MACHINE, instKey, L"DefaultInstance", defInst, KEY_WOW64_64KEY);
        std::wstring altitude;
        std::vector<std::wstring> insts = regEnumSubkeys(HKEY_LOCAL_MACHINE, instKey, KEY_WOW64_64KEY);
        // 优先默认实例
        if (!defInst.empty()) {
            std::wstring a;
            if (regReadString(HKEY_LOCAL_MACHINE, instKey + L"\\" + defInst, L"Altitude", a, KEY_WOW64_64KEY) &&
                !a.empty())
                altitude = a;
        }
        if (altitude.empty()) {
            for (const std::wstring& inst : insts) {
                std::wstring a;
                if (regReadString(HKEY_LOCAL_MACHINE, instKey + L"\\" + inst, L"Altitude", a, KEY_WOW64_64KEY) &&
                    !a.empty()) {
                    altitude = a;
                    break;
                }
            }
        }
        if (altitude.empty()) continue;
        FilterRec r;
        r.name = svc;
        r.altitude = altitude;
        recs.push_back(r);
    }
    // 按高度值从高到低，与 Filter Manager 的顺序一致
    std::stable_sort(recs.begin(), recs.end(), [](const FilterRec& a, const FilterRec& b) {
        unsigned long x = 0, y = 0;
        parseAltitude(a.altitude, x);
        parseAltitude(b.altitude, y);
        return x > y;
    });
    const std::vector<std::wstring> noVols;
    for (const FilterRec& r : recs) filters.push(makeFilter(r, noVols));
}

}  // namespace

Json collectMinifilters() {
    Json data = Json::object();
    Json notes = Json::array();
    Json filters = Json::array();

    std::vector<FilterRec> recs;
    HRESULT hr = enumFilters(recs);
    if (SUCCEEDED(hr)) {
        size_t volDenied = 0, volFailed = 0;
        HRESULT firstVolErr = S_OK;
        for (const FilterRec& r : recs) {
            std::vector<std::wstring> vols;
            if (!r.legacy && r.instances > 0) {
                HRESULT vh = enumVolumes(r.name, vols);
                if (FAILED(vh)) {
                    if (vh == kHrDenied)
                        ++volDenied;
                    else
                        ++volFailed;
                    if (firstVolErr == S_OK) firstVolErr = vh;
                }
            }
            filters.push(makeFilter(r, vols));
        }
        if (volDenied > 0) data["needs_admin"] = true;
        if (volDenied + volFailed > 0)
            notes.push("有 " + std::to_string(volDenied + volFailed) + " 个过滤驱动的挂载卷信息读取失败：" +
                       hresultMessage(firstVolErr));
    } else {
        if (hr == kHrDenied) {
            data["needs_admin"] = true;
            notes.push("枚举过滤驱动需要管理员权限，已改用注册表登记的信息。");
        } else {
            // 非管理员下偶尔返回的不是"拒绝访问"而是别的错误码，同样提示用管理员重跑。
            if (!isElevated()) data["needs_admin"] = true;
            notes.push("枚举过滤驱动失败：" + hresultMessage(hr) + "，已改用注册表登记的信息。");
        }
        notes.push(
            "以下数据来自注册表中服务的 Instances 子键，是登记的配置，不代表驱动已加载；"
            "实例数、挂载卷、是否 legacy 和 frame 均无法获知。");
        registryFallback(filters);
    }
    data["filters"] = filters;
    data["notes"] = notes;
    return data;
}

}  // namespace ed
