// WMI 查询：每行一个 JSON 对象，成员按 props 的顺序。
#include "platform/win/win_common.h"

#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

#include <stdexcept>

#include "platform/win/infra.h"

namespace ed {

namespace {

// 单次 Next 的等待上限。超过即认为查询卡住，按失败处理。
const long kNextTimeoutMs = 60000;

template <class T>
class ComPtr {
public:
    ComPtr() = default;
    explicit ComPtr(T* p) : p_(p) {}
    ~ComPtr() { reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    T* get() const { return p_; }
    T* operator->() const { return p_; }
    T** put() {
        reset();
        return &p_;
    }
    void reset() {
        if (p_ != nullptr) {
            p_->Release();
            p_ = nullptr;
        }
    }

private:
    T* p_ = nullptr;
};

class Bstr {
public:
    explicit Bstr(const std::wstring& s) : b_(SysAllocStringLen(s.data(), static_cast<UINT>(s.size()))) {
        if (b_ == nullptr) throw std::runtime_error("SysAllocStringLen 失败：内存不足");
    }
    ~Bstr() { SysFreeString(b_); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    BSTR get() const { return b_; }

private:
    BSTR b_;
};

class VariantGuard {
public:
    VariantGuard() { VariantInit(&v_); }
    ~VariantGuard() { VariantClear(&v_); }
    VariantGuard(const VariantGuard&) = delete;
    VariantGuard& operator=(const VariantGuard&) = delete;
    VARIANT* get() { return &v_; }
    const VARIANT& ref() const { return v_; }

private:
    VARIANT v_;
};

class SafeArrayAccess {
public:
    explicit SafeArrayAccess(SAFEARRAY* sa) : sa_(sa) {
        if (FAILED(SafeArrayAccessData(sa_, &data_))) {
            data_ = nullptr;
        }
    }
    ~SafeArrayAccess() {
        if (data_ != nullptr) SafeArrayUnaccessData(sa_);
    }
    SafeArrayAccess(const SafeArrayAccess&) = delete;
    SafeArrayAccess& operator=(const SafeArrayAccess&) = delete;
    const void* data() const { return data_; }

private:
    SAFEARRAY* sa_;
    void* data_ = nullptr;
};

std::string bstrToUtf8(BSTR b) {
    if (b == nullptr) return std::string();
    return utf8(std::wstring(b, SysStringLen(b)));
}

Json uint64ToJson(unsigned long long v) {
    if (v > 0x7FFFFFFFFFFFFFFFull) return Json(std::to_string(v));
    return Json(static_cast<int64_t>(v));
}

// WMI 的 uint32 以 VT_I4 传回，需要按 CIMTYPE 还原成无符号数。
Json int32ToJson(long v, CIMTYPE cim) {
    if (cim == CIM_UINT32) return Json(static_cast<int64_t>(static_cast<unsigned long>(v)));
    return Json(static_cast<int64_t>(v));
}

Json variantToJson(const VARIANT& v, CIMTYPE cim, int depth);

// 数组元素（来自 SafeArrayAccessData 的原始指针）转 JSON。
Json elementToJson(VARTYPE vt, const void* p, CIMTYPE cim, int depth) {
    switch (vt) {
    case VT_BSTR: return Json(bstrToUtf8(*static_cast<const BSTR*>(p)));
    case VT_BOOL: return Json(*static_cast<const VARIANT_BOOL*>(p) != VARIANT_FALSE);
    case VT_I1: return Json(static_cast<int64_t>(*static_cast<const signed char*>(p)));
    case VT_UI1: return Json(static_cast<int64_t>(*static_cast<const unsigned char*>(p)));
    case VT_I2: return Json(static_cast<int64_t>(*static_cast<const SHORT*>(p)));
    case VT_UI2: return Json(static_cast<int64_t>(*static_cast<const USHORT*>(p)));
    case VT_I4: return int32ToJson(*static_cast<const LONG*>(p), cim);
    case VT_INT: return int32ToJson(*static_cast<const INT*>(p), cim);
    case VT_UI4: return Json(static_cast<int64_t>(*static_cast<const ULONG*>(p)));
    case VT_UINT: return Json(static_cast<int64_t>(*static_cast<const UINT*>(p)));
    case VT_I8: return Json(static_cast<int64_t>(*static_cast<const LONGLONG*>(p)));
    case VT_UI8: return uint64ToJson(*static_cast<const ULONGLONG*>(p));
    case VT_R4: return Json(static_cast<double>(*static_cast<const float*>(p)));
    case VT_R8: return Json(*static_cast<const double*>(p));
    case VT_VARIANT: return variantToJson(*static_cast<const VARIANT*>(p), cim, depth + 1);
    default: return Json(nullptr);
    }
}

size_t elementSize(VARTYPE vt) {
    switch (vt) {
    case VT_BSTR: return sizeof(BSTR);
    case VT_BOOL: return sizeof(VARIANT_BOOL);
    case VT_I1:
    case VT_UI1: return 1;
    case VT_I2:
    case VT_UI2: return 2;
    case VT_I4:
    case VT_UI4:
    case VT_INT:
    case VT_UINT:
    case VT_R4: return 4;
    case VT_I8:
    case VT_UI8:
    case VT_R8: return 8;
    case VT_VARIANT: return sizeof(VARIANT);
    default: return 0;
    }
}

Json arrayToJson(SAFEARRAY* sa, VARTYPE vt, CIMTYPE cim, int depth) {
    if (sa == nullptr || SafeArrayGetDim(sa) != 1) return Json(nullptr);
    const size_t esize = elementSize(vt);
    if (esize == 0 || SafeArrayGetElemsize(sa) != esize) return Json(nullptr);
    LONG lb = 0;
    LONG ub = -1;
    if (FAILED(SafeArrayGetLBound(sa, 1, &lb)) || FAILED(SafeArrayGetUBound(sa, 1, &ub))) return Json(nullptr);
    Json arr = Json::array();
    if (ub < lb) return arr;
    SafeArrayAccess access(sa);
    if (access.data() == nullptr) return Json(nullptr);
    const BYTE* base = static_cast<const BYTE*>(access.data());
    const size_t count = static_cast<size_t>(static_cast<long long>(ub) - static_cast<long long>(lb) + 1);
    for (size_t i = 0; i < count; ++i) {
        arr.push(elementToJson(vt, base + i * esize, cim, depth));
    }
    return arr;
}

Json variantToJson(const VARIANT& v, CIMTYPE cim, int depth) {
    if (depth > 4) return Json(nullptr);
    const VARTYPE vt = v.vt;
    if ((vt & VT_BYREF) != 0) return Json(nullptr);
    if ((vt & VT_ARRAY) != 0) return arrayToJson(v.parray, static_cast<VARTYPE>(vt & ~VT_ARRAY), cim, depth);
    switch (vt) {
    case VT_EMPTY:
    case VT_NULL: return Json(nullptr);
    case VT_BSTR: return Json(bstrToUtf8(v.bstrVal));
    case VT_BOOL: return Json(v.boolVal != VARIANT_FALSE);
    case VT_I1: return Json(static_cast<int64_t>(static_cast<signed char>(v.cVal)));
    case VT_UI1: return Json(static_cast<int64_t>(v.bVal));
    case VT_I2: return Json(static_cast<int64_t>(v.iVal));
    case VT_UI2: return Json(static_cast<int64_t>(v.uiVal));
    case VT_I4: return int32ToJson(v.lVal, cim);
    case VT_INT: return int32ToJson(v.intVal, cim);
    case VT_UI4: return Json(static_cast<int64_t>(v.ulVal));
    case VT_UINT: return Json(static_cast<int64_t>(v.uintVal));
    case VT_I8: return Json(static_cast<int64_t>(v.llVal));
    case VT_UI8: return uint64ToJson(v.ullVal);
    case VT_R4: return Json(static_cast<double>(v.fltVal));
    case VT_R8: return Json(v.dblVal);
    default: return Json(nullptr);
    }
}

[[noreturn]] void throwHr(const std::string& what, HRESULT hr) {
    throw std::runtime_error(what + "：" + hresultMessage(hr));
}

}  // namespace

std::vector<Json> wmiQuery(const std::wstring& ns, const std::wstring& wql, const std::vector<std::wstring>& props) {
    std::vector<Json> rows;
    const std::string nsText = utf8(ns);

    ComPtr<IWbemLocator> locator;
    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator,
                                  reinterpret_cast<void**>(locator.put()));
    if (FAILED(hr)) throwHr("创建 WbemLocator 失败", hr);

    ComPtr<IWbemServices> services;
    {
        Bstr nsB(ns);
        // WBEM_FLAG_CONNECT_USE_MAX_WAIT：连接最多等 2 分钟，不会无限挂起。
        hr = locator->ConnectServer(nsB.get(), nullptr, nullptr, nullptr, WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr,
                                    nullptr, services.put());
    }
    if (FAILED(hr)) throwHr("连接 WMI 命名空间 " + nsText + " 失败", hr);

    hr = CoSetProxyBlanket(services.get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                           RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(hr)) throwHr("设置 WMI 代理安全级别失败", hr);

    ComPtr<IEnumWbemClassObject> enumerator;
    {
        Bstr lang(L"WQL");
        Bstr query(wql);
        hr = services->ExecQuery(lang.get(), query.get(), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                                 nullptr, enumerator.put());
    }
    if (FAILED(hr)) throwHr("WMI 查询失败（" + nsText + "：" + utf8(wql) + "）", hr);

    // 本机查询时可以省略，但对枚举器也设一次更稳妥；失败不影响。
    CoSetProxyBlanket(enumerator.get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                      RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);

    for (;;) {
        ComPtr<IWbemClassObject> obj;
        ULONG returned = 0;
        hr = enumerator->Next(kNextTimeoutMs, 1, obj.put(), &returned);
        if (FAILED(hr)) throwHr("读取 WMI 查询结果失败（" + nsText + "）", hr);
        if (returned == 0) {
            if (hr == WBEM_S_TIMEDOUT) {
                throw std::runtime_error("读取 WMI 查询结果超时（" + nsText + "：" + utf8(wql) + "）");
            }
            break;   // WBEM_S_FALSE：没有更多结果
        }
        if (obj.get() == nullptr) continue;

        Json row = Json::object();
        for (const std::wstring& prop : props) {
            VariantGuard v;
            CIMTYPE cim = CIM_EMPTY;
            const HRESULT ghr = obj->Get(prop.c_str(), 0, v.get(), &cim, nullptr);
            const std::string key = utf8(prop);
            if (FAILED(ghr)) {
                row[key] = nullptr;
                continue;
            }
            row[key] = variantToJson(v.ref(), static_cast<CIMTYPE>(cim & ~CIM_FLAG_ARRAY), 0);
        }
        rows.push_back(std::move(row));
    }
    return rows;
}

}  // namespace ed
