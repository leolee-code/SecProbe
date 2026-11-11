// win_common.h 中的注册表只读函数。失败返回 false 或空，不抛异常。
#include "platform/win/win_common.h"

#include <cstring>
#include <cwchar>

namespace ed {

namespace {

class RegKey {
public:
    RegKey() = default;
    ~RegKey() {
        if (h_ != nullptr) RegCloseKey(h_);
    }
    RegKey(const RegKey&) = delete;
    RegKey& operator=(const RegKey&) = delete;

    bool open(HKEY root, const std::wstring& subkey, REGSAM view) {
        HKEY h = nullptr;
        // 只要查询值和枚举子键的权限，比 KEY_READ 更不容易被拒绝。
        const LONG r = RegOpenKeyExW(root, subkey.c_str(), 0, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | view, &h);
        if (r != ERROR_SUCCESS) return false;
        h_ = h;
        return true;
    }
    HKEY get() const { return h_; }

private:
    HKEY h_ = nullptr;
};

// 读出原始数据。返回的缓冲区末尾额外留了几个 0 字节，便于字符串处理。
bool queryRaw(HKEY key, const std::wstring& name, DWORD& type, std::vector<BYTE>& data) {
    DWORD cb = 0;
    type = 0;
    LONG r = RegQueryValueExW(key, name.c_str(), nullptr, &type, nullptr, &cb);
    if (r != ERROR_SUCCESS) return false;
    for (int attempt = 0; attempt < 6; ++attempt) {
        data.assign(static_cast<size_t>(cb) + 8, 0);
        DWORD got = cb;   // lpcbData：缓冲区字节数
        r = RegQueryValueExW(key, name.c_str(), nullptr, &type, data.data(), &got);
        if (r == ERROR_SUCCESS) {
            data.resize(got);
            return true;
        }
        if (r != ERROR_MORE_DATA) return false;
        cb = got > cb ? got : cb * 2 + 64;   // 值在两次调用之间变大了
    }
    return false;
}

// 字节数据按 UTF-16 取到第一个 0 为止（数据不一定以 0 结尾）。
std::wstring bytesToString(const BYTE* p, size_t cb) {
    const size_t n = cb / sizeof(wchar_t);
    std::wstring s(n, L'\0');
    if (n > 0) std::memcpy(&s[0], p, n * sizeof(wchar_t));
    const size_t len = wcsnlen(s.c_str(), n);
    s.resize(len);
    return s;
}

std::vector<std::wstring> bytesToMulti(const BYTE* p, size_t cb) {
    std::vector<std::wstring> out;
    const size_t n = cb / sizeof(wchar_t);
    std::wstring all(n, L'\0');
    if (n > 0) std::memcpy(&all[0], p, n * sizeof(wchar_t));
    size_t pos = 0;
    while (pos < all.size()) {
        const size_t end = all.find(L'\0', pos);
        const size_t stop = end == std::wstring::npos ? all.size() : end;
        if (stop == pos) break;   // 空串表示多字符串结束
        out.push_back(all.substr(pos, stop - pos));
        pos = stop + 1;
    }
    return out;
}

std::wstring hexW(const BYTE* p, size_t cb) {
    static const wchar_t digits[] = L"0123456789abcdef";
    std::wstring s;
    s.reserve(cb * 2);
    for (size_t i = 0; i < cb; ++i) {
        s.push_back(digits[(p[i] >> 4) & 0xF]);
        s.push_back(digits[p[i] & 0xF]);
    }
    return s;
}

}  // namespace

bool regKeyExists(HKEY root, const std::wstring& subkey, REGSAM view) {
    RegKey k;
    return k.open(root, subkey, view);
}

bool regReadString(HKEY root, const std::wstring& subkey, const std::wstring& name, std::wstring& out, REGSAM view) {
    RegKey k;
    if (!k.open(root, subkey, view)) return false;
    DWORD type = 0;
    std::vector<BYTE> data;
    if (!queryRaw(k.get(), name, type, data)) return false;
    if (type != REG_SZ && type != REG_EXPAND_SZ) return false;
    out = bytesToString(data.data(), data.size());
    return true;
}

bool regReadDword(HKEY root, const std::wstring& subkey, const std::wstring& name, DWORD& out, REGSAM view) {
    RegKey k;
    if (!k.open(root, subkey, view)) return false;
    DWORD type = 0;
    std::vector<BYTE> data;
    if (!queryRaw(k.get(), name, type, data)) return false;
    if (type != REG_DWORD || data.size() < sizeof(DWORD)) return false;
    DWORD v = 0;
    std::memcpy(&v, data.data(), sizeof(v));
    out = v;
    return true;
}

bool regReadMultiString(HKEY root, const std::wstring& subkey, const std::wstring& name,
                        std::vector<std::wstring>& out, REGSAM view) {
    RegKey k;
    if (!k.open(root, subkey, view)) return false;
    DWORD type = 0;
    std::vector<BYTE> data;
    if (!queryRaw(k.get(), name, type, data)) return false;
    if (type == REG_MULTI_SZ) {
        out = bytesToMulti(data.data(), data.size());
        return true;
    }
    if (type == REG_SZ || type == REG_EXPAND_SZ) {
        // 有些软件把本应是多字符串的值写成了单个字符串，按一个元素处理。
        out.clear();
        std::wstring s = bytesToString(data.data(), data.size());
        if (!s.empty()) out.push_back(s);
        return true;
    }
    return false;
}

std::vector<std::wstring> regEnumSubkeys(HKEY root, const std::wstring& subkey, REGSAM view) {
    std::vector<std::wstring> out;
    RegKey k;
    if (!k.open(root, subkey, view)) return out;

    std::vector<wchar_t> name(512);   // 键名最长 255 字符
    for (DWORD index = 0; index < 1000000; ++index) {
        DWORD cch = static_cast<DWORD>(name.size());   // 输入：含结尾 0 的字符数；输出：不含结尾 0
        LONG r = RegEnumKeyExW(k.get(), index, name.data(), &cch, nullptr, nullptr, nullptr, nullptr);
        if (r == ERROR_MORE_DATA && name.size() < 32768) {
            name.assign(32768, L'\0');
            cch = static_cast<DWORD>(name.size());
            r = RegEnumKeyExW(k.get(), index, name.data(), &cch, nullptr, nullptr, nullptr, nullptr);
        }
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) break;
        out.emplace_back(name.data(), cch < name.size() ? cch : name.size());
    }
    return out;
}

std::vector<RegValue> regEnumValues(HKEY root, const std::wstring& subkey, REGSAM view) {
    std::vector<RegValue> out;
    RegKey k;
    if (!k.open(root, subkey, view)) return out;

    DWORD maxNameLen = 0;   // 字符数，不含结尾 0
    DWORD maxDataLen = 0;   // 字节数
    if (RegQueryInfoKeyW(k.get(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &maxNameLen,
                         &maxDataLen, nullptr, nullptr) != ERROR_SUCCESS) {
        maxNameLen = 16383;
        maxDataLen = 65536;
    }
    std::vector<wchar_t> name(static_cast<size_t>(maxNameLen) + 2);
    std::vector<BYTE> data(static_cast<size_t>(maxDataLen) + 8);

    for (DWORD index = 0; index < 1000000; ++index) {
        DWORD cchName = 0;
        DWORD cbData = 0;
        DWORD type = 0;
        LONG r = ERROR_MORE_DATA;
        for (int attempt = 0; attempt < 6 && r == ERROR_MORE_DATA; ++attempt) {
            cchName = static_cast<DWORD>(name.size());
            cbData = static_cast<DWORD>(data.size());
            r = RegEnumValueW(k.get(), index, name.data(), &cchName, nullptr, &type, data.data(), &cbData);
            if (r == ERROR_MORE_DATA) {
                // 名称或数据缓冲区不够，两者都放大后重试。
                if (name.size() < 16385) name.assign(16385, L'\0');
                const size_t want = cbData > data.size() ? static_cast<size_t>(cbData) + 8 : data.size() * 2;
                if (want > (64u << 20)) break;
                data.assign(want, 0);
            }
        }
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) {
            if (r == ERROR_MORE_DATA) continue;   // 超大值，跳过
            break;
        }
        if (cbData > data.size()) cbData = static_cast<DWORD>(data.size());

        RegValue v;
        v.name.assign(name.data(), cchName < name.size() ? cchName : name.size());
        v.type = type;
        const BYTE* p = data.data();
        switch (type) {
        case REG_SZ:
        case REG_EXPAND_SZ:
        case REG_LINK:
            v.text = bytesToString(p, cbData);
            break;
        case REG_MULTI_SZ: {
            const std::vector<std::wstring> parts = bytesToMulti(p, cbData);
            for (size_t i = 0; i < parts.size(); ++i) {
                if (i > 0) v.text += L'\n';
                v.text += parts[i];
            }
            break;
        }
        case REG_DWORD: {
            BYTE b[4] = {0, 0, 0, 0};
            std::memcpy(b, p, cbData < 4 ? cbData : 4);
            DWORD d = 0;
            std::memcpy(&d, b, 4);
            v.number = d;
            v.text = std::to_wstring(v.number);
            break;
        }
        case REG_DWORD_BIG_ENDIAN: {
            BYTE b[4] = {0, 0, 0, 0};
            std::memcpy(b, p, cbData < 4 ? cbData : 4);
            v.number = (static_cast<uint64_t>(b[0]) << 24) | (static_cast<uint64_t>(b[1]) << 16) |
                       (static_cast<uint64_t>(b[2]) << 8) | static_cast<uint64_t>(b[3]);
            v.text = std::to_wstring(v.number);
            break;
        }
        case REG_QWORD: {
            BYTE b[8] = {0, 0, 0, 0, 0, 0, 0, 0};
            std::memcpy(b, p, cbData < 8 ? cbData : 8);
            uint64_t q = 0;
            std::memcpy(&q, b, 8);
            v.number = q;
            v.text = std::to_wstring(v.number);
            break;
        }
        default:
            v.text = hexW(p, cbData);
            break;
        }
        out.push_back(std::move(v));
    }
    return out;
}

}  // namespace ed
