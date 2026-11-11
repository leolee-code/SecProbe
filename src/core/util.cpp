// 字符串与字节处理的小工具。
#include "core/core.h"

#include <cmath>

namespace ed {

std::string hexBytes(const uint8_t* data, size_t len, bool spaced) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    if (!data || len == 0) return out;
    out.reserve(len * (spaced ? 3 : 2));
    for (size_t i = 0; i < len; ++i) {
        if (spaced && i) out.push_back(' ');
        out.push_back(kDigits[data[i] >> 4]);
        out.push_back(kDigits[data[i] & 0x0F]);
    }
    return out;
}

std::string hexAddr(uint64_t value) {
    static const char kDigits[] = "0123456789abcdef";
    char buf[20];
    int pos = 20;
    do {
        buf[--pos] = kDigits[value & 0xF];
        value >>= 4;
    } while (value != 0);
    return std::string("0x") + std::string(buf + pos, static_cast<size_t>(20 - pos));
}

std::string htmlEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + s.size() / 8);
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out.push_back(c);
        }
    }
    return out;
}

std::string toLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool containsNoCase(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return true;
    if (needle.size() > haystack.size()) return false;
    return toLowerAscii(haystack).find(toLowerAscii(needle)) != std::string::npos;
}

double shannonEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    size_t counts[256] = {};
    for (size_t i = 0; i < len; ++i) ++counts[data[i]];
    double entropy = 0.0;
    const double total = static_cast<double>(len);
    for (size_t c : counts) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) / total;
        entropy -= p * std::log2(p);
    }
    return entropy < 0.0 ? 0.0 : entropy;
}

std::string printablePreview(const uint8_t* data, size_t len) {
    std::string out;
    if (!data) return out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        out.push_back((data[i] >= 0x20 && data[i] <= 0x7E) ? static_cast<char>(data[i]) : '.');
    }
    return out;
}

}  // namespace ed
