// Json 的实现：对象保持插入顺序，解析支持完整 JSON（含 \uXXXX 与代理对）。
#include "core/json.h"

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>

namespace ed {

namespace {

const Json& nullJson() {
    static const Json n;
    return n;
}

constexpr int kMaxDepth = 256;  // 解析时允许的最大嵌套层数，防止栈溢出

// ---------------------------------------------------------------- 序列化

// 返回 s[i] 处合法 UTF-8 序列的字节数；非法返回 0。
size_t utf8SeqLen(const std::string& s, size_t i) {
    const size_t n = s.size();
    const unsigned char c = static_cast<unsigned char>(s[i]);
    auto cont = [&](size_t k, unsigned lo, unsigned hi) {
        if (i + k >= n) return false;
        unsigned char b = static_cast<unsigned char>(s[i + k]);
        return b >= lo && b <= hi;
    };
    if (c >= 0xC2 && c <= 0xDF) return cont(1, 0x80, 0xBF) ? 2 : 0;
    if (c == 0xE0) return (cont(1, 0xA0, 0xBF) && cont(2, 0x80, 0xBF)) ? 3 : 0;
    if (c == 0xED) return (cont(1, 0x80, 0x9F) && cont(2, 0x80, 0xBF)) ? 3 : 0;
    if (c >= 0xE1 && c <= 0xEF) return (cont(1, 0x80, 0xBF) && cont(2, 0x80, 0xBF)) ? 3 : 0;
    if (c == 0xF0) return (cont(1, 0x90, 0xBF) && cont(2, 0x80, 0xBF) && cont(3, 0x80, 0xBF)) ? 4 : 0;
    if (c >= 0xF1 && c <= 0xF3)
        return (cont(1, 0x80, 0xBF) && cont(2, 0x80, 0xBF) && cont(3, 0x80, 0xBF)) ? 4 : 0;
    if (c == 0xF4) return (cont(1, 0x80, 0x8F) && cont(2, 0x80, 0xBF) && cont(3, 0x80, 0xBF)) ? 4 : 0;
    return 0;
}

void escapeString(std::string& out, const std::string& s) {
    out.push_back('"');
    const size_t n = s.size();
    size_t i = 0;
    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
            }
            ++i;
            continue;
        }
        const size_t len = utf8SeqLen(s, i);
        if (len == 0) {
            out += "\xEF\xBF\xBD";  // U+FFFD
            ++i;
        } else {
            out.append(s, i, len);
            i += len;
        }
    }
    out.push_back('"');
}

std::string formatDouble(double d) {
    if (!std::isfinite(d)) return "null";
    char buf[40];
    for (int prec = 15; prec <= 17; ++prec) {
        std::snprintf(buf, sizeof(buf), "%.*g", prec, d);
        if (std::strtod(buf, nullptr) == d) break;
    }
    std::string s(buf);
    for (char& ch : s) {
        if (ch == ',') ch = '.';  // 防御：某些区域设置会用逗号
    }
    // 保证重新解析后仍是 Double：必须带小数点或指数
    if (s.find_first_of(".eE") == std::string::npos) s += ".0";
    return s;
}

void newline(std::string& out, int indent, int level) {
    out.push_back('\n');
    out.append(static_cast<size_t>(indent) * static_cast<size_t>(level), ' ');
}

void dumpValue(std::string& out, const Json& v, int indent, int level) {
    switch (v.type()) {
        case Json::Type::Null: out += "null"; break;
        case Json::Type::Bool: out += v.boolean() ? "true" : "false"; break;
        case Json::Type::Int: out += std::to_string(v.i64()); break;
        case Json::Type::Double: out += formatDouble(v.num()); break;
        case Json::Type::String: escapeString(out, v.str()); break;
        case Json::Type::Array: {
            const auto& e = v.elements();
            if (e.empty()) {
                out += "[]";
                break;
            }
            out.push_back('[');
            for (size_t i = 0; i < e.size(); ++i) {
                if (i) out.push_back(',');
                if (indent >= 0) newline(out, indent, level + 1);
                dumpValue(out, e[i], indent, level + 1);
            }
            if (indent >= 0) newline(out, indent, level);
            out.push_back(']');
            break;
        }
        case Json::Type::Object: {
            const auto& m = v.members();
            if (m.empty()) {
                out += "{}";
                break;
            }
            out.push_back('{');
            for (size_t i = 0; i < m.size(); ++i) {
                if (i) out.push_back(',');
                if (indent >= 0) newline(out, indent, level + 1);
                escapeString(out, m[i].first);
                out += indent >= 0 ? ": " : ":";
                dumpValue(out, m[i].second, indent, level + 1);
            }
            if (indent >= 0) newline(out, indent, level);
            out.push_back('}');
            break;
        }
    }
}

// ---------------------------------------------------------------- 解析

void appendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

class Parser {
public:
    explicit Parser(const std::string& text) : s_(text) {}

    Json parseDocument() {
        if (s_.compare(0, 3, "\xEF\xBB\xBF") == 0) p_ = 3;  // 跳过 UTF-8 BOM
        skipWs();
        Json v = parseValue(0);
        skipWs();
        if (p_ != s_.size()) fail("值之后还有多余内容");
        return v;
    }

private:
    const std::string& s_;
    size_t p_ = 0;

    [[noreturn]] void fail(const std::string& msg) const {
        throw std::runtime_error("JSON 解析失败（偏移 " + std::to_string(p_) + "）：" + msg);
    }

    void skipWs() {
        while (p_ < s_.size()) {
            char c = s_[p_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') ++p_;
            else break;
        }
    }

    static bool isDigit(char c) { return c >= '0' && c <= '9'; }

    Json parseValue(int depth) {
        if (depth > kMaxDepth) fail("嵌套层数过深");
        skipWs();
        if (p_ >= s_.size()) fail("意外的结尾");
        const char c = s_[p_];
        switch (c) {
            case '{': return parseObject(depth);
            case '[': return parseArray(depth);
            case '"': return Json(parseString());
            case 't': return literal("true", Json(true));
            case 'f': return literal("false", Json(false));
            case 'n': return literal("null", Json());
            default:
                if (c == '-' || isDigit(c)) return parseNumber();
                fail("意外的字符");
        }
    }

    Json literal(const char* word, Json value) {
        const size_t len = std::char_traits<char>::length(word);
        if (s_.compare(p_, len, word) != 0) fail("非法的字面量");
        p_ += len;
        return value;
    }

    Json parseObject(int depth) {
        Json obj = Json::object();
        ++p_;  // {
        skipWs();
        if (p_ < s_.size() && s_[p_] == '}') {
            ++p_;
            return obj;
        }
        for (;;) {
            skipWs();
            if (p_ >= s_.size() || s_[p_] != '"') fail("对象成员名必须是字符串");
            std::string key = parseString();
            skipWs();
            if (p_ >= s_.size() || s_[p_] != ':') fail("缺少 ':'");
            ++p_;
            Json v = parseValue(depth + 1);
            obj[key] = std::move(v);
            skipWs();
            if (p_ >= s_.size()) fail("对象没有结束");
            if (s_[p_] == ',') {
                ++p_;
                continue;
            }
            if (s_[p_] == '}') {
                ++p_;
                return obj;
            }
            fail("对象里应为 ',' 或 '}'");
        }
    }

    Json parseArray(int depth) {
        Json arr = Json::array();
        ++p_;  // [
        skipWs();
        if (p_ < s_.size() && s_[p_] == ']') {
            ++p_;
            return arr;
        }
        for (;;) {
            Json v = parseValue(depth + 1);
            arr.push(std::move(v));
            skipWs();
            if (p_ >= s_.size()) fail("数组没有结束");
            if (s_[p_] == ',') {
                ++p_;
                continue;
            }
            if (s_[p_] == ']') {
                ++p_;
                return arr;
            }
            fail("数组里应为 ',' 或 ']'");
        }
    }

    uint32_t hex4() {
        if (p_ + 4 > s_.size()) fail("\\u 转义不完整");
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[p_ + static_cast<size_t>(i)];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
            else fail("\\u 转义里有非法的十六进制字符");
        }
        p_ += 4;
        return v;
    }

    std::string parseString() {
        ++p_;  // 开头的引号
        std::string out;
        for (;;) {
            if (p_ >= s_.size()) fail("字符串没有结束");
            const unsigned char c = static_cast<unsigned char>(s_[p_]);
            if (c == '"') {
                ++p_;
                return out;
            }
            if (c < 0x20) fail("字符串里有未转义的控制字符");
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                ++p_;
                continue;
            }
            ++p_;
            if (p_ >= s_.size()) fail("转义不完整");
            const char e = s_[p_++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = hex4();
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        // 高代理：后面必须紧跟低代理，否则按孤立代理处理
                        if (p_ + 6 <= s_.size() && s_[p_] == '\\' && s_[p_ + 1] == 'u') {
                            const size_t save = p_;
                            p_ += 2;
                            uint32_t lo = hex4();
                            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            } else {
                                p_ = save;
                                cp = 0xFFFD;
                            }
                        } else {
                            cp = 0xFFFD;
                        }
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        cp = 0xFFFD;  // 孤立的低代理
                    }
                    appendUtf8(out, cp);
                    break;
                }
                default:
                    --p_;
                    fail("非法的转义序列");
            }
        }
    }

    Json parseNumber() {
        const size_t start = p_;
        bool isInt = true;
        if (s_[p_] == '-') ++p_;
        if (p_ >= s_.size()) fail("数字不完整");
        if (s_[p_] == '0') {
            ++p_;
        } else if (s_[p_] >= '1' && s_[p_] <= '9') {
            while (p_ < s_.size() && isDigit(s_[p_])) ++p_;
        } else {
            fail("非法的数字");
        }
        if (p_ < s_.size() && s_[p_] == '.') {
            isInt = false;
            ++p_;
            if (p_ >= s_.size() || !isDigit(s_[p_])) fail("小数点后需要数字");
            while (p_ < s_.size() && isDigit(s_[p_])) ++p_;
        }
        if (p_ < s_.size() && (s_[p_] == 'e' || s_[p_] == 'E')) {
            isInt = false;
            ++p_;
            if (p_ < s_.size() && (s_[p_] == '+' || s_[p_] == '-')) ++p_;
            if (p_ >= s_.size() || !isDigit(s_[p_])) fail("指数部分需要数字");
            while (p_ < s_.size() && isDigit(s_[p_])) ++p_;
        }
        const std::string tok = s_.substr(start, p_ - start);
        if (isInt) {
            errno = 0;
            const long long v = std::strtoll(tok.c_str(), nullptr, 10);
            if (errno == 0) return Json(static_cast<int64_t>(v));
        }
        return Json(std::strtod(tok.c_str(), nullptr));
    }
};

}  // namespace

// ---------------------------------------------------------------- Json 成员

Json Json::object() {
    Json j;
    j.type_ = Type::Object;
    return j;
}

Json Json::array() {
    Json j;
    j.type_ = Type::Array;
    return j;
}

Json& Json::operator[](const std::string& key) {
    if (type_ == Type::Null) type_ = Type::Object;
    if (type_ != Type::Object) throw std::logic_error("Json: 对非对象使用 operator[]");
    for (auto& m : obj_) {
        if (m.first == key) return m.second;
    }
    obj_.emplace_back(key, Json());
    return obj_.back().second;
}

const Json& Json::at(const std::string& key) const {
    if (type_ == Type::Object) {
        for (const auto& m : obj_) {
            if (m.first == key) return m.second;
        }
    }
    return nullJson();
}

bool Json::contains(const std::string& key) const {
    if (type_ != Type::Object) return false;
    for (const auto& m : obj_) {
        if (m.first == key) return true;
    }
    return false;
}

void Json::push(Json v) {
    if (type_ == Type::Null) type_ = Type::Array;
    if (type_ != Type::Array) throw std::logic_error("Json: 对非数组使用 push");
    arr_.push_back(std::move(v));
}

size_t Json::size() const {
    if (type_ == Type::Array) return arr_.size();
    if (type_ == Type::Object) return obj_.size();
    return 0;
}

std::string Json::str(const std::string& def) const {
    return type_ == Type::String ? s_ : def;
}

int64_t Json::i64(int64_t def) const {
    if (type_ == Type::Int) return i_;
    if (type_ == Type::Double) {
        if (std::isnan(d_)) return def;
        if (d_ >= 9223372036854775807.0) return INT64_MAX;
        if (d_ <= -9223372036854775808.0) return INT64_MIN;
        return static_cast<int64_t>(d_);
    }
    return def;
}

double Json::num(double def) const {
    if (type_ == Type::Double) return d_;
    if (type_ == Type::Int) return static_cast<double>(i_);
    return def;
}

bool Json::boolean(bool def) const {
    return type_ == Type::Bool ? b_ : def;
}

std::string Json::dump(int indent) const {
    std::string out;
    dumpValue(out, *this, indent, 0);
    return out;
}

Json Json::parse(const std::string& text) {
    Parser p(text);
    return p.parseDocument();
}

}  // namespace ed
