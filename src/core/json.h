// 极简 JSON 值类型：保持对象成员的插入顺序，字符串一律 UTF-8。
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace ed {

class Json {
public:
    enum class Type { Null, Bool, Int, Double, String, Array, Object };
    using Member = std::pair<std::string, Json>;

    Json() = default;
    Json(std::nullptr_t) {}
    Json(bool v) : type_(Type::Bool), b_(v) {}
    template <class T,
              std::enable_if_t<std::is_integral<T>::value && !std::is_same<T, bool>::value, int> = 0>
    Json(T v) : type_(Type::Int), i_(static_cast<int64_t>(v)) {}
    Json(double v) : type_(Type::Double), d_(v) {}
    Json(const char* v) : type_(Type::String), s_(v ? v : "") {}
    Json(const std::string& v) : type_(Type::String), s_(v) {}
    Json(std::string&& v) : type_(Type::String), s_(std::move(v)) {}
    // 防止指针（如 wchar_t*、HANDLE）被隐式转成 bool。宽字符串请先用 ed::utf8() 转换。
    template <class T> Json(T*) = delete;

    static Json object();
    static Json array();

    Type type() const { return type_; }
    bool isNull() const { return type_ == Type::Null; }
    bool isBool() const { return type_ == Type::Bool; }
    bool isNumber() const { return type_ == Type::Int || type_ == Type::Double; }
    bool isString() const { return type_ == Type::String; }
    bool isArray() const { return type_ == Type::Array; }
    bool isObject() const { return type_ == Type::Object; }

    // ---- 对象 ----
    // 取成员的引用，不存在则追加一个 null 成员。对 null 调用会先把自己变成对象；
    // 对其他类型调用抛 std::logic_error。
    Json& operator[](const std::string& key);
    // 只读访问，成员不存在或自身不是对象时返回一个静态的 null，可以链式调用。
    const Json& at(const std::string& key) const;
    bool contains(const std::string& key) const;
    const std::vector<Member>& members() const { return obj_; }

    // ---- 数组 ----
    // 追加元素。对 null 调用会先把自己变成数组；对其他类型调用抛 std::logic_error。
    void push(Json v);
    const std::vector<Json>& elements() const { return arr_; }
    std::vector<Json>& elements() { return arr_; }

    // 数组的元素数或对象的成员数，其他类型为 0。
    size_t size() const;

    // ---- 取值（类型不符时返回默认值，不抛异常）----
    std::string str(const std::string& def = std::string()) const;
    int64_t i64(int64_t def = 0) const;       // Double 会被截断取整
    double num(double def = 0.0) const;       // Int 会被转成 double
    bool boolean(bool def = false) const;

    // ---- 序列化 ----
    // indent >= 0 时带缩进换行，< 0 时输出紧凑的一行。
    // 控制字符转义为 \uXXXX；非 ASCII 的 UTF-8 字节原样输出；非法 UTF-8 字节替换为 U+FFFD。
    // 非有限的 double（NaN、Inf）输出为 null。
    std::string dump(int indent = 2) const;
    // 解析失败抛 std::runtime_error，消息里带出错位置。
    static Json parse(const std::string& text);

private:
    Type type_ = Type::Null;
    bool b_ = false;
    int64_t i_ = 0;
    double d_ = 0.0;
    std::string s_;
    std::vector<Json> arr_;
    std::vector<Member> obj_;
};

}  // namespace ed
