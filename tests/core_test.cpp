// 可移植核心库的单元测试：不用测试框架，失败时打印原因并返回非零。
// 约定：可执行文件位于 <根>/build/native/，zip 输出写在它旁边，样例报告在 <根>/tests/。
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

#include "core/core.h"

using ed::Json;

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        ++g_checks;                                                                    \
        if (!(cond)) {                                                                 \
            ++g_failures;                                                              \
            std::fprintf(stderr, "失败 %s:%d：%s\n", __FILE__, __LINE__, #cond);       \
        }                                                                              \
    } while (0)

#define CHECK_EQ(a, b)                                                                 \
    do {                                                                               \
        ++g_checks;                                                                    \
        const auto va_ = (a);                                                          \
        const auto vb_ = (b);                                                          \
        if (!(va_ == vb_)) {                                                           \
            ++g_failures;                                                              \
            std::fprintf(stderr, "失败 %s:%d：%s != %s\n", __FILE__, __LINE__, #a, #b); \
        }                                                                              \
    } while (0)

static std::string g_binDir;  // 可执行文件所在目录

static bool parseFails(const std::string& text) {
    try {
        Json::parse(text);
    } catch (const std::runtime_error& e) {
        return std::string(e.what()).find("偏移") != std::string::npos;
    } catch (...) {
        return false;
    }
    return false;
}

static std::string readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

static void writeFile(const std::string& path, const std::string& data) {
    std::ofstream out(path, std::ios::binary);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
}

// ---------------------------------------------------------------- json

static void testJsonBasics() {
    Json n;
    CHECK(n.isNull());
    CHECK_EQ(n.dump(-1), std::string("null"));
    CHECK_EQ(Json(true).dump(-1), std::string("true"));
    CHECK_EQ(Json(42).dump(-1), std::string("42"));
    CHECK_EQ(Json(static_cast<int64_t>(-9223372036854775807LL - 1)).dump(-1), std::string("-9223372036854775808"));
    CHECK_EQ(Json(uint32_t(4000000000u)).dump(-1), std::string("4000000000"));
    CHECK_EQ(Json("hi").dump(-1), std::string("\"hi\""));
    CHECK_EQ(Json(std::string("a\"b")).dump(-1), std::string("\"a\\\"b\""));
    CHECK(Json(static_cast<const char*>(nullptr)).isString());
    CHECK(Json(nullptr).isNull());

    Json obj = Json::object();
    CHECK_EQ(obj.dump(-1), std::string("{}"));
    CHECK_EQ(obj.dump(2), std::string("{}"));
    CHECK_EQ(Json::array().dump(2), std::string("[]"));

    obj["z"] = 1;
    obj["a"] = "x";
    obj["m"] = Json::array();
    obj["m"].push(1);
    obj["m"].push(Json());
    obj["z"] = 2;  // 覆盖不改变顺序
    CHECK_EQ(obj.dump(-1), std::string("{\"z\":2,\"a\":\"x\",\"m\":[1,null]}"));
    CHECK_EQ(obj.dump(2), std::string("{\n  \"z\": 2,\n  \"a\": \"x\",\n  \"m\": [\n    1,\n    null\n  ]\n}"));
    CHECK_EQ(obj.size(), size_t(3));
    CHECK(obj.contains("a"));
    CHECK(!obj.contains("nope"));
    CHECK(obj.at("nope").isNull());
    CHECK(obj.at("nope").at("deeper").at("x").isNull());
    CHECK_EQ(obj.at("m").size(), size_t(2));
    CHECK_EQ(obj.members()[0].first, std::string("z"));

    // 对 null 的 [] 和 push 自动变形
    Json a;
    a["k"] = 1;
    CHECK(a.isObject());
    Json b;
    b.push(1);
    CHECK(b.isArray());
    // 类型不符抛 logic_error
    bool threw = false;
    try {
        Json s("str");
        s["x"] = 1;
    } catch (const std::logic_error&) {
        threw = true;
    }
    CHECK(threw);
    threw = false;
    try {
        Json s(5);
        s.push(1);
    } catch (const std::logic_error&) {
        threw = true;
    }
    CHECK(threw);

    // 取值
    CHECK_EQ(Json("s").str("d"), std::string("s"));
    CHECK_EQ(Json(1).str("d"), std::string("d"));
    CHECK_EQ(Json(3.9).i64(), int64_t(3));
    CHECK_EQ(Json(-3.9).i64(), int64_t(-3));
    CHECK_EQ(Json("x").i64(7), int64_t(7));
    CHECK_EQ(Json(1e30).i64(), std::numeric_limits<int64_t>::max());
    CHECK(Json(5).num() == 5.0);
    CHECK(Json(true).boolean());
    CHECK(!Json(1).boolean());
    CHECK(Json(1).boolean(true) == true);
    CHECK_EQ(Json(std::numeric_limits<double>::quiet_NaN()).i64(9), int64_t(9));
}

static void testJsonDump() {
    CHECK_EQ(Json(std::string("\x01\x1f\b\f\n\r\t\\")).dump(-1), std::string("\"\\u0001\\u001f\\b\\f\\n\\r\\t\\\\\""));
    // 非 ASCII 原样输出
    CHECK_EQ(Json("中文é😀").dump(-1), std::string("\"中文é😀\""));
    // 非法 UTF-8 替换为 U+FFFD
    CHECK_EQ(Json(std::string("a\xFF" "b")).dump(-1), std::string("\"a\xEF\xBF\xBD" "b\""));
    CHECK_EQ(Json(std::string("\xC3")).dump(-1), std::string("\"\xEF\xBF\xBD\""));              // 截断
    CHECK_EQ(Json(std::string("\xC0\x80")).dump(-1), std::string("\"\xEF\xBF\xBD\xEF\xBF\xBD\""));  // 过长编码
    CHECK_EQ(Json(std::string("\xED\xA0\x80")).dump(-1), std::string("\"\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\""));  // 代理码点
    CHECK_EQ(Json(std::string("\xF4\x90\x80\x80")).dump(-1).find("\xF4"), std::string::npos);  // 超出 U+10FFFF
    // double
    CHECK_EQ(Json(3.0).dump(-1), std::string("3.0"));
    CHECK_EQ(Json(0.5).dump(-1), std::string("0.5"));
    CHECK_EQ(Json(std::numeric_limits<double>::quiet_NaN()).dump(-1), std::string("null"));
    CHECK_EQ(Json(std::numeric_limits<double>::infinity()).dump(-1), std::string("null"));
    CHECK_EQ(Json(-std::numeric_limits<double>::infinity()).dump(-1), std::string("null"));
    const double samples[] = {0.1, 1.0 / 3.0, 1e300, -1e-300, 123456.789, 5e-324, 1.7976931348623157e308, -0.0, 2.5e10, 0.30000000000000004};
    for (double d : samples) {
        Json back = Json::parse(Json(d).dump(-1));
        CHECK(back.type() == Json::Type::Double);
        CHECK(back.num() == d);
        CHECK(std::signbit(back.num()) == std::signbit(d));
    }
}

static void testJsonParse() {
    Json v = Json::parse(" {\"a\": [1, 2.5, \"x\", true, false, null, {\"b\": {}}], \"c\": -7} ");
    CHECK(v.isObject());
    CHECK_EQ(v.at("a").size(), size_t(7));
    CHECK(v.at("a").elements()[0].type() == Json::Type::Int);
    CHECK(v.at("a").elements()[1].type() == Json::Type::Double);
    CHECK_EQ(v.at("a").elements()[2].str(), std::string("x"));
    CHECK(v.at("a").elements()[3].boolean());
    CHECK(v.at("a").elements()[5].isNull());
    CHECK_EQ(v.at("c").i64(), int64_t(-7));
    CHECK(v.at("a").elements()[6].at("b").isObject());

    // 数字分类
    CHECK(Json::parse("0").type() == Json::Type::Int);
    CHECK(Json::parse("-0").type() == Json::Type::Int);
    CHECK(Json::parse("9223372036854775807").type() == Json::Type::Int);
    CHECK_EQ(Json::parse("-9223372036854775808").i64(), std::numeric_limits<int64_t>::min());
    CHECK(Json::parse("9223372036854775808").type() == Json::Type::Double);
    CHECK(Json::parse("12345678901234567890").type() == Json::Type::Double);
    CHECK(Json::parse("1.0").type() == Json::Type::Double);
    CHECK(Json::parse("1e2").type() == Json::Type::Double);
    CHECK(Json::parse("1E+2").num() == 100.0);
    CHECK(Json::parse("-1.5e-1").num() == -0.15);

    // 转义
    CHECK_EQ(Json::parse("\"a\\n\\t\\r\\b\\f\\/\\\\\\\"\"").str(), std::string("a\n\t\r\b\f/\\\""));
    CHECK_EQ(Json::parse("\"\\u0041\\u00e9\\u4e2d\"").str(), std::string("A\xC3\xA9\xE4\xB8\xAD"));
    CHECK_EQ(Json::parse("\"\\ud83d\\ude00\"").str(), std::string("\xF0\x9F\x98\x80"));
    CHECK_EQ(Json::parse("\"\\uD83D\\uDE00x\"").str(), std::string("\xF0\x9F\x98\x80x"));
    CHECK_EQ(Json::parse("\"\\ud83dx\"").str(), std::string("\xEF\xBF\xBDx"));        // 孤立高代理
    CHECK_EQ(Json::parse("\"\\ude00\"").str(), std::string("\xEF\xBF\xBD"));          // 孤立低代理
    CHECK_EQ(Json::parse("\"\\ud83d\\u0041\"").str(), std::string("\xEF\xBF\xBD" "A"));  // 高代理后不是低代理
    CHECK_EQ(Json::parse("\"\\u0000\"").str(), std::string(1, '\0'));
    CHECK_EQ(Json::parse("\"中文\"").str(), std::string("中文"));
    CHECK_EQ(Json::parse("\xEF\xBB\xBF[1]").size(), size_t(1));  // BOM

    // 重复键：后者覆盖前者，位置不变
    Json dup = Json::parse("{\"a\":1,\"b\":2,\"a\":3}");
    CHECK_EQ(dup.size(), size_t(2));
    CHECK_EQ(dup.at("a").i64(), int64_t(3));
    CHECK_EQ(dup.members()[0].first, std::string("a"));

    // 非法输入
    const char* bad[] = {"", "   ", "{", "}", "[", "[1,]", "[1 2]", "{\"a\":1,}", "{\"a\"}", "{1:2}", "{\"a\":}",
                         "tru", "nul", "falsey", "01", "1.", ".5", "-", "1e", "+1", "\"abc", "\"\\x\"", "\"\\u12\"",
                         "\"\\u12G4\"", "\"a\nb\"", "[] x", "{} {}", "'a'", "NaN", "[1,,2]", "\"\\"};
    for (const char* b : bad) {
        if (!parseFails(b)) {
            ++g_failures;
            std::fprintf(stderr, "失败：本应解析失败的输入被接受：%s\n", b);
        }
        ++g_checks;
    }
    CHECK(parseFails(std::string(1000, '[')));                                       // 嵌套过深
    CHECK(parseFails(std::string(1000, '[') + std::string(1000, ']')));
    CHECK(Json::parse(std::string(100, '[') + std::string(100, ']')).isArray());     // 合理深度没问题
}

static void testJsonRoundTrip() {
    Json r = Json::object();
    r["str"] = "带引号\"和\\反斜杠\n换行\t制表\x01控制";
    r["emoji"] = "😀 中文";
    r["int"] = int64_t(-123456789012345LL);
    r["dbl"] = 0.1;
    r["big"] = 1e22;
    r["t"] = true;
    r["null"] = Json();
    r["arr"] = Json::array();
    for (int i = 0; i < 5; ++i) r["arr"].push(i * 1.5);
    r["nested"]["deep"]["deeper"].push("x");
    for (int indent : {-1, 0, 2, 4}) {
        Json back = Json::parse(r.dump(indent));
        CHECK_EQ(back.dump(-1), r.dump(-1));
    }
    // 大数组
    Json big = Json::array();
    for (int i = 0; i < 5000; ++i) {
        Json o = Json::object();
        o["i"] = i;
        o["s"] = std::to_string(i);
        big.push(std::move(o));
    }
    CHECK_EQ(Json::parse(big.dump()).size(), size_t(5000));
    // 复制与移动
    Json copy = r;
    Json moved = std::move(copy);
    CHECK_EQ(moved.dump(-1), r.dump(-1));
}

// ---------------------------------------------------------------- util

static void testUtil() {
    const uint8_t b[] = {0xe9, 0x12, 0xAB, 0x00};
    CHECK_EQ(ed::hexBytes(b, 4), std::string("e9 12 ab 00"));
    CHECK_EQ(ed::hexBytes(b, 4, false), std::string("e912ab00"));
    CHECK_EQ(ed::hexBytes(b, 0), std::string());
    CHECK_EQ(ed::hexBytes(nullptr, 0), std::string());
    CHECK_EQ(ed::hexBytes(b, 1), std::string("e9"));

    CHECK_EQ(ed::hexAddr(0), std::string("0x0"));
    CHECK_EQ(ed::hexAddr(0x7ffa12340000ULL), std::string("0x7ffa12340000"));
    CHECK_EQ(ed::hexAddr(0xFFFFFFFFFFFFFFFFULL), std::string("0xffffffffffffffff"));
    CHECK_EQ(ed::hexAddr(0xABCDEF), std::string("0xabcdef"));

    CHECK_EQ(ed::htmlEscape("<a href=\"x\">'&'</a>"), std::string("&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"));
    CHECK_EQ(ed::htmlEscape(""), std::string());
    CHECK_EQ(ed::htmlEscape("中文"), std::string("中文"));

    CHECK_EQ(ed::toLowerAscii("AbC-中文-XYZ"), std::string("abc-中文-xyz"));
    CHECK_EQ(ed::toLowerAscii(std::string("\xC3\x89")), std::string("\xC3\x89"));  // 非 ASCII 不动

    CHECK(ed::containsNoCase("Hello World", "WORLD"));
    CHECK(ed::containsNoCase("Hello", ""));
    CHECK(ed::containsNoCase("", ""));
    CHECK(!ed::containsNoCase("", "a"));
    CHECK(!ed::containsNoCase("abc", "abcd"));
    CHECK(!ed::containsNoCase("abc", "x"));
    CHECK(ed::containsNoCase("C:\\Program Files\\Foo", "program files"));

    CHECK(ed::shannonEntropy(nullptr, 0) == 0.0);
    std::vector<uint8_t> same(1000, 0x41);
    CHECK(ed::shannonEntropy(same.data(), same.size()) == 0.0);
    std::vector<uint8_t> all;
    for (int rep = 0; rep < 4; ++rep)
        for (int i = 0; i < 256; ++i) all.push_back(static_cast<uint8_t>(i));
    CHECK(std::fabs(ed::shannonEntropy(all.data(), all.size()) - 8.0) < 1e-9);
    const uint8_t two[] = {0, 1, 0, 1};
    CHECK(std::fabs(ed::shannonEntropy(two, 4) - 1.0) < 1e-9);

    const uint8_t p[] = {'A', 0x00, 0x1f, 0x20, 0x7e, 0x7f, 0x80, 'z'};
    CHECK_EQ(ed::printablePreview(p, sizeof(p)), std::string("A.. ~..z"));
    CHECK_EQ(ed::printablePreview(p, 0), std::string());
}

// ---------------------------------------------------------------- zip

static uint32_t rd32(const std::string& s, size_t off) {
    return static_cast<uint8_t>(s[off]) | (static_cast<uint32_t>(static_cast<uint8_t>(s[off + 1])) << 8) |
           (static_cast<uint32_t>(static_cast<uint8_t>(s[off + 2])) << 16) | (static_cast<uint32_t>(static_cast<uint8_t>(s[off + 3])) << 24);
}
static uint32_t rd16(const std::string& s, size_t off) {
    return static_cast<uint8_t>(s[off]) | (static_cast<uint32_t>(static_cast<uint8_t>(s[off + 1])) << 8);
}

static int runCmd(const std::string& cmd) { return std::system(cmd.c_str()); }

static void testZip() {
    std::vector<ed::ZipEntry> entries;
    entries.push_back({"report.json", "{\"a\":1}\n"});
    entries.push_back({"报告/环境诊断.html", "<html>中文内容</html>"});
    entries.push_back({"empty.txt", ""});
    entries.push_back({"crc.txt", "123456789"});
    std::string bin;
    uint32_t x = 12345;
    for (int i = 0; i < 300000; ++i) {
        x = x * 1664525u + 1013904223u;
        bin.push_back(static_cast<char>(x >> 24));
    }
    entries.push_back({"dir/binary.bin", bin});
    const std::string zip = ed::buildZip(entries);

    // 结构：开头是本地文件头，结尾是结束记录
    CHECK_EQ(rd32(zip, 0), 0x04034B50u);
    CHECK(rd16(zip, 6) & 0x0800);  // UTF-8 标志位
    CHECK_EQ(rd16(zip, 8), 0u);    // 存储
    const size_t eocd = zip.size() - 22;
    CHECK_EQ(rd32(zip, eocd), 0x06054B50u);
    CHECK_EQ(rd16(zip, eocd + 10), 5u);
    CHECK_EQ(rd16(zip, eocd + 20), 0u);
    const uint32_t cdOff = rd32(zip, eocd + 16);
    CHECK_EQ(cdOff + rd32(zip, eocd + 12), static_cast<uint32_t>(eocd));
    CHECK_EQ(rd32(zip, cdOff), 0x02014B50u);
    CHECK(rd16(zip, cdOff + 8) & 0x0800);
    // "123456789" 的 CRC-32 是 CBF43926；第 4 个条目
    size_t off = 0;
    for (int i = 0; i < 3; ++i) off += 30 + rd16(zip, off + 26) + rd32(zip, off + 18);
    CHECK_EQ(rd32(zip, off + 14), 0xCBF43926u);

    // 用系统 unzip 验证
    const std::string path = g_binDir + "/test_stored.zip";
    writeFile(path, zip);
    CHECK_EQ(runCmd("unzip -tq '" + path + "' > /dev/null 2>&1"), 0);
    // 解出内容比对
    const std::string outPath = g_binDir + "/test_stored.out";
    CHECK_EQ(runCmd("unzip -p '" + path + "' dir/binary.bin > '" + outPath + "' 2>/dev/null"), 0);
    CHECK(readFile(outPath) == bin);
    CHECK_EQ(runCmd("unzip -p '" + path + "' report.json > '" + outPath + "' 2>/dev/null"), 0);
    CHECK_EQ(readFile(outPath), std::string("{\"a\":1}\n"));
    // 条目列表里有 5 个文件
    CHECK_EQ(runCmd("unzip -l '" + path + "' | grep -q '5 files'"), 0);

    // 只有空文件
    const std::string path2 = g_binDir + "/test_empty_entry.zip";
    writeFile(path2, ed::buildZip({{"only-empty.txt", ""}}));
    CHECK_EQ(runCmd("unzip -tq '" + path2 + "' > /dev/null 2>&1"), 0);

    // 无条目：只有结束记录
    const std::string none = ed::buildZip({});
    CHECK_EQ(none.size(), size_t(22));
    CHECK_EQ(rd32(none, 0), 0x06054B50u);

    // 过长文件名
    bool threw = false;
    try {
        ed::buildZip({{std::string(70000, 'a'), "x"}});
    } catch (const std::runtime_error&) {
        threw = true;
    }
    CHECK(threw);
}

// ---------------------------------------------------------------- analyze

static std::string levelOf(const Json& findings, const std::string& titleSub) {
    for (const Json& f : findings.elements()) {
        if (f.at("title").str().find(titleSub) != std::string::npos) return f.at("level").str();
    }
    return "";
}
static bool hasFinding(const Json& findings, const std::string& level, const std::string& titleSub) {
    for (const Json& f : findings.elements()) {
        if (f.at("level").str() == level && f.at("title").str().find(titleSub) != std::string::npos) return true;
    }
    return false;
}
static size_t countLevel(const Json& findings, const std::string& level) {
    size_t n = 0;
    for (const Json& f : findings.elements())
        if (f.at("level").str() == level) ++n;
    return n;
}
static bool sortedByLevel(const Json& findings) {
    int last = 0;
    for (const Json& f : findings.elements()) {
        const std::string l = f.at("level").str();
        const int v = l == "high" ? 0 : (l == "warn" ? 1 : 2);
        if (v < last) return false;
        last = v;
    }
    return true;
}
static bool wellFormed(const Json& findings) {
    for (const Json& f : findings.elements()) {
        if (!f.at("level").isString() || !f.at("area").isString() || !f.at("title").isString() ||
            !f.at("detail").isString() || !f.at("section").isString() || f.at("title").str().empty())
            return false;
    }
    return true;
}

static void testAnalyzeRobust() {
    CHECK_EQ(ed::analyze(Json::parse("{}")).size(), size_t(0));
    CHECK(ed::analyze(Json::parse("{}")).isArray());
    CHECK_EQ(ed::analyze(Json()).size(), size_t(0));
    CHECK_EQ(ed::analyze(Json("garbage")).size(), size_t(0));
    CHECK_EQ(ed::analyze(Json::parse("{\"sections\":[]}")).size(), size_t(0));
    CHECK_EQ(ed::analyze(Json::parse("{\"sections\":{}}")).size(), size_t(0));
    CHECK_EQ(ed::analyze(Json::parse("{\"sections\":{\"products\":null,\"drivers\":5,\"network\":\"x\"}}")).size(), size_t(0));

    // 全部段都是 ok 但 data 空、为 null 或类型错误
    const char* names[] = {"system", "products", "drivers", "minifilters", "network", "certs", "injection",
                           "policy", "processes", "probe_canary", "probe_file", "probe_net", "probe_ipc"};
    for (const char* dataText : {"{}", "null", "5", "\"s\"", "[]"}) {
        Json r = Json::object();
        for (const char* n : names) {
            Json s = Json::object();
            s["status"] = "ok";
            s["data"] = Json::parse(dataText);
            r["sections"][n] = s;
        }
        Json f = ed::analyze(r);
        CHECK_EQ(f.size(), size_t(0));
    }

    // 数组元素是空对象、null 或错误类型
    const char* hostile =
        "{\"sections\":{"
        "\"products\":{\"status\":\"ok\",\"data\":{\"security_center\":[{},null,5],\"installed\":[{},null,{\"security_vendor\":5}]}},"
        "\"drivers\":{\"status\":\"ok\",\"data\":{\"items\":[{},null,{\"kind\":\"kernel_driver\",\"state\":\"running\"}]}},"
        "\"minifilters\":{\"status\":\"ok\",\"data\":{\"filters\":[{},null,{\"file\":5},{\"file\":{}},{\"altitude\":\"x\"}]}},"
        "\"network\":{\"status\":\"ok\",\"data\":{\"wfp\":{\"callouts\":[{},{\"provider_key\":\"{x}\"}],\"providers\":[null]},\"lsp\":{\"non_microsoft\":2,\"entries\":[{}]},"
        "\"ndis\":{\"filters\":[{},null]},\"proxy\":{\"env\":{\"A\":5}},\"hosts\":{\"count\":1}}},"
        "\"certs\":{\"status\":\"ok\",\"data\":{\"extra_count\":2,\"roots\":[{},null]}},"
        "\"injection\":{\"status\":\"ok\",\"data\":{\"appinit\":[{},{\"dlls\":\"a.dll\",\"load_enabled\":true}],\"appcert_dlls\":[{}],\"ifeo\":[{},{\"debugger\":\"d\"}]}},"
        "\"policy\":{\"status\":\"ok\",\"data\":{\"defender\":5,\"applocker\":{\"collections\":[{}]},\"device_guard\":[]}},"
        "\"processes\":{\"status\":\"ok\",\"data\":{\"processes\":[{},null,{\"modules\":[{},{\"category\":\"unknown\"}],\"hooks\":{\"hooked\":[{}]},\"unlisted_images\":[{}],\"access_error\":\"x\"}]}},"
        "\"probe_canary\":{\"status\":\"ok\",\"data\":{\"injected\":[{}],\"hooked_functions\":1,\"hook_owners\":[{}]}},"
        "\"probe_file\":{\"status\":\"ok\",\"data\":{\"extensions\":[{},{\"steps\":[{\"ok\":false}]}],\"small_files\":{\"avg_ms\":9},\"samples\":[{},{\"verdict\":\"mismatch\"}]}},"
        "\"probe_net\":{\"status\":\"ok\",\"data\":{\"targets\":[{},{\"dns\":{\"ok\":false}},{\"dns\":{\"ok\":true},\"tcp\":[{}],\"http_direct\":{\"ok\":false},\"http_proxy\":{\"ok\":true,\"tls\":{\"intercept_suspected\":true}}}]}},"
        "\"probe_ipc\":{\"status\":\"ok\",\"data\":{\"tests\":[{},{\"ok\":false}],\"process_create\":{\"self_avg_ms\":300}}}"
        "}}";
    Json f = ed::analyze(Json::parse(hostile));
    CHECK(f.size() > 10);
    CHECK(sortedByLevel(f));
    CHECK(wellFormed(f));
}

static void testAnalyzeStatus() {
    Json r = Json::parse(
        "{\"sections\":{"
        "\"drivers\":{\"status\":\"timeout\",\"error\":\"超过 180 秒\",\"data\":null},"
        "\"policy\":{\"status\":\"error\",\"error\":\"WMI 不可用\",\"data\":null},"
        "\"network\":{\"status\":\"ok\",\"data\":{\"needs_admin\":true}},"
        "\"custom_section\":{\"status\":\"error\",\"error\":\"x\"}}}");
    Json f = ed::analyze(r);
    CHECK(hasFinding(f, "warn", "「驱动」采集超时"));
    CHECK(hasFinding(f, "warn", "「策略」采集失败"));
    CHECK(hasFinding(f, "warn", "「custom_section」采集失败"));
    CHECK(hasFinding(f, "info", "「网络」因权限不足"));
    bool errorShown = false;
    for (const Json& x : f.elements())
        if (x.at("detail").str().find("WMI 不可用") != std::string::npos && x.at("section").str() == "policy") errorShown = true;
    CHECK(errorShown);
    // 非 ok 的段不做具体分析：data 里即使有内容也不产生规则 findings
    Json r2 = Json::parse("{\"sections\":{\"certs\":{\"status\":\"error\",\"error\":\"e\",\"data\":{\"extra_count\":3,\"roots\":[{\"subject\":\"S\"}]}}}}");
    CHECK_EQ(ed::analyze(r2).size(), size_t(1));
}

static void testAnalyzeRules() {
    // minifilters 的分类
    Json r = Json::parse(
        "{\"sections\":{\"minifilters\":{\"status\":\"ok\",\"data\":{\"filters\":["
        "{\"name\":\"Enc\",\"altitude\":\"141000\",\"altitude_class_zh\":\"加密\",\"file\":{\"vendor\":\"V1\",\"is_microsoft\":false}},"
        "{\"name\":\"Av\",\"altitude\":\"328000\",\"altitude_class_zh\":\"杀毒\",\"file\":null},"
        "{\"name\":\"Beh\",\"altitude\":\"385000\",\"altitude_class_zh\":\"行为监控\",\"file\":{\"vendor\":\"V3\",\"is_microsoft\":false}},"
        "{\"name\":\"Cnt\",\"altitude\":\"261000\",\"altitude_class_zh\":\"内容筛选\",\"file\":{\"vendor\":\"V4\",\"is_microsoft\":false}},"
        "{\"name\":\"Oth\",\"altitude\":\"45000\",\"altitude_class_zh\":\"底层\",\"file\":{\"vendor\":\"V5\",\"is_microsoft\":false}},"
        "{\"name\":\"MsOne\",\"altitude\":\"328010\",\"altitude_class_zh\":\"杀毒\",\"file\":{\"vendor\":\"Microsoft\",\"is_microsoft\":true}}"
        "]}}}}");
    Json f = ed::analyze(r);
    CHECK_EQ(f.size(), size_t(5));
    CHECK_EQ(levelOf(f, "Enc"), std::string("high"));
    CHECK_EQ(levelOf(f, "Av"), std::string("warn"));
    CHECK_EQ(levelOf(f, "Beh"), std::string("warn"));
    CHECK_EQ(levelOf(f, "Cnt"), std::string("warn"));
    CHECK_EQ(levelOf(f, "Oth"), std::string("info"));
    CHECK_EQ(levelOf(f, "MsOne"), std::string(""));
    CHECK(hasFinding(f, "high", "高度 141000"));
    CHECK(hasFinding(f, "high", "V1"));
    CHECK(sortedByLevel(f));

    // drivers 汇总
    Json d = Json::parse(
        "{\"sections\":{\"drivers\":{\"status\":\"ok\",\"data\":{\"items\":["
        "{\"name\":\"a\",\"kind\":\"kernel_driver\",\"state\":\"running\",\"file\":{\"vendor\":\"X\",\"is_microsoft\":false}},"
        "{\"name\":\"b\",\"kind\":\"fs_driver\",\"state\":\"running\",\"file\":{\"vendor\":\"X\",\"is_microsoft\":false}},"
        "{\"name\":\"c\",\"kind\":\"kernel_driver\",\"state\":\"running\",\"file\":{\"vendor\":\"Y\",\"is_microsoft\":false}},"
        "{\"name\":\"d\",\"kind\":\"kernel_driver\",\"state\":\"stopped\",\"file\":{\"vendor\":\"Z\",\"is_microsoft\":false}},"
        "{\"name\":\"e\",\"kind\":\"service\",\"state\":\"running\",\"file\":{\"vendor\":\"W\",\"is_microsoft\":false}},"
        "{\"name\":\"f\",\"kind\":\"kernel_driver\",\"state\":\"running\",\"file\":{\"vendor\":\"M\",\"is_microsoft\":true}}]}}}}");
    Json df = ed::analyze(d);
    CHECK_EQ(df.size(), size_t(1));
    CHECK(hasFinding(df, "warn", "3 个"));
    CHECK(hasFinding(df, "warn", "X×2"));
    CHECK(df.elements()[0].at("title").str().find("Z") == std::string::npos);

    // certs
    Json c = Json::parse(
        "{\"sections\":{\"certs\":{\"status\":\"ok\",\"data\":{\"extra_count\":7,\"roots\":["
        "{\"subject\":\"S1\",\"security_vendor\":\"SV\"},{\"subject\":\"S2\"},{\"subject\":\"S3\"},{\"subject\":\"S4\"},{\"subject\":\"S5\"},{\"subject\":\"S6\"},{\"subject\":\"S7\"}]}}}}");
    Json cf = ed::analyze(c);
    CHECK_EQ(cf.size(), size_t(2));
    CHECK_EQ(cf.elements()[0].at("level").str(), std::string("high"));
    CHECK_EQ(cf.elements()[1].at("level").str(), std::string("warn"));
    CHECK(cf.elements()[1].at("detail").str().find("S5") != std::string::npos);
    CHECK(cf.elements()[1].at("detail").str().find("S6") == std::string::npos);

    // 小文件、IPC 的阈值边界
    Json t = Json::parse(
        "{\"sections\":{\"probe_file\":{\"status\":\"ok\",\"data\":{\"small_files\":{\"avg_ms\":5.0}}},"
        "\"probe_ipc\":{\"status\":\"ok\",\"data\":{\"process_create\":{\"self_avg_ms\":200}}}}}");
    CHECK_EQ(ed::analyze(t).size(), size_t(0));
    Json t2 = Json::parse(
        "{\"sections\":{\"probe_file\":{\"status\":\"ok\",\"data\":{\"small_files\":{\"avg_ms\":5.1}}},"
        "\"probe_ipc\":{\"status\":\"ok\",\"data\":{\"process_create\":{\"self_avg_ms\":200.5}}}}}");
    CHECK_EQ(ed::analyze(t2).size(), size_t(2));

    // 受控文件夹访问：1 才报，2（审核）不报
    Json p1 = Json::parse("{\"sections\":{\"policy\":{\"status\":\"ok\",\"data\":{\"defender\":{\"preferences\":{\"EnableControlledFolderAccess\":2}}}}}}");
    CHECK_EQ(ed::analyze(p1).size(), size_t(0));
    Json p2 = Json::parse("{\"sections\":{\"policy\":{\"status\":\"ok\",\"data\":{\"defender\":{\"preferences\":{\"EnableControlledFolderAccess\":1}}}}}}");
    CHECK(hasFinding(ed::analyze(p2), "warn", "受控文件夹访问"));

    // probe_net：HTTP 请求失败、代理失败与 libcurl 对比
    // 1. DNS+TCP 成功但直连 HTTP 失败（无代理），应报 high；DNS 已失败时不重复报 HTTP 请求失败
    Json net1 = Json::parse(
        "{\"sections\":{\"probe_net\":{\"status\":\"ok\",\"data\":{\"targets\":["
        "{\"url\":\"https://a.example.com/\",\"host\":\"a.example.com\",\"dns\":{\"ok\":true},\"tcp\":[{\"ok\":true}],"
        "\"http_direct\":{\"ok\":false,\"error_code\":12030,\"error\":\"连接意外终止\",\"tls\":null},\"http_proxy\":null},"
        "{\"url\":\"https://b.example.com/\",\"host\":\"b.example.com\",\"dns\":{\"ok\":false,\"error_code\":11001,\"error\":\"未知主机\"},\"tcp\":[],"
        "\"http_direct\":{\"ok\":false,\"error_code\":12007,\"error\":\"解析失败\",\"tls\":null},\"http_proxy\":null}"
        "]}}}}");
    Json nf1 = ed::analyze(net1);
    CHECK(hasFinding(nf1, "high", "HTTP 请求失败：a.example.com"));
    CHECK(hasFinding(nf1, "high", "DNS 解析失败：b.example.com"));
    CHECK(!hasFinding(nf1, "high", "HTTP 请求失败：b.example.com"));

    // 2. 直连与代理均失败（DNS+TCP 成功） vs DNS 失败且代理也失败
    Json net2 = Json::parse(
        "{\"sections\":{\"probe_net\":{\"status\":\"ok\",\"data\":{\"targets\":["
        "{\"url\":\"https://c.example.com/\",\"host\":\"c.example.com\",\"dns\":{\"ok\":true},\"tcp\":[{\"ok\":true}],"
        "\"http_direct\":{\"ok\":false,\"error_code\":12030,\"error\":\"连接重置\",\"tls\":null},"
        "\"http_proxy\":{\"ok\":false,\"via_proxy\":\"10.0.0.1:8080\",\"error_code\":12029,\"error\":\"无法连接\",\"tls\":null}},"
        "{\"url\":\"https://d.example.com/\",\"host\":\"d.example.com\",\"dns\":{\"ok\":false,\"error_code\":11001,\"error\":\"未知主机\"},\"tcp\":[],"
        "\"http_direct\":{\"ok\":false,\"error_code\":12007,\"error\":\"解析失败\",\"tls\":null},"
        "\"http_proxy\":{\"ok\":false,\"via_proxy\":\"10.0.0.1:8080\",\"error_code\":12002,\"error\":\"超时\",\"tls\":null}}"
        "]}}}}");
    Json nf2 = ed::analyze(net2);
    CHECK(hasFinding(nf2, "high", "HTTP 请求失败（直连与代理均失败）：c.example.com"));
    CHECK(hasFinding(nf2, "high", "DNS 解析失败：d.example.com"));
    CHECK(hasFinding(nf2, "high", "经系统代理请求失败：d.example.com"));

    // 3. 直连成功但代理失败
    Json net3 = Json::parse(
        "{\"sections\":{\"probe_net\":{\"status\":\"ok\",\"data\":{\"targets\":["
        "{\"url\":\"https://e.example.com/\",\"host\":\"e.example.com\",\"dns\":{\"ok\":true},\"tcp\":[{\"ok\":true}],"
        "\"http_direct\":{\"ok\":true,\"tls\":null},"
        "\"http_proxy\":{\"ok\":false,\"via_proxy\":\"10.0.0.1:8080\",\"error_code\":12029,\"error\":\"无法连接\",\"tls\":null}}"
        "]}}}}");
    CHECK(hasFinding(ed::analyze(net3), "warn", "经系统代理请求失败（直连成功）：e.example.com"));

    // 4. WinHTTP 直连成功但 libcurl 失败
    Json net4 = Json::parse(
        "{\"sections\":{\"probe_net\":{\"status\":\"ok\",\"data\":{\"targets\":["
        "{\"url\":\"https://f.example.com/\",\"host\":\"f.example.com\",\"dns\":{\"ok\":true},\"tcp\":[{\"ok\":true}],"
        "\"http_direct\":{\"ok\":true,\"tls\":null},\"http_proxy\":null,"
        "\"curl\":{\"ok\":false,\"error_code\":60,\"error\":\"SSL peer certificate or SSH remote key was not OK\"}}"
        "]}}}}");
    CHECK(hasFinding(ed::analyze(net4), "warn", "WinHTTP 直连成功但 libcurl 请求失败：f.example.com"));

    // 5. WinHTTP 直连失败但 libcurl 成功（不重复报 HTTP 请求失败）
    Json net5 = Json::parse(
        "{\"sections\":{\"probe_net\":{\"status\":\"ok\",\"data\":{\"targets\":["
        "{\"url\":\"https://g.example.com/\",\"host\":\"g.example.com\",\"dns\":{\"ok\":true},\"tcp\":[{\"ok\":true}],"
        "\"http_direct\":{\"ok\":false,\"error_code\":12175,\"error\":\"安全通道错误\",\"tls\":null},\"http_proxy\":null,"
        "\"curl\":{\"ok\":true,\"status\":200}}"
        "]}}}}");
    Json nf5 = ed::analyze(net5);
    CHECK(hasFinding(nf5, "warn", "WinHTTP 直连失败但 libcurl 请求成功：g.example.com"));
    CHECK(!hasFinding(nf5, "high", "HTTP 请求失败：g.example.com"));
}

static void testAnalyzeSample() {
    const std::string path = g_binDir + "/../../tests/sample_report.json";
    const std::string text = readFile(path);
    CHECK(!text.empty());
    if (text.empty()) return;
    Json report = Json::parse(text);
    Json f = ed::analyze(report);
    CHECK(f.size() >= 25);
    CHECK(sortedByLevel(f));
    CHECK(wellFormed(f));
    CHECK(countLevel(f, "high") >= 10);
    CHECK(countLevel(f, "warn") >= 10);
    CHECK(countLevel(f, "info") >= 5);

    // high
    CHECK(hasFinding(f, "high", "DlpCrypt"));
    CHECK(hasFinding(f, "high", "示例数据防泄漏"));
    CHECK(hasFinding(f, "high", "安全软件安装了"));
    CHECK(hasFinding(f, "high", "AppInit_DLLs"));
    CHECK(hasFinding(f, "high", "AppCertDLLs"));
    CHECK(hasFinding(f, "high", "exampleoffice.exe（PID 8124） 加载了"));
    CHECK(hasFinding(f, "high", "7 个系统函数被 sxhook64.dll 挂钩"));
    CHECK(hasFinding(f, "high", "私有内存中的代码"));
    CHECK(hasFinding(f, "high", "任何新进程都会被注入：示例终端安全"));
    CHECK(hasFinding(f, "high", "6 个系统函数被挂钩"));
    CHECK(hasFinding(f, "high", ".docx 的「replace_save」"));
    CHECK(hasFinding(f, "high", "样例文件内容疑似已被加密"));
    CHECK(hasFinding(f, "high", "DNS 解析失败：missing.example.invalid"));
    CHECK(hasFinding(f, "high", "疑似 HTTPS 解密：files.example.com"));
    CHECK(hasFinding(f, "high", "named_pipe"));
    // warn
    CHECK(hasFinding(f, "warn", "SxAvFlt"));
    CHECK(hasFinding(f, "warn", "SxMonitor"));
    CHECK(hasFinding(f, "warn", "运行中的第三方内核/文件系统驱动 3 个"));
    CHECK(hasFinding(f, "warn", "WFP 第三方提供者「示例终端安全 网络防护」注册了 3 个 callout"));
    CHECK(hasFinding(f, "warn", "Winsock LSP"));
    CHECK(hasFinding(f, "warn", "NDIS 第三方过滤驱动"));
    CHECK(hasFinding(f, "warn", "发现 3 个"));
    CHECK(hasFinding(f, "warn", "映像劫持"));
    CHECK(hasFinding(f, "warn", "受控文件夹访问"));
    CHECK(hasFinding(f, "warn", "AppLocker"));
    CHECK(hasFinding(f, "warn", "UMCI"));
    CHECK(hasFinding(f, "warn", "不在加载器模块表里"));
    CHECK(hasFinding(f, "warn", "无法完整检查"));
    CHECK(hasFinding(f, "warn", "小文件读写偏慢"));
    CHECK(hasFinding(f, "warn", "必须走代理"));
    CHECK(hasFinding(f, "warn", "创建子进程偏慢"));
    // info
    CHECK(hasFinding(f, "info", "安全中心登记的杀毒软件"));
    CHECK(hasFinding(f, "info", "已安装 2 项安全厂商软件"));
    CHECK(hasFinding(f, "info", "ExBackupFlt"));
    CHECK(hasFinding(f, "info", "系统配置了代理"));
    CHECK(hasFinding(f, "info", "hosts 文件中有 2 条"));
    CHECK(hasFinding(f, "info", "实时保护已开启"));
    CHECK(hasFinding(f, "info", "EFS"));
    CHECK(hasFinding(f, "info", "特殊地址"));
    CHECK(hasFinding(f, "info", "「驱动」因权限不足"));
    // 微软的 WdFilter、luafv 不应出现
    CHECK(levelOf(f, "WdFilter").empty());
    CHECK(levelOf(f, "luafv").empty());

    // 样例报告把某段改成超时
    Json r2 = report;
    r2["sections"]["probe_net"]["status"] = "timeout";
    r2["sections"]["probe_net"]["error"] = "超时";
    Json f2 = ed::analyze(r2);
    CHECK(hasFinding(f2, "warn", "「网络探测」采集超时"));
    CHECK(!hasFinding(f2, "high", "疑似 HTTPS 解密"));
}

// ---------------------------------------------------------------- report

static size_t countOf(const std::string& s, const std::string& sub) {
    size_t n = 0, p = 0;
    while ((p = s.find(sub, p)) != std::string::npos) {
        ++n;
        p += sub.size();
    }
    return n;
}

static void testRender() {
    Json report = Json::object();
    report["schema"] = 1;
    report["evil"] = "</script><img src=x onerror=alert(1)><!-- \u2028 \"q\" '";
    report["中文"] = "值";
    report["sections"]["system"]["status"] = "ok";
    report["findings"] = Json::array();
    const std::string html = ed::renderHtml(report);

    CHECK(html.find("<!DOCTYPE html>") == 0);
    CHECK(html.find("__ENVDOCTOR_REPORT_JSON__") == std::string::npos);
    CHECK_EQ(countOf(html, "<script"), size_t(2));
    CHECK_EQ(countOf(html, "</script>"), size_t(2));
    CHECK(html.find("onerror=alert(1)><!--") == std::string::npos);

    // 取出数据脚本并还原
    const std::string open = "<script id=\"report-data\" type=\"application/json\">";
    const size_t a = html.find(open);
    CHECK(a != std::string::npos);
    const size_t b = html.find("</script>", a);
    CHECK(b != std::string::npos);
    const std::string payload = html.substr(a + open.size(), b - a - open.size());
    CHECK(payload.find('<') == std::string::npos);
    CHECK(payload.find("\\u003c/script>") != std::string::npos);
    Json back = Json::parse(payload);
    CHECK_EQ(back.dump(-1), report.dump(-1));
    CHECK_EQ(back.at("evil").str(), report.at("evil").str());

    // 页面（用不含数据的报告渲染，避免数据里的文字干扰）不引用外部资源
    const std::string clean = ed::renderHtml(Json::object());
    CHECK(clean.find("http://") == std::string::npos);
    CHECK(clean.find("https://") == std::string::npos);
    CHECK(clean.find("<link") == std::string::npos);
    CHECK(clean.find("src=") == std::string::npos);
    CHECK(clean.find("@import") == std::string::npos);
    CHECK(clean.find("url(") == std::string::npos);
    CHECK(clean.find("innerHTML") == std::string::npos);
    CHECK(clean.find("document.write") == std::string::npos);
    CHECK(clean.find("prefers-color-scheme") != std::string::npos);
    CHECK(clean.find("@media print") != std::string::npos);

    // 完整样例
    const std::string text = readFile(g_binDir + "/../../tests/sample_report.json");
    if (!text.empty()) {
        Json sample = Json::parse(text);
        sample["findings"] = ed::analyze(sample);
        const std::string h2 = ed::renderHtml(sample);
        CHECK(h2.size() > html.size());
        const size_t a2 = h2.find(open);
        const size_t b2 = h2.find("</script>", a2);
        Json back2 = Json::parse(h2.substr(a2 + open.size(), b2 - a2 - open.size()));
        CHECK_EQ(back2.dump(-1), sample.dump(-1));
    }
}

int main(int argc, char** argv) {
    std::string self = argc > 0 ? argv[0] : "";
    const size_t slash = self.find_last_of('/');
    g_binDir = slash == std::string::npos ? "." : self.substr(0, slash);

    struct Case {
        const char* name;
        void (*fn)();
    };
    const Case cases[] = {
        {"json 基础", testJsonBasics},     {"json dump", testJsonDump},       {"json parse", testJsonParse},
        {"json 往返", testJsonRoundTrip},  {"util", testUtil},                {"zip", testZip},
        {"analyze 容错", testAnalyzeRobust}, {"analyze 状态", testAnalyzeStatus}, {"analyze 规则", testAnalyzeRules},
        {"analyze 样例", testAnalyzeSample}, {"report", testRender},
    };
    for (const Case& c : cases) {
        const int before = g_failures;
        try {
            c.fn();
        } catch (const std::exception& e) {
            ++g_failures;
            std::fprintf(stderr, "失败：%s 抛出异常：%s\n", c.name, e.what());
        } catch (...) {
            ++g_failures;
            std::fprintf(stderr, "失败：%s 抛出未知异常\n", c.name);
        }
        std::printf("%s %s\n", g_failures == before ? "通过" : "失败", c.name);
    }
    std::printf("共 %d 项检查，%d 项失败\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
