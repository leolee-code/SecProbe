// 可移植核心库的接口。这里和 src/core/ 下的实现都不得包含任何平台头文件。
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "core/json.h"

namespace ed {

constexpr const char* kToolName = "envdoctor";
constexpr const char* kToolVersion = "0.1.0";
constexpr int kSchemaVersion = 1;

// ---- util.cpp ----
std::string hexBytes(const uint8_t* data, size_t len, bool spaced = true);   // "e9 12 ab"，小写
std::string hexAddr(uint64_t value);                                         // "0x7ffa12340000"，小写，不补零
std::string htmlEscape(const std::string& s);                                // & < > " '
std::string toLowerAscii(std::string s);                                     // 只转换 ASCII 字母
bool containsNoCase(const std::string& haystack, const std::string& needle); // ASCII 不区分大小写的子串查找
double shannonEntropy(const uint8_t* data, size_t len);                      // 0..8 bit/byte，len 为 0 时返回 0
std::string printablePreview(const uint8_t* data, size_t len);               // 0x20..0x7e 原样，其余替换为 '.'

// ---- zip.cpp ----
// 只存储、不压缩的 zip。返回整个 zip 文件的字节。文件名按 UTF-8 写入并设置 UTF-8 标志位。
struct ZipEntry {
    std::string name;   // zip 内的相对路径，用 '/' 分隔
    std::string data;
};
std::string buildZip(const std::vector<ZipEntry>& entries);

// ---- analyze.cpp ----
// 输入完整报告（至少含 sections），返回 findings 数组。格式见 docs/schema.md。
// 缺少的段、status 不是 ok 的段、缺少的字段都必须容忍。
Json analyze(const Json& report);

// ---- report.cpp ----
// 生成单文件 HTML 报告：不引用任何外部资源，可离线打开。
std::string renderHtml(const Json& report);

// ---- report_embed.cpp ----（构建时由 src/report/report_template.html 生成）
extern const unsigned char g_reportTemplate[];
extern const unsigned int g_reportTemplateLen;

}  // namespace ed
