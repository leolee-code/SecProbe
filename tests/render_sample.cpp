// 用法：render_sample <报告.json> <输出.html>
// 读入报告，运行 analyze 把结果写进 findings，再用 renderHtml 生成单文件 HTML。
#include <cstdio>
#include <exception>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>

#include "core/core.h"

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "用法：%s <报告.json> <输出.html>\n", argv[0]);
        return 1;
    }
    try {
        std::ifstream in(argv[1], std::ios::binary);
        if (!in) {
            std::fprintf(stderr, "无法读取 %s\n", argv[1]);
            return 2;
        }
        std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        ed::Json report = ed::Json::parse(text);
        report["findings"] = ed::analyze(report);
        const std::string html = ed::renderHtml(report);
        std::ofstream out(argv[2], std::ios::binary);
        if (!out) {
            std::fprintf(stderr, "无法写入 %s\n", argv[2]);
            return 2;
        }
        out.write(html.data(), static_cast<std::streamsize>(html.size()));
        std::printf("findings %zu 条，HTML %zu 字节\n", report.at("findings").size(), html.size());
    } catch (const std::exception& e) {
        std::fprintf(stderr, "失败：%s\n", e.what());
        return 2;
    }
    return 0;
}
