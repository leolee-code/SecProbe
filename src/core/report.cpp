// 把报告 JSON 填进内嵌的 HTML 模板。
#include "core/core.h"

#include <stdexcept>

namespace ed {

namespace {
const char kMarker[] = "__ENVDOCTOR_REPORT_JSON__";
}

std::string renderHtml(const Json& report) {
    const std::string tpl(reinterpret_cast<const char*>(g_reportTemplate), g_reportTemplateLen);
    const size_t pos = tpl.find(kMarker);
    if (pos == std::string::npos) throw std::runtime_error("报告模板里缺少数据占位标记");

    // JSON 里的 '<' 只可能出现在字符串内部，换成 < 后 JSON.parse 读回原样，
    // 同时数据里不可能出现 "</script>" 或 "<!--"。
    const std::string raw = report.dump(-1);
    std::string safe;
    safe.reserve(raw.size() + raw.size() / 16);
    for (char c : raw) {
        if (c == '<') safe += "\\u003c";
        else safe.push_back(c);
    }

    std::string out;
    out.reserve(tpl.size() + safe.size());
    out.append(tpl, 0, pos);
    out += safe;
    out.append(tpl, pos + sizeof(kMarker) - 1, std::string::npos);
    return out;
}

}  // namespace ed
