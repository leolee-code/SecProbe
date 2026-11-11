// 报告模板 src/report/report_template.html 在构建时被转成字节列表 report_template.inc
// （CMake 用 cmake/embed.cmake，Mac 上的检查脚本用 xxd），这里把它编进可执行文件。
#include "core/core.h"

namespace ed {

extern const unsigned char g_reportTemplate[] = {
#include "report_template.inc"
};
extern const unsigned int g_reportTemplateLen = sizeof(g_reportTemplate);

}  // namespace ed
