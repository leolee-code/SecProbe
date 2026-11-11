#!/bin/bash
# 在本机（Mac / Linux）原生编译并运行可移植核心库的测试，带地址和未定义行为检查。
#   tests/core_test.cpp       单元测试，自带 main，失败时返回非零
#   tests/render_sample.cpp   可选。用法：render_sample <报告.json> <输出.html>，
#                             对样例报告做 analyze 和 renderHtml，用来在浏览器里看报告页面
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/build/native"
CXX="${CXX:-c++}"
CXXFLAGS=(-std=c++17 -Wall -Wextra -g -fsanitize=address,undefined -I"$ROOT/src" -I"$OUT/generated")

mkdir -p "$OUT/generated"
if [ -f "$ROOT/src/report/report_template.html" ]; then
    xxd -i < "$ROOT/src/report/report_template.html" > "$OUT/generated/report_template.inc"
else
    echo "0x00" > "$OUT/generated/report_template.inc"
fi

CORE=("$ROOT"/src/core/*.cpp)

"$CXX" "${CXXFLAGS[@]}" "${CORE[@]}" "$ROOT/tests/core_test.cpp" -o "$OUT/core_test"
"$OUT/core_test"

if [ -f "$ROOT/tests/render_sample.cpp" ]; then
    "$CXX" "${CXXFLAGS[@]}" "${CORE[@]}" "$ROOT/tests/render_sample.cpp" -o "$OUT/render_sample"
    if [ -f "$ROOT/tests/sample_report.json" ]; then
        "$OUT/render_sample" "$ROOT/tests/sample_report.json" "$OUT/sample_report.html"
        echo "样例报告：$OUT/sample_report.html"
    fi
fi
