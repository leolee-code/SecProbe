#!/bin/bash
# 用 Zig 自带的 clang 和 mingw-w64 头文件做 Windows 交叉编译检查。
# 只用于在非 Windows 开发机上查错，不是正式构建（正式构建用 CMake + MSVC）。
#
#   tools/check.sh <文件.cpp>...   只编译指定文件，不链接
#   tools/check.sh --link          编译全部源文件并链接出 build/zig/envdoctor.exe
#
# 环境变量 ZIG 指向 zig 可执行文件，默认从 PATH 里找。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ZIG="${ZIG:-zig}"
OUT="$ROOT/build/zig"
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$ROOT/build/zig-cache}"
export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$ROOT/build/zig-cache}"

# 目标写成 windows.win7：Zig 会据此自行定义 _WIN32_WINNT=0x0601，这里不要再重复定义。
TARGET=x86_64-windows.win7-gnu
FLAGS=(-target "$TARGET" -std=c++17 -Wall -Wextra
       -DUNICODE -D_UNICODE -DNOMINMAX -DWIN32_LEAN_AND_MEAN
       -I"$ROOT/src" -I"$OUT/generated")
LIBS=(-lws2_32 -lwintrust -lcrypt32 -lfwpuclnt -lole32 -loleaut32 -lwbemuuid -lwinhttp
      -liphlpapi -lpsapi -lbcrypt -ladvapi32 -lversion -lshell32 -luser32 -lgdi32
      -lfltlib -lnetapi32 -lshlwapi)

mkdir -p "$OUT/obj" "$OUT/generated"

gen_template() {
    local src="$ROOT/src/report/report_template.html"
    local tmp="$OUT/generated/report_template.inc.$$"
    if [ -f "$src" ]; then
        xxd -i < "$src" > "$tmp"
    else
        echo "0x00" > "$tmp"
    fi
    mv -f "$tmp" "$OUT/generated/report_template.inc"
}

obj_path() {
    local abs
    abs="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
    local rel="${abs#"$ROOT"/}"
    echo "$OUT/obj/$(echo "$rel" | tr '/' '_').obj"
}

compile_one() {
    "$ZIG" c++ "${FLAGS[@]}" -c "$1" -o "$(obj_path "$1")"
}

case "${1:-}" in
    "")
        echo "用法：tools/check.sh <文件.cpp>... | --link" >&2
        exit 1
        ;;
    --one)
        compile_one "$2"
        ;;
    --link)
        gen_template
        files=()
        for f in "$ROOT"/src/main.cpp "$ROOT"/src/core/*.cpp "$ROOT"/src/platform/win/*.cpp; do
            [ -f "$f" ] && files+=("$f")
        done
        printf '%s\n' "${files[@]}" | xargs -P 6 -I{} "$0" --one {}
        objs=()
        for f in "${files[@]}"; do objs+=("$(obj_path "$f")"); done
        "$ZIG" c++ -target "$TARGET" -o "$OUT/envdoctor.exe" "${objs[@]}" "${LIBS[@]}"
        echo "链接成功：$OUT/envdoctor.exe（${#files[@]} 个源文件）"
        ;;
    *)
        [ -f "$OUT/generated/report_template.inc" ] || gen_template
        for f in "$@"; do
            compile_one "$f"
            echo "通过：$f"
        done
        ;;
esac
