# 把文件 IN 转成 C 数组初始化列表 OUT（每行 16 个字节，形如 0x3c,0x21,...）。
# 用法：cmake -DIN=<输入文件> -DOUT=<输出文件> -P embed.cmake
if(NOT DEFINED IN OR NOT DEFINED OUT)
    message(FATAL_ERROR "需要 -DIN=... 和 -DOUT=...")
endif()

file(READ "${IN}" hex HEX)
if(hex STREQUAL "")
    set(hex "00")
endif()
# 先按每 32 个十六进制字符（16 字节）断行，再把每个字节改写成 0xNN,
string(REGEX REPLACE "(................................)" "\\1\n" hex "${hex}")
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," out "${hex}")
file(WRITE "${OUT}" "${out}\n")
