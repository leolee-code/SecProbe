cmake_minimum_required(VERSION 3.20)
project(envdoctor VERSION 0.1.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "正式构建目标是 Windows。在 Mac/Linux 上请用 tools/check.sh 和 tools/test-core.sh。")
endif()
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "只支持 64 位构建，请选择 x64 工具链。")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# 静态链接运行库，客户机器上不需要装 VC++ 运行时。
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

option(ENVDOCTOR_WITH_CURL "网络探测额外使用 libcurl（需要能 find_package(CURL)）" OFF)

# 把报告模板转成字节列表，编进可执行文件。
set(GEN_DIR "${CMAKE_BINARY_DIR}/generated")
set(REPORT_TEMPLATE "${CMAKE_SOURCE_DIR}/src/report/report_template.html")
add_custom_command(
    OUTPUT "${GEN_DIR}/report_template.inc"
    COMMAND "${CMAKE_COMMAND}" "-DIN=${REPORT_TEMPLATE}" "-DOUT=${GEN_DIR}/report_template.inc"
            -P "${CMAKE_SOURCE_DIR}/cmake/embed.cmake"
    DEPENDS "${REPORT_TEMPLATE}" "${CMAKE_SOURCE_DIR}/cmake/embed.cmake"
    COMMENT "生成内嵌报告模板"
    VERBATIM)

file(GLOB CORE_SRC CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/core/*.cpp")
file(GLOB WIN_SRC CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/platform/win/*.cpp")

add_executable(envdoctor
    src/main.cpp
    ${CORE_SRC}
    ${WIN_SRC}
    src/platform/win/app.rc
    "${GEN_DIR}/report_template.inc")

target_include_directories(envdoctor PRIVATE
    "${CMAKE_SOURCE_DIR}/src"
    "${CMAKE_SOURCE_DIR}/src/platform/win"
    "${GEN_DIR}")

target_compile_definitions(envdoctor PRIVATE
    UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0601 _CRT_SECURE_NO_WARNINGS)

if(MSVC)
    target_compile_options(envdoctor PRIVATE /utf-8 /W4 /permissive- /EHsc)
    # 清单文件由 app.rc 内嵌，关掉链接器自动生成的那一份，避免重复。
    target_link_options(envdoctor PRIVATE /MANIFEST:NO)
else()
    target_compile_options(envdoctor PRIVATE -Wall -Wextra)
    target_link_options(envdoctor PRIVATE -static)
endif()

target_link_libraries(envdoctor PRIVATE
    ws2_32 wintrust crypt32 fwpuclnt ole32 oleaut32 wbemuuid winhttp iphlpapi psapi bcrypt
    advapi32 version shell32 user32 gdi32 fltlib netapi32 shlwapi)

if(ENVDOCTOR_WITH_CURL)
    find_package(CURL REQUIRED)
    target_compile_definitions(envdoctor PRIVATE ENVDOCTOR_WITH_CURL)
    target_link_libraries(envdoctor PRIVATE CURL::libcurl)
endif()
