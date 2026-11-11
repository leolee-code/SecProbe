// 只存储、不压缩的 zip 写入器（无 zip64，条目数和大小受 32/16 位限制）。
#include "core/core.h"

#include <ctime>
#include <stdexcept>

namespace ed {

namespace {

const uint32_t* crcTable() {
    static uint32_t table[256];
    static const bool init = [] {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        return true;
    }();
    (void)init;
    return table;
}

uint32_t crc32Of(const std::string& data) {
    const uint32_t* t = crcTable();
    uint32_t c = 0xFFFFFFFFu;
    for (char ch : data) c = t[(c ^ static_cast<uint8_t>(ch)) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

void put16(std::string& out, uint32_t v) {
    out.push_back(static_cast<char>(v & 0xFF));
    out.push_back(static_cast<char>((v >> 8) & 0xFF));
}

void put32(std::string& out, uint32_t v) {
    put16(out, v & 0xFFFF);
    put16(out, (v >> 16) & 0xFFFF);
}

// 当前本地时间的 MS-DOS 格式时间和日期。
void dosNow(uint16_t& dosTime, uint16_t& dosDate) {
    dosTime = 0;
    dosDate = static_cast<uint16_t>((0 << 9) | (1 << 5) | 1);  // 1980-01-01
    std::time_t now = std::time(nullptr);
    const std::tm* lt = std::localtime(&now);
    if (!lt || lt->tm_year + 1900 < 1980 || lt->tm_year + 1900 > 2107) return;
    dosTime = static_cast<uint16_t>((lt->tm_hour << 11) | (lt->tm_min << 5) | (lt->tm_sec / 2));
    dosDate = static_cast<uint16_t>(((lt->tm_year + 1900 - 1980) << 9) | ((lt->tm_mon + 1) << 5) |
                                    lt->tm_mday);
}

struct Record {
    uint32_t crc;
    uint32_t size;
    uint32_t offset;
};

constexpr uint32_t kFlagUtf8 = 0x0800;  // 通用标志位第 11 位：文件名为 UTF-8
constexpr uint32_t kVersion = 20;       // 2.0：支持目录和存储
constexpr uint64_t kMaxSize = 0xFFFFFFFFull;

}  // namespace

std::string buildZip(const std::vector<ZipEntry>& entries) {
    if (entries.size() > 0xFFFFu) throw std::runtime_error("zip 条目数超过 65535");

    uint16_t dosTime = 0, dosDate = 0;
    dosNow(dosTime, dosDate);

    std::string out;
    std::vector<Record> records;
    records.reserve(entries.size());

    for (const ZipEntry& e : entries) {
        if (e.name.size() > 0xFFFFu) throw std::runtime_error("zip 文件名过长");
        if (static_cast<uint64_t>(out.size()) + e.data.size() + e.name.size() + 30 > kMaxSize)
            throw std::runtime_error("zip 超过 4GB 限制");

        Record r;
        r.crc = crc32Of(e.data);
        r.size = static_cast<uint32_t>(e.data.size());
        r.offset = static_cast<uint32_t>(out.size());
        records.push_back(r);

        put32(out, 0x04034B50u);  // 本地文件头
        put16(out, kVersion);
        put16(out, kFlagUtf8);
        put16(out, 0);  // 存储
        put16(out, dosTime);
        put16(out, dosDate);
        put32(out, r.crc);
        put32(out, r.size);  // 压缩后大小
        put32(out, r.size);  // 原始大小
        put16(out, static_cast<uint32_t>(e.name.size()));
        put16(out, 0);  // 扩展字段长度
        out += e.name;
        out += e.data;
    }

    uint64_t cdEstimate = 22;
    for (const ZipEntry& e : entries) cdEstimate += 46 + e.name.size();
    if (static_cast<uint64_t>(out.size()) + cdEstimate > kMaxSize) throw std::runtime_error("zip 超过 4GB 限制");

    const uint32_t cdOffset = static_cast<uint32_t>(out.size());
    for (size_t i = 0; i < entries.size(); ++i) {
        const ZipEntry& e = entries[i];
        const Record& r = records[i];
        put32(out, 0x02014B50u);  // 中央目录项
        put16(out, kVersion);     // 创建版本（MS-DOS 主机）
        put16(out, kVersion);     // 解压所需版本
        put16(out, kFlagUtf8);
        put16(out, 0);
        put16(out, dosTime);
        put16(out, dosDate);
        put32(out, r.crc);
        put32(out, r.size);
        put32(out, r.size);
        put16(out, static_cast<uint32_t>(e.name.size()));
        put16(out, 0);  // 扩展字段
        put16(out, 0);  // 注释
        put16(out, 0);  // 起始磁盘号
        put16(out, 0);  // 内部属性
        put32(out, 0);  // 外部属性
        put32(out, r.offset);
        out += e.name;
    }
    const uint32_t cdSize = static_cast<uint32_t>(out.size()) - cdOffset;

    put32(out, 0x06054B50u);  // 结束记录
    put16(out, 0);            // 本磁盘号
    put16(out, 0);            // 中央目录所在磁盘号
    put16(out, static_cast<uint32_t>(entries.size()));
    put16(out, static_cast<uint32_t>(entries.size()));
    put32(out, cdSize);
    put32(out, cdOffset);
    put16(out, 0);  // 注释长度
    return out;
}

}  // namespace ed
