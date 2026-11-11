// 安全产品盘点：Windows 安全中心登记的产品，以及已安装软件里命中安全厂商的项。
#include "platform/win/win_common.h"
#include "platform/win/infra.h"
#include "platform/win/collectors.h"

#include <cstdio>
#include <exception>
#include <string>
#include <vector>

namespace ed {

namespace {

int64_t jsonToInt(const Json& v) {
    if (v.isNumber()) return v.i64();
    if (v.isString()) {
        try {
            return std::stoll(v.str(), nullptr, 0);
        } catch (const std::exception&) {
            return 0;
        }
    }
    return 0;
}

// 查询一类安全中心产品，追加到 out。失败时抛异常，由调用方处理。
void queryCategory(const char* category, const wchar_t* wmiClass, Json& out) {
    std::wstring wql = std::wstring(L"SELECT displayName, pathToSignedProductExe, productState FROM ") + wmiClass;
    std::vector<std::wstring> props;
    props.push_back(L"displayName");
    props.push_back(L"pathToSignedProductExe");
    props.push_back(L"productState");
    std::vector<Json> rows = wmiQuery(L"root\\SecurityCenter2", wql, props);
    for (const Json& row : rows) {
        const int64_t state = jsonToInt(row.at("productState"));
        const uint32_t st = static_cast<uint32_t>(state);
        char hex[16];
        std::snprintf(hex, sizeof(hex), "0x%06X", static_cast<unsigned>(st & 0xFFFFFFu));
        Json item = Json::object();
        item["category"] = category;
        item["name"] = row.at("displayName").str();
        item["exe_path"] = row.at("pathToSignedProductExe").str();
        item["state_raw"] = std::string(hex);
        item["enabled"] = ((st >> 12) & 0xF) == 1;
        item["up_to_date"] = ((st >> 4) & 0xF) == 0;
        out.push(item);
    }
}

}  // namespace

Json collectProducts() {
    Json data = Json::object();
    Json notes = Json::array();
    Json center = Json::array();
    bool available = true;

    struct Cat {
        const char* name;
        const wchar_t* cls;
    };
    const Cat cats[] = {
        {"antivirus", L"AntiVirusProduct"},
        {"firewall", L"FirewallProduct"},
        {"antispyware", L"AntiSpywareProduct"},
    };
    bool first = true;
    for (const Cat& c : cats) {
        try {
            queryCategory(c.name, c.cls, center);
        } catch (const std::exception& e) {
            if (first) {
                // 第一次就失败，多半是命名空间不存在（服务器系统），不再继续
                available = false;
                notes.push(std::string("无法查询 Windows 安全中心（root\\SecurityCenter2）：") + e.what());
                break;
            }
            notes.push(std::string("查询安全中心的 ") + c.name + " 类产品失败：" + e.what());
        }
        first = false;
    }
    data["security_center_available"] = available;
    data["security_center"] = center;

    Json installed = Json::array();
    try {
        const std::vector<InstalledProduct>& prods = installedProducts();
        for (const InstalledProduct& p : prods) {
            Json item = Json::object();
            item["name"] = utf8(p.name);
            item["publisher"] = utf8(p.publisher);
            item["version"] = utf8(p.version);
            item["install_location"] = utf8(p.installLocation);
            item["install_date"] = utf8(p.installDate);
            item["scope"] = p.scope;
            const std::string vendor = matchSecurityVendor(utf8(p.name + L" " + p.publisher));
            if (vendor.empty())
                item["security_vendor"] = nullptr;
            else
                item["security_vendor"] = vendor;
            installed.push(item);
        }
    } catch (const std::exception& e) {
        notes.push(std::string("读取已安装软件列表失败：") + e.what());
    }
    data["installed"] = installed;
    data["notes"] = notes;
    return data;
}

}  // namespace ed
