// 对报告应用规则，产出 findings。所有字段都可能缺失，一律通过 Json::at 的安全访问取值。
#include "core/core.h"

#include <cstdio>
#include <cstdlib>

namespace ed {

namespace {

// ------------------------------------------------------------ 基础设施

struct Finding {
    const char* level;
    std::string area, title, detail, section;
};

class Collector {
public:
    void add(const char* level, const std::string& area, const std::string& title,
             const std::string& detail, const std::string& section) {
        list_.push_back(Finding{level, area, title, detail, section});
    }
    void high(const std::string& area, const std::string& title, const std::string& detail,
              const std::string& section) {
        add("high", area, title, detail, section);
    }
    void warn(const std::string& area, const std::string& title, const std::string& detail,
              const std::string& section) {
        add("warn", area, title, detail, section);
    }
    void info(const std::string& area, const std::string& title, const std::string& detail,
              const std::string& section) {
        add("info", area, title, detail, section);
    }

    // 按 high、warn、info 排序，同级保持产生顺序。
    Json build() const {
        Json arr = Json::array();
        const char* order[] = {"high", "warn", "info"};
        for (const char* lv : order) {
            for (const Finding& f : list_) {
                if (std::string(f.level) != lv) continue;
                Json j = Json::object();
                j["level"] = f.level;
                j["area"] = f.area;
                j["title"] = f.title;
                j["detail"] = f.detail;
                j["section"] = f.section;
                arr.push(std::move(j));
            }
        }
        return arr;
    }

private:
    std::vector<Finding> list_;
};

struct Group {
    std::string key;
    size_t count = 0;
    std::vector<std::string> items;
};

Group& groupFor(std::vector<Group>& groups, const std::string& key) {
    for (Group& g : groups) {
        if (g.key == key) return g;
    }
    groups.push_back(Group());
    groups.back().key = key;
    return groups.back();
}

std::string num(size_t n) { return std::to_string(n); }

std::string fmtD(double v, int digits = 1) {
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%.*f", digits, v);
    return buf;
}

bool startsWithNoCase(const std::string& s, const std::string& prefix) {
    if (s.size() < prefix.size()) return false;
    return toLowerAscii(s.substr(0, prefix.size())) == toLowerAscii(prefix);
}

std::string baseName(const std::string& path) {
    size_t p = path.find_last_of("\\/");
    return p == std::string::npos ? path : path.substr(p + 1);
}

// 取前 max 个，用 sep 连接；超出时补"等共 N 个"。
std::string joinMax(const std::vector<std::string>& v, size_t max, const std::string& sep) {
    std::string out;
    for (size_t i = 0; i < v.size() && i < max; ++i) {
        if (i) out += sep;
        out += v[i];
    }
    if (v.size() > max) out += "等共 " + num(v.size()) + " 个";
    return out;
}

std::string joinLines(const std::vector<std::string>& lines) {
    std::string out;
    for (const std::string& l : lines) {
        if (l.empty()) continue;
        if (!out.empty()) out += "\n";
        out += l;
    }
    return out;
}

bool pushUnique(std::vector<std::string>& v, const std::string& s) {
    for (const std::string& x : v) {
        if (x == s) return false;
    }
    v.push_back(s);
    return true;
}

// FileRecord 辅助
bool fileIsMs(const Json& file) { return file.at("is_microsoft").boolean(); }

std::string fileVendor(const Json& file) {
    std::string v = file.at("vendor").str();
    if (v.empty()) v = file.at("company").str();
    return v;
}

// 归属方：优先安全厂商，其次 vendor，最后"未知"。
std::string fileOwner(const Json& file) {
    std::string v = file.at("security_vendor").str();
    if (v.empty()) v = file.at("vendor").str();
    if (v.empty()) v = file.at("company").str();
    return v.empty() ? "未知" : v;
}

std::string fileBrief(const Json& file) {
    std::string s = file.at("path").str();
    std::string v = fileVendor(file);
    if (!v.empty()) s += "（" + v + "）";
    std::string sec = file.at("security_vendor").str();
    if (!sec.empty()) s += "[安全软件：" + sec + "]";
    return s;
}

std::string errText(const Json& obj) {
    std::string s;
    if (obj.contains("error_code")) s += "错误码 " + std::to_string(obj.at("error_code").i64());
    std::string e = obj.at("error").str();
    if (!e.empty()) s += (s.empty() ? "" : "：") + e;
    return s;
}

// ------------------------------------------------------------ products

std::string scCategoryZh(const std::string& cat) {
    if (cat == "antivirus") return "杀毒软件";
    if (cat == "firewall") return "防火墙";
    if (cat == "antispyware") return "反间谍软件";
    return cat.empty() ? "安全产品" : cat;
}

void anProducts(const Json& d, Collector& c) {
    const std::string area = "安全产品";
    for (const Json& p : d.at("security_center").elements()) {
        const std::string name = p.at("name").str();
        const Json& en = p.at("enabled");
        std::string state = en.isBool() ? (en.boolean() ? "已启用" : "未启用") : "启用状态未知";
        std::string title = "安全中心登记的" + scCategoryZh(p.at("category").str()) + "「" +
                            (name.empty() ? "未命名" : name) + "」" + state;
        std::vector<std::string> lines;
        std::string raw = p.at("state_raw").str();
        if (!raw.empty()) lines.push_back("状态码：" + raw);
        const Json& up = p.at("up_to_date");
        if (up.isBool()) lines.push_back(up.boolean() ? "病毒库/定义：最新" : "病毒库/定义：已过期");
        std::string exe = p.at("exe_path").str();
        if (!exe.empty()) lines.push_back("程序：" + exe);
        c.info(area, title, joinLines(lines), "products");
    }

    std::vector<Group> vendors;
    size_t total = 0;
    for (const Json& it : d.at("installed").elements()) {
        const std::string v = it.at("security_vendor").str();
        if (v.empty()) continue;
        ++total;
        std::string label = it.at("name").str();
        std::string ver = it.at("version").str();
        if (!ver.empty()) label += " " + ver;
        Group& g = groupFor(vendors, v);
        ++g.count;
        g.items.push_back(label);
    }
    if (total > 0) {
        std::vector<std::string> names, lines;
        for (const Group& g : vendors) {
            names.push_back(g.key);
            lines.push_back(g.key + "（" + num(g.count) + " 项）：" + joinMax(g.items, 8, "；"));
        }
        c.info(area, "已安装 " + num(total) + " 项安全厂商软件：" + joinMax(names, 5, "、"),
               joinLines(lines), "products");
    }
}

// ------------------------------------------------------------ minifilters

enum class MfClass { Encrypt, Av, Behavior, Content, Other };

MfClass classifyFilter(const Json& f) {
    const std::string zh = f.at("altitude_class_zh").str();
    const std::string en = f.at("altitude_class").str();
    if (zh == "加密" || containsNoCase(en, "Encryption")) return MfClass::Encrypt;
    if (zh == "杀毒" || containsNoCase(en, "Anti-Virus")) return MfClass::Av;
    if (zh == "行为监控" || containsNoCase(en, "Activity Monitor")) return MfClass::Behavior;
    if (zh == "内容筛选" || containsNoCase(en, "Content Screener")) return MfClass::Content;
    const std::string alt = f.at("altitude").str();
    if (!alt.empty()) {
        const double a = std::strtod(alt.c_str(), nullptr);
        if (a >= 140000 && a < 150000) return MfClass::Encrypt;
        if (a >= 320000 && a < 330000) return MfClass::Av;
        if (a >= 360000 && a < 390000) return MfClass::Behavior;
        if (a >= 260000 && a < 270000) return MfClass::Content;
    }
    return MfClass::Other;
}

void anMinifilters(const Json& d, Collector& c) {
    const std::string area = "过滤驱动";
    for (const Json& f : d.at("filters").elements()) {
        const Json& file = f.at("file");
        if (file.isObject() && fileIsMs(file)) continue;
        const MfClass cls = classifyFilter(f);
        std::string clsName = f.at("altitude_class_zh").str();
        if (clsName.empty()) clsName = f.at("altitude_class").str();
        if (clsName.empty()) clsName = "其他";
        std::string vendor = file.isObject() ? fileVendor(file) : "";
        if (vendor.empty()) vendor = file.isObject() ? "未知厂商" : "无文件信息";
        const std::string name = f.at("name").str();
        std::string title = "非微软过滤驱动 " + (name.empty() ? "（未命名）" : name) + "（高度 " +
                            f.at("altitude").str() + "，" + clsName + "，" + vendor + "）";
        std::vector<std::string> lines;
        if (file.isObject()) {
            lines.push_back("文件：" + fileBrief(file));
            const std::string st = file.at("sig").at("status").str();
            if (!st.empty()) lines.push_back("签名状态：" + st);
        }
        lines.push_back("实例数：" + std::to_string(f.at("instances").i64()) + "，挂载卷 " +
                        num(f.at("volumes").size()) + " 个");
        if (cls == MfClass::Encrypt) {
            lines.push_back("加密类过滤驱动会在文件读写时透明加解密，可能导致其他程序读到密文。");
            c.high(area, title, joinLines(lines), "minifilters");
        } else if (cls == MfClass::Other) {
            c.info(area, title, joinLines(lines), "minifilters");
        } else {
            c.warn(area, title, joinLines(lines), "minifilters");
        }
    }
}

// ------------------------------------------------------------ drivers

void anDrivers(const Json& d, Collector& c) {
    std::vector<Group> vendors;
    size_t total = 0;
    for (const Json& it : d.at("items").elements()) {
        const std::string kind = it.at("kind").str();
        if (kind != "kernel_driver" && kind != "fs_driver") continue;
        if (it.at("state").str() != "running") continue;
        const Json& file = it.at("file");
        if (fileIsMs(file)) continue;
        std::string v = file.at("vendor").str();
        if (v.empty()) v = "未知";
        ++total;
        Group& g = groupFor(vendors, v);
        ++g.count;
        g.items.push_back(it.at("name").str());
    }
    if (total == 0) return;
    std::vector<std::string> brief, lines;
    for (const Group& g : vendors) {
        brief.push_back(g.key + "×" + num(g.count));
        lines.push_back(g.key + "（" + num(g.count) + "）：" + joinMax(g.items, 10, "、"));
    }
    c.warn("驱动",
           "运行中的第三方内核/文件系统驱动 " + num(total) + " 个，来自 " + num(vendors.size()) +
               " 家厂商：" + joinMax(brief, 6, "、"),
           joinLines(lines), "drivers");
}

// ------------------------------------------------------------ network

void anNetwork(const Json& d, Collector& c) {
    const std::string area = "网络";

    // WFP：有 callout 的第三方 provider
    const Json& wfp = d.at("wfp");
    std::vector<Group> byProvider;
    for (const Json& co : wfp.at("callouts").elements()) {
        const std::string key = co.at("provider_key").str();
        if (key.empty()) continue;
        Group& g = groupFor(byProvider, key);
        ++g.count;
        const std::string layer = co.at("layer_name").str();
        if (!layer.empty()) pushUnique(g.items, layer);
    }
    for (const Group& g : byProvider) {
        std::string name, service;
        for (const Json& p : wfp.at("providers").elements()) {
            if (p.at("key").str() == g.key) {
                name = p.at("name").str();
                service = p.at("service_name").str();
                break;
            }
        }
        if (startsWithNoCase(name, "Microsoft")) continue;
        std::string shown = name.empty() ? g.key : name;
        std::vector<std::string> lines;
        lines.push_back("提供者标识：" + g.key);
        if (!service.empty()) lines.push_back("关联服务：" + service);
        if (!g.items.empty()) lines.push_back("挂接层：" + joinMax(g.items, 8, "、"));
        for (const Json& fp : wfp.at("filters_by_provider").elements()) {
            if (fp.at("provider_key").str() == g.key)
                lines.push_back("该提供者的过滤器数：" + std::to_string(fp.at("count").i64()));
        }
        c.warn(area, "WFP 第三方提供者「" + shown + "」注册了 " + num(g.count) + " 个 callout",
               joinLines(lines), "network");
    }

    // LSP
    const int64_t nonMsLsp = d.at("lsp").at("non_microsoft").i64();
    if (nonMsLsp > 0) {
        std::vector<std::string> lines;
        for (const Json& e : d.at("lsp").at("entries").elements()) {
            if (fileIsMs(e.at("file"))) continue;
            std::string l = e.at("protocol").str() + "（" + e.at("kind").str() + "）";
            lines.push_back(l + " " + fileBrief(e.at("file")));
            if (lines.size() >= 8) break;
        }
        c.warn(area, "Winsock LSP 中有 " + std::to_string(nonMsLsp) + " 个非微软条目",
               joinLines(lines), "network");
    }

    // NDIS 过滤驱动
    for (const Json& f : d.at("ndis").at("filters").elements()) {
        const Json& ms = f.at("is_ms");
        const std::string cid = f.at("component_id").str();
        const bool isMs = ms.isBool() ? ms.boolean() : startsWithNoCase(cid, "ms_");
        if (isMs) continue;
        std::string desc = f.at("description").str();
        std::vector<std::string> lines;
        lines.push_back("组件：" + cid);
        if (!f.at("service").str().empty()) lines.push_back("服务：" + f.at("service").str());
        if (!f.at("filter_class").str().empty()) lines.push_back("类别：" + f.at("filter_class").str());
        if (!f.at("inf").str().empty()) lines.push_back("INF：" + f.at("inf").str());
        c.warn(area, "NDIS 第三方过滤驱动「" + (desc.empty() ? cid : desc) + "」", joinLines(lines),
               "network");
    }

    // 代理
    const Json& proxy = d.at("proxy");
    std::vector<std::string> pl;
    const std::string wi = proxy.at("wininet").at("proxy").str();
    const std::string pac = proxy.at("wininet").at("pac_url").str();
    if (!wi.empty()) pl.push_back("WinINet 代理：" + wi + "（绕过：" + proxy.at("wininet").at("bypass").str() + "）");
    if (!pac.empty()) pl.push_back("WinINet 自动配置脚本：" + pac);
    if (proxy.at("winhttp").at("access_type").str() == "named")
        pl.push_back("WinHTTP 代理：" + proxy.at("winhttp").at("proxy").str());
    std::vector<std::string> envNames;
    for (const auto& m : proxy.at("env").members()) {
        if (m.second.str().empty()) continue;
        envNames.push_back(m.first);
        pl.push_back("环境变量 " + m.first + "=" + m.second.str());
    }
    if (!pl.empty()) {
        std::vector<std::string> kinds;
        if (!wi.empty()) kinds.push_back("WinINet");
        if (!pac.empty()) kinds.push_back("PAC");
        if (proxy.at("winhttp").at("access_type").str() == "named") kinds.push_back("WinHTTP");
        if (!envNames.empty()) kinds.push_back("环境变量");
        c.info(area, "系统配置了代理（" + joinMax(kinds, 4, "、") + "）", joinLines(pl), "network");
    }

    // hosts
    const int64_t hosts = d.at("hosts").at("count").i64();
    if (hosts > 0) {
        std::vector<std::string> lines;
        for (const Json& e : d.at("hosts").at("entries").elements()) {
            lines.push_back(e.str());
            if (lines.size() >= 10) break;
        }
        c.info(area, "hosts 文件中有 " + std::to_string(hosts) + " 条自定义记录", joinLines(lines), "network");
    }
}

// ------------------------------------------------------------ certs

void anCerts(const Json& d, Collector& c) {
    const std::string area = "根证书";
    const Json& roots = d.at("roots");
    int64_t extra = d.at("extra_count").i64();
    if (extra <= 0) extra = static_cast<int64_t>(roots.size());
    if (extra <= 0) return;

    std::vector<std::string> subjects;
    for (const Json& r : roots.elements()) subjects.push_back(r.at("subject").str());
    std::string detail = "主题（最多列 5 个）：\n" + joinMax(subjects, 5, "\n");
    c.warn(area, "发现 " + std::to_string(extra) + " 个不在微软根证书计划内的根证书", detail, "certs");

    std::vector<Group> vendors;
    size_t total = 0;
    for (const Json& r : roots.elements()) {
        const std::string v = r.at("security_vendor").str();
        if (v.empty()) continue;
        ++total;
        Group& g = groupFor(vendors, v);
        ++g.count;
        g.items.push_back(r.at("subject").str());
    }
    if (total > 0) {
        std::vector<std::string> names, lines;
        for (const Group& g : vendors) {
            names.push_back(g.key + "×" + num(g.count));
            lines.push_back(g.key + "：" + joinMax(g.items, 5, "；"));
        }
        c.high(area,
               "安全软件安装了 " + num(total) + " 个根证书（" + joinMax(names, 5, "、") +
                   "），可能用于解密 HTTPS 流量",
               joinLines(lines), "certs");
    }
}

// ------------------------------------------------------------ injection

void anInjection(const Json& d, Collector& c) {
    const std::string area = "注入";
    for (const Json& a : d.at("appinit").elements()) {
        const std::string dlls = a.at("dlls").str();
        if (dlls.empty() || !a.at("load_enabled").boolean()) continue;
        std::vector<std::string> lines;
        lines.push_back("DLL 列表：" + dlls);
        lines.push_back(std::string("要求签名：") + (a.at("require_signed").boolean() ? "是" : "否"));
        for (const Json& f : a.at("files").elements()) lines.push_back("文件：" + fileBrief(f));
        c.high(area, "AppInit_DLLs 已启用（" + a.at("view").str() + " 位视图）：" + dlls, joinLines(lines),
               "injection");
    }
    for (const Json& a : d.at("appcert_dlls").elements()) {
        const std::string name = a.at("name").str();
        std::vector<std::string> lines;
        if (a.at("file").isObject()) lines.push_back("文件：" + fileBrief(a.at("file")));
        c.high(area, "AppCertDLLs 注册了 " + (name.empty() ? "（未命名）" : name) + "，会加载进每个调用 CreateProcess 的进程",
               joinLines(lines), "injection");
    }
    for (const Json& i : d.at("ifeo").elements()) {
        const std::string dbg = i.at("debugger").str();
        if (dbg.empty()) continue;
        std::vector<std::string> lines;
        lines.push_back("视图：" + i.at("view").str() + " 位");
        if (!i.at("verifier_dlls").str().empty()) lines.push_back("VerifierDlls：" + i.at("verifier_dlls").str());
        if (!i.at("global_flag").str().empty()) lines.push_back("GlobalFlag：" + i.at("global_flag").str());
        c.warn(area, "映像劫持：启动 " + i.at("image").str() + " 时改为运行 " + dbg, joinLines(lines),
               "injection");
    }
}

// ------------------------------------------------------------ policy

bool numberIs(const Json& v, int64_t expect) {
    if (v.isNumber()) return v.i64() == expect;
    if (v.isString()) return v.str() == std::to_string(expect);
    return false;
}

void anPolicy(const Json& d, Collector& c) {
    const std::string area = "策略";
    const Json& defender = d.at("defender");
    if (defender.at("status").at("RealTimeProtectionEnabled").isBool() &&
        defender.at("status").at("RealTimeProtectionEnabled").boolean()) {
        std::vector<std::string> lines;
        const Json& st = defender.at("status");
        if (!st.at("AMRunningMode").str().empty()) lines.push_back("运行模式：" + st.at("AMRunningMode").str());
        if (!st.at("AMProductVersion").str().empty()) lines.push_back("版本：" + st.at("AMProductVersion").str());
        c.info(area, "Windows Defender 实时保护已开启", joinLines(lines), "policy");
    }
    if (numberIs(defender.at("preferences").at("EnableControlledFolderAccess"), 1)) {
        c.warn(area, "受控文件夹访问已开启，未授权程序写文档目录会被拦",
               "Defender 的受控文件夹访问处于阻止模式。要在受保护目录（文档、图片等）里写文件，需要把程序加入允许列表。",
               "policy");
    }
    std::vector<std::string> enforced;
    for (const Json& col : d.at("applocker").at("collections").elements()) {
        if (col.at("enforcement").str() == "enforce") enforced.push_back(col.at("type").str());
    }
    if (!enforced.empty()) {
        c.warn(area, "AppLocker 已强制执行（" + joinMax(enforced, 5, "、") + "）",
               "未被规则允许的程序、脚本或安装包会被阻止运行。", "policy");
    }
    if (numberIs(d.at("device_guard").at("UsermodeCodeIntegrityPolicyEnforcementStatus"), 2)) {
        c.warn(area, "用户模式代码完整性（UMCI）策略处于强制状态",
               "Device Guard / WDAC 强制执行中，未被策略允许的 DLL 和程序无法加载。", "policy");
    }
}

// ------------------------------------------------------------ processes

std::string procLabel(const Json& p) {
    std::string name = p.at("name").str();
    if (name.empty()) name = "（未知进程）";
    return name + "（PID " + (p.contains("pid") ? std::to_string(p.at("pid").i64()) : "?") + "）";
}

void anProcess(const Json& p, Collector& c) {
    const std::string area = "进程";
    const std::string label = procLabel(p);

    // 第三方和未知模块
    std::vector<Group> owners;
    size_t total = 0;
    bool hasSecurity = false;
    for (const Json& m : p.at("modules").elements()) {
        const std::string cat = m.at("category").str();
        if (cat != "third_party" && cat != "unknown") continue;
        const Json& file = m.at("file");
        ++total;
        if (!file.at("security_vendor").str().empty()) hasSecurity = true;
        Group& g = groupFor(owners, fileOwner(file));
        ++g.count;
        std::string n = baseName(file.at("path").str());
        if (cat == "unknown") n += "（未知）";
        g.items.push_back(n);
    }
    if (total > 0) {
        std::vector<std::string> brief, lines;
        for (const Group& g : owners) {
            brief.push_back(g.key + "×" + num(g.count));
            lines.push_back(g.key + "（" + num(g.count) + " 个）：" + joinMax(g.items, 6, "、"));
        }
        const std::string title =
            "进程 " + label + " 加载了 " + num(total) + " 个第三方/未知模块：" + joinMax(brief, 5, "、");
        if (hasSecurity) c.high(area, title, joinLines(lines), "processes");
        else c.warn(area, title, joinLines(lines), "processes");
    }

    // 钩子
    std::vector<Group> hooks;
    std::vector<std::string> hookFiles;  // 与 hooks 对应的目标文件说明
    for (const Json& h : p.at("hooks").at("hooked").elements()) {
        const std::string mod = h.at("target_module").str();
        bool found = false;
        for (size_t i = 0; i < hooks.size(); ++i) {
            if (hooks[i].key == mod) {
                found = true;
                break;
            }
        }
        Group& g = groupFor(hooks, mod);
        if (!found) {
            hookFiles.push_back(h.at("target_file").isObject() ? fileBrief(h.at("target_file")) : "");
        }
        ++g.count;
        g.items.push_back(h.at("function").str());
    }
    for (size_t i = 0; i < hooks.size(); ++i) {
        const Group& g = hooks[i];
        const bool priv = g.key.empty();
        std::vector<std::string> fns(g.items.begin(), g.items.end());
        std::vector<std::string> lines;
        lines.push_back("挂钩模块：" + (priv ? std::string("私有内存（无对应模块）") : g.key));
        if (!hookFiles[i].empty()) lines.push_back("归属：" + hookFiles[i]);
        lines.push_back("函数（前 5 个）：" + joinMax(fns, 5, "、"));
        c.high(area,
               "进程 " + label + " 有 " + num(g.count) + " 个系统函数被 " +
                   (priv ? std::string("私有内存中的代码") : baseName(g.key)) + " 挂钩",
               joinLines(lines), "processes");
    }

    // 未登记镜像
    const Json& unlisted = p.at("unlisted_images");
    if (unlisted.size() > 0) {
        std::vector<std::string> paths;
        for (const Json& u : unlisted.elements()) paths.push_back(u.at("path").str());
        c.warn(area, "进程 " + label + " 有 " + num(unlisted.size()) + " 个映射镜像不在加载器模块表里",
               "这类镜像常见于手动映射的注入或被摘链的模块：\n" + joinMax(paths, 5, "\n"), "processes");
    }

    const std::string accessErr = p.at("access_error").str();
    if (!accessErr.empty()) {
        c.warn(area, "进程 " + label + " 无法完整检查", accessErr, "processes");
    }
}

void anProcesses(const Json& d, Collector& c) {
    for (const Json& p : d.at("processes").elements()) anProcess(p, c);
}

// ------------------------------------------------------------ probe_canary

void anCanary(const Json& d, Collector& c) {
    const std::string area = "诱饵进程";
    const Json& injected = d.at("injected");
    if (injected.size() > 0) {
        std::vector<std::string> owners, lines;
        for (const Json& it : injected.elements()) {
            const Json& file = it.at("file");
            pushUnique(owners, fileOwner(file));
            std::string seen;
            for (const Json& s : it.at("seen_in").elements()) seen += (seen.empty() ? "" : "、") + s.str();
            lines.push_back(fileBrief(file) + (seen.empty() ? "" : "，出现在：" + seen));
        }
        c.high(area,
               "任何新进程都会被注入：" + joinMax(owners, 5, "、") + "（共 " + num(injected.size()) + " 个模块）",
               joinLines(lines), "probe_canary");
    }
    const int64_t hooked = d.at("hooked_functions").i64();
    if (hooked > 0) {
        std::vector<std::string> owners;
        for (const Json& o : d.at("hook_owners").elements()) {
            std::string m = o.at("target_module").str();
            owners.push_back((m.empty() ? std::string("私有内存") : m) + " ×" + std::to_string(o.at("count").i64()));
        }
        c.high(area, "诱饵进程里有 " + std::to_string(hooked) + " 个系统函数被挂钩，新进程会被同样处理",
               joinLines({owners.empty() ? std::string() : "挂钩来源：" + joinMax(owners, 6, "；")}),
               "probe_canary");
    }
}

// ------------------------------------------------------------ probe_file

void anProbeFile(const Json& d, Collector& c) {
    const std::string area = "文件探测";
    for (const Json& e : d.at("extensions").elements()) {
        for (const Json& s : e.at("steps").elements()) {
            if (!(s.at("ok").isBool() && !s.at("ok").boolean())) continue;
            std::vector<std::string> lines;
            const std::string err = errText(s);
            if (!err.empty()) lines.push_back(err);
            if (!s.at("detail").str().empty()) lines.push_back("详情：" + s.at("detail").str());
            c.high(area,
                   "文件操作失败：扩展名 " + e.at("ext").str() + " 的「" + s.at("step").str() + "」步骤" +
                       (err.empty() ? std::string() : "（" + err + "）"),
                   joinLines(lines), "probe_file");
        }
    }
    const Json& sf = d.at("small_files");
    if (sf.at("avg_ms").num() > 5.0) {
        c.warn(area,
               "小文件读写偏慢：平均 " + fmtD(sf.at("avg_ms").num()) + " ms/个（" +
                   std::to_string(sf.at("count").i64()) + " 个 " + std::to_string(sf.at("size").i64()) + " 字节的文件）",
               "总耗时 " + fmtD(sf.at("total_ms").num()) + " ms，出错 " + std::to_string(sf.at("errors").i64()) +
                   " 次。逐文件的实时扫描或文件过滤驱动会拖慢这类操作。",
               "probe_file");
    }
    for (const Json& s : d.at("samples").elements()) {
        const std::string verdict = s.at("verdict").str();
        const std::string path = s.at("path").str();
        std::vector<std::string> lines;
        if (!s.at("expected_magic").str().empty()) lines.push_back("期望文件头：" + s.at("expected_magic").str());
        if (!s.at("head_hex").str().empty()) lines.push_back("实际文件头：" + s.at("head_hex").str());
        if (s.at("entropy").isNumber()) lines.push_back("熵：" + fmtD(s.at("entropy").num(), 2) + " bit/字节");
        if (!s.at("verdict_zh").str().empty()) lines.push_back("判定：" + s.at("verdict_zh").str());
        if (verdict == "mismatch_random") {
            c.high(area, "样例文件内容疑似已被加密：" + path + "（文件头与扩展名不符且接近随机数据）", joinLines(lines),
                   "probe_file");
        } else if (verdict == "mismatch") {
            c.warn(area, "样例文件头与扩展名不符：" + path, joinLines(lines), "probe_file");
        }
        for (const Json& a : s.at("attributes").elements()) {
            if (a.str() == "encrypted_efs") {
                c.info(area, "样例文件带 EFS 加密属性：" + path, "该文件由 Windows EFS 加密，只有加密它的用户能读取。",
                       "probe_file");
            }
        }
    }
}

// ------------------------------------------------------------ probe_net

void anProbeNet(const Json& d, Collector& c) {
    const std::string area = "网络探测";
    for (const Json& t : d.at("targets").elements()) {
        const std::string url = t.at("url").str();
        const std::string host = t.at("host").str();
        const Json& dns = t.at("dns");
        const bool dnsFailed = dns.at("ok").isBool() && !dns.at("ok").boolean();
        const bool dnsOk = dns.at("ok").isBool() && dns.at("ok").boolean();
        if (dnsFailed) {
            const std::string err = errText(dns);
            c.high(area, "DNS 解析失败：" + host + (err.empty() ? std::string() : "（" + err + "）"),
                   "目标：" + url, "probe_net");
        }
        const Json& tcp = t.at("tcp");
        bool tcpAllFailed = false;
        if (dnsOk && tcp.size() > 0) {
            bool anyOk = false;
            std::vector<std::string> lines;
            for (const Json& r : tcp.elements()) {
                if (r.at("ok").boolean()) anyOk = true;
                lines.push_back(r.at("ip").str() + ":" + std::to_string(r.at("port").i64()) + " " + errText(r));
            }
            if (!anyOk) {
                tcpAllFailed = true;
                c.high(area, "TCP 连接全部失败：" + host + "（尝试了 " + num(tcp.size()) + " 个地址）",
                       joinLines(lines), "probe_net");
            }
        }
        const std::string target = host.empty() ? url : host;
        const Json& direct = t.at("http_direct");
        const Json& viaProxy = t.at("http_proxy");
        const Json& curlRes = t.at("curl");
        const bool directOk = direct.at("ok").isBool() && direct.at("ok").boolean();
        const bool directFailed = direct.at("ok").isBool() && !direct.at("ok").boolean();
        const bool proxyTried = viaProxy.isObject() && viaProxy.at("ok").isBool();
        const bool proxyOk = proxyTried && viaProxy.at("ok").boolean();
        const bool proxyFailed = proxyTried && !viaProxy.at("ok").boolean();
        const bool curlTried = curlRes.isObject() && curlRes.at("ok").isBool();
        const bool curlOk = curlTried && curlRes.at("ok").boolean();
        const bool curlFailed = curlTried && !curlRes.at("ok").boolean();
        const bool directTlsInvalid = direct.at("tls").isObject() && direct.at("tls").at("validated").isBool() &&
                                      !direct.at("tls").at("validated").boolean();
        const bool proxyTlsInvalid = viaProxy.at("tls").isObject() && viaProxy.at("tls").at("validated").isBool() &&
                                     !viaProxy.at("tls").at("validated").boolean();

        if (directFailed && proxyOk) {
            c.warn(area, "直连失败但经代理成功，访问 " + url + " 必须走代理",
                   "直连错误：" + errText(direct) + "\n代理：" + viaProxy.at("via_proxy").str(), "probe_net");
        }
        if (directOk && curlFailed) {
            const std::string cerr = errText(curlRes);
            c.warn(area,
                   "WinHTTP 直连成功但 libcurl 请求失败：" + target + (cerr.empty() ? std::string() : "（" + cerr + "）"),
                   "目标：" + url +
                       "\n使用自建证书库或 libcurl 的程序可能无法连接（常见于不信任系统证书库中的企业或安全软件根证书）。",
                   "probe_net");
        } else if (directFailed && !proxyOk && curlOk) {
            c.warn(area, "WinHTTP 直连失败但 libcurl 请求成功：" + target,
                   "目标：" + url + "\nWinHTTP 直连错误：" + errText(direct) +
                       "\n可能是系统 WinHTTP 的 TLS 协议版本或密码套件不受服务端支持。",
                   "probe_net");
        }

        if (!proxyTried) {
            if (directFailed && !curlOk && !dnsFailed && !tcpAllFailed && !directTlsInvalid) {
                const std::string derr = errText(direct);
                c.high(area, "HTTP 请求失败：" + target + (derr.empty() ? std::string() : "（" + derr + "）"),
                       "目标：" + url, "probe_net");
            }
        } else if (directOk && proxyFailed && !proxyTlsInvalid) {
            const std::string perr = errText(viaProxy);
            const std::string paddr = viaProxy.at("via_proxy").str();
            c.warn(area,
                   "经系统代理请求失败（直连成功）：" + target + (perr.empty() ? std::string() : "（" + perr + "）"),
                   joinLines({"目标：" + url, paddr.empty() ? std::string() : "代理：" + paddr}), "probe_net");
        } else if (directFailed && proxyFailed) {
            const std::string paddr = viaProxy.at("via_proxy").str();
            if (!dnsFailed && !tcpAllFailed && !directTlsInvalid && !proxyTlsInvalid && !curlOk) {
                c.high(area, "HTTP 请求失败（直连与代理均失败）：" + target,
                       joinLines({"目标：" + url, "直连错误：" + errText(direct),
                                  "代理" + (paddr.empty() ? std::string() : "（" + paddr + "）") + "错误：" +
                                      errText(viaProxy)}),
                       "probe_net");
            } else if (!proxyTlsInvalid) {
                const std::string perr = errText(viaProxy);
                c.high(area,
                       "经系统代理请求失败：" + target + (perr.empty() ? std::string() : "（" + perr + "）"),
                       joinLines({"目标：" + url, paddr.empty() ? std::string() : "代理：" + paddr}), "probe_net");
            }
        }

        struct Route {
            const char* name;
            const Json* result;
        };
        const Route routes[] = {{"直连", &direct}, {"代理", &viaProxy}, {"curl", &t.at("curl")}};
        std::vector<std::string> interceptRoutes, interceptLines, invalidRoutes, invalidLines;
        for (const Route& r : routes) {
            const Json& tls = r.result->at("tls");
            if (!tls.isObject()) continue;
            if (tls.at("intercept_suspected").boolean()) {
                interceptRoutes.push_back(r.name);
                interceptLines.push_back(std::string(r.name) + "：证书链根为「" + tls.at("root_subject").str() +
                                         "」，本机信任但不在微软根证书计划内");
                const Json& chain = tls.at("chain");
                if (chain.size() > 0)
                    interceptLines.push_back(std::string("  叶子证书颁发者：") + chain.elements()[0].at("issuer").str());
            }
            if (tls.at("validated").isBool() && !tls.at("validated").boolean()) {
                invalidRoutes.push_back(r.name);
                invalidLines.push_back(std::string(r.name) + "：" + tls.at("validation_error").str());
            }
        }
        if (!interceptRoutes.empty()) {
            c.high(area, "疑似 HTTPS 解密：" + host + "（" + joinMax(interceptRoutes, 3, "、") + "）",
                   joinLines(interceptLines), "probe_net");
        }
        if (!invalidRoutes.empty()) {
            c.warn(area, "TLS 证书校验失败：" + host + "（" + joinMax(invalidRoutes, 3, "、") + "）",
                   joinLines(invalidLines), "probe_net");
        }

        std::vector<std::string> noteLines;
        for (const Json& a : dns.at("addresses").elements()) {
            const std::string note = a.at("note").str();
            if (!note.empty()) noteLines.push_back(a.at("ip").str() + "：" + note);
        }
        if (!noteLines.empty()) {
            c.info(area, host + " 解析到特殊地址：" + joinMax(noteLines, 1, "；"), joinLines(noteLines), "probe_net");
        }
    }
}

// ------------------------------------------------------------ probe_ipc

void anProbeIpc(const Json& d, Collector& c) {
    const std::string area = "本机通信";
    for (const Json& t : d.at("tests").elements()) {
        if (!(t.at("ok").isBool() && !t.at("ok").boolean())) continue;
        const std::string err = errText(t);
        std::vector<std::string> lines;
        if (!t.at("detail").str().empty()) lines.push_back(t.at("detail").str());
        c.high(area, "本机通信测试失败：" + t.at("name").str() + (err.empty() ? std::string() : "（" + err + "）"),
               joinLines(lines), "probe_ipc");
    }
    const Json& pc = d.at("process_create");
    if (pc.at("self_avg_ms").num() > 200.0) {
        c.warn(area, "创建子进程偏慢：平均 " + fmtD(pc.at("self_avg_ms").num(), 0) + " ms",
               "共 " + std::to_string(pc.at("runs").i64()) + " 次，启动自身平均 " + fmtD(pc.at("self_avg_ms").num(), 0) +
                   " ms，启动 cmd 平均 " + fmtD(pc.at("cmd_avg_ms").num(), 0) + " ms。进程创建被安全软件拦截检查时会变慢。",
               "probe_ipc");
    }
}

// ------------------------------------------------------------ 调度

typedef void (*SectionFn)(const Json&, Collector&);

struct SectionRule {
    const char* key;
    const char* zh;
    SectionFn fn;  // 可为空
};

const SectionRule kRules[] = {
    {"system", "系统信息", nullptr},
    {"products", "安全产品", anProducts},
    {"drivers", "驱动", anDrivers},
    {"minifilters", "过滤驱动", anMinifilters},
    {"network", "网络", anNetwork},
    {"certs", "根证书", anCerts},
    {"injection", "注入", anInjection},
    {"policy", "策略", anPolicy},
    {"processes", "进程", anProcesses},
    {"probe_canary", "诱饵进程", anCanary},
    {"probe_file", "文件探测", anProbeFile},
    {"probe_net", "网络探测", anProbeNet},
    {"probe_ipc", "本机通信", anProbeIpc},
};

void handleSection(const std::string& key, const std::string& zh, SectionFn fn, const Json& sec, Collector& c) {
    if (!sec.isObject()) return;
    const std::string status = sec.at("status").str();
    if (status != "ok") {
        std::string what = status == "timeout" ? "采集超时" : (status == "error" ? "采集失败" : "状态异常");
        std::string title = "「" + zh + "」" + what;
        if (status != "timeout" && status != "error")
            title += "（status=" + (status.empty() ? std::string("缺失") : status) + "）";
        std::string err = sec.at("error").str();
        c.warn(zh, title, (err.empty() ? std::string("没有给出错误说明。") : err) + "\n该段的分析已跳过，结论可能不完整。",
               key);
        return;
    }
    const Json& data = sec.at("data");
    if (fn) fn(data, c);
    if (data.at("needs_admin").boolean()) {
        c.info("权限", "「" + zh + "」因权限不足缺少部分数据，建议以管理员身份重新运行",
               "报告中该段标记了 needs_admin。", key);
    }
}

}  // namespace

Json analyze(const Json& report) {
    Collector c;
    const Json& sections = report.at("sections");
    for (const SectionRule& r : kRules) {
        handleSection(r.key, r.zh, r.fn, sections.at(r.key), c);
    }
    // 不认识的段也要检查状态
    for (const auto& m : sections.members()) {
        bool known = false;
        for (const SectionRule& r : kRules) {
            if (m.first == r.key) known = true;
        }
        if (!known) handleSection(m.first, m.first, nullptr, m.second, c);
    }
    return c.build();
}

}  // namespace ed
