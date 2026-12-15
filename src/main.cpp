// EnvDoctor 命令行入口。规格见 docs/dev-notes.md 的“命令行”一节。
#include "platform/win/win_common.h"
#include "platform/win/infra.h"
#include "platform/win/collectors.h"

#include <shellapi.h>

#include <cstdio>
#include <cstdlib>
#include <cwctype>
#include <exception>
#include <functional>

namespace ed {
namespace {

const char* kHelpText =
    "EnvDoctor - 环境诊断工具（只读）\n"
    "\n"
    "用法：envdoctor <命令> [选项]\n"
    "\n"
    "命令：\n"
    "  scan                 全机盘点：system products drivers minifilters network certs injection policy\n"
    "  proc                 指定进程检查，需要 --name 或 --pid\n"
    "  probe canary         诱饵进程自检\n"
    "  probe file           文件探测，需要 --dir 或 --sample\n"
    "  probe net            网络探测，需要 --url\n"
    "  probe ipc            本机通信探测\n"
    "  all                  scan + probe canary + probe ipc；给了 --name/--pid 则加 proc，\n"
    "                       给了 --dir/--sample 则加 probe file，给了 --url 则加 probe net\n"
    "  help, version        显示帮助或版本\n"
    "\n"
    "选项：\n"
    "  --out <路径>         输出位置。目录：在其中生成文件。以 .zip 结尾：生成 zip。默认当前目录\n"
    "  --all-drivers        盘点时包含微软签名的驱动和服务\n"
    "  --name <进程名>      可多次\n"
    "  --pid <N>            可多次\n"
    "  --no-hooks           进程检查时跳过钩子检测\n"
    "  --dir <目录>         文件探测的目录\n"
    "  --sample <文件>      要检查文件头的现有文件，可多次\n"
    "  --ext <.扩展名>      文件探测额外使用的扩展名，可多次\n"
    "  --url <网址>         可多次\n"
    "  --timeout <秒>       单个分段的超时，默认 180\n"
    "\n"
    "输出文件为 envdoctor-<计算机名>-<时间>.json 和同名 .html；all 命令或 --out 以 .zip 结尾时打成一个 zip。\n"
    "退出码：0 成功，1 用法错误，2 运行失败。\n";

enum class Cmd { Scan, Proc, ProbeCanary, ProbeFile, ProbeNet, ProbeIpc, All };
enum class Parsed { Run, Help, Version, UsageError };

struct Options {
    Cmd cmd = Cmd::Scan;
    std::string commandText;
    std::wstring out;
    bool allDrivers = false;
    bool noHooks = false;
    std::vector<std::wstring> names, samples, exts, urls;
    std::vector<DWORD> pids;
    std::wstring dir;
    unsigned timeoutSec = 180;
};

bool parsePid(const std::wstring& s, DWORD& out) {
    if (s.empty() || s.size() > 10) return false;
    unsigned long long v = 0;
    for (wchar_t c : s) {
        if (c < L'0' || c > L'9') return false;
        v = v * 10 + static_cast<unsigned>(c - L'0');
    }
    if (v == 0 || v > 0xFFFFFFFFull) return false;
    out = static_cast<DWORD>(v);
    return true;
}

Parsed parseArgs(const std::vector<std::wstring>& args, Options& o, std::string& err) {
    if (args.empty()) {
        err = "缺少命令";
        return Parsed::UsageError;
    }
    const std::wstring c = lowerW(args[0]);
    size_t i = 1;
    if (c == L"help" || c == L"--help" || c == L"-h" || c == L"/?") return Parsed::Help;
    if (c == L"version" || c == L"--version") return Parsed::Version;
    if (c == L"scan") {
        o.cmd = Cmd::Scan;
        o.commandText = "scan";
    } else if (c == L"proc") {
        o.cmd = Cmd::Proc;
        o.commandText = "proc";
    } else if (c == L"all") {
        o.cmd = Cmd::All;
        o.commandText = "all";
    } else if (c == L"probe") {
        if (args.size() < 2) {
            err = "probe 需要子命令：canary / file / net / ipc";
            return Parsed::UsageError;
        }
        const std::wstring sub = lowerW(args[1]);
        i = 2;
        if (sub == L"canary") o.cmd = Cmd::ProbeCanary;
        else if (sub == L"file") o.cmd = Cmd::ProbeFile;
        else if (sub == L"net") o.cmd = Cmd::ProbeNet;
        else if (sub == L"ipc") o.cmd = Cmd::ProbeIpc;
        else {
            err = "未知的 probe 子命令：" + utf8(args[1]);
            return Parsed::UsageError;
        }
        o.commandText = "probe " + utf8(sub);
    } else {
        err = "未知命令：" + utf8(args[0]);
        return Parsed::UsageError;
    }

    for (; i < args.size(); ++i) {
        std::wstring key = args[i];
        std::wstring inlineVal;
        bool hasInline = false;
        if (key.size() > 2 && key[0] == L'-' && key[1] == L'-') {
            size_t eq = key.find(L'=');
            if (eq != std::wstring::npos) {
                inlineVal = key.substr(eq + 1);
                key = key.substr(0, eq);
                hasInline = true;
            }
        }
        if (key == L"--all-drivers" || key == L"--no-hooks") {
            if (hasInline) {
                err = "选项 " + utf8(key) + " 不带值";
                return Parsed::UsageError;
            }
            if (key == L"--all-drivers") o.allDrivers = true;
            else o.noHooks = true;
            continue;
        }
        const bool known = key == L"--out" || key == L"--name" || key == L"--pid" || key == L"--dir" ||
                           key == L"--sample" || key == L"--ext" || key == L"--url" || key == L"--timeout";
        if (!known) {
            err = "未知选项：" + utf8(args[i]);
            return Parsed::UsageError;
        }
        std::wstring val;
        if (hasInline) {
            val = inlineVal;
        } else {
            if (i + 1 >= args.size()) {
                err = "选项 " + utf8(key) + " 缺少值";
                return Parsed::UsageError;
            }
            val = args[++i];
        }
        if (key == L"--out") o.out = val;
        else if (key == L"--name") o.names.push_back(val);
        else if (key == L"--dir") o.dir = val;
        else if (key == L"--sample") o.samples.push_back(val);
        else if (key == L"--ext") o.exts.push_back(val);
        else if (key == L"--url") o.urls.push_back(val);
        else if (key == L"--pid") {
            DWORD pid = 0;
            if (!parsePid(val, pid)) {
                err = "--pid 需要正整数：" + utf8(val);
                return Parsed::UsageError;
            }
            o.pids.push_back(pid);
        } else {
            DWORD t = 0;
            if (!parsePid(val, t) || t > 86400) {
                err = "--timeout 需要 1 到 86400 之间的秒数：" + utf8(val);
                return Parsed::UsageError;
            }
            o.timeoutSec = t;
        }
    }

    if (o.cmd == Cmd::Proc && o.names.empty() && o.pids.empty()) {
        err = "proc 命令需要 --name 或 --pid";
        return Parsed::UsageError;
    }
    if (o.cmd == Cmd::ProbeFile && o.dir.empty() && o.samples.empty()) {
        err = "probe file 需要 --dir 或 --sample";
        return Parsed::UsageError;
    }
    if (o.cmd == Cmd::ProbeNet && o.urls.empty()) {
        err = "probe net 需要 --url";
        return Parsed::UsageError;
    }
    return Parsed::Run;
}

// ---------------------------------------------------------------- 路径辅助

std::wstring fullPath(const std::wstring& p) {
    DWORD n = GetFullPathNameW(p.c_str(), 0, nullptr, nullptr);
    if (n == 0) return p;
    std::vector<wchar_t> buf(n + 1);
    DWORD m = GetFullPathNameW(p.c_str(), static_cast<DWORD>(buf.size()), buf.data(), nullptr);
    if (m == 0 || m >= buf.size()) return p;
    return std::wstring(buf.data(), m);
}

bool ensureDir(const std::wstring& path) {
    if (dirExists(path)) return true;
    for (size_t i = 1; i < path.size(); ++i) {
        if (path[i] == L'\\' || path[i] == L'/') CreateDirectoryW(path.substr(0, i).c_str(), nullptr);
    }
    CreateDirectoryW(path.c_str(), nullptr);
    return dirExists(path);
}

std::wstring joinPath(const std::wstring& a, const std::wstring& b) {
    if (!a.empty() && (a.back() == L'\\' || a.back() == L'/')) return a + b;
    return a + L"\\" + b;
}

std::wstring computerName() {
    wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD n = MAX_COMPUTERNAME_LENGTH + 1;
    std::wstring s;
    if (GetComputerNameW(buf, &n)) s.assign(buf, n);
    if (s.empty()) s = L"unknown";
    for (wchar_t& c : s) {
        if (c < 0x20 || std::wstring(L"\\/:*?\"<>|").find(c) != std::wstring::npos) c = L'_';
    }
    return s;
}

std::wstring timestamp() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d%02d%02d-%02d%02d%02d", st.wYear, st.wMonth, st.wDay, st.wHour,
                  st.wMinute, st.wSecond);
    return wide(buf);
}

const char* levelMark(const std::string& level) {
    if (level == "high") return "[高危]";
    if (level == "warn") return "[警告]";
    return "[信息]";
}

void writeStream(DWORD stdId, const std::string& text) {
    if (text.empty()) return;
    HANDLE h = GetStdHandle(stdId);
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return;
    DWORD mode = 0;
    if (GetConsoleMode(h, &mode)) {
        std::wstring w = wide(text);
        size_t pos = 0;
        while (pos < w.size()) {
            size_t n = w.size() - pos;
            if (n > 8192) {
                n = 8192;
                // 不要把代理对拆到两次写入里。
                if (w[pos + n - 1] >= 0xD800 && w[pos + n - 1] <= 0xDBFF) --n;
            }
            DWORD written = 0;
            if (!WriteConsoleW(h, w.data() + pos, static_cast<DWORD>(n), &written, nullptr) || written == 0) break;
            pos += written;
        }
    } else {
        size_t pos = 0;
        while (pos < text.size()) {
            const size_t remaining = text.size() - pos;
            const DWORD n = remaining > 65536 ? 65536u : static_cast<DWORD>(remaining);
            DWORD written = 0;
            if (!WriteFile(h, text.data() + pos, n, &written, nullptr) || written == 0) break;
            pos += written;
        }
    }
}

void printOut(const std::string& text) { writeStream(STD_OUTPUT_HANDLE, text); }

int realMain(const std::vector<std::wstring>& args) {
    Options o;
    std::string err;
    Parsed p = parseArgs(args, o, err);
    if (p == Parsed::Help) {
        printOut(kHelpText);
        return 0;
    }
    if (p == Parsed::Version) {
        printOut(std::string(kToolName) + " " + kToolVersion + "\n");
        return 0;
    }
    if (p == Parsed::UsageError) {
        writeStream(STD_ERROR_HANDLE, "用法错误：" + err + "\n\n" + kHelpText);
        return 1;
    }

    if (!isElevated()) logInfo("部分项目需要管理员权限，建议以管理员身份运行");
    initCom();

    Json report = Json::object();
    report["schema"] = kSchemaVersion;
    Json tool = Json::object();
    tool["name"] = kToolName;
    tool["version"] = kToolVersion;
    report["tool"] = tool;
    report["generated_at"] = nowIso8601();
    report["command"] = o.commandText;
    Json argArr = Json::array();
    for (size_t i = 1; i < args.size(); ++i) argArr.push(utf8(args[i]));
    report["arguments"] = argArr;
    report["sections"] = Json::object();

    const unsigned timeoutMs = o.timeoutSec * 1000u;
    const bool isAll = o.cmd == Cmd::All;
    const bool isScan = o.cmd == Cmd::Scan || isAll;
    const bool doProc = o.cmd == Cmd::Proc || (isAll && (!o.names.empty() || !o.pids.empty()));
    const bool doCanary = o.cmd == Cmd::ProbeCanary || isAll;
    const bool doIpc = o.cmd == Cmd::ProbeIpc || isAll;
    const bool doFile = o.cmd == Cmd::ProbeFile || (isAll && (!o.dir.empty() || !o.samples.empty()));
    const bool doNet = o.cmd == Cmd::ProbeNet || (isAll && !o.urls.empty());

    int executed = 0, succeeded = 0;
    auto run = [&](const char* name, const std::function<Json()>& fn) {
        Json sec = runSection(name, fn, timeoutMs);
        ++executed;
        if (sec.at("status").str() == "ok") ++succeeded;
        report["sections"][name] = sec;
    };

    if (isScan) {
        const bool allDrivers = o.allDrivers;
        run("system", [] { return collectSystem(); });
        run("products", [] { return collectProducts(); });
        run("drivers", [allDrivers] { return collectDrivers(allDrivers); });
        run("minifilters", [] { return collectMinifilters(); });
        run("network", [] { return collectNetwork(); });
        run("certs", [] { return collectCerts(); });
        run("injection", [] { return collectInjection(); });
        run("policy", [] { return collectPolicy(); });
    }
    if (doProc) {
        const std::vector<std::wstring> names = o.names;
        const std::vector<DWORD> pids = o.pids;
        const bool hooks = !o.noHooks;
        run("processes", [names, pids, hooks] { return collectProcesses(names, pids, hooks); });
    }
    if (doCanary) run("probe_canary", [] { return probeCanary(); });
    if (doIpc) run("probe_ipc", [] { return probeIpc(); });
    if (doFile) {
        const std::wstring dir = o.dir.empty() ? std::wstring() : fullPath(o.dir);
        std::vector<std::wstring> samples;
        for (const std::wstring& s : o.samples) samples.push_back(fullPath(s));
        const std::vector<std::wstring> exts = o.exts;
        run("probe_file", [dir, samples, exts] { return probeFile(dir, samples, exts); });
    }
    if (doNet) {
        const std::vector<std::wstring> urls = o.urls;
        run("probe_net", [urls] { return probeNet(urls); });
    }

    try {
        report["findings"] = analyze(report);
    } catch (const std::exception& e) {
        logInfo("分析失败：%s", e.what());
        report["findings"] = Json::array();
    }

    // ---- 输出 ----
    const std::wstring stem = L"envdoctor-" + computerName() + L"-" + timestamp();
    std::wstring zipPath, outDir;
    bool zipMode = isAll;
    if (endsWithNoCase(o.out, L".zip")) {
        zipMode = true;
        zipPath = fullPath(o.out);
        outDir = parentDir(zipPath);
    } else {
        outDir = fullPath(o.out.empty() ? std::wstring(L".") : o.out);
        if (zipMode) zipPath = joinPath(outDir, stem + L".zip");
    }
    if (!outDir.empty() && !ensureDir(outDir)) {
        writeStream(STD_ERROR_HANDLE, "无法创建输出目录：" + utf8(outDir) + "\n");
        return 2;
    }

    const std::string jsonText = report.dump(2);
    std::string htmlText;
    try {
        htmlText = renderHtml(report);
    } catch (const std::exception& e) {
        logInfo("生成 HTML 报告失败：%s", e.what());
    }

    std::vector<std::wstring> written;
    try {
        if (zipMode) {
            std::vector<ZipEntry> entries;
            ZipEntry je;
            je.name = utf8(stem) + ".json";
            je.data = jsonText;
            entries.push_back(je);
            if (!htmlText.empty()) {
                ZipEntry he;
                he.name = utf8(stem) + ".html";
                he.data = htmlText;
                entries.push_back(he);
            }
            if (!writeFileBytes(zipPath, buildZip(entries))) throw std::runtime_error("写入失败：" + utf8(zipPath));
            written.push_back(zipPath);
        } else {
            const std::wstring jp = joinPath(outDir, stem + L".json");
            if (!writeFileBytes(jp, jsonText)) throw std::runtime_error("写入失败：" + utf8(jp));
            written.push_back(jp);
            if (!htmlText.empty()) {
                const std::wstring hp = joinPath(outDir, stem + L".html");
                if (!writeFileBytes(hp, htmlText)) throw std::runtime_error("写入失败：" + utf8(hp));
                written.push_back(hp);
            }
        }
    } catch (const std::exception& e) {
        writeStream(STD_ERROR_HANDLE, std::string("输出文件失败：") + e.what() + "\n");
        return 2;
    }

    // ---- 控制台摘要 ----
    const Json& findings = report.at("findings");
    std::string summary = "\n共 " + std::to_string(findings.size()) + " 条发现：\n";
    for (const Json& f : findings.elements()) {
        summary += std::string(levelMark(f.at("level").str())) + " " + f.at("area").str() + "：" +
                   f.at("title").str() + "\n";
    }
    for (const std::wstring& w : written) summary += "输出文件：" + utf8(w) + "\n";
    printOut(summary);

    return (executed > 0 && succeeded == 0) ? 2 : 0;
}

}  // namespace

static void printErr(const std::string& text) { writeStream(STD_ERROR_HANDLE, text); }

}  // namespace ed

int main() {
    int argc = 0;
    LPWSTR* argvW = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argvW) ExitProcess(2);
    std::vector<std::wstring> args;
    for (int i = 1; i < argc; ++i) args.push_back(argvW[i]);
    LocalFree(argvW);

    if (!args.empty() && args[0] == L"__canary") {
        std::vector<std::wstring> rest(args.begin() + 1, args.end());
        return ed::canaryChildMain(rest);
    }

    int rc = 2;
    try {
        rc = ed::realMain(args);
    } catch (const std::exception& e) {
        ed::printErr(std::string("运行失败：") + e.what() + "\n");
        rc = 2;
    }
    // 超时被放弃的工作线程可能仍在运行，立即退出。
    ExitProcess(static_cast<UINT>(rc));
}
