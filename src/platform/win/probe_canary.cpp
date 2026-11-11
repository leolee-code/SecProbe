// 诱饵进程自检：以隐藏子命令重新启动工具自身，子进程做准备动作后自查，
// 把 ProcessRecord 写到临时文件，父进程读回汇总。
#include "platform/win/win_common.h"

#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include "platform/win/collectors.h"
#include "platform/win/infra.h"

namespace ed {

namespace {

std::string errText(const char* what, DWORD code) {
    return std::string(what) + "：" + winErrorMessage(code) + " (" + std::to_string(code) + ")";
}

Json runChild(const std::wstring& self, const wchar_t* kind, const std::wstring& outfile) {
    Json c = Json::object();
    c["kind"] = utf8(kind);
    c["ok"] = false;
    c["error"] = nullptr;
    c["create_ms"] = 0.0;
    c["exit_code"] = nullptr;
    c["process"] = nullptr;

    DeleteFileW(outfile.c_str());   // 清掉可能残留的同名文件（不存在时失败无妨）
    std::wstring cmd = L"\"" + self + L"\" __canary " + kind + L" \"" + outfile + L"\"";
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());   // CreateProcessW 要求可写缓冲区
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    Stopwatch sw;
    BOOL created = CreateProcessW(self.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                                  nullptr, &si, &pi);
    double createMs = sw.ms();
    c["create_ms"] = createMs;
    if (!created) {
        c["error"] = errText("启动诱饵进程失败", GetLastError());
        return c;
    }
    UniqueHandle hProc(pi.hProcess);
    UniqueHandle hThread(pi.hThread);

    std::string error;
    // 子进程要对自己加载的每个模块做签名校验，有实时扫描的机器上可能较慢，留足时间。
    DWORD w = WaitForSingleObject(hProc.get(), 60000);
    if (w == WAIT_TIMEOUT) {
        // 诱饵是本工具自己启动的子进程，超时后结束它以免残留。
        error = "诱饵进程 60 秒内没有结束";
        TerminateProcess(hProc.get(), 4);
        WaitForSingleObject(hProc.get(), 2000);
    } else if (w != WAIT_OBJECT_0) {
        error = errText("等待诱饵进程失败", GetLastError());
    }
    DWORD code = 0;
    if (GetExitCodeProcess(hProc.get(), &code) && code != STILL_ACTIVE) c["exit_code"] = static_cast<int64_t>(code);

    std::string content;
    bool parsed = false;
    if (readFileBytes(outfile, content) && !content.empty()) {
        try {
            c["process"] = Json::parse(content);
            parsed = true;
        } catch (const std::exception& ex) {
            if (error.empty()) error = std::string("解析诱饵进程结果失败：") + ex.what();
        }
    } else if (error.empty()) {
        error = "诱饵进程没有写出结果文件";
    }
    DeleteFileW(outfile.c_str());

    if (error.empty() && code != 0) error = "诱饵进程退出码 " + std::to_string(code);
    c["ok"] = error.empty() && parsed && code == 0;
    if (!error.empty()) c["error"] = error;
    return c;
}

void pumpMessages(DWORD totalMs) {
    Stopwatch sw;
    for (;;) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) return;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        double elapsed = sw.ms();
        if (elapsed >= totalMs) return;
        DWORD remain = static_cast<DWORD>(totalMs - elapsed) + 1;
        MsgWaitForMultipleObjects(0, nullptr, FALSE, remain, QS_ALLINPUT);
    }
}

void doGui() {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    const wchar_t* cls = L"EnvDoctorCanaryWindow";
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = inst;
    wc.lpszClassName = cls;
    ATOM atom = RegisterClassExW(&wc);
    HWND hwnd = nullptr;
    if (atom) {
        hwnd = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, cls, L"EnvDoctor", WS_POPUP, -32000, -32000, 1, 1,
                               nullptr, nullptr, inst, nullptr);
    }
    if (hwnd) ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    pumpMessages(1500);
    if (hwnd) {
        DestroyWindow(hwnd);
        pumpMessages(50);
    }
    if (atom) UnregisterClassW(cls, inst);
}

// 网络准备：本机回环自连一次。套接字和 Winsock 在自查完成后再释放，
// 以免随网络库加载的组件在自查前被卸载。
struct NetState {
    bool started = false;
    SOCKET listener = INVALID_SOCKET, client = INVALID_SOCKET, accepted = INVALID_SOCKET;
    ~NetState() {
        if (accepted != INVALID_SOCKET) closesocket(accepted);
        if (client != INVALID_SOCKET) closesocket(client);
        if (listener != INVALID_SOCKET) closesocket(listener);
        if (started) WSACleanup();
    }
};

void doNet(NetState& ns) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;
    ns.started = true;
    ns.listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ns.listener == INVALID_SOCKET) return;
    sockaddr_in addr;
    ZeroMemory(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(ns.listener, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) return;
    if (listen(ns.listener, 1) != 0) return;
    int len = sizeof(addr);
    if (getsockname(ns.listener, reinterpret_cast<sockaddr*>(&addr), &len) != 0) return;
    ns.client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ns.client == INVALID_SOCKET) return;
    if (connect(ns.client, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) return;
    ns.accepted = accept(ns.listener, nullptr, nullptr);
}

}  // namespace

Json probeCanary() {
    std::wstring self = selfPath();
    if (self.empty()) throw std::runtime_error("取不到工具自身路径");
    std::wstring tmp = tempDir();
    const wchar_t* kinds[] = {L"console", L"gui", L"net"};
    DWORD myPid = GetCurrentProcessId();

    Json data = Json::object();
    Json children = Json::array();
    Json notes = Json::array();

    // 汇总用的有序容器
    struct Injected {
        Json file;
        std::vector<std::string> seenIn;
    };
    std::vector<Injected> injected;
    std::map<std::wstring, size_t> injectedIndex;
    int64_t hookedTotal = 0;
    std::vector<std::pair<Json, int64_t>> owners;   // target_module（字符串或 null）→ 数量

    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); ++i) {
        std::wstring outfile = tmp + L"\\envdoctor-canary-" + std::to_wstring(myPid) + L"-" +
                               std::to_wstring(i) + L".json";
        Json child = runChild(self, kinds[i], outfile);
        std::string kind = utf8(kinds[i]);
        const Json& proc = child.at("process");
        if (proc.isObject()) {
            for (const Json& m : proc.at("modules").elements()) {
                std::string cat = m.at("category").str();
                if (cat != "third_party" && cat != "unknown") continue;
                const Json& file = m.at("file");
                std::wstring key = lowerW(wide(file.at("path").str()));
                if (key.empty()) continue;
                auto it = injectedIndex.find(key);
                size_t idx;
                if (it == injectedIndex.end()) {
                    idx = injected.size();
                    injectedIndex.emplace(key, idx);
                    Injected inj;
                    inj.file = file;
                    injected.push_back(std::move(inj));
                } else {
                    idx = it->second;
                }
                std::vector<std::string>& seen = injected[idx].seenIn;
                bool dup = false;
                for (const std::string& s : seen) dup = dup || s == kind;
                if (!dup) seen.push_back(kind);
            }
            const Json& hooked = proc.at("hooks").at("hooked");
            for (const Json& h : hooked.elements()) {
                ++hookedTotal;
                const Json& tm = h.at("target_module");
                Json key = tm.isString() ? Json(tm.str()) : Json(nullptr);
                bool found = false;
                for (auto& o : owners) {
                    bool same = (o.first.isNull() && key.isNull()) ||
                                (o.first.isString() && key.isString() && o.first.str() == key.str());
                    if (same) {
                        ++o.second;
                        found = true;
                        break;
                    }
                }
                if (!found) owners.emplace_back(key, 1);
            }
        }
        if (!child.at("ok").boolean()) notes.push(kind + " 诱饵进程：" + child.at("error").str("失败"));
        children.push(std::move(child));
    }

    data["children"] = std::move(children);
    Json inj = Json::array();
    for (Injected& x : injected) {
        Json e = Json::object();
        e["file"] = std::move(x.file);
        Json seen = Json::array();
        for (const std::string& s : x.seenIn) seen.push(s);
        e["seen_in"] = std::move(seen);
        inj.push(std::move(e));
    }
    data["injected"] = std::move(inj);
    data["hooked_functions"] = hookedTotal;
    Json ho = Json::array();
    for (auto& o : owners) {
        Json e = Json::object();
        e["target_module"] = o.first;
        e["count"] = o.second;
        ho.push(std::move(e));
    }
    data["hook_owners"] = std::move(ho);
    if (notes.size() > 0) data["notes"] = std::move(notes);
    return data;
}

int canaryChildMain(const std::vector<std::wstring>& args) {
    if (args.empty()) return 1;
    const std::wstring& kind = args[0];
    if (kind == L"noop") return 0;
    if (args.size() < 2 || args[1].empty()) return 1;
    if (kind != L"console" && kind != L"gui" && kind != L"net") return 1;

    try {
        NetState ns;
        if (kind == L"console") {
            Sleep(1500);
        } else if (kind == L"gui") {
            doGui();
        } else {
            doNet(ns);
            Sleep(1000);
        }
        Json rec = inspectProcess(GetCurrentProcessId(), true);
        if (!writeFileBytes(args[1], rec.dump(-1))) return 3;
        return 0;
    } catch (...) {
        return 3;
    }
}

}  // namespace ed
