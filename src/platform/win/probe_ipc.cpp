// 本机通信探测：回环 TCP、命名管道、共享内存、进程创建、进程打开与读内存。
// 每项独立计时，失败不影响其他项。
#include "platform/win/win_common.h"
#include "platform/win/collectors.h"

#include <cmath>
#include <cstring>
#include <functional>
#include <stdexcept>

namespace ed {
namespace {

constexpr int kRuns = 5;
constexpr DWORD kWaitMs = 10000;
constexpr DWORD kIoTimeoutMs = 5000;

double round3(double v) { return std::floor(v * 1000.0 + 0.5) / 1000.0; }

struct TestOut {
    bool ok = true;
    DWORD code = 0;
    std::string detail;
};

TestOut passOut(const std::string& detail) {
    TestOut r;
    r.detail = detail;
    return r;
}

TestOut failOut(DWORD code, const std::string& detail) {
    TestOut r;
    r.ok = false;
    r.code = code;
    r.detail = detail;
    return r;
}

Json runTest(const char* name, const std::function<TestOut()>& fn) {
    Stopwatch sw;
    TestOut r;
    try {
        r = fn();
    } catch (const std::exception& e) {
        r = failOut(0, std::string("内部异常：") + e.what());
    }
    double ms = sw.ms();
    Json j = Json::object();
    j["name"] = name;
    j["ok"] = r.ok;
    j["ms"] = round3(ms);
    j["error_code"] = static_cast<int64_t>(r.ok ? 0 : r.code);
    std::string err;
    if (!r.ok) err = r.code != 0 ? winErrorMessage(r.code) : r.detail;
    j["error"] = err;
    j["detail"] = r.detail;
    return j;
}

std::string pattern(size_t n, unsigned char seed) {
    std::string s(n, '\0');
    for (size_t i = 0; i < n; ++i) s[i] = static_cast<char>(static_cast<unsigned char>((i * 31 + seed) & 0xFF));
    return s;
}

// ---------------------------------------------------------------- 套接字

struct SockGuard {
    SOCKET s = INVALID_SOCKET;
    ~SockGuard() {
        if (s != INVALID_SOCKET) closesocket(s);
    }
};

bool sendAll(SOCKET s, const std::string& data, DWORD& err) {
    size_t done = 0;
    while (done < data.size()) {
        int n = send(s, data.data() + done, static_cast<int>(data.size() - done), 0);
        if (n == SOCKET_ERROR) {
            err = static_cast<DWORD>(WSAGetLastError());
            return false;
        }
        if (n == 0) {
            err = 0;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

bool recvAll(SOCKET s, std::string& out, size_t want, DWORD& err) {
    out.clear();
    std::string buf(want, '\0');
    size_t done = 0;
    while (done < want) {
        int n = recv(s, &buf[done], static_cast<int>(want - done), 0);
        if (n == SOCKET_ERROR) {
            err = static_cast<DWORD>(WSAGetLastError());
            return false;
        }
        if (n == 0) {
            err = 0;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    out = buf;
    return true;
}

// 等待套接字可写（连接完成）或可读（有连接可 accept），返回 0 成功，否则为错误码。
DWORD waitSocket(SOCKET s, bool forWrite) {
    fd_set set, ex;
    FD_ZERO(&set);
    FD_ZERO(&ex);
    FD_SET(s, &set);
    FD_SET(s, &ex);
    timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    int r = forWrite ? select(0, nullptr, &set, &ex, &tv) : select(0, &set, nullptr, &ex, &tv);
    if (r == SOCKET_ERROR) return static_cast<DWORD>(WSAGetLastError());
    if (r == 0) return static_cast<DWORD>(WSAETIMEDOUT);
    int soerr = 0;
    int len = static_cast<int>(sizeof(soerr));
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soerr), &len) == 0 && soerr != 0) {
        return static_cast<DWORD>(soerr);
    }
    if (FD_ISSET(s, &ex) && !FD_ISSET(s, &set)) return static_cast<DWORD>(WSAECONNREFUSED);
    return 0;
}

TestOut loopbackTcp(int family, int wsaStartupResult) {
    if (wsaStartupResult != 0) return failOut(static_cast<DWORD>(wsaStartupResult), "WSAStartup 失败");

    sockaddr_storage addr;
    std::memset(&addr, 0, sizeof(addr));
    int addrLen = 0;
    if (family == AF_INET) {
        sockaddr_in* a = reinterpret_cast<sockaddr_in*>(&addr);
        a->sin_family = AF_INET;
        a->sin_port = 0;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addrLen = static_cast<int>(sizeof(sockaddr_in));
    } else {
        sockaddr_in6* a = reinterpret_cast<sockaddr_in6*>(&addr);
        a->sin6_family = AF_INET6;
        a->sin6_port = 0;
        a->sin6_addr.s6_addr[15] = 1;   // ::1
        addrLen = static_cast<int>(sizeof(sockaddr_in6));
    }

    SockGuard listener;
    listener.s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (listener.s == INVALID_SOCKET) return failOut(static_cast<DWORD>(WSAGetLastError()), "失败于 socket(监听)");
    if (bind(listener.s, reinterpret_cast<sockaddr*>(&addr), addrLen) == SOCKET_ERROR) {
        return failOut(static_cast<DWORD>(WSAGetLastError()), "失败于 bind");
    }
    sockaddr_storage bound;
    std::memset(&bound, 0, sizeof(bound));
    int boundLen = static_cast<int>(sizeof(bound));
    if (getsockname(listener.s, reinterpret_cast<sockaddr*>(&bound), &boundLen) == SOCKET_ERROR) {
        return failOut(static_cast<DWORD>(WSAGetLastError()), "失败于 getsockname");
    }
    unsigned port = family == AF_INET ? ntohs(reinterpret_cast<sockaddr_in*>(&bound)->sin_port)
                                      : ntohs(reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
    if (listen(listener.s, 1) == SOCKET_ERROR) return failOut(static_cast<DWORD>(WSAGetLastError()), "失败于 listen");

    SockGuard client;
    client.s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (client.s == INVALID_SOCKET) return failOut(static_cast<DWORD>(WSAGetLastError()), "失败于 socket(客户端)");
    u_long nb = 1;
    if (ioctlsocket(client.s, FIONBIO, &nb) == SOCKET_ERROR) {
        return failOut(static_cast<DWORD>(WSAGetLastError()), "失败于 ioctlsocket(非阻塞)");
    }
    // 连接目标用实际绑定的地址（含端口）。
    if (connect(client.s, reinterpret_cast<sockaddr*>(&bound), boundLen) == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e != WSAEWOULDBLOCK) return failOut(static_cast<DWORD>(e), "失败于 connect");
        DWORD w = waitSocket(client.s, true);
        if (w != 0) return failOut(w, "失败于 connect（等待完成）");
    }
    nb = 0;
    if (ioctlsocket(client.s, FIONBIO, &nb) == SOCKET_ERROR) {
        return failOut(static_cast<DWORD>(WSAGetLastError()), "失败于 ioctlsocket(恢复阻塞)");
    }

    DWORD w = waitSocket(listener.s, false);
    if (w != 0) return failOut(w, "失败于 accept（等待连接）");
    SockGuard server;
    server.s = accept(listener.s, nullptr, nullptr);
    if (server.s == INVALID_SOCKET) return failOut(static_cast<DWORD>(WSAGetLastError()), "失败于 accept");

    DWORD timeout = kIoTimeoutMs;
    SOCKET both[2] = {client.s, server.s};
    for (SOCKET s : both) {
        if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) ==
                SOCKET_ERROR ||
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) ==
                SOCKET_ERROR) {
            return failOut(static_cast<DWORD>(WSAGetLastError()), "失败于 setsockopt(超时)");
        }
    }

    const std::string a = pattern(1024, 1), b = pattern(1024, 77);
    DWORD err = 0;
    std::string got;
    if (!sendAll(client.s, a, err)) return failOut(err, "失败于 send(客户端到服务端)");
    if (!recvAll(server.s, got, a.size(), err)) return failOut(err, "失败于 recv(服务端)");
    if (got != a) return failOut(0, "服务端收到的数据与发送的不一致");
    if (!sendAll(server.s, b, err)) return failOut(err, "失败于 send(服务端到客户端)");
    if (!recvAll(client.s, got, b.size(), err)) return failOut(err, "失败于 recv(客户端)");
    if (got != b) return failOut(0, "客户端收到的数据与发送的不一致");
    return passOut("端口 " + std::to_string(port) + "，双向各 1024 字节校验通过");
}

// ---------------------------------------------------------------- 命名管道

TestOut namedPipeTest() {
    const std::wstring name = L"\\\\.\\pipe\\envdoctor_probe_" + std::to_wstring(GetCurrentProcessId());
    UniqueHandle server(CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX,
                                         PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096,
                                         kIoTimeoutMs, nullptr));
    if (!server.valid()) return failOut(GetLastError(), "失败于 CreateNamedPipeW");
    UniqueHandle client(CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
    if (!client.valid()) return failOut(GetLastError(), "失败于 CreateFileW(客户端)");
    if (!ConnectNamedPipe(server.get(), nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_PIPE_CONNECTED) return failOut(e, "失败于 ConnectNamedPipe");
    }

    const std::string a = "ping from client 0123456789";
    const std::string b = "pong from server 9876543210 abc";
    char buf[128];
    DWORD n = 0;
    if (!WriteFile(client.get(), a.data(), static_cast<DWORD>(a.size()), &n, nullptr) || n != a.size()) {
        return failOut(GetLastError(), "失败于 WriteFile(客户端)");
    }
    size_t got = 0;
    while (got < a.size()) {
        if (!ReadFile(server.get(), buf + got, static_cast<DWORD>(a.size() - got), &n, nullptr) || n == 0) {
            return failOut(GetLastError(), "失败于 ReadFile(服务端)");
        }
        got += n;
    }
    if (std::memcmp(buf, a.data(), a.size()) != 0) return failOut(0, "服务端读到的消息与发送的不一致");
    if (!WriteFile(server.get(), b.data(), static_cast<DWORD>(b.size()), &n, nullptr) || n != b.size()) {
        return failOut(GetLastError(), "失败于 WriteFile(服务端)");
    }
    got = 0;
    while (got < b.size()) {
        if (!ReadFile(client.get(), buf + got, static_cast<DWORD>(b.size() - got), &n, nullptr) || n == 0) {
            return failOut(GetLastError(), "失败于 ReadFile(客户端)");
        }
        got += n;
    }
    if (std::memcmp(buf, b.data(), b.size()) != 0) return failOut(0, "客户端读到的消息与发送的不一致");
    return passOut("管道双向消息校验通过");
}

// ---------------------------------------------------------------- 共享内存

struct ViewGuard {
    void* p = nullptr;
    ~ViewGuard() {
        if (p) UnmapViewOfFile(p);
    }
};

TestOut sharedMemoryTest() {
    const std::wstring name = L"Local\\envdoctor_probe_shm_" + std::to_wstring(GetCurrentProcessId());
    const DWORD size = 4096;
    UniqueHandle h1(CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, size, name.c_str()));
    if (!h1.valid()) return failOut(GetLastError(), "失败于 CreateFileMappingW");
    UniqueHandle h2(OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name.c_str()));
    if (!h2.valid()) return failOut(GetLastError(), "失败于 OpenFileMappingW");
    ViewGuard v1, v2;
    v1.p = MapViewOfFile(h1.get(), FILE_MAP_ALL_ACCESS, 0, 0, size);
    if (!v1.p) return failOut(GetLastError(), "失败于 MapViewOfFile(创建方)");
    v2.p = MapViewOfFile(h2.get(), FILE_MAP_ALL_ACCESS, 0, 0, size);
    if (!v2.p) return failOut(GetLastError(), "失败于 MapViewOfFile(打开方)");

    const std::string a = pattern(size, 5), b = pattern(size, 200);
    std::memcpy(v1.p, a.data(), size);
    if (std::memcmp(v2.p, a.data(), size) != 0) return failOut(0, "打开方读到的数据与创建方写入的不一致");
    std::memcpy(v2.p, b.data(), size);
    if (std::memcmp(v1.p, b.data(), size) != 0) return failOut(0, "创建方读到的数据与打开方写入的不一致");
    return passOut("两个映射视图双向读写 4096 字节校验通过");
}

// ---------------------------------------------------------------- 进程

// 启动 exe（cmdline 是完整命令行），等到退出，返回耗时。
bool runAndWait(const std::wstring& exe, const std::wstring& cmdline, double& ms, DWORD& err, std::string& why) {
    std::vector<wchar_t> cmd(cmdline.begin(), cmdline.end());
    cmd.push_back(L'\0');
    STARTUPINFOW si;
    std::memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    std::memset(&pi, 0, sizeof(pi));
    Stopwatch sw;
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si,
                        &pi)) {
        err = GetLastError();
        why = "CreateProcessW 失败";
        return false;
    }
    UniqueHandle proc(pi.hProcess), thread(pi.hThread);
    DWORD w = WaitForSingleObject(proc.get(), kWaitMs);
    ms = sw.ms();
    if (w == WAIT_TIMEOUT) {
        err = ERROR_TIMEOUT;
        why = "等待进程退出超时（10 秒）";
        return false;
    }
    if (w != WAIT_OBJECT_0) {
        err = GetLastError();
        why = "等待进程退出失败";
        return false;
    }
    DWORD code = 0;
    if (!GetExitCodeProcess(proc.get(), &code)) {
        err = GetLastError();
        why = "GetExitCodeProcess 失败";
        return false;
    }
    if (code != 0) {
        err = 0;
        why = "进程退出码为 " + std::to_string(code);
        return false;
    }
    return true;
}

// 跑 kRuns 次，返回是否全部成功；avg 为成功次数的平均耗时。
bool runMany(const std::wstring& exe, const std::wstring& cmdline, double& avg, DWORD& err, std::string& why) {
    double sum = 0;
    int okCount = 0;
    avg = 0;
    for (int i = 0; i < kRuns; ++i) {
        double ms = 0;
        if (!runAndWait(exe, cmdline, ms, err, why)) {
            if (okCount > 0) avg = sum / okCount;
            return false;
        }
        sum += ms;
        ++okCount;
    }
    avg = sum / okCount;
    return true;
}

std::wstring selfCommandLine() { return L"\"" + selfPath() + L"\" __canary noop x"; }

TestOut createProcessTest(double& selfAvg, double& cmdAvg) {
    std::wstring self = selfPath();
    DWORD err = 0;
    std::string why;
    bool allOk = true;
    DWORD firstErr = 0;
    std::string firstWhy;

    if (!runMany(self, selfCommandLine(), selfAvg, err, why)) {
        allOk = false;
        firstErr = err;
        firstWhy = "启动工具自身：" + why;
    }
    const std::wstring cmdExe = systemDir() + L"\\cmd.exe";
    if (!runMany(cmdExe, L"\"" + cmdExe + L"\" /c exit", cmdAvg, err, why)) {
        if (allOk) {
            firstErr = err;
            firstWhy = "启动 cmd.exe：" + why;
        }
        allOk = false;
    }
    char buf[96];
    std::snprintf(buf, sizeof(buf), "各 %d 次，自身平均 %.1f ms，cmd.exe 平均 %.1f ms", kRuns, selfAvg, cmdAvg);
    if (!allOk) return failOut(firstErr, firstWhy + "；" + buf);
    return passOut(buf);
}

TestOut openProcessTest() {
    std::wstring self = selfPath();
    std::wstring cmdline = selfCommandLine();
    std::vector<wchar_t> cmd(cmdline.begin(), cmdline.end());
    cmd.push_back(L'\0');
    STARTUPINFOW si;
    std::memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    std::memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(self.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr,
                        nullptr, &si, &pi)) {
        return failOut(GetLastError(), "失败于 CreateProcessW(挂起)");
    }
    UniqueHandle proc(pi.hProcess), thread(pi.hThread);

    TestOut result = passOut("");
    do {
        UniqueHandle opened(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pi.dwProcessId));
        if (!opened.valid()) {
            result = failOut(GetLastError(), "失败于 OpenProcess");
            break;
        }
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) {
            result = failOut(GetLastError(), "失败于 GetModuleHandleW(ntdll.dll)");
            break;
        }
        unsigned char buf[2] = {0, 0};
        SIZE_T read = 0;
        if (!ReadProcessMemory(opened.get(), ntdll, buf, sizeof(buf), &read)) {
            result = failOut(GetLastError(), "失败于 ReadProcessMemory");
            break;
        }
        if (read != sizeof(buf) || buf[0] != 'M' || buf[1] != 'Z') {
            result = failOut(0, "读到的内容不是 MZ（实际读取 " + std::to_string(static_cast<unsigned long long>(read)) +
                                    " 字节）：" + hexBytes(buf, sizeof(buf)));
            break;
        }
        result = passOut("以查询和读内存权限打开挂起的子进程，ntdll 基址处读到 MZ");
    } while (false);

    // 无论结果如何都让子进程恢复运行并自行退出，不终止它。
    DWORD resumed = ResumeThread(thread.get());
    if (resumed == static_cast<DWORD>(-1)) {
        if (result.ok) result = failOut(GetLastError(), "失败于 ResumeThread");
        return result;
    }
    DWORD w = WaitForSingleObject(proc.get(), kWaitMs);
    if (w != WAIT_OBJECT_0 && result.ok) {
        result = failOut(w == WAIT_TIMEOUT ? static_cast<DWORD>(ERROR_TIMEOUT) : GetLastError(),
                         "等待子进程退出失败或超时");
    }
    return result;
}

struct WsaGuard {
    int result;
    WsaGuard() {
        WSADATA d;
        result = WSAStartup(MAKEWORD(2, 2), &d);
    }
    ~WsaGuard() {
        if (result == 0) WSACleanup();
    }
};

}  // namespace

Json probeIpc() {
    WsaGuard wsa;
    double selfAvg = 0, cmdAvg = 0;
    Json tests = Json::array();
    tests.push(runTest("loopback_tcp_v4", [&]() { return loopbackTcp(AF_INET, wsa.result); }));
    tests.push(runTest("loopback_tcp_v6", [&]() { return loopbackTcp(AF_INET6, wsa.result); }));
    tests.push(runTest("named_pipe", []() { return namedPipeTest(); }));
    tests.push(runTest("shared_memory", []() { return sharedMemoryTest(); }));
    tests.push(runTest("create_process", [&]() { return createProcessTest(selfAvg, cmdAvg); }));
    tests.push(runTest("open_process", []() { return openProcessTest(); }));

    Json pc = Json::object();
    pc["runs"] = kRuns;
    pc["self_avg_ms"] = round3(selfAvg);
    pc["cmd_avg_ms"] = round3(cmdAvg);

    Json data = Json::object();
    data["tests"] = tests;
    data["process_create"] = pc;
    return data;
}

}  // namespace ed
