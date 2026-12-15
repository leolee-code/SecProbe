// COM 初始化与分段执行：每段在独立工作线程里运行，带超时。
#include "platform/win/win_common.h"

#include <objbase.h>
#include <process.h>

#include <exception>
#include <memory>
#include <string>

#include "platform/win/infra.h"

namespace ed {

namespace {

// 工作线程与调用方共享的状态。由 shared_ptr 持有：超时后调用方先返回，
// 工作线程仍持有一份引用，结束时才释放，因此不会访问已释放的内存。
struct SectionState {
    std::function<Json()> fn;   // 复制一份，调用方的 fn 在超时返回后可能已销毁
    bool ok = false;
    Json data;
    std::string error;
};

unsigned __stdcall sectionThread(void* param) {
    // param 是 new 出来的 shared_ptr，由本线程负责释放。
    std::unique_ptr<std::shared_ptr<SectionState>> holder(static_cast<std::shared_ptr<SectionState>*>(param));
    SectionState& st = **holder;

    const HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    try {
        if (FAILED(hrInit)) {
            st.error = "工作线程初始化 COM 失败：" + hresultMessage(hrInit);
        } else {
            st.data = st.fn();
            st.ok = true;
        }
    } catch (const std::exception& e) {
        try {
            st.error = e.what();
            if (st.error.empty()) st.error = "未知错误";
        } catch (...) {
        }
        st.ok = false;
    } catch (...) {
        try {
            st.error = "未知异常";
        } catch (...) {
        }
        st.ok = false;
    }
    if (SUCCEEDED(hrInit)) CoUninitialize();
    return 0;
}

Json makeSection(const char* status, double elapsedMs, const std::string* error, Json data) {
    Json s = Json::object();
    s["status"] = status;
    s["elapsed_ms"] = static_cast<int64_t>(elapsedMs + 0.5);
    if (error != nullptr) {
        s["error"] = *error;
    } else {
        s["error"] = nullptr;
    }
    s["data"] = std::move(data);
    return s;
}

}  // namespace

void initCom() {
    const HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        logInfo("初始化 COM 失败：%s", hresultMessage(hr).c_str());
        return;
    }
    const HRESULT hrSec = CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                                               RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
    if (FAILED(hrSec) && hrSec != RPC_E_TOO_LATE) {
        logInfo("设置 COM 安全级别失败：%s", hresultMessage(hrSec).c_str());
    }
}

Json runSection(const std::string& name, const std::function<Json()>& fn, unsigned timeoutMs) {
    logInfo("[%s] 开始", name.c_str());
    Stopwatch sw;

    std::shared_ptr<SectionState> state;
    std::shared_ptr<SectionState>* param = nullptr;
    try {
        state = std::make_shared<SectionState>();
        state->fn = fn;
        param = new std::shared_ptr<SectionState>(state);
    } catch (const std::exception& e) {
        const std::string err = std::string("准备工作线程失败：") + e.what();
        logInfo("[%s] 失败：%s", name.c_str(), err.c_str());
        return makeSection("error", sw.ms(), &err, Json(nullptr));
    }

    // 只预留 4MB 栈地址空间，按需提交。
    unsigned tid = 0;
    uintptr_t raw = _beginthreadex(nullptr, 4u * 1024 * 1024, sectionThread, param,
                                   STACK_SIZE_PARAM_IS_A_RESERVATION, &tid);
    if (raw == 0) {
        DWORD code = GetLastError();
        if (code == 0) code = ERROR_NOT_ENOUGH_MEMORY;
        delete param;
        const std::string err =
            "创建工作线程失败：" + winErrorMessage(code) + " (" + std::to_string(code) + ")";
        logInfo("[%s] 失败：%s", name.c_str(), err.c_str());
        return makeSection("error", sw.ms(), &err, Json(nullptr));
    }
    UniqueHandle thread(reinterpret_cast<HANDLE>(raw));

    const DWORD wait = WaitForSingleObject(thread.get(), timeoutMs == 0 ? INFINITE : static_cast<DWORD>(timeoutMs));
    const double elapsed = sw.ms();

    if (wait == WAIT_OBJECT_0) {
        // 线程已结束，读取共享状态不存在竞争。
        if (state->ok) {
            logInfo("[%s] 完成，耗时 %.1f 秒", name.c_str(), elapsed / 1000.0);
            return makeSection("ok", elapsed, nullptr, std::move(state->data));
        }
        const std::string err = state->error.empty() ? std::string("未知错误") : state->error;
        logInfo("[%s] 失败：%s", name.c_str(), err.c_str());
        return makeSection("error", elapsed, &err, Json(nullptr));
    }

    if (wait == WAIT_TIMEOUT) {
        // 放弃工作线程（不强杀）；它持有的 shared_ptr 保证状态在它结束前有效。
        const std::string err = "超过 " + std::to_string(timeoutMs / 1000) + " 秒未完成，已放弃该段";
        logInfo("[%s] 超时：%s", name.c_str(), err.c_str());
        return makeSection("timeout", elapsed, &err, Json(nullptr));
    }

    const DWORD code = GetLastError();
    const std::string err = "等待工作线程失败：" + winErrorMessage(code) + " (" + std::to_string(code) + ")";
    logInfo("[%s] 失败：%s", name.c_str(), err.c_str());
    return makeSection("error", elapsed, &err, Json(nullptr));
}

}  // namespace ed
