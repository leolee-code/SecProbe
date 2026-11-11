// 可选的 libcurl 探测：构建时定义 ENVDOCTOR_WITH_CURL 才编译。
#ifdef ENVDOCTOR_WITH_CURL

#include "platform/win/win_common.h"

#include <curl/curl.h>

#include <cstdint>
#include <string>

namespace ed {

namespace {

const uint64_t kCurlMaxBody = 1024 * 1024;

struct BodyCounter {
    uint64_t bytes = 0;
    bool capped = false;
};

// 只计字节数，超过 1MB 时返回 0 让 curl 中止传输。
size_t countBody(char* /*ptr*/, size_t size, size_t nmemb, void* userdata) {
    BodyCounter* c = static_cast<BodyCounter*>(userdata);
    size_t n = size * nmemb;
    c->bytes += n;
    if (c->bytes >= kCurlMaxBody) {
        c->capped = true;
        return 0;
    }
    return n;
}

}  // namespace

Json probeNetCurl(const std::string& urlUtf8) {
    static const CURLcode initRc = curl_global_init(CURL_GLOBAL_DEFAULT);

    Json r = Json::object();
    r["ok"] = false;
    r["status"] = 0;
    r["ms"] = 0.0;
    r["error_code"] = 0;
    r["error"] = "";
    r["bytes"] = 0;
    r["via_proxy"] = "";
    r["headers"] = Json::object();
    r["tls"] = nullptr;

    if (initRc != CURLE_OK) {
        r["error_code"] = static_cast<int>(initRc);
        r["error"] = std::string("curl_global_init 失败：") + curl_easy_strerror(initRc);
        return r;
    }
    CURL* curl = curl_easy_init();
    if (!curl) {
        r["error"] = "curl_easy_init 失败";
        return r;
    }

    char errbuf[CURL_ERROR_SIZE];
    errbuf[0] = '\0';
    BodyCounter body;
    curl_easy_setopt(curl, CURLOPT_URL, urlUtf8.c_str());
    curl_easy_setopt(curl, CURLOPT_PROXY, "");          // 空串：明确不走代理，也忽略代理环境变量
    curl_easy_setopt(curl, CURLOPT_NOPROXY, "*");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, countBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);

    Stopwatch sw;
    CURLcode rc = curl_easy_perform(curl);
    double ms = sw.ms();

    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_cleanup(curl);

    // 达到 1MB 上限主动中止不算失败。
    bool ok = rc == CURLE_OK || (rc == CURLE_WRITE_ERROR && body.capped);
    r["ok"] = ok;
    r["status"] = static_cast<int64_t>(status);
    r["ms"] = ms;
    r["error_code"] = ok ? 0 : static_cast<int>(rc);
    r["error"] = ok ? std::string() : std::string(errbuf[0] ? errbuf : curl_easy_strerror(rc));
    r["bytes"] = static_cast<int64_t>(body.bytes);
    return r;
}

}  // namespace ed

#endif  // ENVDOCTOR_WITH_CURL
