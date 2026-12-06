#define _GNU_SOURCE
#include "akd.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} curl_buf_t;

#define FETCH_MAX_BYTES (4 * 1024 * 1024)

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    curl_buf_t *b = (curl_buf_t *)userdata;
    size_t n = size * nmemb;
    if (b->len + n > FETCH_MAX_BYTES) {
        return 0; /* 超出上限，让 curl 以 CURLE_WRITE_ERROR 结束 */
    }
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 1024;
        while (cap < b->len + n + 1) {
            cap *= 2;
        }
        char *p = realloc(b->data, cap);
        if (!p) {
            return 0;
        }
        b->data = p;
        b->cap = cap;
    }
    memcpy(b->data + b->len, ptr, n);
    b->len += n;
    b->data[b->len] = '\0';
    return n;
}

/*
 * 每个 HTTP 处理线程一个 easy handle。
 *
 * rpc.c 的连接模型是「一条连接一个线程 + keep-alive 循环复用」，所以 handle 能在
 * 整个连接生命周期里复用，连接池 / DNS 缓存 / TLS session 都留得住（ARM 上一次
 * TLS 握手 150~400ms，这块最值钱）。
 *
 * 之前是全进程共用一个 ctx->curl_h，外面套 curl_lock——等于把上游访问整体串行化：
 * 游戏库冷启动 1s 的请求会把并发的节点列表、区服、封面图全排在后面。现在各线程
 * 各用各的 handle，libcurl 本来就允许不同 handle 并发 perform。
 */
static __thread CURL *tl_api_curl;

static CURL *curl_acquire(void)
{
    if (tl_api_curl) {
        curl_easy_reset((CURL *)tl_api_curl);
        return tl_api_curl;
    }
    tl_api_curl = curl_easy_init();
    return tl_api_curl;
}

void akd_http_cleanup_thread(void)
{
    if (tl_api_curl) {
        curl_easy_cleanup(tl_api_curl);
        tl_api_curl = NULL;
    }
}

void akd_http_resp_free(akd_http_resp_t *resp)
{
    if (!resp) {
        return;
    }
    free(resp->body);
    resp->body = NULL;
    resp->len = 0;
    resp->status = 0;
}

static struct curl_slist *build_headers(akd_ctx_t *ctx)
{
    struct curl_slist *list = NULL;
    char line[512];
    char bits[32];

    /* 身份字段整块取快照：登录/刷新可能正在改 token，
     * 直接读 ctx->acct 有可能拼出半个 token 发出去。 */
    akd_account_t acct;
    akd_acct_snapshot(ctx, &acct);

    list = curl_slist_append(list, "Content-Type: application/json; charset=utf-8");
    list = curl_slist_append(list, "Accept: application/json");

    snprintf(line, sizeof(line), "User-Agent: AKJiaSu/%s", ctx->cfg.client_version);
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "token: %s", acct.logged_in ? acct.token : "");
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "guid: %s", ctx->guid);
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "ct: %s", ctx->cfg.client_type);
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "af: %s", ctx->cfg.app_flag);
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "cv: %s", ctx->cfg.client_version);
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "cn: %s", ctx->cfg.channel_number);
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "vid_hash: %s", ctx->cfg.vid_hash);
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "brand: %s", ctx->cfg.brand);
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "net_bar_id: %s", ctx->cfg.net_bar_id);
    list = curl_slist_append(list, line);

    /* Os: pc 官方抓包确认（小写 pc），Go upstream.go 全请求统一携带 */
    list = curl_slist_append(list, "Os: pc");

    akd_bits(ctx, bits, sizeof(bits));
    snprintf(line, sizeof(line), "bits: %s", bits);
    list = curl_slist_append(list, line);

    if (ctx->cfg.customer_header[0]) {
        snprintf(line, sizeof(line), "X-Ak-Customer: %s", ctx->cfg.customer_header);
        list = curl_slist_append(list, line);
    }
    return list;
}

int akd_http_request(akd_ctx_t *ctx, const char *method, const char *url,
                     const char *body, akd_http_resp_t *resp)
{
    return akd_http_request_h(ctx, method, url, body, NULL, resp);
}

int akd_http_request_h(akd_ctx_t *ctx, const char *method, const char *url,
                       const char *body, const char *const *extra,
                       akd_http_resp_t *resp)
{
    memset(resp, 0, sizeof(*resp));
    if (!url || !*url) {
        return -1;
    }

    CURL *curl = curl_acquire();
    if (!curl) {
        return -1;
    }

    curl_buf_t buf = {0};
    struct curl_slist *headers = build_headers(ctx);
    /* 额外请求头（如 server_to_node 的 host-ip）。放在身份头之后，
     * 同名头以最后一条为准（libcurl 行为）。 */
    if (extra) {
        for (int i = 0; extra[i]; i++) {
            headers = curl_slist_append(headers, extra[i]);
        }
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 20L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 8L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 3L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    /* 列表响应 61.6KB → 约 10KB；带 ACCEPT_ENCODING 时 libcurl 自动解压 */
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "gzip");
    curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);

    if (strcmp(method, "POST") == 0) {
        const char *payload = body ? body : "{}";
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(payload));
    } else {
        curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
    }

    akd_log(ctx, "HTTP %s %s", method, url);
    CURLcode rc = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);

    curl_slist_free_all(headers);

    if (rc != CURLE_OK) {
        akd_log(ctx, "HTTP error: %s", curl_easy_strerror(rc));
        free(buf.data);
        resp->status = 0;
        return -1;
    }

    resp->status = status;
    resp->body = buf.data ? buf.data : strdup("");
    resp->len = buf.len;
    return 0;
}

/* 不带任何身份头的裸下载，用于封面图这类公共 CDN 资源。
 * raw 版本允许调用方传入自己的 handle（例如每个 UI 线程一个），
 * 这样多张封面可以并行下载，而不必排队等同一把锁。 */
int akd_http_fetch_raw(void *curl_handle, const char *url, const char *ua,
                       char **out, size_t *out_len, long *status)
{
    if (out) {
        *out = NULL;
    }
    if (out_len) {
        *out_len = 0;
    }
    if (status) {
        *status = 0;
    }
    CURL *curl = (CURL *)curl_handle;
    if (!curl || !url || !*url) {
        return -1;
    }

    curl_buf_t buf = {0};
    const char *agent = (ua && *ua) ? ua : "AKJiaSu/2.0.3";

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 6L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 3L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, agent);
    curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);

    CURLcode rc = curl_easy_perform(curl);
    long st = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &st);

    if (status) {
        *status = st;
    }
    if (rc != CURLE_OK) {
        free(buf.data);
        return -1;
    }
    if (out) {
        *out = buf.data ? buf.data : strdup("");
    } else {
        free(buf.data);
    }
    if (out_len) {
        *out_len = buf.len;
    }
    return 0;
}

int akd_http_fetch(akd_ctx_t *ctx, const char *url, char **out, size_t *out_len,
                   long *status)
{
    if (!ctx) {
        return -1;
    }
    CURL *curl = curl_acquire();
    if (!curl) {
        return -1;
    }
    char ua[64];
    snprintf(ua, sizeof(ua), "AKJiaSu/%s", ctx->cfg.client_version);
    return akd_http_fetch_raw(curl, url, ua, out, out_len, status);
}

static void pick_error(json_object *root, char *err, size_t err_size)
{
    if (!err || !err_size) {
        return;
    }
    err[0] = '\0';
    const char *keys[] = {"msg", "errmsg", "message", "info", "result", NULL};
    const char *nested[] = {"data", "result", NULL};
    char found[AKD_STR] = {0};

    /* 先顶层、再 data/result 一层：上游错误文案常藏在嵌套对象里 */
    for (int i = 0; keys[i]; i++) {
        json_object *v = NULL;
        if (json_object_object_get_ex(root, keys[i], &v) && v &&
            json_object_is_type(v, json_type_string)) {
            const char *s = json_object_get_string(v);
            if (s && *s) {
                snprintf(found, sizeof(found), "%s", s);
                break;
            }
        }
    }
    if (!found[0]) {
        for (int j = 0; nested[j]; j++) {
            json_object *o = NULL;
            if (!json_object_object_get_ex(root, nested[j], &o) || !o ||
                !json_object_is_type(o, json_type_object)) {
                continue;
            }
            for (int i = 0; keys[i]; i++) {
                json_object *v = NULL;
                if (json_object_object_get_ex(o, keys[i], &v) && v &&
                    json_object_is_type(v, json_type_string)) {
                    const char *s = json_object_get_string(v);
                    if (s && *s) {
                        snprintf(found, sizeof(found), "%s", s);
                        break;
                    }
                }
            }
            if (found[0]) {
                break;
            }
        }
    }

    long code = akd_json_long(root, "code", -1);
    long errcode = akd_json_long(root, "errorcode", -1);
    if (found[0]) {
        /* 有服务端文案就带上错误码，别让用户只看到一句没头没脑的文案 */
        if (errcode > 0) {
            snprintf(err, err_size, "%s（errorcode：%ld）", found, errcode);
        } else if (code >= 0 && code != 1 && code != 200) {
            snprintf(err, err_size, "%s（code：%ld）", found, code);
        } else {
            snprintf(err, err_size, "%s", found);
        }
        return;
    }
    if (errcode > 0) {
        snprintf(err, err_size, "接口调用失败，errorcode：%ld", errcode);
    } else if (code >= 0) {
        snprintf(err, err_size, "接口调用失败，code：%ld", code);
    } else {
        /* 连 code 都没有：把上游原始响应摘出来。前端以前只看到 code:-1，
         * 完全不知道服务端到底回了什么（独享线路 verify 失败即此情形）。 */
        const char *raw = json_object_to_json_string(root);
        snprintf(err, err_size, "接口调用失败（上游响应无 code 字段）：%.140s",
                 raw ? raw : "");
    }
}

/* 读 msg/info 里的字符串（成功判定要用 code==1 + msg=="success"） */
static const char *api_msg(json_object *root)
{
    const char *keys[] = {"msg", "info", "message", NULL};
    for (int i = 0; keys[i]; i++) {
        json_object *v = NULL;
        if (json_object_object_get_ex(root, keys[i], &v) && v &&
            json_object_is_type(v, json_type_string)) {
            const char *s = json_object_get_string(v);
            if (s && *s) {
                return s;
            }
        }
    }
    return "";
}

/* 从上游 403 识别多端互踢 / 登录失效（对齐 Go upstream.go markSessionFromError）。
 * 仅当 body code==403 且本地确实登录时才改状态，避免网络抖动误判。 */
static void mark_session_from_error(akd_ctx_t *ctx, long code, const char *msg)
{
    if (code != 403 || !ctx->acct.logged_in || !msg) {
        return;
    }
    akd_session_state_t st;
    const char *reason = NULL;
    if (strstr(msg, "其他设备")) {
        st = AKD_SESS_KICKED;
        reason = "您的账号已在其他设备登录，请重新登录";
    } else if (strstr(msg, "登录") && strstr(msg, "失效")) {
        st = AKD_SESS_INVALID;
        reason = "登录信息已失效，请重新登录";
    } else if (strstr(msg, "登录") && strstr(msg, "重新登录")) {
        st = AKD_SESS_INVALID;
        reason = "登录状态已失效，请重新登录";
    } else {
        return; /* 业务类 403（如优惠券失效）不误判成掉线 */
    }
    akd_log(ctx, "session state -> %d (%s)", (int)st, reason);
    akd_session_set(ctx, st, reason);
}

int akd_api_call(akd_ctx_t *ctx, const char *method, const char *url,
                 json_object *req, json_object **resp_out, char *err, size_t err_size)
{
    return akd_api_call_h(ctx, method, url, req, NULL, resp_out, err, err_size);
}

int akd_api_call_h(akd_ctx_t *ctx, const char *method, const char *url,
                   json_object *req, const char *const *extra,
                   json_object **resp_out, char *err, size_t err_size)
{
    if (resp_out) {
        *resp_out = NULL;
    }
    if (err && err_size) {
        err[0] = '\0';
    }

    char *body = req ? strdup(json_object_to_json_string(req)) : NULL;
    akd_http_resp_t resp;
    int rc = akd_http_request_h(ctx, method, url, body, extra, &resp);
    free(body);
    if (rc != 0) {
        if (err && err_size) {
            snprintf(err, err_size, "网络请求失败");
        }
        return -1;
    }

    json_object *root = akd_json_parse(resp.body);
    if (!root) {
        if (err && err_size) {
            snprintf(err, err_size, "响应解析失败(HTTP %ld)", resp.status);
        }
        akd_http_resp_free(&resp);
        return -1;
    }

    long code = akd_json_long(root, "code", -1);
    bool has_success = false;
    bool success = false;
    json_object *sv = NULL;
    if (json_object_object_get_ex(root, "success", &sv) && sv &&
        json_object_is_type(sv, json_type_boolean)) {
        has_success = true;
        success = json_object_get_boolean(sv) ? true : false;
    }
    json_object *data_obj = NULL;
    bool has_data = json_object_object_get_ex(root, "data", &data_obj) && data_obj;
    /* 成功判定对齐 Go upstream.go apiCallH：
     *  - 登录族（yb_login/*）errorcode==0
     *  - verify/accelerate code==0 + password/user
     *  - 批处理端点（server_to_node / game_speed_ip 等）code==1 + msg/info=="success"
     *  - 常规接口 code==200
     *  - 无 code 时用 success / data 兜底 */
    long errcode = akd_json_long(root, "errorcode", -1);
    const char *msg = api_msg(root);
    bool code1_success = (code == 1) &&
        (strcmp(msg, "success") == 0);
    json_object *pfield = NULL, *ufield = NULL;
    bool code0_auth = (code == 0) &&
        (json_object_object_get_ex(root, "password", &pfield) ||
         json_object_object_get_ex(root, "user", &ufield));
    bool ok;
    if (errcode >= 0) {
        ok = (errcode == 0) && !(has_success && !success);
    } else if (code >= 0) {
        ok = (code == 200 || code0_auth || code1_success) &&
             !(has_success && !success);
    } else {
        ok = success || has_data;
    }

    if (!ok) {
        pick_error(root, err, err_size);
        /* 403 会话失效标记：让 status.session 反映 kicked/invalid，
         * 而不是只在 /api/account/check 主动校验时才更新（sticky 失效根因之一）。 */
        mark_session_from_error(ctx, code, err ? err : "");
        akd_log(ctx, "API fail: %s -> %s (HTTP %ld) body=%.400s",
                url, err ? err : "", resp.status, resp.body ? resp.body : "");
        json_object_put(root);
        akd_http_resp_free(&resp);
        return -1;
    }

    /* 自愈：任一次上游成功即说明 token 仍被接受，复位此前 403 留下的失效标记。
     * 否则界面会一直挂"登录失效"，明明登录有效却每次刷新都提示（sticky）。 */
    if (ctx->acct.logged_in) {
        if (akd_session_get_state(ctx) != AKD_SESS_UNCHECKED &&
            akd_session_get_state(ctx) != AKD_SESS_OK) {
            akd_log(ctx, "session state -> ok (上游请求成功，复位)");
            akd_session_set(ctx, AKD_SESS_OK, "");
        }
    }

    if (resp_out) {
        *resp_out = root;
    } else {
        json_object_put(root);
    }
    akd_http_resp_free(&resp);
    return 0;
}
