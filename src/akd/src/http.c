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

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    curl_buf_t *b = (curl_buf_t *)userdata;
    size_t n = size * nmemb;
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

    list = curl_slist_append(list, "Content-Type: application/json; charset=utf-8");
    list = curl_slist_append(list, "Accept: application/json");

    snprintf(line, sizeof(line), "User-Agent: AKJiaSu/%s", ctx->cfg.client_version);
    list = curl_slist_append(list, line);

    snprintf(line, sizeof(line), "token: %s", ctx->acct.logged_in ? ctx->acct.token : "");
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
    memset(resp, 0, sizeof(*resp));
    if (!url || !*url) {
        return -1;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        return -1;
    }

    curl_buf_t buf = {0};
    struct curl_slist *headers = build_headers(ctx);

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
    curl_easy_cleanup(curl);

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

static void pick_error(json_object *root, char *err, size_t err_size)
{
    if (!err || !err_size) {
        return;
    }
    err[0] = '\0';
    const char *keys[] = {"msg", "errmsg", "message", "info", "result", NULL};
    for (int i = 0; keys[i]; i++) {
        json_object *v = NULL;
        if (json_object_object_get_ex(root, keys[i], &v) && v &&
            json_object_is_type(v, json_type_string)) {
            const char *s = json_object_get_string(v);
            if (s && *s) {
                snprintf(err, err_size, "%s", s);
                return;
            }
        }
    }
    long code = akd_json_long(root, "code", -1);
    snprintf(err, err_size, "接口调用失败，code：%ld", code);
}

int akd_api_call(akd_ctx_t *ctx, const char *method, const char *url,
                 json_object *req, json_object **resp_out, char *err, size_t err_size)
{
    if (resp_out) {
        *resp_out = NULL;
    }
    if (err && err_size) {
        err[0] = '\0';
    }

    char *body = req ? strdup(json_object_to_json_string(req)) : NULL;
    akd_http_resp_t resp;
    int rc = akd_http_request(ctx, method, url, body, &resp);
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
    bool ok;
    if (code >= 0) {
        ok = (code == 200) && !(has_success && !success);
    } else {
        ok = success || has_data;
    }

    if (!ok) {
        pick_error(root, err, err_size);
        akd_log(ctx, "API fail: %s -> %s", url, err ? err : "");
        json_object_put(root);
        akd_http_resp_free(&resp);
        return -1;
    }

    if (resp_out) {
        *resp_out = root;
    } else {
        json_object_put(root);
    }
    akd_http_resp_free(&resp);
    return 0;
}
