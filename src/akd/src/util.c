#define _GNU_SOURCE
#include "akd.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

void akd_buf_init(akd_buf_t *b)
{
    b->buf = NULL;
    b->len = 0;
    b->cap = 0;
}

void akd_buf_free(akd_buf_t *b)
{
    free(b->buf);
    b->buf = NULL;
    b->len = 0;
    b->cap = 0;
}

static void buf_reserve(akd_buf_t *b, size_t need)
{
    if (b->cap >= need) {
        return;
    }
    size_t cap = b->cap ? b->cap : 256;
    while (cap < need) {
        cap *= 2;
    }
    char *p = realloc(b->buf, cap);
    if (!p) {
        return;
    }
    b->buf = p;
    b->cap = cap;
}

void akd_buf_append(akd_buf_t *b, const char *s, size_t n)
{
    if (!s || n == 0) {
        return;
    }
    buf_reserve(b, b->len + n + 1);
    if (!b->buf) {
        return;
    }
    memcpy(b->buf + b->len, s, n);
    b->len += n;
    b->buf[b->len] = '\0';
}

void akd_buf_appendf(akd_buf_t *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char stack[512];
    int n = vsnprintf(stack, sizeof(stack), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    if ((size_t)n < sizeof(stack)) {
        akd_buf_append(b, stack, (size_t)n);
        return;
    }
    va_start(ap, fmt);
    char *heap = malloc((size_t)n + 1);
    if (heap) {
        vsnprintf(heap, (size_t)n + 1, fmt, ap);
        akd_buf_append(b, heap, (size_t)n);
        free(heap);
    }
    va_end(ap);
}

void akd_urlencode(const char *in, char *out, size_t out_size)
{
    size_t o = 0;
    if (!out || out_size == 0) {
        return;
    }
    for (const char *p = in; p && *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            if (o + 1 >= out_size) break;
            out[o++] = (char)c;
        } else {
            if (o + 3 >= out_size) break;
            snprintf(out + o, out_size - o, "%%%02X", c);
            o += 3;
        }
    }
    out[o] = '\0';
}

void akd_random_hex(char *out, size_t out_size)
{
    unsigned char raw[32];
    size_t need = (out_size - 1) / 2;
    if (need > sizeof(raw)) {
        need = sizeof(raw);
    }
    int got = 0;
    FILE *fp = fopen("/dev/urandom", "rb");
    if (fp) {
        got = (int)fread(raw, 1, need, fp);
        fclose(fp);
    }
    if (got < (int)need) {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        srand((unsigned)tv.tv_usec ^ (unsigned)tv.tv_sec ^ (unsigned)getpid());
        for (size_t i = (size_t)got; i < need; i++) {
            raw[i] = (unsigned char)(rand() & 0xff);
        }
    }
    for (size_t i = 0; i < need; i++) {
        snprintf(out + i * 2, out_size - i * 2, "%02X", raw[i]);
    }
    out[need * 2] = '\0';
}

void akd_uuid(char *out, size_t out_size)
{
    char h[33] = {0};
    akd_random_hex(h, sizeof(h));
    snprintf(out, out_size, "%.8s-%.4s-%.4s-%.4s-%.12s",
             h, h + 8, h + 12, h + 16, h + 20);
}

char *akd_read_file(const char *path, size_t *size_out)
{
    if (size_out) {
        *size_out = 0;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    for (;;) {
        if (len + 1024 > cap) {
            cap *= 2;
            char *p = realloc(buf, cap);
            if (!p) {
                free(buf);
                fclose(fp);
                return NULL;
            }
            buf = p;
        }
        size_t n = fread(buf + len, 1, cap - len - 1, fp);
        len += n;
        if (n == 0) {
            break;
        }
    }
    buf[len] = '\0';
    fclose(fp);
    if (size_out) {
        *size_out = len;
    }
    return buf;
}

int akd_write_file(const char *path, const char *data, size_t size)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }
    size_t n = size ? fwrite(data, 1, size, fp) : 0;
    fclose(fp);
    return n == size ? 0 : -1;
}

void akd_mkdir_p(const char *path)
{
    char tmp[AKD_URL];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

long long akd_epoch_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000LL + tv.tv_usec / 1000;
}

/*
 * 免费时段判定，等价于 AKKernel!AK_SetClientFreeTime：
 * 原实现取 gmtime，hour > 15 或 hour < 6 为免费（另有 hour==6 的分钟抖动）。
 * 换算成北京时间即 00:00-14:00。这里直接由 UTC+8 推算，避免设备时区未设置导致误判。
 */
bool akd_is_free_time(void)
{
    time_t now = time(NULL);
    struct tm tm_utc;
    if (!gmtime_r(&now, &tm_utc)) {
        return false;
    }
    int hour = (tm_utc.tm_hour + 8) % 24; /* 北京时间 */
    return hour < 14;
}

void akd_log(akd_ctx_t *ctx, const char *fmt, ...)
{
    if (!ctx || !ctx->cfg.debug) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    char line[1024];
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);

    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    /* 必须带 [akd] 前缀：OpenWrt 下 stdout/stderr 经 procd 进 syslog，
     * LuCI 日志页用 `logread -e akd` 过滤。此前 debug 行只有 [HH:MM:SS]，
     * 不带 akd 字样，全部被过滤掉——用户看到的现象就是"调试日志无法使用"。
     * 启动/退出等关键行本就硬编码了 [akd]，故用户能看到它们而看不到 debug。 */
    fprintf(stderr, "[akd][%02d:%02d:%02d] %s\n",
            tmv.tm_hour, tmv.tm_min, tmv.tm_sec, line);
}

json_object *akd_json_parse(const char *text)
{
    if (!text) {
        return NULL;
    }
    return json_tokener_parse(text);
}

json_object *akd_json_path(json_object *root, const char *path)
{
    if (!root || !path) {
        return NULL;
    }
    json_object *cur = root;
    const char *p = path;
    while (p && *p && cur) {
        const char *dot = strchr(p, '.');
        size_t seg = dot ? (size_t)(dot - p) : strlen(p);
        char key[128];
        if (seg >= sizeof(key)) {
            return NULL;
        }
        memcpy(key, p, seg);
        key[seg] = '\0';

        if (json_object_is_type(cur, json_type_array)) {
            char *end = NULL;
            long idx = strtol(key, &end, 10);
            if (!end || *end) {
                return NULL;
            }
            cur = json_object_array_get_idx(cur, (int)idx);
        } else if (json_object_is_type(cur, json_type_object)) {
            json_object *next = NULL;
            if (!json_object_object_get_ex(cur, key, &next)) {
                return NULL;
            }
            cur = next;
        } else {
            return NULL;
        }
        p = dot ? dot + 1 : NULL;
    }
    return cur;
}

const char *akd_json_str(json_object *root, const char *path, char *out, size_t out_size)
{
    if (out && out_size) {
        out[0] = '\0';
    }
    json_object *v = akd_json_path(root, path);
    if (!v) {
        return out;
    }
    const char *s = NULL;
    if (json_object_is_type(v, json_type_string)) {
        s = json_object_get_string(v);
    } else if (json_object_is_type(v, json_type_int)) {
        snprintf(out, out_size, "%lld", (long long)json_object_get_int64(v));
        return out;
    } else if (json_object_is_type(v, json_type_double)) {
        snprintf(out, out_size, "%g", json_object_get_double(v));
        return out;
    } else if (json_object_is_type(v, json_type_boolean)) {
        snprintf(out, out_size, "%d", json_object_get_boolean(v));
        return out;
    }
    if (s && out && out_size) {
        snprintf(out, out_size, "%s", s);
    }
    return out;
}

long akd_json_long(json_object *root, const char *path, long def)
{
    json_object *v = akd_json_path(root, path);
    if (!v) {
        return def;
    }
    if (json_object_is_type(v, json_type_string)) {
        return strtol(json_object_get_string(v), NULL, 10);
    }
    return (long)json_object_get_int64(v);
}
