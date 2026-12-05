#define _GNU_SOURCE
#include "akd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static long long mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000L;
}

void akd_bits(akd_ctx_t *ctx, char *out, size_t out_size)
{
    long long v;
    if (strcmp(ctx->cfg.bits_mode, "mono") == 0) {
        long long ticks = mono_ms() * 10000LL;
        long long base = 0;
        static long long s_base = 0;
        if (!s_base) {
            s_base = ticks;
        }
        base = s_base;
        v = (ticks - base) / 10000LL;
        v = ((v ^ (v >> 17)) & 0x7fffffff);
    } else {
        v = akd_epoch_ms() & 0x7fffffff;
    }
    snprintf(out, out_size, "%lld", v);
}

int akd_device_init(akd_ctx_t *ctx)
{
    akd_mkdir_p(ctx->cfg.data_dir);

    size_t size = 0;
    char *text = akd_read_file(ctx->device_path, &size);
    if (text) {
        json_object *root = akd_json_parse(text);
        free(text);
        if (root) {
            akd_json_str(root, "guid", ctx->guid, sizeof(ctx->guid));
            akd_json_str(root, "machine_id", ctx->machine_id, sizeof(ctx->machine_id));
            json_object_put(root);
        }
    }

    bool dirty = false;
    if (!ctx->guid[0]) {
        akd_uuid(ctx->guid, sizeof(ctx->guid));
        dirty = true;
    }
    if (!ctx->machine_id[0]) {
        char hex[33] = {0};
        akd_random_hex(hex, sizeof(hex));
        snprintf(ctx->machine_id, sizeof(ctx->machine_id), "%s", hex);
        dirty = true;
    }

    if (dirty) {
        json_object *root = json_object_new_object();
        json_object_object_add(root, "guid", json_object_new_string(ctx->guid));
        json_object_object_add(root, "machine_id", json_object_new_string(ctx->machine_id));
        const char *out = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PRETTY);
        akd_write_file(ctx->device_path, out, strlen(out));
        json_object_put(root);
    }

    akd_log(ctx, "device guid=%s machine_id=%s", ctx->guid, ctx->machine_id);
    return 0;
}

/* ---------------------------------------------------------------- 内网设备发现与标记
 * 对齐 Go wincore/devices.go：OpenWrt 没有进程概念，按源设备（MAC/IP）识别流量，
 * 替代 Windows 端的 process_name 白名单。ARP 表是设备清单的来源。 */

#define AKD_DEV_MAX 128

static akd_device_t g_devs[AKD_DEV_MAX];
static int g_dev_n = 0;
static akd_device_mark_t g_marks[AKD_DEV_MAX];
static pthread_mutex_t g_dev_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_marks_loaded = false;

static void norm_mac(const char *in, char *out, size_t out_size)
{
    size_t j = 0;
    for (const char *p = in; *p && j + 1 < out_size; p++) {
        char c = *p;
        if (c == '-') c = ':';
        if (c >= 'A' && c <= 'F') c += 32;
        out[j++] = c;
    }
    out[j] = '\0';
}

static bool valid_mac(const char *mac)
{
    if (strlen(mac) != 17) return false;
    if (strcmp(mac, "00:00:00:00:00:00") == 0) return false;
    if (strcmp(mac, "ff:ff:ff:ff:ff:ff") == 0) return false;
    if (strncmp(mac, "01:00:5e", 8) == 0) return false; /* 组播 */
    if (strncmp(mac, "33:33", 5) == 0) return false;      /* IPv6 组播 */
    return true;
}

static void dev_key_of(const char *mac, const char *ip, char *out, size_t out_size)
{
    if (valid_mac(mac)) {
        snprintf(out, out_size, "%s", mac);
    } else {
        snprintf(out, out_size, "ip:%s", ip);
    }
}

/* OUI 猜测：只覆盖家用主流主机/手机前缀，够前端分组显示即可 */
static const char *guess_type(const char *mac)
{
    if (strlen(mac) < 8) return "unknown";
    char pfx[9] = {0};
    snprintf(pfx, sizeof(pfx), "%.8s", mac); /* 例如 00:04:20 */
    /* Sony PlayStation */
    if (!strncmp(pfx, "00:04:20", 8) || !strncmp(pfx, "00:13:a9", 8) ||
        !strncmp(pfx, "00:1f:a7", 8) || !strncmp(pfx, "00:24:36", 8) ||
        !strncmp(pfx, "00:26:bb", 8) || !strncmp(pfx, "04:1b:ba", 8) ||
        !strncmp(pfx, "08:21:ef", 8) || !strncmp(pfx, "30:05:5c", 8) ||
        !strncmp(pfx, "70:9e:29", 8) || !strncmp(pfx, "ac:9b:0a", 8))
        return "console";
    /* Nintendo */
    if (!strncmp(pfx, "00:09:bf", 8) || !strncmp(pfx, "00:1f:32", 8) ||
        !strncmp(pfx, "00:17:ab", 8) || !strncmp(pfx, "04:03:d6", 8) ||
        !strncmp(pfx, "58:2f:40", 8) || !strncmp(pfx, "98:b6:e9", 8) ||
        !strncmp(pfx, "b8:8d:12", 8) || !strncmp(pfx, "e8:4e:84", 8) ||
        !strncmp(pfx, "ec:2c:22", 8))
        return "console";
    /* Xbox */
    if (!strncmp(pfx, "08:66:98", 8) || !strncmp(pfx, "30:f9:ed", 8) ||
        !strncmp(pfx, "28:18:78", 8) || !strncmp(pfx, "7c:1e:52", 8) ||
        !strncmp(pfx, "98:fa:e8", 8))
        return "console";
    /* Apple / 手机常见 */
    if (!strncmp(pfx, "00:1b:63", 8) || !strncmp(pfx, "00:03:93", 8) ||
        !strncmp(pfx, "00:05:02", 8) || !strncmp(pfx, "00:0a:95", 8) ||
        !strncmp(pfx, "00:0d:93", 8) || !strncmp(pfx, "00:17:f2", 8) ||
        !strncmp(pfx, "f4:f5:e8", 8))
        return "phone";
    /* 虚拟机 / PC */
    if (!strncmp(pfx, "00:15:5d", 8) || !strncmp(pfx, "00:0c:29", 8) ||
        !strncmp(pfx, "00:1c:14", 8) || !strncmp(pfx, "08:00:27", 8))
        return "pc";
    return "unknown";
}

/* 标记的存储 key 复用一个静态表：g_mark_keys 与 g_marks 一一对应 */
static char g_mark_keys[AKD_DEV_MAX][64];
static int g_mark_key_n = 0;

static akd_device_mark_t *find_mark_by_key(const char *key)
{
    for (int i = 0; i < g_mark_key_n; i++) {
        if (strcmp(g_mark_keys[i], key) == 0) return &g_marks[i];
    }
    return NULL;
}

void akd_dev_marks_load(akd_ctx_t *ctx)
{
    if (g_marks_loaded) return;
    g_marks_loaded = true;
    char path[AKD_URL] = {0};
    snprintf(path, sizeof(path), "%s/devices.json", ctx->cfg.data_dir);
    size_t size = 0;
    char *text = akd_read_file(path, &size);
    if (!text) return;
    json_object *root = akd_json_parse(text);
    free(text);
    if (!root || !json_object_is_type(root, json_type_object)) {
        if (root) json_object_put(root);
        return;
    }
    json_object_object_foreach(root, key, val) {
        if (g_mark_key_n >= AKD_DEV_MAX) break;
        if (!json_object_is_type(val, json_type_object)) continue;
        snprintf(g_mark_keys[g_mark_key_n], sizeof(g_mark_keys[0]), "%s", key);
        akd_device_mark_t *m = &g_marks[g_mark_key_n];
        memset(m, 0, sizeof(*m));
        char buf[128] = {0};
        akd_json_str(val, "name", buf, sizeof(buf));
        if (buf[0]) snprintf(m->name, sizeof(m->name), "%s", buf);
        buf[0] = '\0';
        akd_json_str(val, "kind", buf, sizeof(buf));
        if (buf[0]) snprintf(m->kind, sizeof(m->kind), "%s", buf);
        m->updated_at = (time_t)akd_json_long(val, "updated_at", 0);
        g_mark_key_n++;
    }
    json_object_put(root);
    akd_log(ctx, "device: 已载入 %d 条设备标记", g_mark_key_n);
}

void akd_dev_marks_save(akd_ctx_t *ctx)
{
    json_object *root = json_object_new_object();
    for (int i = 0; i < g_mark_key_n; i++) {
        json_object *e = json_object_new_object();
        json_object_object_add(e, "name", json_object_new_string(g_marks[i].name));
        json_object_object_add(e, "kind", json_object_new_string(g_marks[i].kind));
        json_object_object_add(e, "updated_at", json_object_new_int64((int64_t)g_marks[i].updated_at));
        json_object_object_add(root, g_mark_keys[i], e);
    }
    const char *out = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PRETTY);
    char path[AKD_URL] = {0};
    snprintf(path, sizeof(path), "%s/devices.json", ctx->cfg.data_dir);
    akd_write_file(path, out, strlen(out));
    json_object_put(root);
}

void akd_dev_scan(akd_ctx_t *ctx)
{
    akd_dev_marks_load(ctx);
    FILE *fp = fopen("/proc/net/arp", "r");
    if (!fp) return;
    char line[512];
    int n = 0;
    while (fgets(line, sizeof(line), fp) && n < AKD_DEV_MAX) {
        char ip[64] = {0}, mac[32] = {0};
        /* 列: IP address HW type Flags HW address Mask Device */
        if (sscanf(line, "%63s %*s %*s %31s", ip, mac) != 2) continue;
        if (strchr(ip, '.') == NULL || strchr(mac, ':') == NULL) continue;
        char mnorm[32] = {0};
        norm_mac(mac, mnorm, sizeof(mnorm));
        if (!valid_mac(mnorm)) continue;
        char key[64] = {0};
        dev_key_of(mnorm, ip, key, sizeof(key));

        pthread_mutex_lock(&g_dev_lock);
        int found = -1;
        for (int i = 0; i < g_dev_n; i++) {
            if (strcmp(g_devs[i].key, key) == 0) { found = i; break; }
        }
        akd_device_t *d;
        if (found < 0 && g_dev_n < AKD_DEV_MAX) {
            d = &g_devs[g_dev_n++];
            memset(d, 0, sizeof(*d));
            snprintf(d->key, sizeof(d->key), "%s", key);
            snprintf(d->mac, sizeof(d->mac), "%s", mnorm);
            snprintf(d->guess, sizeof(d->guess), "%s", guess_type(mnorm));
            found = g_dev_n - 1;
        } else if (found >= 0) {
            d = &g_devs[found];
        } else {
            pthread_mutex_unlock(&g_dev_lock);
            continue;
        }
        snprintf(d->ip, sizeof(d->ip), "%s", ip);
        d->last_seen = time(NULL);
        /* 应用手动标记 */
        akd_device_mark_t *m = find_mark_by_key(key);
        d->manual = (m && (m->name[0] || m->kind[0]));
        if (m && m->name[0]) snprintf(d->name, sizeof(d->name), "%s", m->name);
        else d->name[0] = '\0';
        if (m && m->kind[0]) snprintf(d->kind, sizeof(d->kind), "%s", m->kind);
        else snprintf(d->kind, sizeof(d->kind), "%s", d->guess);
        n++;
        pthread_mutex_unlock(&g_dev_lock);
    }
    fclose(fp);
}

akd_device_list_t akd_dev_list(akd_ctx_t *ctx)
{
    akd_dev_scan(ctx);
    akd_device_list_t out = {0};
    pthread_mutex_lock(&g_dev_lock);
    if (g_dev_n > 0) {
        out.items = (akd_device_t *)calloc((size_t)g_dev_n, sizeof(akd_device_t));
        if (out.items) {
            memcpy(out.items, g_devs, (size_t)g_dev_n * sizeof(akd_device_t));
            out.count = g_dev_n;
        }
    }
    pthread_mutex_unlock(&g_dev_lock);
    return out;
}

void akd_dev_list_free(akd_device_list_t *list)
{
    if (list->items) { free(list->items); list->items = NULL; }
    list->count = 0;
}

akd_device_t *akd_dev_find(akd_ctx_t *ctx, const char *ref)
{
    if (!ref || !*ref) return NULL;
    akd_dev_scan(ctx);
    akd_device_t *out = NULL;
    pthread_mutex_lock(&g_dev_lock);
    for (int i = 0; i < g_dev_n; i++) {
        if (strcmp(g_devs[i].key, ref) == 0 || strcmp(g_devs[i].ip, ref) == 0 ||
            strcmp(g_devs[i].mac, ref) == 0) {
            out = (akd_device_t *)malloc(sizeof(akd_device_t));
            if (out) memcpy(out, &g_devs[i], sizeof(akd_device_t));
            break;
        }
    }
    pthread_mutex_unlock(&g_dev_lock);
    return out;
}

int akd_dev_mark(akd_ctx_t *ctx, const char *key, const char *name,
                 const char *kind, char *msg, size_t msg_size)
{
    if (!key || !*key) {
        snprintf(msg, msg_size, "缺少设备 key");
        return -1;
    }
    /* 仅允许已知类型 */
    static const char *const kinds[] = {"ps", "xbox", "switch", "console",
                                        "pc", "phone", "tv", "router", "other", NULL};
    if (kind && *kind) {
        bool ok = false;
        for (int i = 0; kinds[i]; i++) if (strcmp(kind, kinds[i]) == 0) { ok = true; break; }
        if (!ok) { snprintf(msg, msg_size, "未知的设备类型 %s", kind); return -1; }
    }
    pthread_mutex_lock(&g_dev_lock);
    int idx = -1;
    for (int i = 0; i < g_mark_key_n; i++) {
        if (strcmp(g_mark_keys[i], key) == 0) { idx = i; break; }
    }
    if (idx < 0) {
        if (g_mark_key_n >= AKD_DEV_MAX) {
            pthread_mutex_unlock(&g_dev_lock);
            snprintf(msg, msg_size, "设备标记数量已达上限");
            return -1;
        }
        idx = g_mark_key_n++;
        snprintf(g_mark_keys[idx], sizeof(g_mark_keys[0]), "%s", key);
        memset(&g_marks[idx], 0, sizeof(g_marks[idx]));
    }
    snprintf(g_marks[idx].name, sizeof(g_marks[idx].name), "%s", name ? name : "");
    snprintf(g_marks[idx].kind, sizeof(g_marks[idx].kind), "%s", kind ? kind : "");
    g_marks[idx].updated_at = time(NULL);
    pthread_mutex_unlock(&g_dev_lock);

    akd_dev_marks_save(ctx);
    akd_dev_scan(ctx);
    snprintf(msg, msg_size, "设备标记已保存");
    return 0;
}

static const char *const g_kinds[] = {
    "ps", "xbox", "switch", "console", "pc", "phone", "tv", "router", "other", NULL
};
const char *const *akd_dev_kinds(void) { return g_kinds; }
