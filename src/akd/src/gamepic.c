/*
 * gamepic.c - 游戏封面图本地缓存代理
 *
 * 背景：官方 CDN 的 <id>_list.png 单张约 60-75KB，游戏库一次铺开近 400 张，
 * 合计 25MB 以上。原端（AKPlatform）用独立下载队列 + 线程池把图片落到本地
 * cache/gamepic 只下一次；路由器上再直连 CDN 就等于每次开机重下 25MB WAN。
 *
 * 这里的做法：
 *   1) 由守护进程代下载并落盘到 tmpfs（默认 /tmp/akd/gamepic），
 *      绝不写 flash —— 16MB 的机器写 25MB 会直接撑爆 overlay。
 *   2) 409/404 结果做「负缓存」（0 字节文件，7 天后重试），
 *      避免每次滑动列表都去打一轮注定失败的请求。
 *   3) 总量按 pic_cache_mb 做 LRU 淘汰（命中时刷新 mtime，最旧的先删）。
 *   4) 每个 HTTP 处理线程各自持有一个 curl handle，
 *      6 张封面可以真并行，而不是排队等同一把锁。
 */
#define _GNU_SOURCE
#include "akd.h"

#include <curl/curl.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PIC_URL_BASE "https://gdl-js.akspeedy.com/ak_game/ak_pc_new/"
#define PIC_MAX_BYTES (4 * 1024 * 1024)
#define PIC_DIR_NAME  "gamepic"
#define PIC_NEG_TTL   (7 * 24 * 3600) /* 负缓存有效期 */
#define PIC_SWEEP_EVERY 16            /* 每 N 次写入校正一次总量 */

static char g_dir[AKD_URL];
static size_t g_bytes;
static int g_countdown = PIC_SWEEP_EVERY;
static pthread_mutex_t g_pic_lock = PTHREAD_MUTEX_INITIALIZER;

/* 每个 HTTP 处理线程一个下载 handle（keep-alive 下线程会被复用） */
static __thread CURL *tl_curl;

typedef struct {
    char *name;
    time_t mtime;
    off_t size;
} pic_entry_t;

static bool pic_size_ok(const char *size)
{
    if (!size || !*size) {
        return false;
    }
    return strcmp(size, "list") == 0 || strcmp(size, "little") == 0 ||
           strcmp(size, "default") == 0 || strcmp(size, "big") == 0;
}

static void pic_path(char *out, size_t out_size, int game_id, const char *size)
{
    snprintf(out, out_size, "%s/%d_%s.png", g_dir, game_id, size);
}

static size_t pic_limit(akd_ctx_t *ctx)
{
    if (ctx->cfg.pic_cache_mb <= 0) {
        return 0;
    }
    return (size_t)ctx->cfg.pic_cache_mb * 1024u * 1024u;
}

static int cmp_mtime(const void *a, const void *b)
{
    const pic_entry_t *x = (const pic_entry_t *)a;
    const pic_entry_t *y = (const pic_entry_t *)b;
    if (x->mtime < y->mtime) {
        return -1;
    }
    if (x->mtime > y->mtime) {
        return 1;
    }
    return 0;
}

/* 超出上限时按 mtime 从旧到新删到 80%，调用方需持有 g_pic_lock */
static void pic_evict(size_t limit)
{
    if (limit == 0 || g_bytes <= limit) {
        return;
    }
    DIR *d = opendir(g_dir);
    if (!d) {
        return;
    }
    size_t cap = 64, n = 0;
    pic_entry_t *list = malloc(cap * sizeof(*list));
    if (!list) {
        closedir(d);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        char path[AKD_URL * 2];
        snprintf(path, sizeof(path), "%s/%s", g_dir, de->d_name);
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        if (n == cap) {
            size_t ncap = cap * 2;
            pic_entry_t *p = realloc(list, ncap * sizeof(*list));
            if (!p) {
                break;
            }
            list = p;
            cap = ncap;
        }
        list[n].name = strdup(de->d_name);
        if (!list[n].name) {
            break;
        }
        list[n].mtime = st.st_mtime;
        list[n].size = st.st_size;
        n++;
    }
    closedir(d);
    if (n == 0) {
        free(list);
        return;
    }
    qsort(list, n, sizeof(*list), cmp_mtime);
    size_t target = limit - limit / 5;
    for (size_t i = 0; i < n && g_bytes > target; i++) {
        char path[AKD_URL * 2];
        snprintf(path, sizeof(path), "%s/%s", g_dir, list[i].name);
        if (unlink(path) == 0) {
            size_t sz = (size_t)list[i].size;
            if (g_bytes >= sz) {
                g_bytes -= sz;
            } else {
                g_bytes = 0;
            }
        }
    }
    for (size_t i = 0; i < n; i++) {
        free(list[i].name);
    }
    free(list);
}

void akd_gamepic_init(akd_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&g_pic_lock);
    const char *base = ctx->cfg.cache_dir[0] ? ctx->cfg.cache_dir : "/tmp/akd";
    snprintf(g_dir, sizeof(g_dir), "%s/%s", base, PIC_DIR_NAME);
    akd_mkdir_p(g_dir);
    g_bytes = 0;
    g_countdown = PIC_SWEEP_EVERY;

    DIR *d = opendir(g_dir);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') {
                continue;
            }
            char path[AKD_URL * 2];
            snprintf(path, sizeof(path), "%s/%s", g_dir, de->d_name);
            size_t nl = strlen(de->d_name);
            if (nl > 4 && strcmp(de->d_name + nl - 4, ".tmp") == 0) {
                unlink(path); /* 上次异常退出留下的半成品 */
                continue;
            }
            struct stat st;
            if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
                g_bytes += (size_t)st.st_size;
            }
        }
        closedir(d);
    }
    size_t limit = pic_limit(ctx);
    pic_evict(limit);
    size_t used = g_bytes;
    pthread_mutex_unlock(&g_pic_lock);
    akd_log(ctx, "gamepic: 缓存目录 %s，已用 %zuKB（上限 %dMB）",
            g_dir, used / 1024, ctx->cfg.pic_cache_mb);
}

void akd_pic_free(akd_pic_t *pic)
{
    if (!pic) {
        return;
    }
    free(pic->data);
    pic->data = NULL;
    pic->len = 0;
}

void akd_gamepic_cleanup_thread(void)
{
    if (tl_curl) {
        curl_easy_cleanup(tl_curl);
        tl_curl = NULL;
    }
}

static CURL *pic_curl(void)
{
    if (tl_curl) {
        curl_easy_reset(tl_curl);
        return tl_curl;
    }
    tl_curl = curl_easy_init();
    return tl_curl;
}

static void pic_store(akd_ctx_t *ctx, const char *path, const char *data, size_t len)
{
    size_t limit = pic_limit(ctx);
    if (limit == 0 || len == 0 || len > limit) {
        return;
    }
    char tmp[AKD_URL * 2 + 8];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);

    pthread_mutex_lock(&g_pic_lock);
    if (akd_write_file(tmp, data, len) == 0 && rename(tmp, path) == 0) {
        g_bytes += len;
    } else {
        unlink(tmp);
    }
    if (--g_countdown <= 0) {
        g_countdown = PIC_SWEEP_EVERY;
        pic_evict(limit);
    }
    pthread_mutex_unlock(&g_pic_lock);
}

/* 负缓存：写 0 字节文件，7 天内不再重试，过期后由读取路径清掉重下 */
static void pic_mark_missing(akd_ctx_t *ctx, const char *path)
{
    if (pic_limit(ctx) == 0) {
        return;
    }
    pthread_mutex_lock(&g_pic_lock);
    akd_write_file(path, "", 0);
    pthread_mutex_unlock(&g_pic_lock);
}

int akd_gamepic_get(akd_ctx_t *ctx, int game_id, const char *size, akd_pic_t *out,
                    char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    out->data = NULL;
    out->len = 0;
    if (msg && msg_size) {
        msg[0] = '\0';
    }
    if (!ctx || game_id <= 0 || game_id > 99999999) {
        if (msg && msg_size) {
            snprintf(msg, msg_size, "无效的游戏 ID");
        }
        return -1;
    }
    if (!pic_size_ok(size)) {
        if (msg && msg_size) {
            snprintf(msg, msg_size, "不支持的封面尺寸");
        }
        return -1;
    }

    char path[AKD_URL * 2];
    pic_path(path, sizeof(path), game_id, size);

    size_t len = 0;
    char *data = akd_read_file(path, &len);
    if (data && len > 0) {
        /* 命中：刷新 mtime，让淘汰顺序按「最近使用」而不是「最早下载」 */
        struct timespec times[2];
        times[0].tv_sec = 0;
        times[0].tv_nsec = UTIME_NOW;
        times[1].tv_sec = 0;
        times[1].tv_nsec = UTIME_NOW;
        utimensat(AT_FDCWD, path, times, 0);
        out->data = data;
        out->len = len;
        return 0;
    }
    if (data) {
        free(data);
        struct stat st;
        bool expired = (stat(path, &st) == 0) && (time(NULL) - st.st_mtime > PIC_NEG_TTL);
        if (!expired) {
            if (msg && msg_size) {
                snprintf(msg, msg_size, "该游戏没有封面");
            }
            return -1;
        }
        unlink(path); /* 负缓存过期，重新尝试 */
    }

    CURL *curl = pic_curl();
    if (!curl) {
        if (msg && msg_size) {
            snprintf(msg, msg_size, "封面下载初始化失败");
        }
        return -1;
    }

    char url[AKD_URL * 2];
    snprintf(url, sizeof(url), PIC_URL_BASE "%d/%d_%s.png", game_id, game_id, size);

    char *body = NULL;
    size_t blen = 0;
    long status = 0;
    if (akd_http_fetch_raw(curl, url, NULL, &body, &blen, &status) != 0) {
        if (msg && msg_size) {
            snprintf(msg, msg_size, "封面下载失败");
        }
        return -1;
    }
    if (status != 200 || blen == 0) {
        free(body);
        if (status == 404 || status == 403) {
            pic_mark_missing(ctx, path);
            if (msg && msg_size) {
                snprintf(msg, msg_size, "该游戏没有封面");
            }
        } else if (msg && msg_size) {
            snprintf(msg, msg_size, "封面响应异常(HTTP %ld)", status);
        }
        return -1;
    }
    if (blen > PIC_MAX_BYTES) {
        free(body);
        if (msg && msg_size) {
            snprintf(msg, msg_size, "封面体积异常");
        }
        return -1;
    }

    pic_store(ctx, path, body, blen);
    out->data = body;
    out->len = blen;
    if (msg && msg_size) {
        snprintf(msg, msg_size, "ok");
    }
    return 0;
}
