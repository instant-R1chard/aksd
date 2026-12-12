#define _GNU_SOURCE
#include "akd.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* 游戏列表变化很慢（运营改配置才变），6 小时内直接用缓存；
 * 命中时整条链路 0 网络，未命中才打上游。 */
#define GAME_LIST_TTL    (6 * 3600)
#define GAME_DEFAULT_TTL (6 * 3600)
/* "我的游戏"跟用户操作走（加速新游戏就会变），不能跟列表一样挂 6 小时 */
#define GAME_MY_TTL      (2 * 60)

static void copy_msg(char *dst, size_t dst_size, const char *src)
{
    if (dst && dst_size) {
        snprintf(dst, dst_size, "%s", src ? src : "");
    }
}

static void cache_store(char **slot, json_object *root)
{
    free(*slot);
    *slot = strdup(json_object_to_json_string(root));
}

static bool cache_fresh(time_t at, time_t ttl)
{
    return at > 0 && time(NULL) - at < ttl;
}

static void cache_file(akd_ctx_t *ctx, const char *name, char *out, size_t out_size)
{
    snprintf(out, out_size, "%s/%s", ctx->cfg.cache_dir, name);
}

/* 从 tmpfs 读回上次的响应；stamp 用文件 mtime，重启后 TTL 依然有效 */
static char *cache_load(akd_ctx_t *ctx, const char *name, time_t *stamp)
{
    char path[AKD_URL * 2];
    cache_file(ctx, name, path, sizeof(path));

    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        return NULL;
    }
    char *text = akd_read_file(path, NULL);
    if (!text) {
        return NULL;
    }
    if (stamp) {
        *stamp = st.st_mtime;
    }
    return text;
}

static void cache_save(akd_ctx_t *ctx, const char *name, const char *text)
{
    if (!ctx->cfg.cache_dir[0] || !text) {
        return;
    }
    char path[AKD_URL * 2];
    char tmp[AKD_URL * 2 + 8];
    cache_file(ctx, name, path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (akd_write_file(tmp, text, strlen(text)) == 0) {
        if (rename(tmp, path) != 0) {
            unlink(tmp);
        }
    }
}

/* 内存里没有就尝试从 tmpfs 恢复一次（进程重启后的冷启动） */
static void cache_restore(akd_ctx_t *ctx, char **slot, time_t *stamp, const char *name)
{
    if (*slot) {
        return;
    }
    *slot = cache_load(ctx, name, stamp);
}

/* 取一份缓存文本的独立副本。
 * 读接口之间不再互斥，两个 game/list 可能同时刷新同一个槽位（free 旧串 + 存新串），
 * 拿到裸指针再解析就是 use-after-free。副本与槽位无关，解析可以放在锁外做。 */
static char *cache_snap(akd_ctx_t *ctx, char **slot, time_t *stamp, time_t *at_out,
                        const char *name)
{
    pthread_mutex_lock(&ctx->cache_lock);
    cache_restore(ctx, slot, stamp, name);
    char *copy = *slot ? strdup(*slot) : NULL;
    if (at_out) {
        *at_out = *stamp;
    }
    pthread_mutex_unlock(&ctx->cache_lock);
    return copy;
}

/* 刷新槽位并落盘：落盘的文本同样用副本，避免把共享串交给文件线程 */
static void cache_commit(akd_ctx_t *ctx, char **slot, time_t *stamp, json_object *root,
                         const char *name)
{
    pthread_mutex_lock(&ctx->cache_lock);
    cache_store(slot, root);
    if (stamp) {
        *stamp = time(NULL);
    }
    char *snap = *slot ? strdup(*slot) : NULL;
    pthread_mutex_unlock(&ctx->cache_lock);

    if (snap) {
        cache_save(ctx, name, snap);
        free(snap);
    }
}

static int take_data(json_object *root, json_object **out, const char *what,
                     char *msg, size_t msg_size)
{
    json_object *data = NULL;
    if (json_object_object_get_ex(root, "data", &data) && data) {
        *out = json_object_get(data);
        return 0;
    }
    copy_msg(msg, msg_size, what);
    return -1;
}

/* ---------------------------------------------------------------- 我的游戏 */

/*
 * "我的游戏"（user/client/game/my，挂 user-oper）。
 *
 * 为什么必须有：game/client/list 全量只有 465 条，参数怎么传都一样（page /
 * page_size / show_position / keywords 全部无效，抓包证实官方 list body 只有
 * af/cn/ct/cv）。但官方客户端还能加速一批列表里根本没有的游戏 ——
 * 猛兽派对-Steam(305)、橡胶强盗(2291)、漫威终极逆转(3328) 等，它们只出现在
 * 这个接口里，是用户历史上添加/加速过的游戏。
 *
 * 不合并的结果就是用户看到的现象：明明在原端加速过，游戏库里搜不到。
 * 区服/节点接口对这些 id 完全正常（305 → 亚洲 321，2291 → 全区服 5864，
 * 节点与官方日志里的 nodeid 一致），缺的只是"把它们放进列表"这一步。
 */
int akd_game_my(akd_ctx_t *ctx, bool refresh, json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

    akd_account_t acct;
    akd_acct_snapshot(ctx, &acct);
    if (!acct.token[0]) {
        copy_msg(msg, msg_size, "请先登录");
        return -1;
    }

    if (!refresh) {
        time_t at = 0;
        char *snap = cache_snap(ctx, &ctx->my_cache, &ctx->my_cache_at, &at, "game_my.json");
        if (snap && cache_fresh(at, GAME_MY_TTL)) {
            json_object *cached = akd_json_parse(snap);
            if (cached) {
                int rc = take_data(cached, out, "我的游戏缓存损坏", msg, msg_size);
                json_object_put(cached);
                if (rc == 0) {
                    free(snap);
                    return 0;
                }
                *out = NULL;
            }
        }
        free(snap);
    }

    json_object *req = json_object_new_object();
    json_object_object_add(req, "af", json_object_new_int(atoi(ctx->cfg.app_flag)));
    json_object_object_add(req, "cn", json_object_new_string(ctx->cfg.channel_number));
    json_object_object_add(req, "ct", json_object_new_int(atoi(ctx->cfg.client_type)));
    json_object_object_add(req, "cv", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_game_my, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        /* 上游挂了回吐旧缓存：列表少一栏也比整页报错强 */
        time_t at = 0;
        char *snap = cache_snap(ctx, &ctx->my_cache, &ctx->my_cache_at, &at, "game_my.json");
        if (snap) {
            json_object *cached = akd_json_parse(snap);
            free(snap);
            if (cached) {
                int crc = take_data(cached, out, "我的游戏缓存损坏", msg, msg_size);
                json_object_put(cached);
                if (crc == 0) {
                    akd_log(ctx, "game my: 上游失败，使用缓存(%lds 前)", (long)(time(NULL) - at));
                    return 0;
                }
                *out = NULL;
            }
        }
        copy_msg(msg, msg_size, err[0] ? err : "我的游戏获取失败");
        return -1;
    }

    cache_commit(ctx, &ctx->my_cache, &ctx->my_cache_at, root, "game_my.json");
    rc = take_data(root, out, "我的游戏响应缺少 data 字段", msg, msg_size);
    json_object_put(root);
    if (rc == 0) {
        copy_msg(msg, msg_size, "ok");
    }
    return rc;
}

/*
 * 把"我的游戏"包成第一个一级分类，插到列表最前面。
 * 返回新数组（不改进参），失败返回 NULL（调用方保持原列表）。
 * 分组 id 用 1：官方现有分类是 10 热门 / 11 外服 / 9 国服 / 13 主机 / 12 平台。
 */
static json_object *merge_my_games(akd_ctx_t *ctx, json_object *list)
{
    if (!list || !json_object_is_type(list, json_type_array) || json_object_array_length(list) == 0) {
        return NULL;
    }

    json_object *mine = NULL;
    char msg[AKD_STR] = {0};
    if (akd_game_my(ctx, false, &mine, msg, sizeof(msg)) != 0 || !mine) {
        return NULL;
    }

    json_object *items = json_object_new_array();
    size_t n = json_object_array_length(mine);
    for (size_t i = 0; i < n; i++) {
        json_object *it = json_object_array_get_idx(mine, i);
        if (!it || !json_object_is_type(it, json_type_object)) {
            continue;
        }
        int gid = (int)akd_json_long(it, "game_id", 0);
        if (gid <= 0) {
            continue; /* 没有合法 id 的脏数据直接跳过 */
        }
        char name[128] = {0};
        char kw[256] = {0};
        akd_json_str(it, "game_name", name, sizeof(name));
        akd_json_str(it, "keywords", kw, sizeof(kw));

        json_object *o = json_object_new_object();
        json_object_object_add(o, "id", json_object_new_int(gid));
        json_object_object_add(o, "game_name", json_object_new_string(name));
        json_object_object_add(o, "keywords", json_object_new_string(kw));
        json_object_object_add(o, "is_free", json_object_new_int((int)akd_json_long(it, "is_free", 0)));
        json_object_object_add(o, "is_cdn", json_object_new_int((int)akd_json_long(it, "is_cdn", 0)));
        json_object_object_add(o, "is_virtual", json_object_new_int((int)akd_json_long(it, "is_virtual", 0)));
        json_object_array_add(items, o);
    }
    json_object_put(mine);

    if (json_object_array_length(items) == 0) {
        json_object_put(items);
        return NULL;
    }

    json_object *second = json_object_new_object();
    json_object_object_add(second, "id", json_object_new_int(1));
    json_object_object_add(second, "name", json_object_new_string("最近加速"));
    json_object_object_add(second, "game_list", items); /* 引用转移给 second */

    json_object *second_list = json_object_new_array();
    json_object_array_add(second_list, second);

    json_object *head = json_object_new_object();
    json_object_object_add(head, "id", json_object_new_int(1));
    json_object_object_add(head, "name", json_object_new_string("我的游戏"));
    json_object_object_add(head, "second_game_list", second_list);

    json_object *merged = json_object_new_array();
    json_object_array_add(merged, head);
    size_t m = json_object_array_length(list);
    for (size_t i = 0; i < m; i++) {
        json_object *g = json_object_array_get_idx(list, i);
        json_object_array_add(merged, json_object_get(g));
    }
    return merged;
}

/* 就地替换 *out 为"合并了我的游戏"的列表；合并不成则原样保留 */
static void apply_my_games(akd_ctx_t *ctx, json_object **out)
{
    if (!ctx || !out || !*out) {
        return;
    }
    json_object *merged = merge_my_games(ctx, *out);
    if (merged) {
        json_object_put(*out);
        *out = merged;
    }
}

int akd_game_list(akd_ctx_t *ctx, const char *keyword, int page, bool refresh,
                  json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

    /* 只有「无关键词 + 第一页」才是完整列表，可以整份缓存；
     * 搜索请求带上关键词，必须走上游 */
    bool plain = (keyword == NULL || *keyword == '\0') && page <= 1;

    if (plain && !refresh) {
        time_t at = 0;
        char *snap = cache_snap(ctx, &ctx->game_cache, &ctx->game_cache_at, &at, "game_list.json");
        if (snap && cache_fresh(at, GAME_LIST_TTL)) {
            json_object *cached = akd_json_parse(snap);
            if (cached) {
                int rc = take_data(cached, out, "游戏列表缓存损坏", msg, msg_size);
                json_object_put(cached);
                if (rc == 0) {
                    free(snap);
                    apply_my_games(ctx, out); /* 追加"我的游戏"分类 */
                    copy_msg(msg, msg_size, "ok");
                    return 0;
                }
                *out = NULL;
            }
        }
        free(snap);
    }

    json_object *req = json_object_new_object();
    json_object_object_add(req, "page", json_object_new_int(page > 0 ? page : 1));
    json_object_object_add(req, "page_size", json_object_new_int(200));
    json_object_object_add(req, "show_position", json_object_new_int(1));
    if (keyword && *keyword) {
        json_object_object_add(req, "keywords", json_object_new_string(keyword));
    }

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_game_list, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        /* 上游不可用时回落旧缓存：界面能打开，比弹错误强 */
        if (plain) {
            time_t at = 0;
            char *snap = cache_snap(ctx, &ctx->game_cache, &ctx->game_cache_at, &at,
                                    "game_list.json");
            if (snap) {
                json_object *cached = akd_json_parse(snap);
                free(snap);
                if (cached) {
                    int crc = take_data(cached, out, "游戏列表缓存损坏", msg, msg_size);
                    json_object_put(cached);
                    if (crc == 0) {
                        akd_log(ctx, "game list: 上游失败，使用缓存(%lds 前)",
                                (long)(time(NULL) - at));
                        apply_my_games(ctx, out);
                        copy_msg(msg, msg_size, "ok");
                        return 0;
                    }
                    *out = NULL;
                }
            }
        }
        copy_msg(msg, msg_size, err[0] ? err : "游戏列表获取失败");
        return -1;
    }

    cache_commit(ctx, &ctx->game_cache, &ctx->game_cache_at, root, "game_list.json");
    rc = take_data(root, out, "游戏列表响应缺少 data 字段", msg, msg_size);
    json_object_put(root);
    if (rc == 0) {
        apply_my_games(ctx, out);
        copy_msg(msg, msg_size, "ok");
    }
    return rc;
}

int akd_game_default_list(akd_ctx_t *ctx, json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

    time_t at = 0;
    char *snap = cache_snap(ctx, &ctx->default_cache, &ctx->default_cache_at, &at,
                            "game_default.json");
    if (snap && cache_fresh(at, GAME_DEFAULT_TTL)) {
        json_object *cached = akd_json_parse(snap);
        if (cached) {
            int rc = take_data(cached, out, "默认游戏列表缓存损坏", msg, msg_size);
            json_object_put(cached);
            if (rc == 0) {
                free(snap);
                copy_msg(msg, msg_size, "ok");
                return 0;
            }
            *out = NULL;
        }
    }
    free(snap);

    json_object *req = json_object_new_object();
    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_game_default, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        char *snap2 = cache_snap(ctx, &ctx->default_cache, &ctx->default_cache_at, NULL,
                                 "game_default.json");
        if (snap2) {
            json_object *cached = akd_json_parse(snap2);
            free(snap2);
            if (cached) {
                int crc = take_data(cached, out, "默认游戏列表缓存损坏", msg, msg_size);
                json_object_put(cached);
                if (crc == 0) {
                    copy_msg(msg, msg_size, "ok");
                    return 0;
                }
                *out = NULL;
            }
        }
        copy_msg(msg, msg_size, err[0] ? err : "默认游戏列表获取失败");
        return -1;
    }

    cache_commit(ctx, &ctx->default_cache, &ctx->default_cache_at, root, "game_default.json");
    rc = take_data(root, out, "默认游戏列表响应缺少 data 字段", msg, msg_size);
    json_object_put(root);
    if (rc == 0) {
        copy_msg(msg, msg_size, "ok");
    }
    return rc;
}

int akd_game_config(akd_ctx_t *ctx, json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "GET", ctx->cfg.url_game_config, NULL, &root, err, sizeof(err));
    if (rc != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "游戏配置获取失败");
        return -1;
    }

    /* 配置缓存只在内存里留一份（原行为就没有落盘），加锁避免并发刷新互相 free */
    pthread_mutex_lock(&ctx->cache_lock);
    cache_store(&ctx->config_cache, root);
    pthread_mutex_unlock(&ctx->cache_lock);
    rc = take_data(root, out, "游戏配置响应缺少 data 字段", msg, msg_size);
    json_object_put(root);
    if (rc == 0) {
        copy_msg(msg, msg_size, "ok");
    }
    return rc;
}

int akd_game_detail(akd_ctx_t *ctx, int game_id, json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

    /* 官方 yb_new_detail 契约（Go gameServersDetail 验证）：body {"id": game_id}。
     * 此前用 game_ids 数组 + game_id，上游对 detail 变体只认 id，导致区服为空。 */
    json_object *req = json_object_new_object();
    json_object_object_add(req, "id", json_object_new_int(game_id));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_game_detail, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "游戏详情获取失败");
        return -1;
    }
    rc = take_data(root, out, "游戏详情响应缺少 data 字段", msg, msg_size);
    json_object_put(root);
    if (rc == 0) {
        copy_msg(msg, msg_size, "ok");
    }
    return rc;
}

/* 在任意层级的响应里找 game_server_list（区服数组） */
static json_object *find_server_list(json_object *node)
{
    if (!node) {
        return NULL;
    }
    if (json_object_is_type(node, json_type_object)) {
        json_object *v = NULL;
        if (json_object_object_get_ex(node, "game_server_list", &v) && v &&
            json_object_is_type(v, json_type_array) &&
            json_object_array_length(v) > 0) {
            return json_object_get(v);
        }
        json_object_object_foreach(node, key, child) {
            (void)key;
            json_object *found = find_server_list(child);
            if (found) {
                return found;
            }
        }
    } else if (json_object_is_type(node, json_type_array)) {
        size_t n = json_object_array_length(node);
        for (size_t i = 0; i < n; i++) {
            json_object *found = find_server_list(json_object_array_get_idx(node, i));
            if (found) {
                return found;
            }
        }
    }
    return NULL;
}

/* 默认列表里没有区服时，回落到游戏详情接口取 game_server_list */
static json_object *servers_from_detail(akd_ctx_t *ctx, int game_id)
{
    json_object *detail = NULL;
    char err[AKD_STR] = {0};
    if (akd_game_detail(ctx, game_id, &detail, err, sizeof(err)) == 0) {
        json_object *found = find_server_list(detail);
        json_object_put(detail);
        if (found) {
            return found;
        }
    }

    /* /api/v1/game/yb_new_detail：详情接口的另一种形态 */
    char url[AKD_URL];
    snprintf(url, sizeof(url), "%s", ctx->cfg.url_game_detail);
    char *suffix = strstr(url, "/client/detail");
    if (suffix) {
        strcpy(suffix, "/yb_new_detail");
    }

    json_object *req = json_object_new_object();
    json_object_object_add(req, "id", json_object_new_int(game_id));

    json_object *root = NULL;
    if (akd_api_call(ctx, "POST", url, req, &root, err, sizeof(err)) != 0) {
        akd_log(ctx, "game detail fallback failed: %s", err);
        json_object_put(req);
        return NULL;
    }
    json_object_put(req);

    json_object *data = NULL;
    if (!json_object_object_get_ex(root, "data", &data) || !data) {
        data = root;
    }
    json_object *found = find_server_list(data);
    if (!found && data != root) {
        found = find_server_list(root);
    }
    json_object_put(root);
    return found;
}

int akd_game_servers(akd_ctx_t *ctx, int game_id, json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

    time_t at = 0;
    char *snap = cache_snap(ctx, &ctx->default_cache, &ctx->default_cache_at, &at,
                            "game_default.json");
    bool have_fresh = snap && cache_fresh(at, GAME_DEFAULT_TTL);
    free(snap);

    /* 过期（或没有）就先刷一次；失败不致命，下面还有旧数据兜底。
     * 刷新结果统一从 ctx->default_cache 取，避免这里再处理一份引用计数。 */
    if (!have_fresh) {
        json_object *refreshed = NULL;
        if (akd_game_default_list(ctx, &refreshed, msg, msg_size) == 0) {
            json_object_put(refreshed);
        }
    }

    char *snap2 = cache_snap(ctx, &ctx->default_cache, &ctx->default_cache_at, NULL,
                             "game_default.json");
    json_object *root = snap2 ? akd_json_parse(snap2) : NULL;
    free(snap2);

    json_object *data = NULL;
    json_object *servers = NULL;
    if (root && json_object_object_get_ex(root, "data", &data) && data &&
        json_object_is_type(data, json_type_array)) {
        int n = json_object_array_length(data);
        for (int i = 0; i < n; i++) {
            json_object *g = json_object_array_get_idx(data, i);
            long id = akd_json_long(g, "id", -1);
            if (id == game_id) {
                json_object *list = NULL;
                if (json_object_object_get_ex(g, "game_server_list", &list) && list) {
                    servers = json_object_get(list);
                }
                break;
            }
        }
    }
    if (root) {
        json_object_put(root);
    }

    /* 默认列表只覆盖部分游戏；其余游戏从详情接口取区服 */
    if (!servers) {
        servers = servers_from_detail(ctx, game_id);
    }

    if (!servers) {
        copy_msg(msg, msg_size, "该游戏暂无区服信息");
        return -1;
    }
    *out = servers;
    copy_msg(msg, msg_size, "ok");
    return 0;
}

/* ---------------------------------------------------------------- 诊断目标 */
/*
 * 按游戏维度取"判区验证标尺"（对齐 Go routetable.go / launcher.go 已验证契约）：
 *   POST /api/v1/game/yb_new_detail {"id": game_id}
 *     → data.route_table_new   逗号分隔的 IPv4 CIDR（游戏真实服务端段）
 *     → data.startup           启动 URI（steam://rungameid/… 等）
 *
 * 这里取到的 route_table_new 有两个用途：
 *   1) 经 akd_routes_prepare() 清洗成目标集，供 nft 收敛引流（只游戏段进隧道）；
 *   2) 采样进诊断面板，供"判区是否跟着游戏走"验证。
 *
 * 与 Go 版差异：Go routesw_other.go 明确让 OpenWrt 整机引流（按设备 IP），
 * 本实现有意偏离该定案，采用 Windows 侧已验证的"按游戏目标集收敛"方案，
 * 避免数据面异常时绑定设备整机断网（见 docs/windows-game-routes.md）。
 *
 * startup → 平台域名表复刻自 Go launcherTable：只放平台自身的站，
 * 游戏内容域名由 route_table_new 负责。纯客户端游戏（startup 为空）平台留空。
 */
typedef struct {
    const char *scheme;
    const char *display;
    const char *domains;
} launcher_entry_t;

static const launcher_entry_t LAUNCHERS[] = {
    { "steam://", "Steam 平台",
      "steampowered.com,steamcommunity.com,steamstatic.com,steamcontent.com,steamserver.net,steam-chat.com" },
    { "com.epicgames.launcher://", "Epic 平台",
      "epicgames.com,epiconlineservices.com,unrealengine.com" },
    { "uplay://", "Ubisoft Connect", "ubisoft.com,ubisoftconnect.com" },
    { "battlenet://", "战网", "blizzard.com,battle.net" },
    { "origin://", "EA App", "ea.com,origin.com" },
    { NULL, NULL, NULL }
};

/* 把 "a.b.c.d/nn" 提升到所在 /16，返回 "a.b.0.0/16" 写入 out。
 * 与 Go promoteTo16 同义：CDN 边缘同 /16 不同 /24，诊断采样只需到 /16。 */
static void cidr_to_16(const char *cidr, char *out, size_t out_size)
{
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (sscanf(cidr, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
        out[0] = '\0';
        return;
    }
    snprintf(out, out_size, "%u.%u.0.0/16", a, b);
}

int akd_game_targets_fetch(akd_ctx_t *ctx, int game_id)
{
    /* 派生 yb_new_detail URL：client/detail → yb_new_detail */
    char url[AKD_URL];
    snprintf(url, sizeof(url), "%s", ctx->cfg.url_game_detail);
    char *suffix = strstr(url, "/client/detail");
    if (suffix) {
        strcpy(suffix, "/yb_new_detail");
    }

    json_object *req = json_object_new_object();
    json_object_object_add(req, "id", json_object_new_int(game_id));
    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", url, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0 || !root) {
        akd_log(ctx, "targets: yb_new_detail(%d) 失败：%s", game_id, err[0] ? err : "无响应");
        if (root) json_object_put(root);
        return -1;
    }

    /* 响应可能包一层 data；route_table_new / startup 都在 data 层 */
    json_object *data = NULL;
    if (!json_object_object_get_ex(root, "data", &data) || !data) {
        data = root;
    }

    json_object *jroute = NULL;
    const char *route_csv = "";
    if (json_object_object_get_ex(data, "route_table_new", &jroute) && jroute) {
        route_csv = json_object_get_string(jroute);
    }
    if (!route_csv) route_csv = "";

    char startup[128] = {0};
    json_object *jstartup = NULL;
    if (json_object_object_get_ex(data, "startup", &jstartup) && jstartup) {
        snprintf(startup, sizeof(startup), "%s", json_object_get_string(jstartup));
    }

    /* 平台域名：按 startup 前缀匹配（小写 insensitive） */
    char platform[32] = {0};
    char platform_domains[512] = {0};
    char low[128] = {0};
    for (size_t i = 0; i < sizeof(startup) && startup[i]; i++) {
        low[i] = (char)tolower((unsigned char)startup[i]);
    }
    for (int i = 0; LAUNCHERS[i].scheme; i++) {
        if (strncmp(low, LAUNCHERS[i].scheme, strlen(LAUNCHERS[i].scheme)) == 0) {
            snprintf(platform, sizeof(platform), "%s", LAUNCHERS[i].display);
            snprintf(platform_domains, sizeof(platform_domains), "%s", LAUNCHERS[i].domains);
            break;
        }
    }

    /* route_table_new → /16 去重采样（最多 24 段，控制写入体积） */
    char samples[512] = {0};
    size_t slen = 0;
    int total = 0;
    char buf[AKD_URL] = {0};
    snprintf(buf, sizeof(buf), "%s", route_csv);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",; \t", &save); tok;
         tok = strtok_r(NULL, ",; \t", &save)) {
        total++;
        if (slen >= sizeof(samples) - 20) continue;
        char s16[32] = {0};
        cidr_to_16(tok, s16, sizeof(s16));
        if (!s16[0] || strstr(samples, s16)) continue;
        int n = snprintf(samples + slen, sizeof(samples) - slen, "%s%s",
                         slen ? "," : "", s16);
        if (n < 0 || (size_t)n >= sizeof(samples) - slen) break;
        slen += (size_t)n;
    }

    /* route_table_new → 完整清洗成可下发目标集（引流实际消费）。
     * 必须在 json_object_put(root) 之前做：route_csv 指向 json-c 的字符串，
     * 释放 root 后再用就是悬垂指针。
     * 清洗失败（表为空/全被排除）时清空目标集——绝不回退整机引流，
     * 也绝不残留上一个游戏的目标集。 */
    akd_routeset_t prepared;
    akd_routes_clear(&prepared);
    int routes_ok = akd_routes_prepare(ctx, route_csv, &prepared);

    json_object_put(root);

    pthread_mutex_lock(&ctx->lock);
    /* 只写诊断字段；游戏 id 必须仍匹配（防止 fetch 期间用户已切换游戏） */
    if (ctx->accel.game_id == game_id) {
        snprintf(ctx->accel.startup, sizeof(ctx->accel.startup), "%s", startup);
        snprintf(ctx->accel.platform, sizeof(ctx->accel.platform), "%s", platform);
        snprintf(ctx->accel.platform_domains, sizeof(ctx->accel.platform_domains), "%s", platform_domains);
        snprintf(ctx->accel.route_samples, sizeof(ctx->accel.route_samples), "%s", samples);
        ctx->accel.route_total = total;
        if (routes_ok == 0) {
            ctx->accel.routes = prepared;
        } else {
            akd_routes_clear(&ctx->accel.routes);
        }
    }
    pthread_mutex_unlock(&ctx->lock);

    akd_log(ctx, "targets: game=%d startup=%s platform=%s route=%d段 采样=%s 目标集=%s",
            game_id, startup[0] ? startup : "(无)", platform[0] ? platform : "(纯客户端)",
            total, samples[0] ? samples : "(无)",
            routes_ok == 0 ? prepared.note : "(无，未下发引流)");
    return 0;
}
