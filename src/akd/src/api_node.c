#define _GNU_SOURCE
#include "akd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* 节点列表缓存：上游 server_to_node 实测 1~4 秒（路由器上还要多一次 TLS 握手），
   而节点上下线是分钟级的事。所以命中就直接回，过期才回源；回源失败时把旧文件
   吐出来——一个 10 分钟前的节点列表，也远好过"节点列表加载失败"。
   落在 cache_dir（默认 /tmp/akd，tmpfs），不写 flash。 */
#define NODE_CACHE_TTL 600

static void node_cache_path(akd_ctx_t *ctx, int gid, int aid, int exip,
                            char *out, size_t out_size)
{
    char dir[AKD_STR];
    snprintf(dir, sizeof(dir), "%s/nodes", ctx->cfg.cache_dir);
    mkdir(ctx->cfg.cache_dir, 0755);
    mkdir(dir, 0755);
    snprintf(out, out_size, "%s/%d_%d_%d.json", dir, gid, aid, exip ? 1 : 0);
}

static json_object *node_cache_load(akd_ctx_t *ctx, int gid, int aid, int exip,
                                   int allow_stale)
{
    char path[AKD_STR * 2];
    node_cache_path(ctx, gid, aid, exip, path, sizeof(path));

    struct stat st;
    if (stat(path, &st) != 0) {
        return NULL;
    }
    if (!allow_stale && time(NULL) - st.st_mtime > NODE_CACHE_TTL) {
        return NULL;
    }
    size_t len = 0;
    char *text = akd_read_file(path, &len);
    if (!text) {
        return NULL;
    }
    json_object *j = akd_json_parse(text);
    free(text);
    return j;
}

static void node_cache_save(akd_ctx_t *ctx, int gid, int aid, int exip, json_object *nodes)
{
    if (!nodes) {
        return;
    }
    char path[AKD_STR * 2];
    node_cache_path(ctx, gid, aid, exip, path, sizeof(path));

    const char *text = json_object_to_json_string(nodes);
    if (!text) {
        return;
    }
    char tmp[AKD_STR * 2 + 8];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *fp = fopen(tmp, "w");
    if (!fp) {
        return;
    }
    fputs(text, fp);
    fclose(fp);
    rename(tmp, path); /* 原子替换，半截文件不会被读到 */
}

static void copy_msg(char *dst, size_t dst_size, const char *src)
{
    if (dst && dst_size) {
        snprintf(dst, dst_size, "%s", src ? src : "");
    }
}

static json_object *build_node_request(akd_ctx_t *ctx, int game_id, int area_id, int exip)
{
    json_object *req = json_object_new_object();
    json_object_object_add(req, "game_id", json_object_new_int(game_id));
    json_object_object_add(req, "gameId", json_object_new_int(game_id));
    json_object_object_add(req, "area_id", json_object_new_int(area_id));
    json_object_object_add(req, "areaId", json_object_new_int(area_id));
    json_object_object_add(req, "server_id", json_object_new_int(area_id));
    json_object_object_add(req, "serverId", json_object_new_int(area_id));
    json_object_object_add(req, "node_type", json_object_new_int(exip ? 4 : 1));
    json_object_object_add(req, "type", json_object_new_int(exip ? 4 : 1));
    json_object_object_add(req, "page", json_object_new_int(1));
    json_object_object_add(req, "page_size", json_object_new_int(200));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(req, "nertbar_id", json_object_new_string(ctx->cfg.net_bar_id));
    json_object_object_add(req, "net_bar_id", json_object_new_string(ctx->cfg.net_bar_id));
    /* 节点列表是读接口（不占全局写锁），uid 走快照读，避免和登录线程撞上 */
    akd_account_t acct;
    akd_acct_snapshot(ctx, &acct);
    if (acct.uid[0]) {
        json_object_object_add(req, "user_id", json_object_new_string(acct.uid));
    }
    return req;
}

/* 响应中的节点数组可能位于 data、data.node_list、result 等位置 */
static json_object *pick_node_array(json_object *root)
{
    const char *paths[] = {"data", "data.node_list", "data.nodes", "result", "result.node_list", NULL};
    for (int i = 0; paths[i]; i++) {
        json_object *v = akd_json_path(root, paths[i]);
        if (v && json_object_is_type(v, json_type_array)) {
            return json_object_get(v);
        }
    }
    json_object *data = NULL;
    if (json_object_object_get_ex(root, "data", &data) && data &&
        json_object_is_type(data, json_type_object)) {
        /* 单个节点对象也当成一个元素的数组 */
        json_object *arr = json_object_new_array();
        json_object_array_add(arr, json_object_get(data));
        return arr;
    }
    return NULL;
}

int akd_node_list(akd_ctx_t *ctx, int game_id, int area_id, int exip,
                  json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

    /* 1) 新鲜缓存：直接回，0 次网络往返 */
    json_object *cached = node_cache_load(ctx, game_id, area_id, exip, 0);
    if (cached) {
        *out = cached;
        copy_msg(msg, msg_size, "ok (cache)");
        return 0;
    }

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    json_object *req = build_node_request(ctx, game_id, area_id, exip);
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_nodes, req, &root, err, sizeof(err));
    json_object_put(req);

    if (rc != 0) {
        akd_log(ctx, "node primary failed: %s (try alt)", err);
        json_object *req2 = build_node_request(ctx, game_id, area_id, exip);
        rc = akd_api_call(ctx, "POST", ctx->cfg.url_nodes_alt, req2, &root, err, sizeof(err));
        json_object_put(req2);
    }

    if (rc != 0) {
        /* 2) 上游失败：回吐过期缓存，别把详情页弄成空列表 */
        json_object *stale = node_cache_load(ctx, game_id, area_id, exip, 1);
        if (stale) {
            akd_log(ctx, "node list fallback to cache (game %d area %d exip %d)",
                    game_id, area_id, exip);
            *out = stale;
            copy_msg(msg, msg_size, "ok (stale cache)");
            return 0;
        }
        copy_msg(msg, msg_size, err[0] ? err : "节点列表获取失败");
        return -1;
    }

    json_object *nodes = pick_node_array(root);
    json_object_put(root);
    if (!nodes) {
        copy_msg(msg, msg_size, "节点列表响应结构未知（无数组字段）");
        return -1;
    }
    /* 3) 回源成功：落盘给下次用（引用计数留在调用方，这里只写不改所有权） */
    node_cache_save(ctx, game_id, area_id, exip, nodes);
    *out = nodes;
    copy_msg(msg, msg_size, "ok");
    return 0;
}

static void node_get_str(json_object *node, const char *const *keys, char *out, size_t out_size)
{
    out[0] = '\0';
    for (int i = 0; keys[i]; i++) {
        char tmp[AKD_STR] = {0};
        akd_json_str(node, keys[i], tmp, sizeof(tmp));
        if (tmp[0]) {
            snprintf(out, out_size, "%s", tmp);
            return;
        }
    }
}

static int node_get_int(json_object *node, const char *const *keys, int def)
{
    for (int i = 0; keys[i]; i++) {
        json_object *v = akd_json_path(node, keys[i]);
        if (v) {
            return (int)akd_json_long(node, keys[i], def);
        }
    }
    return def;
}

void akd_node_fill(json_object *node, akd_node_t *out)
{
    static const char *id_keys[] = {"node_id", "id", "nodeId", NULL};
    static const char *name_keys[] = {"node_name", "name", "nodeName", NULL};
    static const char *ip_keys[] = {"node_ip", "ip", "ip_addr", "nodeIp", NULL};
    static const char *mid_keys[] = {"MachineId", "machine_id", "machineId", NULL};
    static const char *tcp_keys[] = {"tcp_port", "tcpPort", "port", NULL};
    static const char *udp_keys[] = {"udp_port", "udpPort", NULL};
    static const char *pro_keys[] = {"udp_protect_port", "udpProtectPort", NULL};

    memset(out, 0, sizeof(*out));
    out->node_id = node_get_int(node, id_keys, -1);
    node_get_str(node, name_keys, out->node_name, sizeof(out->node_name));
    node_get_str(node, ip_keys, out->node_ip, sizeof(out->node_ip));
    node_get_str(node, mid_keys, out->machine_id, sizeof(out->machine_id));
    out->tcp_port = node_get_int(node, tcp_keys, 0);
    out->udp_port = node_get_int(node, udp_keys, 0);
    out->udp_protect_port = node_get_int(node, pro_keys, 0);
}

int akd_node_find(akd_ctx_t *ctx, int game_id, int area_id, int node_id, akd_node_t *out,
                  char *msg, size_t msg_size)
{
    json_object *nodes = NULL;
    if (akd_node_list(ctx, game_id, area_id, 0, &nodes, msg, msg_size) != 0) {
        return -1;
    }

    int found = -1;
    int n = json_object_array_length(nodes);
    for (int i = 0; i < n; i++) {
        json_object *item = json_object_array_get_idx(nodes, i);
        akd_node_t cand;
        akd_node_fill(item, &cand);
        if (cand.node_id == node_id || node_id <= 0) {
            *out = cand;
            found = 0;
            break;
        }
    }
    json_object_put(nodes);

    if (found != 0) {
        copy_msg(msg, msg_size, "未找到指定节点，请刷新节点列表");
        return -1;
    }
    if (!out->node_ip[0]) {
        copy_msg(msg, msg_size, "节点缺少 node_ip 字段，请抓包校准");
        return -1;
    }
    copy_msg(msg, msg_size, "ok");
    return 0;
}
