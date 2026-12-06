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

/* 客户端公网出口 IP（server_to_node 需要放进 host-ip 头）。
 * 进程内缓存；取不到时返回空串——上游对空 host-ip 仍能返回节点，
 * 只是按默认出口判区，不会导致列表失败。 */
static char g_public_ip[64] = {0};

static const char *public_ip(akd_ctx_t *ctx)
{
    if (g_public_ip[0]) {
        return g_public_ip;
    }
    const char *urls[] = {
        "https://api.ipify.org",
        "https://ip.3322.net",
        NULL
    };
    for (int i = 0; urls[i]; i++) {
        char *out = NULL;
        size_t len = 0;
        long status = 0;
        /* 裸下载（不带身份头），fail 静默 */
        if (akd_http_fetch(ctx, urls[i], &out, &len, &status) == 0 && out) {
            char cand[64] = {0};
            snprintf(cand, sizeof(cand), "%s", out);
            /* 去首尾空白 */
            char *s = cand;
            while (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t') s++;
            char *e = s + strlen(s);
            while (e > s && (e[-1] == ' ' || e[-1] == '\n' || e[-1] == '\r' || e[-1] == '\t')) e--;
            *e = '\0';
            free(out);
            /* 简单 IPv4 合法性：四段点分十进制 */
            int a = 0, b = 0, c = 0, d = 0;
            if (sscanf(s, "%d.%d.%d.%d", &a, &b, &c, &d) == 4 &&
                a > 0 && a < 256 && b >= 0 && b < 256 &&
                c >= 0 && c < 256 && d >= 0 && d < 256) {
                snprintf(g_public_ip, sizeof(g_public_ip), "%s", s);
                return g_public_ip;
            }
        }
        free(out);
    }
    return "";
}

/* server_to_node 响应：result.node_new.{one,two,three,four} 合并为节点数组；
 * 兜底 result.node（虚拟节点形态）。对齐 Go pickServerToNode。 */
static json_object *pick_server_to_node(json_object *root)
{
    json_object *res = akd_json_path(root, "result");
    if (!res || !json_object_is_type(res, json_type_object)) {
        return NULL;
    }
    json_object *out = json_object_new_array();
    json_object *nn = akd_json_path(res, "node_new");
    if (nn && json_object_is_type(nn, json_type_object)) {
        const char *keys[] = {"one", "two", "three", "four", NULL};
        for (int i = 0; keys[i]; i++) {
            json_object *arr = akd_json_path(nn, keys[i]);
            if (arr && json_object_is_type(arr, json_type_array)) {
                int n = json_object_array_length(arr);
                for (int j = 0; j < n; j++) {
                    json_object_array_add(out, json_object_get(json_object_array_get_idx(arr, j)));
                }
            }
        }
    }
    if (json_object_array_length(out) == 0) {
        json_object *arr = akd_json_path(res, "node");
        if (arr && json_object_is_type(arr, json_type_array)) {
            int n = json_object_array_length(arr);
            for (int j = 0; j < n; j++) {
                json_object_array_add(out, json_object_get(json_object_array_get_idx(arr, j)));
            }
        }
    }
    if (json_object_array_length(out) == 0) {
        json_object_put(out);
        return NULL;
    }
    return out;
}

/* 归一化节点（对齐 Go normalizeNodes）：批处理端点只返回
 * {node_name, delay, packet, node_ip_list}，需补出 node_id / node_ip / node_name。 */
static void normalize_nodes(json_object *nodes)
{
    if (!nodes || !json_object_is_type(nodes, json_type_array)) {
        return;
    }
    int n = json_object_array_length(nodes);
    for (int i = 0; i < n; i++) {
        json_object *m = json_object_array_get_idx(nodes, i);
        if (!m || !json_object_is_type(m, json_type_object)) {
            continue;
        }
        char tmp[AKD_STR] = {0};
        akd_json_str(m, "node_id", tmp, sizeof(tmp));
        if (!tmp[0]) akd_json_str(m, "id", tmp, sizeof(tmp));
        if (!tmp[0]) akd_json_str(m, "nodeId", tmp, sizeof(tmp));
        if (!tmp[0]) {
            json_object_object_add(m, "node_id", json_object_new_int(i + 1));
        }
        tmp[0] = '\0';
        akd_json_str(m, "node_ip", tmp, sizeof(tmp));
        if (!tmp[0]) akd_json_str(m, "ip", tmp, sizeof(tmp));
        if (!tmp[0]) {
            json_object *list = akd_json_path(m, "node_ip_list");
            if (list && json_object_is_type(list, json_type_array) &&
                json_object_array_length(list) > 0) {
                json_object *first = json_object_array_get_idx(list, 0);
                const char *s = json_object_get_string(first);
                if (s && *s) {
                    json_object_object_add(m, "node_ip", json_object_new_string(s));
                }
            }
        }
        tmp[0] = '\0';
        akd_json_str(m, "node_name", tmp, sizeof(tmp));
        if (!tmp[0]) akd_json_str(m, "name", tmp, sizeof(tmp));
        if (!tmp[0]) {
            tmp[0] = '\0';
            akd_json_str(m, "node_ip", tmp, sizeof(tmp));
            if (!tmp[0]) akd_json_str(m, "ip", tmp, sizeof(tmp));
            if (tmp[0]) {
                json_object_object_add(m, "node_name", json_object_new_string(tmp));
            }
        }
    }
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
    json_object *nodes = NULL;
    int rc = -1;

    if (!exip) {
        /* 普通线路：server_to_node（Go 版已验证契约）。
         * body {game_id, server_id} + host-ip 头=客户端公网 IP，
         * 响应 result.node_new.{one,two,three,four}，code==1 + msg=="success"。
         * 403"请重新登录"是会话问题（多端互踢）——akd_api_call 已标记 session，
         * 这里回吐缓存而不是把详情页弄空。 */
        json_object *req = json_object_new_object();
        json_object_object_add(req, "game_id", json_object_new_int(game_id));
        json_object_object_add(req, "server_id", json_object_new_int(area_id));
        char hip[96];
        snprintf(hip, sizeof(hip), "host-ip: %s", public_ip(ctx));
        const char *extra[] = { hip, NULL };
        rc = akd_api_call_h(ctx, "POST", ctx->cfg.url_nodes_server, req,
                            extra, &root, err, sizeof(err));
        json_object_put(req);
        if (rc == 0 && root) {
            nodes = pick_server_to_node(root);
        }
        if (rc != 0) {
            akd_log(ctx, "server_to_node failed: %s (fallback cache)", err);
        }
    } else {
        /* 独享IP线路：game_speed_ip（过期会员仍可用），走完整身份字段 */
        json_object *req = build_node_request(ctx, game_id, area_id, exip);
        rc = akd_api_call(ctx, "POST", ctx->cfg.url_nodes_exip, req, &root, err, sizeof(err));
        json_object_put(req);
        if (rc != 0) {
            akd_log(ctx, "game_speed_ip failed: %s (try alt)", err);
            json_object *req2 = build_node_request(ctx, game_id, area_id, exip);
            rc = akd_api_call(ctx, "POST", ctx->cfg.url_nodes_alt, req2, &root, err, sizeof(err));
            json_object_put(req2);
        }
        if (rc == 0 && root) {
            nodes = pick_node_array(root);
            /* 对齐 Go renameExipNodes：独享节点的原始名（jxdl+IP）就是官方
             * verify 的 nodeMachineId（抓包定案）。上游若未单独返回 machine_id，
             * 必须用原始 node_name 回填，否则 verify 签名缺 nodeMachineId 被拒。 */
            if (nodes) {
                int cnt = json_object_array_length(nodes);
                for (int i = 0; i < cnt; i++) {
                    json_object *m = json_object_array_get_idx(nodes, i);
                    if (!m || !json_object_is_type(m, json_type_object)) {
                        continue;
                    }
                    char tmp[AKD_STR] = {0};
                    akd_json_str(m, "machine_id", tmp, sizeof(tmp));
                    if (!tmp[0]) akd_json_str(m, "MachineId", tmp, sizeof(tmp));
                    if (!tmp[0]) akd_json_str(m, "machineId", tmp, sizeof(tmp));
                    if (tmp[0]) {
                        continue;
                    }
                    char nm[AKD_STR] = {0};
                    akd_json_str(m, "node_name", nm, sizeof(nm));
                    if (!nm[0]) akd_json_str(m, "name", nm, sizeof(nm));
                    if (!nm[0]) akd_json_str(m, "nodeName", nm, sizeof(nm));
                    if (nm[0]) {
                        json_object_object_add(m, "machine_id", json_object_new_string(nm));
                    }
                }
            }
        }
    }

    json_object_put(root);

    if (rc != 0 || !nodes) {
        /* 2) 上游失败/结构异常：回吐过期缓存，别把详情页弄成空列表 */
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

    normalize_nodes(nodes);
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

int akd_node_find(akd_ctx_t *ctx, int game_id, int area_id, int node_id, int exip,
                  akd_node_t *out, char *msg, size_t msg_size)
{
    json_object *nodes = NULL;
    /* 独享线路的节点在 exip=1 列表（game_speed_ip），普通线路在 exip=0
     * （server_to_node）。此前硬编码 0，导致独享节点一律"未找到指定节点"。 */
    if (akd_node_list(ctx, game_id, area_id, exip, &nodes, msg, msg_size) != 0) {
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
