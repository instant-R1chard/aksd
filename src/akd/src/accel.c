#define _GNU_SOURCE
#include "akd.h"
#include "md5.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void copy_msg(char *dst, size_t dst_size, const char *src)
{
    if (dst && dst_size) {
        snprintf(dst, dst_size, "%s", src ? src : "");
    }
}

/* socks 转发线程用原子加累计流量，这里配套用原子读，
 * 避免 32 位 ARM 上把 64 位计数读成半个数 */
static unsigned long long bytes_of(const unsigned long long *v)
{
    return __atomic_load_n(v, __ATOMIC_RELAXED);
}

static void add_identity(akd_ctx_t *ctx, json_object *req)
{
    json_object_object_add(req, "appType", json_object_new_int(2));
    json_object_object_add(req, "channelId", json_object_new_string(ctx->cfg.channel_number));
    json_object_object_add(req, "netbarId", json_object_new_string(ctx->cfg.net_bar_id));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(req, "version", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(req, "token", json_object_new_string(ctx->acct.token));
    json_object_object_add(req, "userId", json_object_new_string(ctx->acct.uid));
    json_object_object_add(req, "userType", json_object_new_int(ctx->acct.user_type));
    json_object_object_add(req, "user_account", json_object_new_string(ctx->acct.account));
    json_object_object_add(req, "login_token", json_object_new_string(ctx->acct.token));
}

/* verify 签名字段（对齐 Go accelVerify 的 signMap，16 项按 key 字典序，
 * 每段 "key=value&"，末尾接盐后 MD5 取大写十六进制）。
 * 逆向依据：AKKernel FUN_1007d150 用 std::map（自动字典序）迭代，
 * FUN_1001cb90 为 MD5，盐 = FDD28305FE51466992E576C626C76664。 */
typedef struct {
    const char *key;
    char val[AKD_STR];
} akd_sign_kv_t;

static int akd_sign_cmp(const void *a, const void *b)
{
    return strcmp(((const akd_sign_kv_t *)a)->key, ((const akd_sign_kv_t *)b)->key);
}

static void akd_sign_add(akd_sign_kv_t *kv, int *n, const char *key, const char *val)
{
    if (!val || !*val) {
        return; /* 空串字段跳过，对齐官方 std::map 插入规则 */
    }
    kv[*n].key = key;
    snprintf(kv[*n].val, AKD_STR, "%s", val);
    (*n)++;
}

static void akd_verify_sign(akd_ctx_t *ctx, json_object *req, int game_id, int area_id,
                            int node_id, const char *node_name, const char *node_ip,
                            const char *machine_id)
{
    akd_sign_kv_t kv[16];
    int n = 0;
    char num[32];

    /* userType/mode 固定值：抓包定案（登录响应 user_type 通常为 0，
     * 但加速 verify 必须是 1；mode=0 会被拒「请求参数错误」）。 */
    akd_sign_add(kv, &n, "userId", ctx->acct.uid);
    akd_sign_add(kv, &n, "token", ctx->acct.token);
    akd_sign_add(kv, &n, "userType", "1");
    akd_sign_add(kv, &n, "channelId", ctx->cfg.channel_number);
    akd_sign_add(kv, &n, "netbarId", ctx->cfg.net_bar_id);
    akd_sign_add(kv, &n, "guid", ctx->guid);
    snprintf(num, sizeof(num), "%d", node_id);
    akd_sign_add(kv, &n, "nodeId", num);
    akd_sign_add(kv, &n, "nodeIp", node_ip);
    akd_sign_add(kv, &n, "nodeName", node_name);
    akd_sign_add(kv, &n, "nodeMachineId", machine_id);
    akd_sign_add(kv, &n, "version", ctx->cfg.client_version);
    akd_sign_add(kv, &n, "osVersion", ctx->cfg.client_version);
    snprintf(num, sizeof(num), "%d", game_id);
    akd_sign_add(kv, &n, "gameId", num);
    akd_sign_add(kv, &n, "gameName", ctx->accel.game_name);
    snprintf(num, sizeof(num), "%d", area_id);
    akd_sign_add(kv, &n, "gameAreaId", num);
    akd_sign_add(kv, &n, "mode", "4");

    qsort(kv, (size_t)n, sizeof(kv[0]), akd_sign_cmp);

    /* 16 项每项最长 AKD_STR(256)，极端长 token 时 2048 会被截断导致签名错误 */
    char raw[8192];
    size_t pos = 0;
    for (int i = 0; i < n; i++) {
        int w = snprintf(raw + pos, sizeof(raw) - pos, "%s=%s&", kv[i].key, kv[i].val);
        if (w <= 0 || (size_t)w >= sizeof(raw) - pos) {
            break; /* 极端超长字段：截断，宁可签名失败也不越界 */
        }
        pos += (size_t)w;
    }
    const char *salt = "key=FDD28305FE51466992E576C626C76664";
    int w = snprintf(raw + pos, sizeof(raw) - pos, "%s", salt);
    if (w > 0 && (size_t)w < sizeof(raw) - pos) {
        pos += (size_t)w;
    }

    unsigned char digest[16];
    char hex[33];
    akd_md5((const unsigned char *)raw, pos, digest);
    for (int i = 0; i < 16; i++) {
        snprintf(hex + i * 2, 3, "%02X", digest[i]);
    }
    json_object_object_add(req, "sign", json_object_new_string(hex));
    akd_log(ctx, "[verify] sign=%s (%d 字段参与)", hex, n);
}

int akd_accel_verify(akd_ctx_t *ctx, int game_id, int area_id, int node_id,
                     const char *node_name, const char *node_ip, const char *machine_id,
                     int app_type, char *msg, size_t msg_size)
{
    json_object *req = json_object_new_object();

    /* 请求体逐字段对齐 Go accelVerify 的抓包成功样本（data/akd.log:3969）：
     *   appType 默认 2、userType 固定 1、channelId 字符串（"PV00001"）、
     *   netbarId 空串、osVersion=client_version、mode=4、sign=MD5(字典序 k=v& + 盐)。
     * 旧实现三处偏差导致服务端 code:400「请求参数错误」：
     *   ① channel_number="1000" 且 atoi 成数字，Go 为字符串 "PV00001"；
     *   ② net_bar_id="0" 参与签名，Go 为空串（signMap 跳过，实际 15 项）；
     *   ③ client_version="2.0.3"，Go 为 "2.0.3.75"。
     * 另外移除旧版为"兼容旧端点"附加的 game_id/areaId/node_id——抓包成功
     * 样本中并不存在，多传字段会触发严格参数校验。 */
    if (app_type <= 0) {
        app_type = 2;
    }
    json_object_object_add(req, "appType", json_object_new_int(app_type));
    json_object_object_add(req, "channelId", json_object_new_string(ctx->cfg.channel_number));
    json_object_object_add(req, "netbarId", json_object_new_string(ctx->cfg.net_bar_id));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(req, "version", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(req, "token", json_object_new_string(ctx->acct.token));
    json_object_object_add(req, "userId", json_object_new_string(ctx->acct.uid));
    json_object_object_add(req, "userType", json_object_new_int(1));
    json_object_object_add(req, "gameId", json_object_new_int(game_id));
    json_object_object_add(req, "gameName", json_object_new_string(ctx->accel.game_name));
    json_object_object_add(req, "gameAreaId", json_object_new_int(area_id));
    json_object_object_add(req, "nodeId", json_object_new_int(node_id));
    json_object_object_add(req, "nodeIp", json_object_new_string(node_ip));
    json_object_object_add(req, "nodeName", json_object_new_string(node_name));
    json_object_object_add(req, "nodeMachineId", json_object_new_string(machine_id));
    json_object_object_add(req, "publicIp", json_object_new_string(""));
    json_object_object_add(req, "osVersion", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(req, "mode", json_object_new_int(4));
    akd_verify_sign(ctx, req, game_id, area_id, node_id, node_name, node_ip, machine_id);

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    /* 请求体含 token/账户凭据，绝不写进日志；只记排障必需的非敏感字段。 */
    akd_log(ctx, "[verify] 请求 url=%s appType=%d game=%d area=%d node=%d（凭据已隐去）",
            ctx->cfg.url_verify, app_type, game_id, area_id, node_id);
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_verify, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        /* 即使未开 debug 也输出一行：code:-1 时用户从 logread 能直接看到原因，
         * 不必反复勾选"调试日志"再复现。完整响应体由 http.c 的 API fail 日志记录。 */
        fprintf(stderr, "[akd][verify] 失败 game=%d area=%d node=%d appType=%d line=%s reason=%s\n",
                game_id, area_id, node_id, app_type, ctx->accel.line, err);
        akd_log(ctx, "accel verify failed: game=%d area=%d node=%d appType=%d line=%s url=%s err=%s",
                game_id, area_id, node_id, app_type, ctx->accel.line, ctx->cfg.url_verify, err);
        copy_msg(msg, msg_size, err[0] ? err : "加速鉴权失败");
        return -1;
    }

    /* 成功时只记响应字段名（不记值，避免 password 进 syslog），
     * 便于定位 user/password 之外的隐藏字段（对齐 Go "[verify] 响应字段"）。 */
    {
        json_object *scope = root;
        json_object *data = NULL;
        if (json_object_object_get_ex(root, "data", &data) && data &&
            json_object_is_type(data, json_type_object)) {
            scope = data;
        }
        char keys[512] = {0};
        size_t kp = 0;
        json_object_object_foreach(scope, key, val) {
            (void)val;
            int w = snprintf(keys + kp, sizeof(keys) - kp, "%s%s", kp ? "," : "", key);
            if (w <= 0 || (size_t)w >= sizeof(keys) - kp) {
                break;
            }
            kp += (size_t)w;
        }
        akd_log(ctx, "[verify] 响应字段：%s", keys);
    }

    json_object *data = NULL;
    json_object *scope = root;
    if (json_object_object_get_ex(root, "data", &data) && data &&
        json_object_is_type(data, json_type_object)) {
        scope = data;
    }

    char user[64] = {0};
    char pass[64] = {0};
    akd_json_str(scope, "user", user, sizeof(user));
    if (!user[0]) {
        akd_json_str(root, "user", user, sizeof(user));
    }
    akd_json_str(scope, "password", pass, sizeof(pass));
    if (!pass[0]) {
        akd_json_str(root, "password", pass, sizeof(pass));
    }

    snprintf(ctx->accel.socks_user, sizeof(ctx->accel.socks_user), "%s", user);
    snprintf(ctx->accel.socks_pass, sizeof(ctx->accel.socks_pass), "%s", pass);

    json_object_put(root);

    if (!user[0] && !pass[0]) {
        copy_msg(msg, msg_size, "加速鉴权未返回节点账号密码，请抓包校准响应字段");
        return -1;
    }
    copy_msg(msg, msg_size, "加速鉴权通过");
    return 0;
}

int akd_accel_start(akd_ctx_t *ctx, json_object *req, json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

    if (!ctx->acct.logged_in) {
        copy_msg(msg, msg_size, "未登录");
        return -1;
    }
    if (!ctx->cfg.enable_socks) {
        copy_msg(msg, msg_size, "SOCKS5 未启用");
        return -1;
    }

    int game_id = (int)akd_json_long(req, "game_id", 0);
    int area_id = (int)akd_json_long(req, "area_id", 0);
    /* 保留前端原始 node_id：全区服为 0，幂等判断要用它（自动选点后的
     * 具体 id 每次可能不同，不能拿来判断"是否同一目标"）。对齐 Go
     * accelStart 的 (nodeID <= 0 || cur.NodeID == nodeID)。 */
    int req_node_id = (int)akd_json_long(req, "node_id", 0);
    int node_id = req_node_id;
    /* app_type：0/2=模拟器主机端（默认），1=PC 客户端游戏；透传 verify。
     * Go 版前端对 Steam 类游戏传 1，其余默认 2，否则服务端拒「暂无权限」。 */
    int app_type = (int)akd_json_long(req, "app_type",
                      (int)akd_json_long(req, "appType", 0));
    if (game_id <= 0) {
        copy_msg(msg, msg_size, "缺少 game_id");
        return -1;
    }

    char game_name[96] = {0};
    char area_name[96] = {0};
    char line[32] = {0};
    akd_json_str(req, "game_name", game_name, sizeof(game_name));
    akd_json_str(req, "area_name", area_name, sizeof(area_name));
    /* 线路标识（普通 normal / 独享 exip）：前端切换区服时按它过滤节点列表 */
    akd_json_str(req, "line", line, sizeof(line));
    /* 对齐 Go accelStart：非 exip 一律归一化为 normal。独享节点在 exip
     * 列表（game_speed_ip），普通节点在 normal 列表（server_to_node），
     * 节点查找必须按线路走对列表，否则独享节点一律"未找到指定节点"。 */
    if (strcmp(line, "exip") != 0) {
        snprintf(line, sizeof(line), "normal");
    }
    int exip = (strcmp(line, "exip") == 0) ? 1 : 0;

    /* OpenWrt 按源设备识别流量（替代 Windows 的 process_name 进程白名单）。
     * 前端 accel/start 会带 device_key/ip/mac/name/kind，存进 accel 供分流与状态用。
     * DHCP 续约后 req 里的 IP 可能已过期，按 key/mac 重新解析当前 IP。 */
    char dev_key[64] = {0}, dev_ip[64] = {0}, dev_mac[32] = {0};
    char dev_name[96] = {0}, dev_kind[32] = {0};
    akd_json_str(req, "device_key", dev_key, sizeof(dev_key));
    akd_json_str(req, "device_ip", dev_ip, sizeof(dev_ip));
    akd_json_str(req, "device_mac", dev_mac, sizeof(dev_mac));
    akd_json_str(req, "device_name", dev_name, sizeof(dev_name));
    akd_json_str(req, "device_kind", dev_kind, sizeof(dev_kind));
    {
        akd_device_t *resolved = akd_dev_find(ctx, dev_key[0] ? dev_key : dev_mac);
        if (resolved) {
            if (resolved->ip[0]) snprintf(dev_ip, sizeof(dev_ip), "%s", resolved->ip);
            if (resolved->mac[0]) snprintf(dev_mac, sizeof(dev_mac), "%s", resolved->mac);
            if (!dev_name[0] && resolved->name[0])
                snprintf(dev_name, sizeof(dev_name), "%s", resolved->name);
            if (!dev_kind[0] && resolved->kind[0])
                snprintf(dev_kind, sizeof(dev_kind), "%s", resolved->kind);
            free(resolved);
        }
    }

    /*
     * 同一时间只允许一项加速（与原端一致）。两种情况分开处理：
     *   1) 目标完全相同 —— 重复点了同一个「加速」：直接返回当前状态，绝不重建隧道
     *      （重建会让正在跑的游戏当场断线，还会给服务端发一对假的 stop/start）；
     *   2) 目标不同 —— 切换加速。原端先弹「切换加速可能导致在运行游戏掉线」，
     *      确认后由客户端把旧项正常结束（上报时长/流量）再起新项。
     *      旧实现直接覆盖 ctx->accel，旧项的数据永远报不上去。
     */
    char prev_game[96] = {0};
    char prev_node[96] = {0};
    int  prev_game_id = 0;
    long long prev_elapsed = 0;
    bool switched = false;

    pthread_mutex_lock(&ctx->lock);
    if (ctx->accel.running) {
        /* 全区服（原始 node_id=0）不指定节点：同游戏/区服即同一目标，
         * 重复点加速绝不重建隧道（节点由后端自动选，两次可能不同属正常）。 */
        bool same = ctx->accel.game_id == game_id && ctx->accel.area_id == area_id &&
                    (req_node_id <= 0 || ctx->accel.node_id == node_id);
        if (same) {
            json_object *info = json_object_new_object();
            json_object_object_add(info, "already", json_object_new_boolean(true));
            json_object_object_add(info, "node_id", json_object_new_int(ctx->accel.node_id));
            json_object_object_add(info, "node_name", json_object_new_string(ctx->accel.node_name));
            json_object_object_add(info, "node_ip", json_object_new_string(ctx->accel.node_ip));
            json_object_object_add(info, "tcp_port", json_object_new_int(ctx->accel.tcp_port));
            json_object_object_add(info, "socks_port", json_object_new_int(ctx->cfg.socks_port));
            pthread_mutex_unlock(&ctx->lock);
            *out = info;
            copy_msg(msg, msg_size, "该游戏正在加速中");
            return 0;
        }
        snprintf(prev_game, sizeof(prev_game), "%s", ctx->accel.game_name);
        snprintf(prev_node, sizeof(prev_node), "%s", ctx->accel.node_name);
        prev_game_id = ctx->accel.game_id;
        prev_elapsed = (long long)(time(NULL) - ctx->accel.started_at);
        switched = true;
    }
    pthread_mutex_unlock(&ctx->lock);

    if (switched) {
        akd_log(ctx, "切换加速：%s(%d) -> %s(%d)，先结算旧项", prev_game, prev_game_id, game_name, game_id);
        char smsg[AKD_STR] = {0};
        akd_accel_stop(ctx, smsg, sizeof(smsg)); /* 上报旧项时长/流量，并清空加速态 */
    }

    /* 全区服游戏：官方 UI 文案为「全区服加速，无需选择区服节点」，前端发
     * node_id=0。Go 版此时 autoPickNode 按实测延迟自动择优（多次加速 nodeid
     * 各不相同）；旧 C 版直接硬拦报"缺少 node_id"。按 Go 已验证行为：
     * 取对应线路的节点列表后并发探测选延迟最低的节点。
     * 放在幂等判断之后：重复点加速不会重复探测，也不会误判成切换。 */
    if (node_id <= 0) {
        json_object *cand_nodes = NULL;
        char nmsg[AKD_STR] = {0};
        if (akd_node_list(ctx, game_id, area_id, exip, &cand_nodes, nmsg, sizeof(nmsg)) != 0) {
            copy_msg(msg, msg_size, nmsg[0] ? nmsg : "全区服自动选点失败：节点列表获取失败");
            return -1;
        }
        node_id = akd_node_auto_pick(ctx, cand_nodes);
        json_object_put(cand_nodes);
        if (node_id <= 0) {
            copy_msg(msg, msg_size, "全区服自动选点失败：该区服暂无可用节点");
            return -1;
        }
        akd_log(ctx, "全区服自动选点：game=%d area=%d line=%s → node=%d",
                game_id, area_id, line, node_id);
    }

    akd_node_t node;
    char err[AKD_STR] = {0};
    if (akd_node_find(ctx, game_id, area_id, node_id, exip, &node, err, sizeof(err)) != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "节点不存在");
        return -1;
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->accel.game_id = game_id;
    ctx->accel.area_id = area_id;
    ctx->accel.node_id = node.node_id;
    snprintf(ctx->accel.game_name, sizeof(ctx->accel.game_name), "%s", game_name);
    snprintf(ctx->accel.area_name, sizeof(ctx->accel.area_name), "%s", area_name);
    snprintf(ctx->accel.line, sizeof(ctx->accel.line), "%s", line);
    snprintf(ctx->accel.node_name, sizeof(ctx->accel.node_name), "%s", node.node_name);
    snprintf(ctx->accel.node_ip, sizeof(ctx->accel.node_ip), "%s", node.node_ip);
    /* 节点列表不带端口字段（akd_node_fill 默认 0）；443 是早期误填，
     * 连上即断。master 固定 9999，真正的数据面由 socks5.c 优先走 9997 spy。 */
    ctx->accel.tcp_port = node.tcp_port > 0 ? node.tcp_port : AKD_NODE_MASTER_PORT;
    ctx->accel.udp_port = node.udp_port;
    __atomic_store_n(&ctx->accel.bytes_up, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&ctx->accel.bytes_down, 0ULL, __ATOMIC_RELAXED);
    snprintf(ctx->accel.device_key, sizeof(ctx->accel.device_key), "%s", dev_key);
    snprintf(ctx->accel.device_ip, sizeof(ctx->accel.device_ip), "%s", dev_ip);
    snprintf(ctx->accel.device_mac, sizeof(ctx->accel.device_mac), "%s", dev_mac);
    snprintf(ctx->accel.device_name, sizeof(ctx->accel.device_name), "%s", dev_name);
    snprintf(ctx->accel.device_kind, sizeof(ctx->accel.device_kind), "%s", dev_kind);
    pthread_mutex_unlock(&ctx->lock);

    if (akd_accel_verify(ctx, game_id, area_id, node.node_id, node.node_name,
                         node.node_ip, node.machine_id, app_type, err, sizeof(err)) != 0) {
        pthread_mutex_lock(&ctx->lock);
        ctx->accel.node_ip[0] = '\0';
        ctx->accel.tcp_port = 0;
        pthread_mutex_unlock(&ctx->lock);
        copy_msg(msg, msg_size, err[0] ? err : "加速鉴权失败");
        return -1;
    }

    if (akd_socks_start(ctx) != 0 && ctx->socks_fd < 0) {
        copy_msg(msg, msg_size, "本地 SOCKS5 启动失败（端口被占用？）");
        return -1;
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->accel.running = true;
    ctx->accel.socks_port = ctx->cfg.socks_port;
    ctx->accel.started_at = time(NULL);
    /* 链路排障字段：握手耗时/结论、UDP 能力。C 版没有预热握手线程，
     * node_warm_ms 用节点 TCP 握手实测；UDP 结论在下面的分流面确定后给出。 */
    ctx->accel.node_warm_ms = -1;
    ctx->accel.node_warm_err[0] = '\0';
    ctx->accel.udp_verdict[0] = '\0';
    ctx->accel.udp_note[0] = '\0';
    pthread_mutex_unlock(&ctx->lock);

    /* UDP 私有帧数据面：verify 下发的密码即 token，节点 9999/UDP。
     * 初始化失败只降级为"UDP 不可用"（写 note 给前端），不回滚已建好的 TCP 隧道。 */
    if (akd_udp_relay_init(ctx) != 0) {
        akd_log(ctx, "accel: UDP 私有帧数据面初始化失败（UDP 将不可用）");
    }

    /* 逐游戏统计：记录本次加速开始时间（对齐 Go gameStat().LastAccelAt） */
    akd_game_stat_mark_start(ctx, game_id);

    /* 诊断目标 + 引流目标集（非致命）：拉 yb_new_detail 的 route_table_new + startup。
     * route_table_new 清洗后写入 ctx->accel.routes，是下游 akd_split_apply 的
     * 收敛引流依据；startup 推导的平台域名供 DNS 判区。两者都必须在
     * akd_split_apply 之前就绪。失败只记日志，此时 split 会门禁为 planned，
     * 不引流也不影响已建好的 SOCKS5 隧道。 */
    akd_game_targets_fetch(ctx, game_id);

    /*
     * OpenWrt 落地：按设备下发引流规则 + DNS 判区对齐。
     * 两者都「尽力而为」——失败只写 note 给前端，不回滚已建好的 SOCKS5 隧道
     * （节点握手已过，用户至少还能手动用本地 SOCKS5）。
     */
    {
        char fm[32] = {0}, fp[32] = {0}, fnote[AKD_STR] = {0};
        akd_split_apply(ctx, dev_ip, node.node_ip, fm, sizeof(fm), fp, sizeof(fp),
                        fnote, sizeof(fnote));
        pthread_mutex_lock(&ctx->lock);
        snprintf(ctx->accel.forward_mode, sizeof(ctx->accel.forward_mode), "%s", fm);
        snprintf(ctx->accel.forward_plane, sizeof(ctx->accel.forward_plane), "%s", fp);
        snprintf(ctx->accel.forward_note, sizeof(ctx->accel.forward_note), "%s", fnote);
        /* UDP 结论：私有帧数据面（节点 9999/UDP）只是必要条件，分流面才是充分条件。
         * 只有 active + tun 才能让游戏 UDP 经 tun2socks → 本地 SOCKS5 → 私有帧进隧道；
         * planned/redirect 时即使 relay 就绪也不能标 supported，否则前端会误报加速成功。 */
        if (akd_udp_relay_ready(ctx) && strcmp(fm, "active") == 0 && strcmp(fp, "tun") == 0) {
            snprintf(ctx->accel.udp_verdict, sizeof(ctx->accel.udp_verdict), "supported");
            snprintf(ctx->accel.udp_note, sizeof(ctx->accel.udp_note),
                     "私有帧数据面就绪：tun2socks → 本地 SOCKS5 UDP ASSOCIATE → 节点 9999/UDP；%s",
                     akd_udp_relay_note(ctx));
        } else if (akd_udp_relay_ready(ctx)) {
            snprintf(ctx->accel.udp_verdict, sizeof(ctx->accel.udp_verdict), "none");
            if (fp[0]) {
                snprintf(ctx->accel.udp_note, sizeof(ctx->accel.udp_note),
                         "私有帧数据面已就绪，但 %s 分流面不是 tun，UDP 包到不了本地 SOCKS5；%s",
                         fp, fnote);
            } else {
                snprintf(ctx->accel.udp_note, sizeof(ctx->accel.udp_note),
                         "私有帧数据面就绪（节点 9999/UDP），但引流规则未下发：%s", fnote);
            }
        } else {
            snprintf(ctx->accel.udp_verdict, sizeof(ctx->accel.udp_verdict), "none");
            snprintf(ctx->accel.udp_note, sizeof(ctx->accel.udp_note),
                     "%s", akd_udp_relay_note(ctx));
        }
        pthread_mutex_unlock(&ctx->lock);

        /* 节点预热握手：实测到数据面端口的 TCP 握手耗时，连不上则记录原因 */
        {
            long warm = akd_tcp_probe_ms(node.node_ip,
                ctx->accel.tcp_port > 0 ? ctx->accel.tcp_port : AKD_NODE_SPY_PORT);
            pthread_mutex_lock(&ctx->lock);
            if (warm >= 0) {
                ctx->accel.node_warm_ms = warm;
            } else {
                snprintf(ctx->accel.node_warm_err, sizeof(ctx->accel.node_warm_err),
                         "节点 %s:%d 握手超时或拒绝", node.node_ip,
                         ctx->accel.tcp_port > 0 ? ctx->accel.tcp_port : AKD_NODE_SPY_PORT);
            }
            pthread_mutex_unlock(&ctx->lock);
        }

        if (ctx->cfg.dns_domains[0] && node.node_ip[0]) {
            if (akd_dns_apply(ctx, ctx->cfg.dns_domains, node.node_ip) != 0) {
                akd_log(ctx, "accel: DNS 判区对齐配置失败（不影响隧道）");
            }
        }
    }

    akd_accel_report_start(ctx);

    /*
     * 与原客户端一致：加速启动即同步服务端时长状态。
     * 免费时段（北京 00:00-14:00）发「恢复」，其余发「启动」。
     * 计时同步失败不阻断加速（原客户端仅在有可用时长时才硬失败），只记录日志。
     */
    char tmsg[AKD_STR] = {0};
    int tstatus = akd_is_free_time() ? AKD_TIMING_RESUME : AKD_TIMING_START;
    if (akd_auth_timing(ctx, tstatus, tmsg, sizeof(tmsg)) != 0) {
        akd_log(ctx, "accel started but vip_time(status=%d) failed: %s", tstatus, tmsg);
    }

    json_object *info = json_object_new_object();
    json_object_object_add(info, "node_id", json_object_new_int(ctx->accel.node_id));
    json_object_object_add(info, "node_name", json_object_new_string(ctx->accel.node_name));
    json_object_object_add(info, "node_ip", json_object_new_string(ctx->accel.node_ip));
    json_object_object_add(info, "tcp_port", json_object_new_int(ctx->accel.tcp_port));
    json_object_object_add(info, "socks_port", json_object_new_int(ctx->cfg.socks_port));
    /* 切换来的：把旧项信息带给前端，好提示「已从 X 切换」 */
    if (switched) {
        json_object *sf = json_object_new_object();
        json_object_object_add(sf, "game_id", json_object_new_int(prev_game_id));
        json_object_object_add(sf, "game_name", json_object_new_string(prev_game));
        json_object_object_add(sf, "node_name", json_object_new_string(prev_node));
        json_object_object_add(sf, "elapsed", json_object_new_int64(prev_elapsed));
        json_object_object_add(info, "switched_from", sf);
    }
    *out = info;

    copy_msg(msg, msg_size, switched ? "已切换加速" : "加速已启动");
    return 0;
}

int akd_accel_stop(akd_ctx_t *ctx, char *msg, size_t msg_size)
{
    bool was_running = ctx->accel.running;

    if (was_running) {
        long long elapsed = (long long)(time(NULL) - ctx->accel.started_at);
        int stopped_game_id = ctx->accel.game_id;
        /* 逐游戏统计：本次加速时长累加到对应游戏（对齐 Go gameStat().TotalAccelSec） */
        if (elapsed > 0) {
            akd_game_stat_add_elapsed(ctx, stopped_game_id, elapsed);
        }
        long long up = (long long)bytes_of(&ctx->accel.bytes_up);
        long long down = (long long)bytes_of(&ctx->accel.bytes_down);
        json_object *req = json_object_new_object();
        add_identity(ctx, req);
        /* 这个端点的契约比 start 更宽也更严：会话由「账号 + ticket」显式承载，
           另外服务端按停止结构体映射，字段名/类型对不上就整单回「请求参数错误」，
           一次加速的时长和流量直接白跑。字段按逆向记录 §4.5 的清单补齐。 */
        json_object_object_add(req, "user_account", json_object_new_string(ctx->acct.account));
        json_object_object_add(req, "login_token", json_object_new_string(ctx->acct.token));
        json_object_object_add(req, "api_version", json_object_new_string(ctx->cfg.client_version));
        json_object_object_add(req, "osVersion", json_object_new_string("OpenWrt"));
        json_object_object_add(req, "gamestatus", json_object_new_int(0));
        json_object_object_add(req, "gametype", json_object_new_int(1));
        json_object_object_add(req, "gameId", json_object_new_int(ctx->accel.game_id));
        json_object_object_add(req, "gameid", json_object_new_int(ctx->accel.game_id));
        json_object_object_add(req, "gameName", json_object_new_string(ctx->accel.game_name));
        json_object_object_add(req, "gameAreaId", json_object_new_int(ctx->accel.area_id));
        json_object_object_add(req, "area_name", json_object_new_string(ctx->accel.area_name));
        json_object_object_add(req, "nodeId", json_object_new_int(ctx->accel.node_id));
        json_object_object_add(req, "node_id", json_object_new_int(ctx->accel.node_id));
        json_object_object_add(req, "nodeIp", json_object_new_string(ctx->accel.node_ip));
        json_object_object_add(req, "nodeName", json_object_new_string(ctx->accel.node_name));
        json_object_object_add(req, "svrnode", json_object_new_string(ctx->accel.node_ip));
        json_object_object_add(req, "nodeMachineId", json_object_new_string(""));
        json_object_object_add(req, "node_mode", json_object_new_int(0));
        json_object_object_add(req, "localnode", json_object_new_string(""));
        json_object_object_add(req, "gameserver", json_object_new_string(""));
        json_object_object_add(req, "acc_id", json_object_new_string(""));
        json_object_object_add(req, "acc_fec", json_object_new_int(0));
        json_object_object_add(req, "net_mode", json_object_new_int(1));
        json_object_object_add(req, "open_way", json_object_new_int(0));
        json_object_object_add(req, "local_delay", json_object_new_int(0));
        json_object_object_add(req, "local_rate", json_object_new_int(0));
        json_object_object_add(req, "acc_T2_delay", json_object_new_int(0));
        json_object_object_add(req, "acc_T2_rate", json_object_new_int(0));
        json_object_object_add(req, "T1_delay", json_object_new_int(0));
        json_object_object_add(req, "T1_rate", json_object_new_int(0));
        json_object_object_add(req, "acc_all_delay", json_object_new_int(0));
        json_object_object_add(req, "acc_all_rate", json_object_new_int(0));
        json_object_object_add(req, "accel_avg_delay_a", json_object_new_int(0));
        json_object_object_add(req, "accel_avg_delay_b", json_object_new_int(0));
        json_object_object_add(req, "accel_avg_delay_c", json_object_new_int(0));
        json_object_object_add(req, "accel_avg_loss_a", json_object_new_int(0));
        json_object_object_add(req, "accel_avg_loss_b", json_object_new_int(0));
        json_object_object_add(req, "accel_avg_loss_c", json_object_new_int(0));
        json_object_object_add(req, "accel_time", json_object_new_int64(elapsed));
        json_object_object_add(req, "acc_process_time", json_object_new_int64(elapsed));
        json_object_object_add(req, "accel_flow_up", json_object_new_int64(up));
        json_object_object_add(req, "accel_flow_down", json_object_new_int64(down));
        json_object_object_add(req, "accel_flow_all", json_object_new_int64(up + down));
        json_object_object_add(req, "traffic", json_object_new_int64(up + down));

        char err[AKD_STR] = {0};
        json_object *root = NULL;
        if (akd_api_call(ctx, "POST", ctx->cfg.url_report_stop, req, &root, err, sizeof(err)) != 0) {
            akd_log(ctx, "report stop failed: %s", err);
        }
        if (root) {
            json_object_put(root);
        }
        json_object_put(req);
    }

    /* 先关闭 UDP 私有帧数据面：唤醒在途 UDP ASSOCIATE，回收会话与 socket，
     * 再清空 accel 凭据（relay 内部线程只做原子计数，不读这些字符串）。 */
    akd_udp_relay_close(ctx);

    pthread_mutex_lock(&ctx->lock);
    ctx->accel.running = false;
    ctx->accel.node_ip[0] = '\0';
    ctx->accel.tcp_port = 0;
    memset(ctx->accel.socks_user, 0, sizeof(ctx->accel.socks_user));
    memset(ctx->accel.socks_pass, 0, sizeof(ctx->accel.socks_pass));
    pthread_mutex_unlock(&ctx->lock);

    /* 撤销引流规则与 DNS 配置（幂等；切换加速时也会先走到这里） */
    if (ctx->cfg.enable_dns) akd_dns_clear(ctx);
    if (ctx->cfg.enable_split) akd_split_clear(ctx);
    pthread_mutex_lock(&ctx->lock);
    ctx->accel.device_key[0] = '\0';
    ctx->accel.device_ip[0] = '\0';
    ctx->accel.device_mac[0] = '\0';
    ctx->accel.device_name[0] = '\0';
    ctx->accel.device_kind[0] = '\0';
    ctx->accel.forward_mode[0] = '\0';
    ctx->accel.forward_plane[0] = '\0';
    ctx->accel.forward_note[0] = '\0';
    ctx->accel.udp_verdict[0] = '\0';
    ctx->accel.udp_note[0] = '\0';
    ctx->accel.startup[0] = '\0';
    ctx->accel.platform[0] = '\0';
    ctx->accel.platform_domains[0] = '\0';
    ctx->accel.route_samples[0] = '\0';
    ctx->accel.route_total = 0;
    akd_routes_clear(&ctx->accel.routes);
    pthread_mutex_unlock(&ctx->lock);

    copy_msg(msg, msg_size, was_running ? "加速已停止" : "当前未在加速");
    return 0;
}

void akd_accel_status(akd_ctx_t *ctx, json_object *out)
{
    pthread_mutex_lock(&ctx->lock);
    json_object_object_add(out, "running", json_object_new_boolean(ctx->accel.running));
    json_object_object_add(out, "game_id", json_object_new_int(ctx->accel.game_id));
    json_object_object_add(out, "area_id", json_object_new_int(ctx->accel.area_id));
    json_object_object_add(out, "node_id", json_object_new_int(ctx->accel.node_id));
    json_object_object_add(out, "game_name", json_object_new_string(ctx->accel.game_name));
    json_object_object_add(out, "area_name", json_object_new_string(ctx->accel.area_name));
    json_object_object_add(out, "node_name", json_object_new_string(ctx->accel.node_name));
    json_object_object_add(out, "node_ip", json_object_new_string(ctx->accel.node_ip));
    json_object_object_add(out, "line", json_object_new_string(ctx->accel.line));
    json_object_object_add(out, "node_warm_ms", json_object_new_int64(ctx->accel.node_warm_ms));
    json_object_object_add(out, "node_warm_err", json_object_new_string(ctx->accel.node_warm_err));
    json_object_object_add(out, "udp_verdict", json_object_new_string(ctx->accel.udp_verdict));
    json_object_object_add(out, "udp_note", json_object_new_string(ctx->accel.udp_note));
    json_object_object_add(out, "started_at", json_object_new_int64((int64_t)ctx->accel.started_at));
    json_object_object_add(out, "tcp_port", json_object_new_int(ctx->accel.tcp_port));
    json_object_object_add(out, "socks_port", json_object_new_int(ctx->cfg.socks_port));
    /* 设备绑定与转发面（前端设备页 / 链路图依赖这些字段） */
    json_object_object_add(out, "device_key", json_object_new_string(ctx->accel.device_key));
    json_object_object_add(out, "device_ip", json_object_new_string(ctx->accel.device_ip));
    json_object_object_add(out, "device_mac", json_object_new_string(ctx->accel.device_mac));
    json_object_object_add(out, "device_name", json_object_new_string(ctx->accel.device_name));
    json_object_object_add(out, "device_kind", json_object_new_string(ctx->accel.device_kind));
    json_object_object_add(out, "forward_mode", json_object_new_string(ctx->accel.forward_mode));
    json_object_object_add(out, "forward_plane", json_object_new_string(ctx->accel.forward_plane));
    json_object_object_add(out, "forward_note", json_object_new_string(ctx->accel.forward_note));
    long long elapsed = ctx->accel.running ? (long long)(time(NULL) - ctx->accel.started_at) : 0;
    json_object_object_add(out, "elapsed", json_object_new_int64(elapsed));
    json_object_object_add(out, "bytes_up", json_object_new_int64((long long)bytes_of(&ctx->accel.bytes_up)));
    json_object_object_add(out, "bytes_down", json_object_new_int64((long long)bytes_of(&ctx->accel.bytes_down)));
    /* 按游戏维度的诊断目标（只用于判区验证，不参与引流） */
    json_object *targets = json_object_new_object();
    json_object_object_add(targets, "startup", json_object_new_string(ctx->accel.startup));
    json_object_object_add(targets, "platform", json_object_new_string(ctx->accel.platform));
    json_object_object_add(targets, "platform_domains", json_object_new_string(ctx->accel.platform_domains));
    json_object_object_add(targets, "route_samples", json_object_new_string(ctx->accel.route_samples));
    json_object_object_add(targets, "route_total", json_object_new_int(ctx->accel.route_total));
    json_object_object_add(targets, "route_source", json_object_new_string(ctx->accel.routes.source));
    json_object_object_add(targets, "route_count", json_object_new_int(ctx->accel.routes.count));
    json_object_object_add(targets, "route_note", json_object_new_string(ctx->accel.routes.note));
    json_object_object_add(out, "targets", targets);
    pthread_mutex_unlock(&ctx->lock);

    /* 逐游戏统计（akd_game_stats_json 自取 ctx->lock，必须在解锁后调用，避免死锁） */
    json_object_object_add(out, "game_stats", akd_game_stats_json(ctx));
}

int akd_accel_report_start(akd_ctx_t *ctx)
{
    json_object *req = json_object_new_object();
    json_object_object_add(req, "ClientType", json_object_new_int(1));
    json_object_object_add(req, "client_type", json_object_new_int(1));
    json_object_object_add(req, "ClientId", json_object_new_string(ctx->acct.uid));
    json_object_object_add(req, "UserId", json_object_new_string(ctx->acct.uid));
    json_object_object_add(req, "user_account", json_object_new_string(ctx->acct.account));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(req, "gameId", json_object_new_int(ctx->accel.game_id));
    json_object_object_add(req, "gameid", json_object_new_int(ctx->accel.game_id));
    json_object_object_add(req, "gameName", json_object_new_string(ctx->accel.game_name));
    json_object_object_add(req, "gameAreaId", json_object_new_int(ctx->accel.area_id));
    json_object_object_add(req, "nodeId", json_object_new_int(ctx->accel.node_id));
    json_object_object_add(req, "nodeIp", json_object_new_string(ctx->accel.node_ip));
    json_object_object_add(req, "nodeName", json_object_new_string(ctx->accel.node_name));
    json_object_object_add(req, "gamestatus", json_object_new_int(1));
    json_object_object_add(req, "version", json_object_new_string(ctx->cfg.client_version));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_report_start, req, &root, err, sizeof(err));
    if (root) {
        json_object_put(root);
    }
    json_object_put(req);
    if (rc != 0) {
        akd_log(ctx, "report start failed: %s", err);
    }
    return rc;
}

int akd_accel_report_tick(akd_ctx_t *ctx)
{
    if (!ctx->accel.running) {
        return 0;
    }

    json_object *req = json_object_new_object();
    json_object_object_add(req, "ClientType", json_object_new_int(1));
    json_object_object_add(req, "client_type", json_object_new_int(1));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(req, "gameid", json_object_new_int(ctx->accel.game_id));
    json_object_object_add(req, "nodeId", json_object_new_int(ctx->accel.node_id));
    json_object_object_add(req, "nodeIp", json_object_new_string(ctx->accel.node_ip));
    json_object_object_add(req, "accel_time",
                           json_object_new_int64((long long)(time(NULL) - ctx->accel.started_at)));
    json_object_object_add(req, "accel_flow_up", json_object_new_int64((long long)bytes_of(&ctx->accel.bytes_up)));
    json_object_object_add(req, "accel_flow_down", json_object_new_int64((long long)bytes_of(&ctx->accel.bytes_down)));
    json_object_object_add(req, "accel_flow_all",
                           json_object_new_int64((long long)(bytes_of(&ctx->accel.bytes_up) +
                                                             bytes_of(&ctx->accel.bytes_down))));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_report_data, req, &root, err, sizeof(err));
    if (root) {
        json_object_put(root);
    }
    json_object_put(req);
    if (rc != 0) {
        akd_log(ctx, "report tick failed: %s", err);
    }
    return rc;
}
