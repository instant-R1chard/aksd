#define _GNU_SOURCE
#include "akd.h"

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

static void add_identity(akd_ctx_t *ctx, json_object *req)
{
    json_object_object_add(req, "appType", json_object_new_int(1));
    json_object_object_add(req, "channelId", json_object_new_int(atoi(ctx->cfg.channel_number)));
    json_object_object_add(req, "netbarId", json_object_new_string(ctx->cfg.net_bar_id));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(req, "version", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(req, "token", json_object_new_string(ctx->acct.token));
    json_object_object_add(req, "userId", json_object_new_string(ctx->acct.uid));
    json_object_object_add(req, "userType", json_object_new_int(ctx->acct.user_type));
    json_object_object_add(req, "user_account", json_object_new_string(ctx->acct.account));
    json_object_object_add(req, "login_token", json_object_new_string(ctx->acct.token));
}

int akd_accel_verify(akd_ctx_t *ctx, int game_id, int area_id, int node_id,
                     const char *node_name, const char *node_ip, const char *machine_id,
                     char *msg, size_t msg_size)
{
    json_object *req = json_object_new_object();
    add_identity(ctx, req);
    json_object_object_add(req, "gameId", json_object_new_int(game_id));
    json_object_object_add(req, "game_id", json_object_new_int(game_id));
    json_object_object_add(req, "gameName", json_object_new_string(ctx->accel.game_name));
    json_object_object_add(req, "gameAreaId", json_object_new_int(area_id));
    json_object_object_add(req, "areaId", json_object_new_int(area_id));
    json_object_object_add(req, "nodeId", json_object_new_int(node_id));
    json_object_object_add(req, "node_id", json_object_new_int(node_id));
    json_object_object_add(req, "nodeIp", json_object_new_string(node_ip));
    json_object_object_add(req, "nodeName", json_object_new_string(node_name));
    json_object_object_add(req, "nodeMachineId", json_object_new_string(machine_id));
    json_object_object_add(req, "publicIp", json_object_new_string(""));
    json_object_object_add(req, "osVersion", json_object_new_string("OpenWrt"));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_verify, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "加速鉴权失败");
        return -1;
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
    int node_id = (int)akd_json_long(req, "node_id", 0);
    if (game_id <= 0) {
        copy_msg(msg, msg_size, "缺少 game_id");
        return -1;
    }
    if (node_id <= 0) {
        copy_msg(msg, msg_size, "缺少 node_id");
        return -1;
    }

    char game_name[96] = {0};
    char area_name[96] = {0};
    akd_json_str(req, "game_name", game_name, sizeof(game_name));
    akd_json_str(req, "area_name", area_name, sizeof(area_name));

    akd_node_t node;
    char err[AKD_STR] = {0};
    if (akd_node_find(ctx, game_id, area_id, node_id, &node, err, sizeof(err)) != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "节点不存在");
        return -1;
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->accel.game_id = game_id;
    ctx->accel.area_id = area_id;
    ctx->accel.node_id = node.node_id;
    snprintf(ctx->accel.game_name, sizeof(ctx->accel.game_name), "%s", game_name);
    snprintf(ctx->accel.area_name, sizeof(ctx->accel.area_name), "%s", area_name);
    snprintf(ctx->accel.node_name, sizeof(ctx->accel.node_name), "%s", node.node_name);
    snprintf(ctx->accel.node_ip, sizeof(ctx->accel.node_ip), "%s", node.node_ip);
    ctx->accel.tcp_port = node.tcp_port > 0 ? node.tcp_port : 443;
    ctx->accel.udp_port = node.udp_port;
    ctx->accel.bytes_up = 0;
    ctx->accel.bytes_down = 0;
    pthread_mutex_unlock(&ctx->lock);

    if (akd_accel_verify(ctx, game_id, area_id, node.node_id, node.node_name,
                         node.node_ip, node.machine_id, err, sizeof(err)) != 0) {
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
    pthread_mutex_unlock(&ctx->lock);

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
    *out = info;

    copy_msg(msg, msg_size, "加速已启动");
    return 0;
}

int akd_accel_stop(akd_ctx_t *ctx, char *msg, size_t msg_size)
{
    bool was_running = ctx->accel.running;

    if (was_running) {
        json_object *req = json_object_new_object();
        add_identity(ctx, req);
        json_object_object_add(req, "gameId", json_object_new_int(ctx->accel.game_id));
        json_object_object_add(req, "gameid", json_object_new_int(ctx->accel.game_id));
        json_object_object_add(req, "nodeId", json_object_new_int(ctx->accel.node_id));
        json_object_object_add(req, "node_id", json_object_new_int(ctx->accel.node_id));
        json_object_object_add(req, "accel_time",
                               json_object_new_int64((long long)(time(NULL) - ctx->accel.started_at)));
        json_object_object_add(req, "accel_flow_up", json_object_new_int64((long long)ctx->accel.bytes_up));
        json_object_object_add(req, "accel_flow_down", json_object_new_int64((long long)ctx->accel.bytes_down));

        char err[AKD_STR] = {0};
        json_object *root = NULL;
        akd_api_call(ctx, "POST", ctx->cfg.url_report_stop, req, &root, err, sizeof(err));
        if (root) {
            json_object_put(root);
        }
        json_object_put(req);
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->accel.running = false;
    ctx->accel.node_ip[0] = '\0';
    ctx->accel.tcp_port = 0;
    memset(ctx->accel.socks_user, 0, sizeof(ctx->accel.socks_user));
    memset(ctx->accel.socks_pass, 0, sizeof(ctx->accel.socks_pass));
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
    json_object_object_add(out, "tcp_port", json_object_new_int(ctx->accel.tcp_port));
    json_object_object_add(out, "socks_port", json_object_new_int(ctx->cfg.socks_port));
    long long elapsed = ctx->accel.running ? (long long)(time(NULL) - ctx->accel.started_at) : 0;
    json_object_object_add(out, "elapsed", json_object_new_int64(elapsed));
    json_object_object_add(out, "bytes_up", json_object_new_int64((long long)ctx->accel.bytes_up));
    json_object_object_add(out, "bytes_down", json_object_new_int64((long long)ctx->accel.bytes_down));
    pthread_mutex_unlock(&ctx->lock);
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
    json_object_object_add(req, "accel_flow_up", json_object_new_int64((long long)ctx->accel.bytes_up));
    json_object_object_add(req, "accel_flow_down", json_object_new_int64((long long)ctx->accel.bytes_down));
    json_object_object_add(req, "accel_flow_all",
                           json_object_new_int64((long long)(ctx->accel.bytes_up + ctx->accel.bytes_down)));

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
