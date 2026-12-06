#define _GNU_SOURCE
#include "akd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void copy_msg(char *dst, size_t dst_size, const char *src)
{
    if (dst && dst_size) {
        snprintf(dst, dst_size, "%s", src ? src : "");
    }
}

/* 登录响应可能把用户信息放在 data 里，也可能平铺在顶层 */
static json_object *unwrap_data(json_object *root)
{
    json_object *data = NULL;
    if (json_object_object_get_ex(root, "data", &data) && data &&
        json_object_is_type(data, json_type_object)) {
        return data;
    }
    return root;
}

static int finish_login(akd_ctx_t *ctx, json_object *root, char *msg, size_t msg_size)
{
    json_object *data = unwrap_data(root);
    akd_session_apply_login(ctx, data);
    if (!ctx->acct.logged_in) {
        copy_msg(msg, msg_size, "登录成功但未解析到 token，请抓包校准响应字段");
        return -1;
    }
    copy_msg(msg, msg_size, "登录成功");
    return 0;
}

/* 登录只用桌面端会话方法 pc_phone_login。
 *
 * 官网网页端/活动页用的是 gw_phone_login，两者虽然同一个网关、同一个 URL，
 * 但拿到的是「网页会话」身份：后续 new-node / verify / 免费时段放行都按会话
 * 类型判定，网页会话会被当成会员已过期，甚至在服务端留下不一致的身份记录。
 * 本进程扮演的是 Windows 桌面客户端，必须一条路走到底，因此不再回退 gw。 */
static int send_code_once(akd_ctx_t *ctx, const char *type, const char *qphone,
                          const char *qchan, const char *qrand, const char *qticket,
                          const char *qguid, char *err, size_t err_size)
{
    char url[AKD_URL];
    snprintf(url, sizeof(url),
             "%s?type=%s&phone=%s&channel_number=%s&randstr=%s&ticket=%s&guid=%s",
             ctx->cfg.url_login_send, type, qphone, qchan, qrand, qticket, qguid);

    json_object *root = NULL;
    if (akd_api_call(ctx, "GET", url, NULL, &root, err, err_size) != 0) {
        return -1;
    }
    json_object_put(root);
    return 0;
}

int akd_auth_send_code(akd_ctx_t *ctx, const char *phone, const char *randstr,
                       const char *ticket, char *msg, size_t msg_size)
{
    if (!phone || !*phone) {
        copy_msg(msg, msg_size, "手机号为空");
        return -1;
    }

    char qphone[64], qchan[64], qguid[64], qrand[AKD_STR], qticket[AKD_STR];
    akd_urlencode(phone, qphone, sizeof(qphone));
    akd_urlencode(ctx->cfg.channel_number, qchan, sizeof(qchan));
    akd_urlencode(ctx->guid, qguid, sizeof(qguid));
    akd_urlencode(randstr ? randstr : "", qrand, sizeof(qrand));
    akd_urlencode(ticket ? ticket : "", qticket, sizeof(qticket));

    /* randstr/ticket 由前端腾讯验证码（appid 191855987）提供；为空时服务端
       固定返回“验证码发送失败”，因此不能再用空值试探。 */
    char err[AKD_STR] = {0};
    if (send_code_once(ctx, "pc_phone_login", qphone, qchan, qrand, qticket,
                       qguid, err, sizeof(err)) == 0) {
        copy_msg(msg, msg_size, "验证码已发送");
        return 0;
    }
    akd_log(ctx, "send code (pc_phone_login) failed: %s", err);
    copy_msg(msg, msg_size, err[0] ? err : "验证码发送失败");
    return -1;
}

int akd_auth_login_phone(akd_ctx_t *ctx, const char *phone, const char *code,
                         char *msg, size_t msg_size)
{
    if (!phone || !*phone) {
        copy_msg(msg, msg_size, "手机号为空");
        return -1;
    }
    if (!code || !*code) {
        copy_msg(msg, msg_size, "验证码为空");
        return -1;
    }

    char qphone[64], qcode[64], qchan[64], qguid[64];
    akd_urlencode(phone, qphone, sizeof(qphone));
    akd_urlencode(code, qcode, sizeof(qcode));
    akd_urlencode(ctx->cfg.channel_number, qchan, sizeof(qchan));
    akd_urlencode(ctx->guid, qguid, sizeof(qguid));

    /* 参数集与官方桌面端一致：type/phone/channel_number/randstr/ticket/guid/code/lang。
       不再尝试 gw_phone_login（网页/活动页方法，会带来会话身份不一致）。 */
    char url[AKD_URL];
    snprintf(url, sizeof(url),
             "%s?type=pc_phone_login&phone=%s&channel_number=%s&randstr=&ticket=&guid=%s&code=%s&lang=zh",
             ctx->cfg.url_login_phone, qphone, qchan, qguid, qcode);

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    if (akd_api_call(ctx, "GET", url, NULL, &root, err, sizeof(err)) != 0) {
        akd_log(ctx, "login phone (pc_phone_login) failed: %s", err);
        copy_msg(msg, msg_size, err[0] ? err : "手机登录失败");
        return -1;
    }
    int rc = finish_login(ctx, root, msg, msg_size);
    json_object_put(root);
    return rc;
}

int akd_auth_login_token(akd_ctx_t *ctx, const char *account, const char *token,
                         char *msg, size_t msg_size)
{
    if (!account || !*account || !token || !*token) {
        copy_msg(msg, msg_size, "账号或 token 为空");
        return -1;
    }

    json_object *req = json_object_new_object();
    json_object_object_add(req, "user_account", json_object_new_string(account));
    json_object_object_add(req, "login_token", json_object_new_string(token));
    json_object_object_add(req, "channel_number", json_object_new_int(atoi(ctx->cfg.channel_number)));
    json_object_object_add(req, "api_version", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_pc_login, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "Token 登录失败");
        return -1;
    }
    rc = finish_login(ctx, root, msg, msg_size);
    json_object_put(root);
    return rc;
}

int akd_auth_qr_start(akd_ctx_t *ctx, char *ticket, size_t ticket_size,
                      char *msg, size_t msg_size)
{
    if (ticket && ticket_size) {
        ticket[0] = '\0';
    }

    /*
     * 官方 /oa/ticket 还要求未公开的参数（实测任意组合均返回“请求参数错误”），
     * /oa/mini_ticket 空 body 即可返回 {ticket, expire_seconds}，扫码流程一致，
     * 轮询仍走 /oa/ticket_user。
     */
    json_object *req = json_object_new_object();

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_qr_ticket, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "获取二维码失败");
        return -1;
    }

    json_object *data = unwrap_data(root);
    char tmp[AKD_STR] = {0};
    akd_json_str(data, "ticket", tmp, sizeof(tmp));
    if (!tmp[0]) {
        akd_json_str(data, "qr_ticket", tmp, sizeof(tmp));
    }
    if (!tmp[0]) {
        akd_json_str(data, "wx_ticket", tmp, sizeof(tmp));
    }
    if (ticket && ticket_size) {
        snprintf(ticket, ticket_size, "%s", tmp);
    }
    json_object_put(root);

    if (!tmp[0]) {
        copy_msg(msg, msg_size, "接口未返回 ticket，请用抓包校准扫码接口");
        return -1;
    }
    copy_msg(msg, msg_size, "二维码已生成");
    return 0;
}

int akd_auth_qr_poll(akd_ctx_t *ctx, const char *ticket, char *state, size_t state_size,
                     char *msg, size_t msg_size)
{
    copy_msg(state, state_size, "waiting");
    if (!ticket || !*ticket) {
        copy_msg(msg, msg_size, "ticket 为空");
        return -1;
    }

    json_object *req = json_object_new_object();
    json_object_object_add(req, "ticket", json_object_new_string(ticket));
    json_object_object_add(req, "expire_seconds", json_object_new_int(1));
    json_object_object_add(req, "channel_number", json_object_new_int(atoi(ctx->cfg.channel_number)));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_qr_poll, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        if (strstr(err, "过期") || strstr(err, "expire")) {
            copy_msg(state, state_size, "expired");
        }
        copy_msg(msg, msg_size, err[0] ? err : "轮询失败");
        return -1;
    }

    json_object *data = unwrap_data(root);
    char token[AKD_STR] = {0};
    akd_json_str(data, "token", token, sizeof(token));
    if (!token[0]) {
        akd_json_str(data, "login_token", token, sizeof(token));
    }
    if (!token[0]) {
        akd_json_str(data, "ticket", token, sizeof(token));
    }

    if (token[0]) {
        akd_session_apply_login(ctx, data);
        copy_msg(state, state_size, ctx->acct.logged_in ? "confirmed" : "waiting");
        copy_msg(msg, msg_size, ctx->acct.logged_in ? "扫码登录成功" : "登录信息不完整");
        json_object_put(root);
        return ctx->acct.logged_in ? 0 : -1;
    }

    long status = akd_json_long(data, "status", 0);
    if (status == 2) {
        copy_msg(state, state_size, "expired");
    }
    copy_msg(msg, msg_size, "等待扫码");
    json_object_put(root);
    return 0;
}

static int account_call(akd_ctx_t *ctx, const char *url, const char *what,
                        char *msg, size_t msg_size)
{
    if (!ctx->acct.logged_in) {
        copy_msg(msg, msg_size, "未登录");
        return -1;
    }

    /* 账户类/心跳类接口的 user_account 必须传 uid（官方 user_id）。
     * Go 版 acctID() 实测定案：heartbeat 传 uid→200、传手机号→403；
     * 传手机号会被服务端判"登录信息已失效"，这正是"刚登录就失效"的根因。
     * uid 缺失时回退 account（兼容旧会话包尚未解析出 uid 的情况）。 */
    akd_account_t acct;
    akd_acct_snapshot(ctx, &acct);
    const char *acct_id = acct.uid[0] ? acct.uid : acct.account;

    json_object *req = json_object_new_object();
    json_object_object_add(req, "user_account", json_object_new_string(acct_id));
    json_object_object_add(req, "login_token", json_object_new_string(acct.token));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(req, "channel_number", json_object_new_int(atoi(ctx->cfg.channel_number)));
    json_object_object_add(req, "api_version", json_object_new_string(ctx->cfg.client_version));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", url, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        copy_msg(msg, msg_size, err[0] ? err : what);
        return -1;
    }

    json_object *data = unwrap_data(root);
    char tmp[AKD_STR] = {0};

    /* 身份字段整块改写：读接口（status / 身份头）只看得到改前或改后的完整值 */
    pthread_mutex_lock(&ctx->acct_lock);

    akd_json_str(data, "left_minute", tmp, sizeof(tmp));
    if (tmp[0]) {
        ctx->acct.left_minute = atol(tmp);
    }

    akd_json_str(data, "expired_pc_time", tmp, sizeof(tmp));
    if (!tmp[0]) {
        akd_json_str(data, "pc_vip_time", tmp, sizeof(tmp));
    }
    if (tmp[0]) {
        snprintf(ctx->acct.vip_expire, sizeof(ctx->acct.vip_expire), "%s", tmp);
    }

    akd_json_str(data, "nick_name", tmp, sizeof(tmp));
    if (!tmp[0]) {
        akd_json_str(data, "nickname", tmp, sizeof(tmp));
    }
    if (tmp[0]) {
        snprintf(ctx->acct.nick, sizeof(ctx->acct.nick), "%s", tmp);
    }

    akd_json_str(data, "user_id", tmp, sizeof(tmp));
    if (tmp[0]) {
        snprintf(ctx->acct.user_id, sizeof(ctx->acct.user_id), "%s", tmp);
    } else if (!ctx->acct.user_id[0]) {
        snprintf(ctx->acct.user_id, sizeof(ctx->acct.user_id), "%s", ctx->acct.uid);
    }

    pthread_mutex_unlock(&ctx->acct_lock);

    akd_session_save(ctx);
    json_object_put(root);
    copy_msg(msg, msg_size, "账户信息已刷新");
    return 0;
}

int akd_auth_refresh(akd_ctx_t *ctx, char *msg, size_t msg_size)
{
    int rc = account_call(ctx, ctx->cfg.url_account_flush, "刷新账户失败", msg, msg_size);
    if (rc != 0) {
        akd_log(ctx, "flush failed: %s", msg);
    }
    return rc;
}

int akd_auth_heartbeat(akd_ctx_t *ctx, char *msg, size_t msg_size)
{
    return account_call(ctx, ctx->cfg.url_account_heartbeat, "心跳失败", msg, msg_size);
}

/* ---------- token 免密续期（对齐 Go handlers.go renewToken / jwtExp） ---------- */

/* base64url 解码（JWT payload 用 URL-safe 无填充变体）。
 * 只解出 exp 所需的少量字节，out_cap 到顶即停。返回写入字节数。 */
static size_t b64url_decode(const char *in, size_t in_len, unsigned char *out, size_t out_cap)
{
    size_t o = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < in_len && o < out_cap; i++) {
        unsigned char c = (unsigned char)in[i];
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '-' || c == '+') v = 62;
        else if (c == '_' || c == '/') v = 63;
        else if (c == '=') break;
        else continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (unsigned char)((acc >> bits) & 0xff);
        }
    }
    return o;
}

time_t akd_jwt_exp(const char *token)
{
    if (!token || !*token) return 0;
    const char *dot1 = strchr(token, '.');
    if (!dot1) return 0;
    const char *dot2 = strchr(dot1 + 1, '.');
    if (!dot2) return 0;

    size_t seg_len = (size_t)(dot2 - dot1 - 1);
    if (seg_len == 0 || seg_len > 8192) return 0;
    unsigned char *payload = malloc(seg_len + 1);
    if (!payload) return 0;
    size_t n = b64url_decode(dot1 + 1, seg_len, payload, seg_len);
    payload[n < seg_len + 1 ? n : seg_len] = '\0';

    /* payload 是 JSON，用 json-c 解析 exp 字段（比手写 strstr 稳） */
    time_t exp = 0;
    json_object *j = akd_json_parse((const char *)payload);
    if (j) {
        exp = (time_t)akd_json_long(j, "exp", 0);
        json_object_put(j);
    }
    free(payload);
    return exp;
}

/* pc/login 用存量 token 换发新 JWT（7 字段契约，对齐 Go pcLogin）。
 * 新 token 在响应顶层 token 字段；expired token 会被服务端回显旧值，
 * 因此只在确实拿到不同 token 时才写回。 */
int akd_auth_renew_token(akd_ctx_t *ctx, char *msg, size_t msg_size)
{
    akd_account_t acct;
    akd_acct_snapshot(ctx, &acct);
    const char *tok = acct.token[0] ? acct.token : acct.last_token;
    if (!tok[0]) {
        copy_msg(msg, msg_size, "无存量 token，无法续期");
        return -1;
    }

    json_object *req = json_object_new_object();
    json_object_object_add(req, "af", json_object_new_int(atoi(ctx->cfg.app_flag)));
    json_object_object_add(req, "channel_number", json_object_new_string(ctx->cfg.channel_number));
    json_object_object_add(req, "cn", json_object_new_string(ctx->cfg.channel_number));
    json_object_object_add(req, "ct", json_object_new_int(atoi(ctx->cfg.client_type)));
    json_object_object_add(req, "cv", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(req, "token", json_object_new_string(tok));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_pc_login, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "续期请求失败");
        akd_log(ctx, "renew token failed: %s", err);
        return -1;
    }

    char new_token[AKD_STR] = {0};
    akd_json_str(root, "token", new_token, sizeof(new_token));
    if (!new_token[0]) {
        json_object *data = unwrap_data(root);
        akd_json_str(data, "token", new_token, sizeof(new_token));
    }
    json_object_put(root);

    /* JWT 形态：两段点分（header.payload.signature） */
    if (!new_token[0] || !strchr(new_token, '.')) {
        copy_msg(msg, msg_size, "pc/login 未返回新 JWT");
        return -1;
    }
    if (strcmp(new_token, tok) == 0) {
        copy_msg(msg, msg_size, "token 未轮换（服务端回显旧值）");
        return -1; /* 过期 token 回显，续期未发生 */
    }

    pthread_mutex_lock(&ctx->acct_lock);
    snprintf(ctx->acct.token, sizeof(ctx->acct.token), "%s", new_token);
    snprintf(ctx->acct.last_token, sizeof(ctx->acct.last_token), "%s", new_token);
    ctx->session_state = AKD_SESS_OK;
    ctx->session_reason[0] = '\0';
    pthread_mutex_unlock(&ctx->acct_lock);
    akd_session_save(ctx);
    copy_msg(msg, msg_size, "token 已续期");
    akd_log(ctx, "token 免密续期成功（pc/login 轮换新 JWT）");
    return 0;
}

/*
 * 时长消耗的恢复/暂停（14:00-24:00）。
 * 契约来自 AKKernel.dll：POST /api/v1/user/client/vip_time
 *   请求头 token + 公共身份头；body: guid/ct/cn/cv/af/type(=1)/status/user_id
 *   status: 0=启动时长 1=暂停时长 2=恢复时长（见 akd.h 中 AKD_TIMING_*）
 * 成功判定由 akd_api_call 统一完成：响应 code == 200。
 */
int akd_auth_timing(akd_ctx_t *ctx, int status, char *msg, size_t msg_size)
{
    if (status != AKD_TIMING_START && status != AKD_TIMING_PAUSE &&
        status != AKD_TIMING_RESUME) {
        copy_msg(msg, msg_size, "无效的计时状态");
        return -1;
    }
    if (!ctx->acct.logged_in) {
        copy_msg(msg, msg_size, "未登录");
        return -1;
    }
    if (!ctx->acct.user_id[0]) {
        copy_msg(msg, msg_size, "缺少 user_id，请先刷新账户信息");
        return -1;
    }

    json_object *req = json_object_new_object();
    json_object_object_add(req, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(req, "ct", json_object_new_int(atoi(ctx->cfg.client_type)));
    json_object_object_add(req, "cn", json_object_new_string(ctx->cfg.channel_number));
    json_object_object_add(req, "cv", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(req, "af", json_object_new_int(atoi(ctx->cfg.app_flag)));
    json_object_object_add(req, "type", json_object_new_int(1));
    json_object_object_add(req, "status", json_object_new_int(status));
    json_object_object_add(req, "user_id", json_object_new_string(ctx->acct.user_id));

    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_account_vip_time, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "时长计时请求失败");
        akd_log(ctx, "vip_time(status=%d) failed: %s", status, msg);
        return -1;
    }

    /* 服务端会回传最新剩余时长；取到就同步，取不到保持原值 */
    char tmp[AKD_STR] = {0};
    json_object *data = unwrap_data(root);
    akd_json_str(data, "left_minute", tmp, sizeof(tmp));

    pthread_mutex_lock(&ctx->acct_lock);
    if (tmp[0]) {
        ctx->acct.left_minute = atol(tmp);
    }
    ctx->acct.timing = status != AKD_TIMING_PAUSE;
    pthread_mutex_unlock(&ctx->acct_lock);

    akd_session_save(ctx);
    json_object_put(root);
    copy_msg(msg, msg_size, status == AKD_TIMING_START  ? "已启动时长计时"
                          : status == AKD_TIMING_RESUME ? "已恢复时长计时"
                                                        : "已暂停时长计时");
    akd_log(ctx, "vip_time(status=%d) ok, left_minute=%ld", status, ctx->acct.left_minute);
    return 0;
}

void akd_auth_logout(akd_ctx_t *ctx)
{
    pthread_mutex_lock(&ctx->acct_lock);
    memset(&ctx->acct, 0, sizeof(ctx->acct));
    pthread_mutex_unlock(&ctx->acct_lock);
    unlink(ctx->session_path);
}
