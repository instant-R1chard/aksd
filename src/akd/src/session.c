#define _GNU_SOURCE
#include "akd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int akd_session_load(akd_ctx_t *ctx)
{
    size_t size = 0;
    char *text = akd_read_file(ctx->session_path, &size);
    if (!text) {
        return -1;
    }
    json_object *root = akd_json_parse(text);
    free(text);
    if (!root) {
        return -1;
    }

    akd_json_str(root, "account", ctx->acct.account, sizeof(ctx->acct.account));
    akd_json_str(root, "token", ctx->acct.token, sizeof(ctx->acct.token));
    akd_json_str(root, "last_token", ctx->acct.last_token, sizeof(ctx->acct.last_token));
    /* 老会话文件没有 last_token：首次加载把 token 当作备份，保证续期可用 */
    if (!ctx->acct.last_token[0] && ctx->acct.token[0]) {
        snprintf(ctx->acct.last_token, sizeof(ctx->acct.last_token), "%s", ctx->acct.token);
    }
    akd_json_str(root, "uid", ctx->acct.uid, sizeof(ctx->acct.uid));
    akd_json_str(root, "user_id", ctx->acct.user_id, sizeof(ctx->acct.user_id));
    if (!ctx->acct.user_id[0]) {
        snprintf(ctx->acct.user_id, sizeof(ctx->acct.user_id), "%s", ctx->acct.uid);
    }
    akd_json_str(root, "nick", ctx->acct.nick, sizeof(ctx->acct.nick));
    akd_json_str(root, "vip_expire", ctx->acct.vip_expire, sizeof(ctx->acct.vip_expire));
    ctx->acct.left_minute = akd_json_long(root, "left_minute", 0);
    ctx->acct.total_minute = akd_json_long(root, "total_minute", 0);
    ctx->acct.user_type = (int)akd_json_long(root, "user_type", 0);
    ctx->acct.timing = akd_json_long(root, "timing", 0) != 0;
    ctx->acct.logged_in = ctx->acct.token[0] != '\0';

    /* 会话校验结论：登录凭据在但心跳结论不持久化（重启后视为未检测，前端会主动校验） */
    ctx->session_state = AKD_SESS_UNCHECKED;
    ctx->session_reason[0] = '\0';

    /* 逐游戏加速统计 */
    ctx->game_stat_n = 0;
    json_object *gs = NULL;
    if (json_object_object_get_ex(root, "game_stats", &gs) && gs &&
        json_object_is_type(gs, json_type_object)) {
        json_object_object_foreach(gs, key, val) {
            if (!val || !json_object_is_type(val, json_type_object)) continue;
            if (ctx->game_stat_n >= AKD_GAME_STAT_MAX) break;
            akd_game_stat_t *g = &ctx->game_stats[ctx->game_stat_n++];
            memset(g, 0, sizeof(*g));
            g->game_id = atoi(key);
            g->last_accel_at = (time_t)akd_json_long(val, "last_accel_at", 0);
            g->total_accel_sec = akd_json_long(val, "total_accel_sec", 0);
        }
    }

    json_object_put(root);
    /* 账号属于敏感信息，不写进日志（logread 可被局域网内任意用户读取） */
    akd_log(ctx, "session loaded: logged_in=%d", ctx->acct.logged_in);
    return ctx->acct.logged_in ? 0 : -1;
}

int akd_session_save(akd_ctx_t *ctx)
{
    json_object *root = json_object_new_object();
    json_object_object_add(root, "account", json_object_new_string(ctx->acct.account));
    json_object_object_add(root, "token", json_object_new_string(ctx->acct.token));
    json_object_object_add(root, "last_token", json_object_new_string(ctx->acct.last_token));
    json_object_object_add(root, "uid", json_object_new_string(ctx->acct.uid));
    json_object_object_add(root, "user_id", json_object_new_string(ctx->acct.user_id));
    json_object_object_add(root, "nick", json_object_new_string(ctx->acct.nick));
    json_object_object_add(root, "vip_expire", json_object_new_string(ctx->acct.vip_expire));
    json_object_object_add(root, "left_minute", json_object_new_int64(ctx->acct.left_minute));
    json_object_object_add(root, "total_minute", json_object_new_int64(ctx->acct.total_minute));
    json_object_object_add(root, "user_type", json_object_new_int(ctx->acct.user_type));
    json_object_object_add(root, "timing", json_object_new_boolean(ctx->acct.timing));

    /* 逐游戏加速统计（key 为游戏 id 字符串） */
    json_object *gs = json_object_new_object();
    pthread_mutex_lock(&ctx->lock);
    for (int i = 0; i < ctx->game_stat_n; i++) {
        akd_game_stat_t *g = &ctx->game_stats[i];
        char key[32];
        snprintf(key, sizeof(key), "%d", g->game_id);
        json_object *one = json_object_new_object();
        json_object_object_add(one, "last_accel_at", json_object_new_int64((int64_t)g->last_accel_at));
        json_object_object_add(one, "total_accel_sec", json_object_new_int64(g->total_accel_sec));
        json_object_object_add(gs, key, one);
    }
    pthread_mutex_unlock(&ctx->lock);
    json_object_object_add(root, "game_stats", gs);

    const char *text = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PRETTY);
    int rc = akd_write_file(ctx->session_path, text, strlen(text));
    json_object_put(root);
    return rc;
}

static void pick_str(json_object *data, const char *const *keys, size_t n,
                     char *dst, size_t dst_size)
{
    char tmp[AKD_STR];
    for (size_t i = 0; i < n; i++) {
        akd_json_str(data, keys[i], tmp, sizeof(tmp));
        if (tmp[0]) {
            snprintf(dst, dst_size, "%s", tmp);
            return;
        }
    }
}

static void apply_login_fields(akd_ctx_t *ctx, json_object *data)
{
    /* 登录取回的字段在不同接口里层级不同，逐个候选尝试；
     * 未命中的字段保留原值，避免刷新时把已有会话信息清空 */
    static const char *const account_keys[] = { "account", "user_account", "mobile" };
    static const char *const token_keys[] = { "token", "login_token", "svr_sid", "sid", "ticket" };
    static const char *const uid_keys[] = { "uid", "user_id" };
    static const char *const nick_keys[] = { "nick_name", "nickname" };
    static const char *const vip_keys[] = { "expired_pc_time", "pc_vip_time" };

    pick_str(data, account_keys, sizeof(account_keys) / sizeof(account_keys[0]),
             ctx->acct.account, sizeof(ctx->acct.account));
    pick_str(data, token_keys, sizeof(token_keys) / sizeof(token_keys[0]),
             ctx->acct.token, sizeof(ctx->acct.token));
    /* 登录拿到的 token 同时存一份备份：心跳/上游 403 可能清空 token，
     * 续期仍能凭备份走 pc/login（对齐 Go applyLogin 的 LastToken）。 */
    if (ctx->acct.token[0]) {
        snprintf(ctx->acct.last_token, sizeof(ctx->acct.last_token), "%s", ctx->acct.token);
    }
    pick_str(data, uid_keys, sizeof(uid_keys) / sizeof(uid_keys[0]),
             ctx->acct.uid, sizeof(ctx->acct.uid));
    {
        char tmp[AKD_STR] = {0};
        akd_json_str(data, "user_id", tmp, sizeof(tmp));
        if (tmp[0]) {
            snprintf(ctx->acct.user_id, sizeof(ctx->acct.user_id), "%s", tmp);
        } else if (!ctx->acct.user_id[0]) {
            snprintf(ctx->acct.user_id, sizeof(ctx->acct.user_id), "%s", ctx->acct.uid);
        }
    }
    pick_str(data, nick_keys, sizeof(nick_keys) / sizeof(nick_keys[0]),
             ctx->acct.nick, sizeof(ctx->acct.nick));
    pick_str(data, vip_keys, sizeof(vip_keys) / sizeof(vip_keys[0]),
             ctx->acct.vip_expire, sizeof(ctx->acct.vip_expire));

    ctx->acct.left_minute = akd_json_long(data, "left_minute", ctx->acct.left_minute);
    long total = akd_json_long(data, "total_minutes", -1);
    ctx->acct.total_minute = (total >= 0) ? total
        : akd_json_long(data, "total_minute", ctx->acct.total_minute);
    ctx->acct.user_type = (int)akd_json_long(data, "user_type", ctx->acct.user_type);
}

void akd_acct_snapshot(akd_ctx_t *ctx, akd_account_t *out)
{
    pthread_mutex_lock(&ctx->acct_lock);
    *out = ctx->acct;
    pthread_mutex_unlock(&ctx->acct_lock);
}

void akd_session_apply_login(akd_ctx_t *ctx, json_object *data)
{
    /* 整块改写，避免并发读接口读到半个 token：
     * 字段填充与 logged_in 判定都在 acct_lock 内完成，落盘放在锁外。 */
    pthread_mutex_lock(&ctx->acct_lock);

    /* 桌面端（pc_*）把账号信息平铺在 data；网页网关（gw_*）包在 data.user_info 里。
     * 当前只走 pc 登录，嵌套分支保留只为兼容旧会话包格式。 */
    json_object *info = NULL;
    if (json_object_object_get_ex(data, "user_info", &info) && info &&
        json_object_is_type(info, json_type_object)) {
        apply_login_fields(ctx, info);
    }
    apply_login_fields(ctx, data);

    ctx->acct.logged_in = ctx->acct.token[0] != '\0';
    bool logged_in = ctx->acct.logged_in;
    if (logged_in) {
        ctx->session_state = AKD_SESS_OK;
        ctx->session_reason[0] = '\0';
    }

    pthread_mutex_unlock(&ctx->acct_lock);

    if (logged_in) {
        akd_session_save(ctx);
    }
}

/* ---------------------------------------------------------------- 会话校验运行态
 * 前端 /api/account/check 与 status.session 依赖。登录态凭据是否还在本地（logged_in）
 * 与最近一次真实心跳结论（session_state）分开：心跳失败先标记 invalid 让前端提示，
 * 但不立刻清空凭据——网络抖动不应导致用户被登出。 */
akd_session_state_t akd_session_get_state(akd_ctx_t *ctx)
{
    if (!ctx->acct.logged_in) return AKD_SESS_UNCHECKED;
    return ctx->session_state;
}

bool akd_session_valid(akd_ctx_t *ctx)
{
    return akd_session_get_state(ctx) == AKD_SESS_OK;
}

const char *akd_session_reason(akd_ctx_t *ctx)
{
    return ctx->session_reason[0] ? ctx->session_reason : "";
}

void akd_session_set(akd_ctx_t *ctx, akd_session_state_t state, const char *reason)
{
    pthread_mutex_lock(&ctx->acct_lock);
    ctx->session_state = state;
    snprintf(ctx->session_reason, sizeof(ctx->session_reason), "%s", reason ? reason : "");
    if (state == AKD_SESS_OK) ctx->session_reason[0] = '\0';
    pthread_mutex_unlock(&ctx->acct_lock);
}

/* status.session 三态 JSON。对齐 Go sessionValid()：
 *   UNCHECKED → valid:null（前端能区分"还没检测"与"确认失效"）
 *   OK        → valid:true
 *   KICKED/INVALID → valid:false，reason 带提示文案 */
json_object *akd_session_json(akd_ctx_t *ctx)
{
    json_object *out = json_object_new_object();
    akd_session_state_t st = akd_session_get_state(ctx);
    const char *name = "unchecked";
    switch (st) {
    case AKD_SESS_OK:      name = "ok";      break;
    case AKD_SESS_KICKED:  name = "kicked";  break;
    case AKD_SESS_INVALID: name = "invalid"; break;
    default: break;
    }
    json_object_object_add(out, "state", json_object_new_string(name));
    if (st == AKD_SESS_UNCHECKED) {
        json_object_object_add(out, "valid", json_object_new_null()); /* JSON null */
    } else {
        json_object_object_add(out, "valid",
            json_object_new_boolean(st == AKD_SESS_OK ? 1 : 0));
    }
    json_object_object_add(out, "reason", json_object_new_string(akd_session_reason(ctx)));
    return out;
}

/* 主动会话校验：调真实心跳。对齐 Go accountCheck() + markSessionFromError()：
 *  - 心跳成功 → OK（并顺带复位此前一次失效标记）；
 *  - 明确"其他设备" → KICKED；明确"登录…失效/重新登录" → INVALID；
 *  - 网络失败/业务 403 等 → 不改状态（前端不会把网络抖动误判成掉线）。 */
int akd_session_check(akd_ctx_t *ctx, char *msg, size_t msg_size)
{
    if (!ctx->acct.logged_in) {
        snprintf(msg, msg_size, "当前未登录");
        return -1;
    }

    char err[AKD_STR] = {0};
    int rc = akd_auth_heartbeat(ctx, err, sizeof(err));
    if (rc == 0) {
        akd_session_set(ctx, AKD_SESS_OK, "");
        snprintf(msg, msg_size, "账户状态正常");
        return 0;
    }

    akd_session_state_t st = akd_session_get_state(ctx); /* 保留上次结论 */
    const char *reason = NULL;
    if (strstr(err, "其他设备")) {
        st = AKD_SESS_KICKED;
        reason = "您的账号已在其他设备登录，请重新登录";
    } else if (strstr(err, "登录") &&
               (strstr(err, "失效") || strstr(err, "重新登录"))) {
        st = AKD_SESS_INVALID;
        reason = "登录信息已失效，请重新登录";
    }
    if (reason) {
        akd_session_set(ctx, st, reason);
    }
    snprintf(msg, msg_size, "%s", err[0] ? err : "会话校验失败");
    return -1;
}

/* ---------------------------------------------------------------- 逐游戏加速统计 */

/* 取或建 game_id 对应统计项（调用方持 ctx->lock）。满了则复用 last_accel_at 最旧的。 */
static akd_game_stat_t *game_stat_slot(akd_ctx_t *ctx, int game_id)
{
    for (int i = 0; i < ctx->game_stat_n; i++) {
        if (ctx->game_stats[i].game_id == game_id) return &ctx->game_stats[i];
    }
    if (ctx->game_stat_n < AKD_GAME_STAT_MAX) {
        akd_game_stat_t *g = &ctx->game_stats[ctx->game_stat_n++];
        memset(g, 0, sizeof(*g));
        g->game_id = game_id;
        return g;
    }
    int oldest = 0;
    for (int i = 1; i < ctx->game_stat_n; i++) {
        if (ctx->game_stats[i].last_accel_at < ctx->game_stats[oldest].last_accel_at) {
            oldest = i;
        }
    }
    akd_game_stat_t *g = &ctx->game_stats[oldest];
    memset(g, 0, sizeof(*g));
    g->game_id = game_id;
    return g;
}

void akd_game_stat_mark_start(akd_ctx_t *ctx, int game_id)
{
    if (game_id <= 0) return;
    pthread_mutex_lock(&ctx->lock);
    game_stat_slot(ctx, game_id)->last_accel_at = time(NULL);
    pthread_mutex_unlock(&ctx->lock);
    akd_session_save(ctx);
}

void akd_game_stat_add_elapsed(akd_ctx_t *ctx, int game_id, long long sec)
{
    if (game_id <= 0 || sec <= 0) return;
    pthread_mutex_lock(&ctx->lock);
    akd_game_stat_t *g = game_stat_slot(ctx, game_id);
    g->last_accel_at = time(NULL);
    g->total_accel_sec += sec;
    pthread_mutex_unlock(&ctx->lock);
    akd_session_save(ctx);
}

json_object *akd_game_stats_json(akd_ctx_t *ctx)
{
    json_object *out = json_object_new_object();
    pthread_mutex_lock(&ctx->lock);
    for (int i = 0; i < ctx->game_stat_n; i++) {
        akd_game_stat_t *g = &ctx->game_stats[i];
        char key[32];
        snprintf(key, sizeof(key), "%d", g->game_id);
        json_object *one = json_object_new_object();
        json_object_object_add(one, "last_accel_at", json_object_new_int64((int64_t)g->last_accel_at));
        json_object_object_add(one, "total_accel_sec", json_object_new_int64(g->total_accel_sec));
        json_object_object_add(out, key, one);
    }
    pthread_mutex_unlock(&ctx->lock);
    return out;
}
