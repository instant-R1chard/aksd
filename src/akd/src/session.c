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

    json_object_put(root);
    akd_log(ctx, "session loaded: account=%s logged_in=%d", ctx->acct.account, ctx->acct.logged_in);
    return ctx->acct.logged_in ? 0 : -1;
}

int akd_session_save(akd_ctx_t *ctx)
{
    json_object *root = json_object_new_object();
    json_object_object_add(root, "account", json_object_new_string(ctx->acct.account));
    json_object_object_add(root, "token", json_object_new_string(ctx->acct.token));
    json_object_object_add(root, "uid", json_object_new_string(ctx->acct.uid));
    json_object_object_add(root, "user_id", json_object_new_string(ctx->acct.user_id));
    json_object_object_add(root, "nick", json_object_new_string(ctx->acct.nick));
    json_object_object_add(root, "vip_expire", json_object_new_string(ctx->acct.vip_expire));
    json_object_object_add(root, "left_minute", json_object_new_int64(ctx->acct.left_minute));
    json_object_object_add(root, "total_minute", json_object_new_int64(ctx->acct.total_minute));
    json_object_object_add(root, "user_type", json_object_new_int(ctx->acct.user_type));
    json_object_object_add(root, "timing", json_object_new_boolean(ctx->acct.timing));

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

void akd_session_apply_login(akd_ctx_t *ctx, json_object *data)
{
    /* 登录取回的字段在不同接口里层级不同，逐个候选尝试；
     * 未命中的字段保留原值，避免刷新时把已有会话信息清空 */
    static const char *const account_keys[] = { "account", "user_account", "mobile" };
    static const char *const token_keys[] = { "token", "login_token", "ticket" };
    static const char *const uid_keys[] = { "uid", "user_id" };
    static const char *const nick_keys[] = { "nick_name", "nickname" };
    static const char *const vip_keys[] = { "expired_pc_time", "pc_vip_time" };

    pick_str(data, account_keys, sizeof(account_keys) / sizeof(account_keys[0]),
             ctx->acct.account, sizeof(ctx->acct.account));
    pick_str(data, token_keys, sizeof(token_keys) / sizeof(token_keys[0]),
             ctx->acct.token, sizeof(ctx->acct.token));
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

    ctx->acct.logged_in = ctx->acct.token[0] != '\0';
    if (ctx->acct.logged_in) {
        akd_session_save(ctx);
    }
}
