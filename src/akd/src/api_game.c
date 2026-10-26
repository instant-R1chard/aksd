#define _GNU_SOURCE
#include "akd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

int akd_game_list(akd_ctx_t *ctx, const char *keyword, int page,
                  json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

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
        copy_msg(msg, msg_size, err[0] ? err : "游戏列表获取失败");
        return -1;
    }

    cache_store(&ctx->game_cache, root);
    ctx->game_cache_at = time(NULL);
    rc = take_data(root, out, "游戏列表响应缺少 data 字段", msg, msg_size);
    json_object_put(root);
    if (rc == 0) {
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

    json_object *req = json_object_new_object();
    char err[AKD_STR] = {0};
    json_object *root = NULL;
    int rc = akd_api_call(ctx, "POST", ctx->cfg.url_game_default, req, &root, err, sizeof(err));
    json_object_put(req);
    if (rc != 0) {
        copy_msg(msg, msg_size, err[0] ? err : "默认游戏列表获取失败");
        return -1;
    }

    cache_store(&ctx->default_cache, root);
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

    cache_store(&ctx->config_cache, root);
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

    json_object *req = json_object_new_object();
    json_object *ids = json_object_new_array();
    json_object_array_add(ids, json_object_new_int(game_id));
    json_object_object_add(req, "game_ids", ids);
    json_object_object_add(req, "game_id", json_object_new_int(game_id));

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

int akd_game_servers(akd_ctx_t *ctx, int game_id, json_object **out, char *msg, size_t msg_size)
{
    if (!out) {
        return -1;
    }
    *out = NULL;

    json_object *root = ctx->default_cache ? akd_json_parse(ctx->default_cache) : NULL;
    if (!root) {
        json_object *fresh = NULL;
        if (akd_game_default_list(ctx, &fresh, msg, msg_size) != 0) {
            return -1;
        }
        json_object_put(fresh);
        root = ctx->default_cache ? akd_json_parse(ctx->default_cache) : NULL;
        if (!root) {
            copy_msg(msg, msg_size, "默认游戏列表缓存不可用");
            return -1;
        }
    }

    json_object *data = NULL;
    json_object *servers = NULL;
    if (json_object_object_get_ex(root, "data", &data) && data &&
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
    json_object_put(root);

    if (!servers) {
        copy_msg(msg, msg_size, "该游戏没有区服信息");
        return -1;
    }
    *out = servers;
    copy_msg(msg, msg_size, "ok");
    return 0;
}
