#define _GNU_SOURCE
#include "akd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SET(field, value) snprintf(ctx->cfg.field, sizeof(ctx->cfg.field), "%s", value)

static void set_if(json_object *root, const char *key, char *dst, size_t dst_size)
{
    json_object *v = NULL;
    if (root && json_object_object_get_ex(root, key, &v) && v &&
        json_object_is_type(v, json_type_string)) {
        snprintf(dst, dst_size, "%s", json_object_get_string(v));
    }
}

static void set_int_if(json_object *root, const char *key, int *dst)
{
    json_object *v = NULL;
    if (root && json_object_object_get_ex(root, key, &v) && v) {
        if (json_object_is_type(v, json_type_int)) {
            *dst = json_object_get_int(v);
        } else if (json_object_is_type(v, json_type_string)) {
            *dst = atoi(json_object_get_string(v));
        }
    }
}

static void set_bool_if(json_object *root, const char *key, bool *dst)
{
    json_object *v = NULL;
    if (root && json_object_object_get_ex(root, key, &v) && v) {
        if (json_object_is_type(v, json_type_boolean)) {
            *dst = json_object_get_boolean(v) ? true : false;
        } else if (json_object_is_type(v, json_type_string)) {
            const char *s = json_object_get_string(v);
            *dst = (strcmp(s, "1") == 0 || strcmp(s, "true") == 0);
        }
    }
}

void akd_config_defaults(akd_ctx_t *ctx)
{
    memset(&ctx->cfg, 0, sizeof(ctx->cfg));

    SET(data_dir, "/etc/akd");
    SET(web_dir, "/usr/share/akd/www");
    /* 缓存默认落在 tmpfs：路由器 /etc 在 overlay（flash），
     * 几十 MB 的封面图写进 flash 既慢又磨损。 */
    SET(cache_dir, "/tmp/akd");
    ctx->cfg.pic_cache_mb = 8;
    ctx->cfg.listen_port = 8080;
    ctx->cfg.socks_port = 1080;
    ctx->cfg.enable_socks = true;
    ctx->cfg.debug = false;

    /* 分流与 DNS：OpenWrt 原生能力，默认开启 */
    ctx->cfg.enable_split = true;
    ctx->cfg.enable_dns = true;
    SET(lan_iface, "br-lan");
    SET(dns_set_name, "akd_targets");
    ctx->cfg.dns_port = 5312;
    /* 判区对齐域名：实测 Steam 系游戏域名由节点 DNS 解析到同出口地区 CDN，
     * 是"加速了还是国区"的根因。可用配置/API 覆盖。 */
    /* 精确域名；不要写 steampowered.com 大后缀，避免节点 DNS 慢时拖垮 Steam 全站。 */
    SET(dns_domains, "store.steampowered.com,api.steampowered.com,steamcommunity.com,steamstatic.com,steamcontent.com,steamserver.net");

    SET(client_type, "1");
    /* 以下三项对齐 Go wincore/config.go 的官方 MITM 抓包定案。
     * verify 请求体与 sign 都直接取这些值：旧值 "2.0.3"/"1000"/"0"
     * 会让服务端验签失败并返回 code:400「请求参数错误」。
     * netbarId 官方为空串——signMap 中空串跳过，参与签名的是 15 项。 */
    SET(client_version, "2.0.3.75");
    SET(channel_number, "PV00001");
    /* vid_hash: 官方为安装时生成的稳定随机值（Go loadConfig 缺失时 randomHex(16)）；
     * 随 GUID 一样在首次启动时生成并持久化，跨重启不变。
     * brand: 官方抓包为小写 "ak"，大写 "AK" 与服务端身份不符。 */
    akd_random_hex(ctx->cfg.vid_hash, sizeof(ctx->cfg.vid_hash));
    SET(brand, "ak");
    SET(net_bar_id, "");
    SET(app_flag, "0");
    SET(bits_mode, "plain");
    SET(customer_header, "");

    SET(url_login_send, "https://api-login.akspeedy.com/api/v1/yb_login/gw/login_send");
    SET(url_login_phone, "https://api-login.akspeedy.com/api/v1/yb_login/gw/login_phone");
    SET(url_pc_login, "https://api-login.akspeedy.com/api/v1/yb_login/pc/login");
    SET(url_qr_ticket, "https://api-login.akspeedy.com/api/v1/yb_login/oa/mini_ticket");
    SET(url_qr_poll, "https://api-login.akspeedy.com/api/v1/yb_login/oa/ticket_user");
    /* 账户类接口挂在 api-admin-js 基址（AKKernel 单例 +0x64），非 api-login */
    SET(url_account_flush, "https://api-admin-js.akspeedy.com/api/v1/user/client/flush");
    SET(url_account_heartbeat, "https://api-admin-js.akspeedy.com/api/v1/user/client/heartbeat");
    SET(url_account_vip_time, "https://api-admin-js.akspeedy.com/api/v1/user/client/vip_time");
    SET(url_game_list, "https://new-g-yb.akspeedy.com/api/v1/game/client/list");
    /* "我的游戏"：官方首屏"最近加速/添加过"的游戏。挂 user-oper，不是 api-admin-js。
     * list 全量只有 465 条（参数怎么传都一样），猛兽派对-Steam(305)、橡胶强盗(2291)
     * 这类游戏只在这个接口里，不合并就会出现"我加速过的游戏库里没有"。 */
    SET(url_game_my, "https://user-oper.akspeedy.com/api/v1/user/client/game/my");
    SET(url_game_default, "https://new-g-yb.akspeedy.com/api/v1/game/yb_default_list");
    SET(url_game_config, "https://api-common-client.akspeedy.com/api/v1/game/config");
    SET(url_game_detail, "https://new-g-yb.akspeedy.com/api/v1/game/client/detail");
    SET(url_nodes, "https://speed-ip.akspeedy.com/api/v1/yb_client/game_speed_ip_node");
    SET(url_nodes_alt, "https://new-node.akspeedy.com/api/v1/node/by_area_group_node");
    /* 普通线路列表：反编译 AKKernel + Go 验证的契约。
     * body {game_id, server_id} + host-ip 头=客户端公网 IP，
     * 响应 result.node_new.{one,two,three,four}；code==1 + msg=="success"。
     * 注意 url_nodes(game_speed_ip_node) 是按 node_name 查单节点延迟的刷新接口，
     * 不是列表接口——此前节点列表为空/获取失败的直接根因。 */
    SET(url_nodes_server, "https://new-node.akspeedy.com/api/v1/node/server_to_node");
    SET(url_nodes_exip, "https://speed-ip.akspeedy.com/api/v1/yb_client/game_speed_ip");
    /* verify 端点挂 auth 域名（Go wincore/config.go 已抓包验证）。
     * 之前误写成 new-g-yb（游戏库域名），服务端返回 HTTP 404 body="404"，
     * 前端只看到 code:-1；这是加速启动失败的直接根因。 */
    SET(url_verify, "https://auth.akspeedy.com/api/v1/verify/accelerate");
    SET(url_report_start, "https://data-api.akspeedy.com/api/v1/send/start");
    SET(url_report_data, "https://data-api.akspeedy.com/api/v1/send/data_send");
    SET(url_report_stop, "https://data-api.akspeedy.com/api/v1/send/yb_stop_speed_data");
}

static void set_url_if(json_object *root, json_object *urls,
                       const char *short_key, const char *flat_key,
                       char *dst, size_t dst_size)
{
    set_if(root, flat_key, dst, dst_size);
    if (urls && json_object_is_type(urls, json_type_object)) {
        set_if(urls, short_key, dst, dst_size);
    }
}

int akd_config_load(akd_ctx_t *ctx, const char *path)
{
    size_t size = 0;
    char *text = akd_read_file(path, &size);
    if (!text) {
        return -1;
    }
    json_object *root = json_tokener_parse(text);
    free(text);
    if (!root) {
        return -1;
    }

    set_if(root, "data_dir", ctx->cfg.data_dir, sizeof(ctx->cfg.data_dir));
    set_if(root, "web_dir", ctx->cfg.web_dir, sizeof(ctx->cfg.web_dir));
    set_if(root, "cache_dir", ctx->cfg.cache_dir, sizeof(ctx->cfg.cache_dir));
    set_int_if(root, "pic_cache_mb", &ctx->cfg.pic_cache_mb);
    set_int_if(root, "listen_port", &ctx->cfg.listen_port);
    set_int_if(root, "socks_port", &ctx->cfg.socks_port);
    set_bool_if(root, "enable_socks", &ctx->cfg.enable_socks);
    set_bool_if(root, "debug", &ctx->cfg.debug);
    set_bool_if(root, "enable_split", &ctx->cfg.enable_split);
    set_bool_if(root, "enable_dns", &ctx->cfg.enable_dns);
    set_if(root, "lan_iface", ctx->cfg.lan_iface, sizeof(ctx->cfg.lan_iface));
    set_if(root, "dns_set_name", ctx->cfg.dns_set_name, sizeof(ctx->cfg.dns_set_name));
    set_int_if(root, "dns_port", &ctx->cfg.dns_port);
    set_if(root, "dns_domains", ctx->cfg.dns_domains, sizeof(ctx->cfg.dns_domains));

    set_if(root, "client_type", ctx->cfg.client_type, sizeof(ctx->cfg.client_type));
    set_if(root, "client_version", ctx->cfg.client_version, sizeof(ctx->cfg.client_version));
    set_if(root, "channel_number", ctx->cfg.channel_number, sizeof(ctx->cfg.channel_number));
    set_if(root, "vid_hash", ctx->cfg.vid_hash, sizeof(ctx->cfg.vid_hash));
    set_if(root, "brand", ctx->cfg.brand, sizeof(ctx->cfg.brand));
    set_if(root, "net_bar_id", ctx->cfg.net_bar_id, sizeof(ctx->cfg.net_bar_id));
    set_if(root, "app_flag", ctx->cfg.app_flag, sizeof(ctx->cfg.app_flag));
    set_if(root, "bits_mode", ctx->cfg.bits_mode, sizeof(ctx->cfg.bits_mode));
    set_if(root, "customer_header", ctx->cfg.customer_header, sizeof(ctx->cfg.customer_header));

    json_object *urls = NULL;
    json_object_object_get_ex(root, "urls", &urls);

    set_url_if(root, urls, "login_send", "url_login_send", ctx->cfg.url_login_send, sizeof(ctx->cfg.url_login_send));
    set_url_if(root, urls, "login_phone", "url_login_phone", ctx->cfg.url_login_phone, sizeof(ctx->cfg.url_login_phone));
    set_url_if(root, urls, "pc_login", "url_pc_login", ctx->cfg.url_pc_login, sizeof(ctx->cfg.url_pc_login));
    set_url_if(root, urls, "qr_ticket", "url_qr_ticket", ctx->cfg.url_qr_ticket, sizeof(ctx->cfg.url_qr_ticket));
    set_url_if(root, urls, "qr_poll", "url_qr_poll", ctx->cfg.url_qr_poll, sizeof(ctx->cfg.url_qr_poll));
    set_url_if(root, urls, "account_flush", "url_account_flush", ctx->cfg.url_account_flush, sizeof(ctx->cfg.url_account_flush));
    set_url_if(root, urls, "account_heartbeat", "url_account_heartbeat", ctx->cfg.url_account_heartbeat, sizeof(ctx->cfg.url_account_heartbeat));
    set_url_if(root, urls, "account_vip_time", "url_account_vip_time", ctx->cfg.url_account_vip_time, sizeof(ctx->cfg.url_account_vip_time));
    set_url_if(root, urls, "game_list", "url_game_list", ctx->cfg.url_game_list, sizeof(ctx->cfg.url_game_list));
    set_url_if(root, urls, "game_my", "url_game_my", ctx->cfg.url_game_my, sizeof(ctx->cfg.url_game_my));
    set_url_if(root, urls, "game_default", "url_game_default", ctx->cfg.url_game_default, sizeof(ctx->cfg.url_game_default));
    set_url_if(root, urls, "game_config", "url_game_config", ctx->cfg.url_game_config, sizeof(ctx->cfg.url_game_config));
    set_url_if(root, urls, "game_detail", "url_game_detail", ctx->cfg.url_game_detail, sizeof(ctx->cfg.url_game_detail));
    set_url_if(root, urls, "nodes", "url_nodes", ctx->cfg.url_nodes, sizeof(ctx->cfg.url_nodes));
    set_url_if(root, urls, "nodes_alt", "url_nodes_alt", ctx->cfg.url_nodes_alt, sizeof(ctx->cfg.url_nodes_alt));
    set_url_if(root, urls, "nodes_server", "url_nodes_server", ctx->cfg.url_nodes_server, sizeof(ctx->cfg.url_nodes_server));
    set_url_if(root, urls, "nodes_exip", "url_nodes_exip", ctx->cfg.url_nodes_exip, sizeof(ctx->cfg.url_nodes_exip));
    set_url_if(root, urls, "verify", "url_verify", ctx->cfg.url_verify, sizeof(ctx->cfg.url_verify));
    set_url_if(root, urls, "report_start", "url_report_start", ctx->cfg.url_report_start, sizeof(ctx->cfg.url_report_start));
    set_url_if(root, urls, "report_data", "url_report_data", ctx->cfg.url_report_data, sizeof(ctx->cfg.url_report_data));
    set_url_if(root, urls, "report_stop", "url_report_stop", ctx->cfg.url_report_stop, sizeof(ctx->cfg.url_report_stop));

    json_object_put(root);
    return 0;
}

int akd_config_save(akd_ctx_t *ctx, const char *path)
{
    json_object *root = json_object_new_object();

    json_object_object_add(root, "data_dir", json_object_new_string(ctx->cfg.data_dir));
    json_object_object_add(root, "web_dir", json_object_new_string(ctx->cfg.web_dir));
    json_object_object_add(root, "cache_dir", json_object_new_string(ctx->cfg.cache_dir));
    json_object_object_add(root, "pic_cache_mb", json_object_new_int(ctx->cfg.pic_cache_mb));
    json_object_object_add(root, "listen_port", json_object_new_int(ctx->cfg.listen_port));
    json_object_object_add(root, "socks_port", json_object_new_int(ctx->cfg.socks_port));
    json_object_object_add(root, "enable_socks", json_object_new_boolean(ctx->cfg.enable_socks));
    json_object_object_add(root, "debug", json_object_new_boolean(ctx->cfg.debug));
    json_object_object_add(root, "enable_split", json_object_new_boolean(ctx->cfg.enable_split));
    json_object_object_add(root, "enable_dns", json_object_new_boolean(ctx->cfg.enable_dns));
    json_object_object_add(root, "lan_iface", json_object_new_string(ctx->cfg.lan_iface));
    json_object_object_add(root, "dns_set_name", json_object_new_string(ctx->cfg.dns_set_name));
    json_object_object_add(root, "dns_port", json_object_new_int(ctx->cfg.dns_port));
    json_object_object_add(root, "dns_domains", json_object_new_string(ctx->cfg.dns_domains));

    json_object_object_add(root, "client_type", json_object_new_string(ctx->cfg.client_type));
    json_object_object_add(root, "client_version", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(root, "channel_number", json_object_new_string(ctx->cfg.channel_number));
    json_object_object_add(root, "vid_hash", json_object_new_string(ctx->cfg.vid_hash));
    json_object_object_add(root, "brand", json_object_new_string(ctx->cfg.brand));
    json_object_object_add(root, "net_bar_id", json_object_new_string(ctx->cfg.net_bar_id));
    json_object_object_add(root, "app_flag", json_object_new_string(ctx->cfg.app_flag));
    json_object_object_add(root, "bits_mode", json_object_new_string(ctx->cfg.bits_mode));
    json_object_object_add(root, "customer_header", json_object_new_string(ctx->cfg.customer_header));

    json_object_object_add(root, "url_login_send", json_object_new_string(ctx->cfg.url_login_send));
    json_object_object_add(root, "url_login_phone", json_object_new_string(ctx->cfg.url_login_phone));
    json_object_object_add(root, "url_pc_login", json_object_new_string(ctx->cfg.url_pc_login));
    json_object_object_add(root, "url_qr_ticket", json_object_new_string(ctx->cfg.url_qr_ticket));
    json_object_object_add(root, "url_qr_poll", json_object_new_string(ctx->cfg.url_qr_poll));
    json_object_object_add(root, "url_account_flush", json_object_new_string(ctx->cfg.url_account_flush));
    json_object_object_add(root, "url_account_heartbeat", json_object_new_string(ctx->cfg.url_account_heartbeat));
    json_object_object_add(root, "url_account_vip_time", json_object_new_string(ctx->cfg.url_account_vip_time));
    json_object_object_add(root, "url_game_list", json_object_new_string(ctx->cfg.url_game_list));
    json_object_object_add(root, "url_game_my", json_object_new_string(ctx->cfg.url_game_my));
    json_object_object_add(root, "url_game_default", json_object_new_string(ctx->cfg.url_game_default));
    json_object_object_add(root, "url_game_config", json_object_new_string(ctx->cfg.url_game_config));
    json_object_object_add(root, "url_game_detail", json_object_new_string(ctx->cfg.url_game_detail));
    json_object_object_add(root, "url_nodes", json_object_new_string(ctx->cfg.url_nodes));
    json_object_object_add(root, "url_nodes_alt", json_object_new_string(ctx->cfg.url_nodes_alt));
    json_object_object_add(root, "url_nodes_server", json_object_new_string(ctx->cfg.url_nodes_server));
    json_object_object_add(root, "url_nodes_exip", json_object_new_string(ctx->cfg.url_nodes_exip));
    json_object_object_add(root, "url_verify", json_object_new_string(ctx->cfg.url_verify));
    json_object_object_add(root, "url_report_start", json_object_new_string(ctx->cfg.url_report_start));
    json_object_object_add(root, "url_report_data", json_object_new_string(ctx->cfg.url_report_data));
    json_object_object_add(root, "url_report_stop", json_object_new_string(ctx->cfg.url_report_stop));

    const char *text = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PRETTY);
    int ret = akd_write_file(path, text, strlen(text));
    json_object_put(root);
    return ret;
}

void akd_config_apply_env(akd_ctx_t *ctx)
{
    const char *env;
    if ((env = getenv("AKD_DATA_DIR")) && *env) {
        SET(data_dir, env);
    }
    if ((env = getenv("AKD_WEB_DIR")) && *env) {
        SET(web_dir, env);
    }
    if ((env = getenv("AKD_CACHE_DIR")) && *env) {
        SET(cache_dir, env);
    }
    if ((env = getenv("AKD_PIC_CACHE_MB")) && *env) {
        ctx->cfg.pic_cache_mb = atoi(env);
    }
    if ((env = getenv("AKD_PORT")) && *env) {
        ctx->cfg.listen_port = atoi(env);
    }
    if ((env = getenv("AKD_SOCKS_PORT")) && *env) {
        ctx->cfg.socks_port = atoi(env);
    }
    if ((env = getenv("AKD_ENABLE_SOCKS")) && *env) {
        ctx->cfg.enable_socks = (strcmp(env, "0") != 0 &&
                                 strcmp(env, "false") != 0);
    }
    if ((env = getenv("AKD_ENABLE_SPLIT")) && *env) {
        ctx->cfg.enable_split = (strcmp(env, "0") != 0 &&
                                 strcmp(env, "false") != 0);
    }
    if ((env = getenv("AKD_ENABLE_DNS")) && *env) {
        ctx->cfg.enable_dns = (strcmp(env, "0") != 0 &&
                               strcmp(env, "false") != 0);
    }
    if ((env = getenv("AKD_LAN_IFACE")) && *env) {
        SET(lan_iface, env);
    }
    if ((env = getenv("AKD_DNS_PORT")) && *env) {
        ctx->cfg.dns_port = atoi(env);
    }
    if ((env = getenv("AKD_DNS_DOMAINS")) && *env) {
        SET(dns_domains, env);
    }
    if ((env = getenv("AKD_DEBUG")) && *env) {
        ctx->cfg.debug = (strcmp(env, "0") != 0);
    }
}
