/*
 * main.c - akd 入口
 */
#define _GNU_SOURCE
#include "akd.h"

#include <curl/curl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static akd_ctx_t g_ctx;
static volatile sig_atomic_t g_running = 1;

static void signal_handler(int sig)
{
    (void)sig;
    g_running = 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  -c <file>   配置文件路径（默认：<$AKD_DATA_DIR>/akd.json，否则 /etc/akd/akd.json）\n"
            "  -d          调试日志\n"
            "  -h          显示帮助\n"
            "\n"
            "环境变量：AKD_DATA_DIR、AKD_WEB_DIR、AKD_CONFIG、AKD_PORT、AKD_SOCKS_PORT、\n"
            "          AKD_ENABLE_SOCKS、AKD_ENABLE_SPLIT、AKD_ENABLE_DNS、AKD_LAN_IFACE、\n"
            "          AKD_DNS_PORT、AKD_DNS_DOMAINS、AKD_DEBUG\n",
            prog);
}

int main(int argc, char *argv[])
{
    const char *config_arg = NULL;
    bool debug_flag = false;
    int ch;

    while ((ch = getopt(argc, argv, "c:dh")) != -1) {
        switch (ch) {
        case 'c':
            config_arg = optarg;
            break;
        case 'd':
            debug_flag = true;
            break;
        case 'h':
            usage(argv[0]);
            return 0;
        default:
            usage(argv[0]);
            return 1;
        }
    }

    memset(&g_ctx, 0, sizeof(g_ctx));
    g_ctx.socks_fd = -1;
    g_ctx.http_fd = -1;
    pthread_mutex_init(&g_ctx.lock, NULL);
    pthread_mutex_init(&g_ctx.acct_lock, NULL);
    pthread_mutex_init(&g_ctx.cache_lock, NULL);
    pthread_mutex_init(&g_ctx.curl_lock, NULL);
    pthread_mutex_init(&g_ctx.udp_relay_mu, NULL);

    akd_config_defaults(&g_ctx);
    /* 首次应用环境变量仅用于确定数据目录/配置文件位置 */
    akd_config_apply_env(&g_ctx);

    char config_path[AKD_URL];
    if (config_arg) {
        snprintf(config_path, sizeof(config_path), "%s", config_arg);
    } else if (getenv("AKD_CONFIG") && *getenv("AKD_CONFIG")) {
        snprintf(config_path, sizeof(config_path), "%s", getenv("AKD_CONFIG"));
    } else {
        snprintf(config_path, sizeof(config_path), "%s/akd.json", g_ctx.cfg.data_dir);
    }

    bool loaded = (akd_config_load(&g_ctx, config_path) == 0);
    /* 配置文件之后再应用环境变量，保证 init.d 传入的端口/开关优先 */
    akd_config_apply_env(&g_ctx);
    if (debug_flag) {
        g_ctx.cfg.debug = true;
    }
    if (!loaded && g_ctx.cfg.debug) {
        fprintf(stderr, "[akd] 未加载到配置文件 %s，使用默认值\n", config_path);
    }

    akd_mkdir_p(g_ctx.cfg.data_dir);
    snprintf(g_ctx.session_path, sizeof(g_ctx.session_path), "%s/session.json", g_ctx.cfg.data_dir);
    snprintf(g_ctx.device_path, sizeof(g_ctx.device_path), "%s/device.json", g_ctx.cfg.data_dir);
    snprintf(g_ctx.log_path, sizeof(g_ctx.log_path), "%s/akd.log", g_ctx.cfg.data_dir);

    akd_device_init(&g_ctx);
    akd_session_load(&g_ctx);

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGPIPE, SIG_IGN);

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != 0) {
        fprintf(stderr, "[akd] curl_global_init 失败\n");
        return 1;
    }

    akd_gamepic_init(&g_ctx);

    if (akd_socks_start(&g_ctx) != 0) {
        fprintf(stderr, "[akd] SOCKS5 监听失败（端口 %d）\n", g_ctx.cfg.socks_port);
    }
    if (akd_http_start(&g_ctx) != 0) {
        fprintf(stderr, "[akd] Web/API 监听失败（端口 %d）\n", g_ctx.cfg.listen_port);
    }

    fprintf(stderr,
            "[akd] v%s 启动完成：Web http://0.0.0.0:%d   SOCKS5 %s:%d\n"
            "[akd] guid=%s 登录状态=%s 调试日志=%s\n",
            AKD_VERSION, g_ctx.cfg.listen_port,
            g_ctx.cfg.enable_socks ? "0.0.0.0" : "(disabled)", g_ctx.cfg.socks_port,
            g_ctx.guid, g_ctx.acct.logged_in ? "已登录" : "未登录",
            g_ctx.cfg.debug ? "开启" : "关闭");
    /* 开启 debug 时立即打一条带时间戳的日志，确认 akd_log 通道可用；
     * 这样用户在 LuCI 日志页刷新后能直观看到 debug 已生效。 */
    akd_log(&g_ctx, "调试日志已开启：后续 API/加速/分流事件将逐条记录");

    time_t last_tick = time(NULL);
    time_t last_beat = time(NULL);
    /* token 续期：启动即检查一次（进程重启不应错过续期窗口），
     * 之后每 10 分钟检查；JWT 剩余有效期 <25 分钟时用 pc/login 免密续期。
     * 对齐 Go renewLoop——这是"登录态频繁失效"的另一根因：JWT 1h 过期后
     * 所有上游接口 403，此前 C 版没有任何续期手段，只能让用户重新短信登录。 */
    time_t last_renew = 0;
    int renew_checked_once = 0;

    while (g_running) {
        sleep(1);
        time_t now = time(NULL);

        if (now - last_tick >= 30) {
            last_tick = now;
            if (g_ctx.accel.running) {
                akd_accel_report_tick(&g_ctx);
            }
        }

        if (now - last_beat >= 300) {
            last_beat = now;
            if (g_ctx.acct.logged_in) {
                char msg[AKD_STR] = {0};
                if (akd_auth_heartbeat(&g_ctx, msg, sizeof(msg)) != 0) {
                    akd_log(&g_ctx, "heartbeat: %s", msg);
                }
            }
        }

        /* 启动即检查一次 + 每 10 分钟一次 */
        if ((!renew_checked_once && g_ctx.acct.logged_in) || now - last_renew >= 600) {
            renew_checked_once = 1;
            last_renew = now;
            if (g_ctx.acct.logged_in) {
                akd_account_t acct;
                akd_acct_snapshot(&g_ctx, &acct);
                time_t exp = akd_jwt_exp(acct.token[0] ? acct.token : acct.last_token);
                bool need_renew = false;
                if (exp == 0) {
                    /* 解析不出 exp（非 JWT token）：不主动轮换，避免无效请求 */
                    need_renew = false;
                } else if (time(NULL) >= exp - 25 * 60) {
                    need_renew = true;
                }
                if (need_renew) {
                    char msg[AKD_STR] = {0};
                    akd_auth_renew_token(&g_ctx, msg, sizeof(msg));
                    akd_log(&g_ctx, "renew check: %s", msg);
                }
            }
        }
    }

    g_ctx.stop = 1;
    fprintf(stderr, "[akd] 正在停止...\n");

    if (g_ctx.accel.running) {
        char msg[AKD_STR] = {0};
        akd_accel_stop(&g_ctx, msg, sizeof(msg));
    }
    akd_http_stop(&g_ctx);
    akd_socks_stop(&g_ctx);
    /* UDP 私有帧数据面：在 SOCKS5 之后关闭（在途 ASSOCIATE 关联依赖它） */
    akd_udp_relay_close(&g_ctx);

    if (g_ctx.curl_h) {
        curl_easy_cleanup((CURL *)g_ctx.curl_h);
        g_ctx.curl_h = NULL;
    }
    curl_global_cleanup();
    free(g_ctx.game_cache);
    free(g_ctx.my_cache);
    free(g_ctx.default_cache);
    free(g_ctx.config_cache);
    pthread_mutex_destroy(&g_ctx.curl_lock);
    pthread_mutex_destroy(&g_ctx.udp_relay_mu);
    pthread_mutex_destroy(&g_ctx.lock);

    fprintf(stderr, "[akd] 已退出\n");
    return 0;
}
