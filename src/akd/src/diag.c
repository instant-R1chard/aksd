/*
 * diag.c - 加速是否"真的生效"的诊断证据（只读，不改任何配置）
 *
 * 背景：面板此前只显示 accel.running / forward_mode=active / udp=supported，
 * 但这些只是"会话与配置已就绪"，不代表设备流量真的进了隧道（曾出现 active/tun
 * 但上下行 0B、Steam 商店 ERR_CONNECTION_REFUSED）。本模块把"报状态"变成"验效果"：
 *
 *   1) 数据面：tun2socks 进程、akd0 设备、nft 打标表、ip rule/route 是否真实存在；
 *   2) 转发配置：forward_mode/plane 是否 active/tun；
 *   3) 判区：直查【实际注入 SmartDNS 的 cfg.dns_domains】在节点 DNS(:5312) 的解析，
 *      解析出的 IP 若落在 chnroute 内则说明判区没跟节点走（"加速了还是国区"）。
 *      注意：不能用 startup 推导的 platform_domains 代替——那是"理论上该测什么"，
 *      dns.c 真正注入的是 dns_domains，测错对象会放过"注入没生效"这个真因；
 *   4) 流量：返回累计字节，前端按两次采样算增量（硬指标：增量须 > 0）。
 *      后端另设流量门禁：会话 >10s 且累计 <4KB 时 verdict 降为 warn。
 *
 * 判区目标以实际配置为准；按游戏动态的 platform_domains / route_table_new 采样段
 * 一并返回供对照，纯客户端游戏无平台域名时该项不影响判定（判区仍测 dns_domains）。
 *
 * 总体结论 fail > warn > ok，且 region 为 skip（判区未验证）时不得判为 ok。
 * 所有命令均为只读；DNS 查询直连节点，不经过、也不修改 SmartDNS/mosdns。
 */
#define _GNU_SOURCE
#include "akd.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static bool cmd_true(const char *cmd)
{
    char buf[512] = {0};
    int n = snprintf(buf, sizeof(buf), "%s >/dev/null 2>&1", cmd);
    if (n < 0 || (size_t)n >= sizeof(buf)) return false;
    return system(buf) == 0;
}

static char *cmd_output(const char *cmd)
{
    char buf[512] = {0};
    FILE *fp = popen(cmd, "r");
    if (!fp) return NULL;
    if (!fgets(buf, sizeof(buf), fp)) { pclose(fp); return NULL; }
    pclose(fp);
    buf[strcspn(buf, "\r\n")] = '\0';
    return strdup(buf);
}

/* 域名字符白名单：只允许字母数字点横线，防止拼进 popen/socket 时出问题 */
static bool diag_safe_domain(const char *s)
{
    if (!s || !*s) return false;
    for (const char *p = s; *p; p++) {
        if (!(isalnum((unsigned char)*p) || *p == '.' || *p == '-' || *p == '_')) {
            return false;
        }
    }
    return true;
}

/* 向 server:port 发一次 DNS A 查询，取第一个 A 记录。成功返回 0。 */
static int dns_query_a(const char *server, int port, const char *name,
                       char *out_ip, size_t out_size, int timeout_ms)
{
    unsigned char q[512] = {0};
    size_t pos = 12;
    const char *p = name;

    q[0] = 0x12; q[1] = 0x34;      /* id */
    q[2] = 0x01; q[3] = 0x00;      /* RD */
    q[4] = 0x00; q[5] = 0x01;      /* QDCOUNT = 1 */

    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63 || pos + 1 + len >= sizeof(q) - 4) return -1;
        q[pos++] = (unsigned char)len;
        memcpy(q + pos, p, len);
        pos += len;
        p = dot ? dot + 1 : p + strlen(p);
    }
    q[pos++] = 0x00;               /* 域名结束 */
    q[pos++] = 0x00; q[pos++] = 0x01; /* QTYPE=A, QCLASS=IN */

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, server, &sa.sin_addr) != 1) { close(fd); return -1; }
    if (sendto(fd, q, pos, 0, (struct sockaddr *)&sa, sizeof(sa)) != (ssize_t)pos) {
        close(fd); return -1;
    }

    unsigned char resp[2048];
    ssize_t n = recvfrom(fd, resp, sizeof(resp), 0, NULL, NULL);
    close(fd);
    if (n < 12) return -1;

    int qd = (resp[4] << 8) | resp[5];
    int an = (resp[6] << 8) | resp[7];
    size_t off = 12;
    for (int i = 0; i < qd; i++) {
        while (off < (size_t)n && resp[off]) off += resp[off] + 1;
        off += 5; /* 结束字节 + QTYPE(2) + QCLASS(2) */
    }
    for (int i = 0; i < an && off < (size_t)n; i++) {
        if (resp[off] & 0xc0) off += 2;            /* 压缩指针 */
        else {
            while (off < (size_t)n && resp[off]) off += resp[off] + 1;
            off++;
        }
        if (off + 10 > (size_t)n) break;
        int type  = (resp[off] << 8) | resp[off + 1];
        int rclass = (resp[off + 2] << 8) | resp[off + 3];
        int rdlen = (resp[off + 8] << 8) | resp[off + 9];
        off += 10;
        if (type == 1 && rclass == 1 && rdlen == 4 && off + 4 <= (size_t)n) {
            struct in_addr a;
            memcpy(&a, resp + off, 4);
            inet_ntop(AF_INET, &a, out_ip, out_size);
            return 0;
        }
        off += (size_t)rdlen;
    }
    return -1;
}

/* 点分 IPv4 → 主机序 uint32（与 akd_cidr_t.network 的表示一致） */
static uint32_t ip_host_order(const char *ip)
{
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1) return 0;
    return ntohl(a.s_addr);
}

/* 目标（主机序）是否落在已下发的游戏目标集内。
 * akd_cidr_t.network 是主机序网络地址，bits 是前缀长度。 */
static bool route_has_ip(const akd_routeset_t *rs, uint32_t host_ip)
{
    if (!rs || rs->count <= 0) return false;
    for (int i = 0; i < rs->count; i++) {
        int bits = rs->list[i].bits;
        uint32_t mask;
        if (bits <= 0) mask = 0U;
        else if (bits >= 32) mask = 0xFFFFFFFFU;
        else mask = 0xFFFFFFFFU << (32 - bits);
        if ((host_ip & mask) == (rs->list[i].network & mask)) return true;
    }
    return false;
}

/* 只读采样：绑定设备当前境外连接中，多少目标落在 game_routes 内。
 * 未命中的境外连接会保持直连——若其中有游戏端口，就是「加速无效」的直接证据。
 * 只解析 /proc/net/nf_conntrack，不执行任何写操作。 */
static void conntrack_stats(const char *dev_ip, const akd_routeset_t *rs,
                            int *foreign, int *hit, char *sample, size_t sample_size)
{
    *foreign = 0;
    *hit = 0;
    sample[0] = '\0';
    if (!dev_ip || !*dev_ip) return;

    char cmd[512] = {0};
    snprintf(cmd, sizeof(cmd),
             "grep -F 'src=%s ' /proc/net/nf_conntrack 2>/dev/null | head -300", dev_ip);
    FILE *fp = popen(cmd, "r");
    if (!fp) return;

    char line[512] = {0};
    size_t slen = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *d = strstr(line, "dst=");
        if (!d) continue;
        d += 4;
        char ip[64] = {0};
        size_t k = 0;
        while (d[k] && d[k] != ' ' && d[k] != '\t' && k < sizeof(ip) - 1) {
            ip[k] = d[k];
            k++;
        }
        ip[k] = '\0';

        uint32_t v = ip_host_order(ip);
        if (!v) continue;
        unsigned int a = (v >> 24) & 0xffU;
        /* 私网/回环/链路本地/组播/保留段不计入境外 */
        if (a == 0 || a == 10 || a == 127 || a == 169 || a >= 224) continue;
        if (a == 172 && ((v >> 16) & 0xffU) >= 16 && ((v >> 16) & 0xffU) <= 31) continue;
        if (a == 192 && ((v >> 16) & 0xffU) == 168) continue;
        if (a == 100 && ((v >> 16) & 0xffU) >= 64 && ((v >> 16) & 0xffU) <= 127) continue;
        if (akd_is_china_ip(ip)) continue; /* 大陆留给直连，不算缺口 */

        (*foreign)++;
        if (route_has_ip(rs, v)) {
            (*hit)++;
            continue;
        }
        if (slen + 40 < sample_size) {
            int w = snprintf(sample + slen, sample_size - slen, "%s%s",
                             slen ? ", " : "", ip);
            if (w > 0 && (size_t)w < sample_size - slen) slen += (size_t)w;
        }
    }
    pclose(fp);
}

static void check_add(json_object *arr, const char *key, const char *label,
                      const char *state, const char *value, const char *note)
{
    json_object *o = json_object_new_object();
    json_object_object_add(o, "key", json_object_new_string(key));
    json_object_object_add(o, "label", json_object_new_string(label));
    json_object_object_add(o, "state", json_object_new_string(state)); /* ok|warn|fail|skip */
    json_object_object_add(o, "value", json_object_new_string(value ? value : ""));
    json_object_object_add(o, "note", json_object_new_string(note ? note : ""));
    json_object_array_add(arr, o);
}

json_object *akd_diag_collect(akd_ctx_t *ctx)
{
    json_object *root = json_object_new_object();
    json_object *checks = json_object_new_array();

    /* 一次性取状态快照，避免逐项加锁时读到不同加速会话 */
    char node_ip[96] = {0}, route_samples[512] = {0}, platform_domains[512] = {0};
    char platform[32] = {0}, forward_mode[32] = {0}, forward_plane[32] = {0};
    char device_ip[64] = {0}, node_warm_err[AKD_STR] = {0};
    char route_note[256] = {0};
    int route_count = 0;
    bool running = false;
    long long warm_ms = -1, bytes_up = 0, bytes_down = 0, elapsed = 0;
    pthread_mutex_lock(&ctx->lock);
    running = ctx->accel.running;
    snprintf(node_ip, sizeof(node_ip), "%s", ctx->accel.node_ip);
    snprintf(route_samples, sizeof(route_samples), "%s", ctx->accel.route_samples);
    snprintf(platform_domains, sizeof(platform_domains), "%s", ctx->accel.platform_domains);
    snprintf(platform, sizeof(platform), "%s", ctx->accel.platform);
    snprintf(forward_mode, sizeof(forward_mode), "%s", ctx->accel.forward_mode);
    snprintf(forward_plane, sizeof(forward_plane), "%s", ctx->accel.forward_plane);
    snprintf(device_ip, sizeof(device_ip), "%s", ctx->accel.device_ip);
    snprintf(node_warm_err, sizeof(node_warm_err), "%s", ctx->accel.node_warm_err);
    route_count = ctx->accel.routes.count;
    snprintf(route_note, sizeof(route_note), "%s", ctx->accel.routes.note);
    warm_ms = ctx->accel.node_warm_ms;
    bytes_up = (long long)__atomic_load_n(&ctx->accel.bytes_up, __ATOMIC_RELAXED);
    bytes_down = (long long)__atomic_load_n(&ctx->accel.bytes_down, __ATOMIC_RELAXED);
    elapsed = running ? (long long)(time(NULL) - ctx->accel.started_at) : 0;
    pthread_mutex_unlock(&ctx->lock);

    /* 1) 会话与节点握手 */
    if (!running) {
        check_add(checks, "session", "加速会话", "fail", "未加速",
                  "先开始加速再诊断");
    } else if (warm_ms >= 0) {
        char v[128] = {0};
        snprintf(v, sizeof(v), "%lld ms", warm_ms);
        check_add(checks, "session", "节点握手", "ok", v, "verify 已通过");
    } else {
        char note[AKD_STR] = {0};
        snprintf(note, sizeof(note), "%s", node_warm_err[0] ? node_warm_err : "握手未完成");
        check_add(checks, "session", "节点握手", "fail", "超时/拒绝", note);
    }

    /* 2) 数据面真实存在性 */
    bool tun_proc = cmd_true("pidof akd-tun2socks >/dev/null 2>&1 || pidof tun2socks >/dev/null 2>&1");
    check_add(checks, "tun2socks", "内置 tun2socks 进程", tun_proc ? "ok" : "fail",
              tun_proc ? "运行中" : "未运行",
              tun_proc ? "" : "/usr/libexec/akd-tun2socks 未启动");

    bool tun_dev = cmd_true("ip link show dev akd0");
    check_add(checks, "tundev", "TUN 设备 akd0", tun_dev ? "ok" : "fail",
              tun_dev ? "UP" : "不存在", tun_dev ? "" : "tun2socks 未建设备");

    bool nft_table = cmd_true("nft list table inet akdproxy");
    check_add(checks, "nft", "nft 引流规则", nft_table ? "ok" : "fail",
              nft_table ? "inet akdproxy 已下发" : "无此表",
              nft_table ? "" : "分流规则未生效，设备流量不会进隧道");

    /* 收敛引流的核心依据：游戏目标集。段数为 0 时 split 门禁会拒绝下发引流，
     * 此时即便 nft/iprule 残留旧规则，也不能判为"加速已生效"。 */
    if (route_count > 0) {
        char v[96] = {0};
        snprintf(v, sizeof(v), "%d 段", route_count);
        check_add(checks, "routes", "游戏目标集", "ok", v, route_note);
    } else {
        check_add(checks, "routes", "游戏目标集", "warn", "未取得",
                  "yb_new_detail 未下发 route_table_new 或清洗后为空；未下发引流，日常流量直连");
    }

    char *rule = cmd_output("ip rule show | grep -i 'fwmark 0x1' | head -1");
    check_add(checks, "iprule", "策略路由 fwmark 0x1", rule ? "ok" : "fail",
              rule ? rule : "无匹配规则", rule ? "" : "ip rule 未下发");
    free(rule);

    /* 3) 转发配置 */
    bool active_tun = (strcmp(forward_mode, "active") == 0 && strcmp(forward_plane, "tun") == 0);
    char fwd[96] = {0};
    snprintf(fwd, sizeof(fwd), "%s / %s", forward_mode[0] ? forward_mode : "-",
             forward_plane[0] ? forward_plane : "-");
    check_add(checks, "forward", "转发模式/数据面", active_tun ? "ok" : "warn", fwd,
              active_tun ? "" : "需 active/tun 才能覆盖 UDP 联机");

    /* 4) 判区：直查【实际注入 SmartDNS 的 cfg.dns_domains】在节点 DNS 的解析。
     * 不能用 platform_domains（从 startup 推导）：那是"这个游戏理论上该测什么"，
     * 而 dns.c 真正写入 custom.conf、决定出口判区的是 cfg.dns_domains。两者脱节时，
     * 测前者会放过"注入根本没生效"这个真因（曾出现平台域名为空被 skip、但 Steam -105）。
     * 游戏维度不丢：platform_domains/route_samples 仍随诊断一并返回供对照。 */
    char first_domain[128] = {0};
    if (ctx->cfg.dns_domains[0]) {
        char buf[AKD_STR] = {0};
        snprintf(buf, sizeof(buf), "%s", ctx->cfg.dns_domains);
        char *save = NULL;
        char *tok = strtok_r(buf, ",; \t", &save);
        if (tok) snprintf(first_domain, sizeof(first_domain), "%s", tok);
    }

    if (!running) {
        check_add(checks, "region", "判区（节点DNS）", "skip", "未加速",
                  "开始加速后探测");
    } else if (!first_domain[0] || !diag_safe_domain(first_domain) || !node_ip[0]) {
        check_add(checks, "region", "判区（节点DNS）", "skip", "未配置域名",
                  "配置项 dns_domains 为空或非法，判区未验证");
    } else {
        char ip[64] = {0};
        if (dns_query_a(node_ip, ctx->cfg.dns_port, first_domain, ip, sizeof(ip), 2000) == 0 && ip[0]) {
            char value[160] = {0};
            snprintf(value, sizeof(value), "%s → %s", first_domain, ip);
            if (akd_is_china_ip(ip)) {
                char note[192] = {0};
                snprintf(note, sizeof(note), "解析到大陆 IP，判区仍可能是 CN");
                check_add(checks, "region", "判区（节点DNS）", "warn", value, note);
            } else {
                char note[192] = {0};
                snprintf(note, sizeof(note), "境外 IP，判区已跟节点走");
                check_add(checks, "region", "判区（节点DNS）", "ok", value, note);
            }
        } else {
            /* 直连探测不到 ≠ 判区没生效：节点 5312 可能只在隧道内响应，
             * 或该节点不提供 DNS 服务。诊断只能证伪"探测不到"，不能断言
             * SmartDNS 注入失败，避免给出误导性结论。 */
            char value[160] = {0};
            char note[192] = {0};
            snprintf(value, sizeof(value), "%s → 直连探测无响应", first_domain);
            snprintf(note, sizeof(note), "节点 %s:%d 直连超时（可能需经隧道或节点不提供 DNS）；判区无法确认",
                     node_ip, ctx->cfg.dns_port);
            check_add(checks, "region", "判区（节点DNS）", "warn", value, note);
        }
    }

    /* 5) 目标命中（域名）：已注入 SmartDNS 的域名，经节点 DNS 解析出的 IP
     * 是否落在 game_routes 内。未命中的域名流量不会被 nft 打标，保持直连。
     * 平台域名（Steam 商店等）未命中属预期——它们靠 DNS 判区，不靠目标集；
     * 游戏服务器域名未命中才是真正的目标缺口。因此本项不参与 verdict，
     * 只提供证据供判读。 */
    if (!running) {
        check_add(checks, "targetmatch", "目标命中（域名）", "skip", "未加速",
                  "开始加速后探测");
    } else {
        akd_routeset_t rs_snap;
        pthread_mutex_lock(&ctx->lock);
        rs_snap = ctx->accel.routes;
        pthread_mutex_unlock(&ctx->lock);

        char domains[AKD_STR] = {0};
        snprintf(domains, sizeof(domains), "%s", ctx->cfg.dns_domains);
        int total = 0, hit = 0;
        char detail[AKD_STR] = {0};
        size_t dlen = 0;
        char *dsave = NULL;
        for (char *tok = strtok_r(domains, ",; \t", &dsave);
             tok && total < 3; tok = strtok_r(NULL, ",; \t", &dsave)) {
            if (!diag_safe_domain(tok)) continue;
            char ip[64] = {0};
            if (dns_query_a(node_ip, ctx->cfg.dns_port, tok, ip, sizeof(ip), 1500) != 0 || !ip[0]) {
                continue;
            }
            total++;
            bool in = route_has_ip(&rs_snap, ip_host_order(ip));
            if (in) hit++;
            int w = snprintf(detail + dlen, sizeof(detail) - dlen, "%s%s→%s（%s）",
                             dlen ? "; " : "", tok, ip, in ? "进隧道" : "直连");
            if (w > 0 && (size_t)w < sizeof(detail) - dlen) dlen += (size_t)w;
        }

        char value[96] = {0};
        snprintf(value, sizeof(value), "命中 %d/%d", hit, total);
        char note[AKD_STR] = {0};
        if (total == 0) {
            snprintf(note, sizeof(note), "节点 %s:%d 直连探测无响应，域名命中未验证",
                     node_ip, ctx->cfg.dns_port);
        } else {
            snprintf(note, sizeof(note),
                     "%s；未命中项流量不进隧道（平台域名属预期，游戏域名即目标缺口）", detail);
        }
        check_add(checks, "targetmatch", "目标命中（域名）",
                  total > 0 && hit == total ? "ok" : "skip", value, note);
    }

    /* 6) 境外连接命中率：绑定设备当前境外连接的目标有多少落在 game_routes 内。
     * 这是比域名更硬的证据——它直接反映游戏实际连的 IP 是否被引流。
     * 全部未命中即"加速无效"的直接证据，判 warn。 */
    if (!running || !device_ip[0]) {
        check_add(checks, "conntrack", "境外连接命中", "skip", "未加速",
                  "开始加速后采样");
    } else {
        akd_routeset_t rs_snap;
        pthread_mutex_lock(&ctx->lock);
        rs_snap = ctx->accel.routes;
        pthread_mutex_unlock(&ctx->lock);

        /* 确保 chnroute 已载入：本进程若从未走 akd_dns_learn，g_cn 为空，
         * akd_is_china_ip 会把大陆 IP 全判成境外，导致命中率虚低。 */
        akd_dns_ensure_chnroute(ctx);

        int foreign = 0, hit = 0;
        char sample[256] = {0};
        conntrack_stats(device_ip, &rs_snap, &foreign, &hit, sample, sizeof(sample));

        char value[96] = {0};
        snprintf(value, sizeof(value), "%d/%d 命中", hit, foreign);
        char note[AKD_STR] = {0};
        if (foreign == 0) {
            snprintf(note, sizeof(note), "当前无境外连接样本（游戏未连接或 conntrack 不可读）");
        } else if (hit == 0) {
            snprintf(note, sizeof(note),
                     "境外连接全部未命中 game_routes，当前均直连；样本：%s", sample);
        } else if (hit < foreign) {
            snprintf(note, sizeof(note),
                     "部分境外连接未命中 game_routes（直连）；样本：%s", sample);
        } else {
            snprintf(note, sizeof(note), "境外连接均命中 game_routes");
        }
        check_add(checks, "conntrack", "境外连接命中",
                  foreign > 0 && hit == 0 ? "warn" : "ok", value, note);
    }

    /* 7) 流量累计值（前端算增量） */
    json_object *traffic = json_object_new_object();
    json_object_object_add(traffic, "bytes_up", json_object_new_int64(bytes_up));
    json_object_object_add(traffic, "bytes_down", json_object_new_int64(bytes_down));
    json_object_object_add(traffic, "elapsed", json_object_new_int64(elapsed));
    json_object_object_add(traffic, "device_ip", json_object_new_string(device_ip));

    /* 8) 流量硬门禁：会话已跑一段时间但累计字节接近 0，说明设备流量没进隧道。
     * 避免"分层全绿 = 已真实生效"的误报（曾出现 active/tun、上下行 0B 却报生效）。
     * 阈值放宽到 4KB 并加 elapsed>=10s，容忍握手与启动初期的几个包。 */
    if (running && elapsed >= 10 && (bytes_up + bytes_down) < 4096) {
        char note[192] = {0};
        snprintf(note, sizeof(note),
                 "加速已运行 %llds，累计仅 %lldB，设备流量未进入隧道",
                 elapsed, bytes_up + bytes_down);
        check_add(checks, "traffic", "实际流量", "warn", "近零", note);
    }

    /* 总体结论：fail > warn > ok。
     * skip 不再当作"通过"：判区未验证时必须是 warn，不能一路全绿报"已生效"。 */
    const char *verdict = "ok";
    size_t cn = json_object_array_length(checks);
    for (size_t i = 0; i < cn; i++) {
        json_object *c = json_object_array_get_idx(checks, i);
        json_object *s = NULL, *k = NULL;
        const char *sv = "";
        if (json_object_object_get_ex(c, "state", &s) && s) sv = json_object_get_string(s);
        if (strcmp(sv, "fail") == 0) { verdict = "fail"; break; }
        if (strcmp(sv, "warn") == 0) { verdict = "warn"; continue; }
        if (strcmp(sv, "skip") == 0 &&
            json_object_object_get_ex(c, "key", &k) && k &&
            strcmp(json_object_get_string(k), "region") == 0) {
            verdict = "warn"; /* 判区未验证，不能算"已真实生效" */
        }
    }

    json_object_object_add(root, "verdict", json_object_new_string(verdict));
    json_object_object_add(root, "checks", checks);
    json_object_object_add(root, "traffic", traffic);

    json_object *target = json_object_new_object();
    json_object_object_add(target, "platform", json_object_new_string(platform));
    json_object_object_add(target, "platform_domains", json_object_new_string(platform_domains));
    json_object_object_add(target, "route_samples", json_object_new_string(route_samples));
    json_object_object_add(root, "target", target);

    return root;
}
