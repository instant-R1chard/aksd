/*
 * dns.c - DNS 判区对齐与邻域外推（OpenWrt 侧）
 *
 * 对齐 Go wincore 已验证结论（dnsroute.go / chnroute.go / spy-protocol-final.md）：
 *
 *  1) 判区对齐：原端靠节点 DNS(5312) 解析游戏域名，使游戏服务器域名解析到
 *     与节点出口同地区的 IP（"加速了还是国区"的根因）。
 *     iStoreOS 上真正的 DNS 入口是 SmartDNS(53)，MosDNS(5335) 负责国内外分流；
 *     dnsmasq 不在客户端查询链路上，写 /tmp/dnsmasq.d/ 不会生效。
 *     因此改为在 SmartDNS 的 custom.conf 中注入带标记的临时块：
 *       server <node>:5312 -group akd_node -exclude-default-group
 *       nameserver /<exact-domain>/akd_node
 *     加速停止时删除该块，避免节点 DNS 不可达时污染日常解析。
 *
 *  2) 邻域外推：域名解析出的 IP 若与当前加速目标段同 /16，则认定为同一服务端
 *     家族，写入 nftset（akd_targets），nft 按该集合引流。不做域名后缀白名单
 *     （加速器不是 Steam 专用工具），闸门是"同 /16 + 境外"。
 *
 *  3) 大陆直连：chnroute 二分判定，境外才进集合；保留段/私网一律不收。
 */
#define _GNU_SOURCE
#include "akd.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>   /* unlink()：清理 dnsmasq 配置文件 */

typedef struct { uint32_t start, end; } ip_range_t;

static ip_range_t *g_cn = NULL;
static int g_cn_n = 0;
static pthread_mutex_t g_cn_lock = PTHREAD_MUTEX_INITIALIZER;

/* DNS 学习运行态 */
#define DNS_LEARN_MAX 512
#define DNS_HOST_MAX 32
typedef struct {
    char host[128];
    time_t at;
    bool routed;
} dns_host_t;
static dns_host_t g_hosts[DNS_HOST_MAX];
static int g_host_n = 0;
static uint16_t g_families[DNS_LEARN_MAX]; /* 已收的 /16 家族 */
static int g_family_n = 0;
static int g_added = 0;
static bool g_dns_on = false;
static bool g_set_on = false;
static pthread_mutex_t g_learn_lock = PTHREAD_MUTEX_INITIALIZER;

/* iStoreOS SmartDNS 的"自定义设置"落盘位置。OpenWrt 版/etc/smartdns/smartdns.conf
 * 由 LuCI 从 UCI 重新生成，不能直接改；custom.conf 是官方保留的用户配置入口。 */
#define SMARTDNS_CONF   "/etc/smartdns/custom.conf"
#define SMARTDNS_GROUP  "akd_node"
#define SMARTDNS_BEGIN  "# akd-dns-begin"
#define SMARTDNS_END    "# akd-dns-end"

static uint32_t ip_to_u32(const char *s)
{
    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) return 0;
    return ntohl(a.s_addr);
}

static int run_cmd_quiet(const char *cmd)
{
    /* 规则命令由 akd 内部拼装，域名在 akd_dns_apply 里已做字符白名单校验。
     * 缓冲区要能容纳 nft add element 携带的整批 /24 段（addbuf 上限 2048）。 */
    char buf[4096];
    int n = snprintf(buf, sizeof(buf), "%s >/dev/null 2>&1", cmd);
    if (n < 0 || (size_t)n >= sizeof(buf)) return -1;
    return system(buf);
}

/* SIGHUP 让 SmartDNS 重读配置：53 监听不中断、缓存保留，不影响家里其它解析。
 * 不用 /etc/init.d/smartdns restart —— 那会停进程 1-2 秒，全家 DNS 断一下。
 * 部分老固件把 reload 也做成 restart，所以直接给进程发 HUP；pidof 取不到时
 * 再退回 init 脚本的 reload。SmartDNS 官方（Docker 文档、域名表自动更新脚本）
 * 均用 HUP 热加载，无需重启进程。 */
static void smartdns_reload(void)
{
    if (run_cmd_quiet("kill -HUP $(pidof smartdns)") != 0) {
        run_cmd_quiet("/etc/init.d/smartdns reload");
    }
}

/* 注入前预检：节点 DNS 必须在系统路由层直连可达。
 *
 * 为什么必须预检：OpenWrt 上节点 5312 常只在隧道内可达（诊断里
 * "steamcontent.com → 直连探测无响应" 就是证据）。此时若照样注入
 *   server <node>:5312 -group akd_node -exclude-default-group
 * 这批域名就只有这一个 server、没有默认组回退，SmartDNS 解析会一直等
 * 一个不可达的上游 —— 表现为加速设备及 akd 自身网络异常。更麻烦的是
 * 停止加速时 SIGHUP 未必能清掉 SmartDNS 的运行态，用户必须手动重启
 * smartdns 才恢复。既然直连不可达时判区本就没生效，干脆不注入、
 * 不碰 SmartDNS，从源头消除污染。 */
static bool node_dns_reachable(const char *server, int port)
{
    /* 最小 DNS 查询：header(12) + root(1) + QTYPE/QCLASS(4)，共 17 字节。
     * 只要收到任意合法 DNS 响应头就说明上游可达，不关心应答内容。 */
    unsigned char q[17] = {
        0x12, 0x34,             /* id */
        0x01, 0x00,             /* RD */
        0x00, 0x01,             /* QDCOUNT = 1 */
        0, 0, 0, 0, 0, 0,       /* ANCOUNT / NSCOUNT / ARCOUNT = 0 */
        0x00,                   /* QNAME = root */
        0x00, 0x01,             /* QTYPE = A */
        0x00, 0x01              /* QCLASS = IN */
    };

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    struct timeval tv = { 1, 0 }; /* 1 秒超时，注入在加速启动路径上不能久等 */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, server, &sa.sin_addr) != 1) { close(fd); return false; }
    if (sendto(fd, q, sizeof(q), 0, (struct sockaddr *)&sa, sizeof(sa)) != (ssize_t)sizeof(q)) {
        close(fd);
        return false;
    }
    unsigned char resp[512];
    ssize_t n = recvfrom(fd, resp, sizeof(resp), 0, NULL, NULL);
    close(fd);
    return n >= 12;
}

/* 从候选路径加载 chnroute.txt（Go 版同款数据，随包安装） */
static void load_chnroute(akd_ctx_t *ctx)
{
    pthread_mutex_lock(&g_cn_lock);
    if (g_cn) { pthread_mutex_unlock(&g_cn_lock); return; }
    static const char *paths[] = {
        "/usr/share/akd/chnroute.txt",
        "/etc/akd/chnroute.txt",
        NULL,
    };
    FILE *fp = NULL;
    char use[AKD_URL] = {0};
    for (int i = 0; paths[i]; i++) {
        fp = fopen(paths[i], "r");
        if (fp) { snprintf(use, sizeof(use), "%s", paths[i]); break; }
    }
    if (!fp) {
        snprintf(use, sizeof(use), "%s/chnroute.txt", ctx->cfg.data_dir);
        fp = fopen(use, "r");
    }
    if (!fp) {
        akd_log(ctx, "dns: 未找到 chnroute.txt，大陆直连判定退化为关闭（全部按境外处理）");
        pthread_mutex_unlock(&g_cn_lock);
        return;
    }
    ip_range_t *tmp = (ip_range_t *)malloc(sizeof(ip_range_t) * 5000);
    if (!tmp) { fclose(fp); pthread_mutex_unlock(&g_cn_lock); return; }
    char line[128];
    int n = 0;
    while (fgets(line, sizeof(line), fp) && n < 5000) {
        char cidr[96] = {0};
        snprintf(cidr, sizeof(cidr), "%s", line);
        cidr[strcspn(cidr, "\r\n")] = '\0';
        char *hash = strchr(cidr, '#');
        if (hash) *hash = '\0';
        char *p = cidr;
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) continue;
        char *slash = strchr(p, '/');
        if (!slash) continue;
        *slash = '\0';
        int bits = atoi(slash + 1);
        if (bits < 0 || bits > 32) continue;
        uint32_t base = ip_to_u32(p);
        if (!base) continue;
        uint32_t size = (bits == 32) ? 1U : (1U << (32 - bits));
        base &= ~(size - 1);
        tmp[n].start = base;
        tmp[n].end = base + size - 1;
        n++;
    }
    fclose(fp);
    /* 插入排序：4343 段一次性加载，路由器上 <0.2s */
    for (int i = 1; i < n; i++) {
        ip_range_t k = tmp[i];
        int j = i - 1;
        while (j >= 0 && tmp[j].start > k.start) { tmp[j + 1] = tmp[j]; j--; }
        tmp[j + 1] = k;
    }
    /* 合并重叠/相邻（注意 end==0xFFFFFFFF 时避免 +1 溢出） */
    int m = 0;
    for (int i = 0; i < n; i++) {
        if (m > 0 && tmp[i].start <= tmp[m - 1].end &&
            !(tmp[m - 1].end == 0xFFFFFFFFU)) {
            if (tmp[i].end > tmp[m - 1].end) tmp[m - 1].end = tmp[i].end;
        } else if (m > 0 && tmp[m - 1].end != 0xFFFFFFFFU &&
                   tmp[i].start == tmp[m - 1].end + 1) {
            tmp[m - 1].end = tmp[i].end;
        } else {
            tmp[m++] = tmp[i];
        }
    }
    g_cn = tmp;
    g_cn_n = m;
    akd_log(ctx, "dns: 已载入 chnroute %s（%d 段合并为 %d）", use, n, m);
    pthread_mutex_unlock(&g_cn_lock);
}

/* 供只读诊断等独立调用路径确保 chnroute 已载入。
 * load_chnroute 内部有 "if (g_cn) return" 的幂等保护，重复调用无副作用。 */
void akd_dns_ensure_chnroute(akd_ctx_t *ctx)
{
    load_chnroute(ctx);
}

bool akd_is_china_ip(const char *ip)
{
    uint32_t v = ip_to_u32(ip);
    if (!v) return false;
    pthread_mutex_lock(&g_cn_lock);
    if (!g_cn || g_cn_n == 0) { pthread_mutex_unlock(&g_cn_lock); return false; }
    int lo = 0, hi = g_cn_n - 1;
    bool hit = false;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (g_cn[mid].end < v) lo = mid + 1;
        else if (g_cn[mid].start > v) hi = mid - 1;
        else { hit = true; break; }
    }
    pthread_mutex_unlock(&g_cn_lock);
    return hit;
}

/* 域名字符白名单：只允许字母数字点横线（防 dnsmasq 配置注入） */
static bool safe_domain(const char *s)
{
    if (!s || !*s) return false;
    for (const char *p = s; *p; p++) {
        if (!(isalnum((unsigned char)*p) || *p == '.' || *p == '-' || *p == '_')) {
            return false;
        }
    }
    return true;
}

/* 删除 custom.conf 中上一次注入的 akd 块，保留用户其它自定义配置。
 * 用临时文件过滤，避免直接重写时截断用户配置。 */
static void smartdns_remove_akd_block(void)
{
    FILE *in = fopen(SMARTDNS_CONF, "r");
    if (!in) return;

    char tmp[AKD_URL] = {0};
    snprintf(tmp, sizeof(tmp), "%s.akd.tmp", SMARTDNS_CONF);
    FILE *out = fopen(tmp, "w");
    if (!out) { fclose(in); return; }

    char line[1024] = {0};
    bool skip = false;
    while (fgets(line, sizeof(line), in)) {
        if (strstr(line, SMARTDNS_BEGIN)) { skip = true; continue; }
        if (skip) {
            if (strstr(line, SMARTDNS_END)) skip = false;
            continue;
        }
        fputs(line, out);
    }
    fclose(in);
    fclose(out);
    if (rename(tmp, SMARTDNS_CONF) != 0) unlink(tmp);
}

int akd_dns_apply(akd_ctx_t *ctx, const char *domains, const char *node_ip)
{
    if (!ctx->cfg.enable_dns) return 0;
    if (!node_ip || !*node_ip || !domains || !*domains) return -1;
    uint32_t ip = ip_to_u32(node_ip);
    if (!ip) { akd_log(ctx, "dns: 节点 IP 非法 %s", node_ip); return -1; }
    if (access("/etc/init.d/smartdns", X_OK) != 0) {
        akd_log(ctx, "dns: 未找到 SmartDNS，跳过判区对齐");
        return -1;
    }
    /* 关键预检：节点 DNS 直连不可达时绝不注入。
     * -exclude-default-group 会让注入域名只走这个不可达上游、无回退，
     * 直接导致指定设备解析卡死；且停止时 SIGHUP 未必清得掉运行态，
     * 用户被迫重启 smartdns。判区本来就无效，不注入才是正确行为。 */
    if (!node_dns_reachable(node_ip, ctx->cfg.dns_port)) {
        akd_log(ctx, "dns: 节点 %s:%d 直连不可达，跳过判区注入（避免 SmartDNS 解析卡死；加速/引流不受影响）",
                node_ip, ctx->cfg.dns_port);
        return -1;
    }

    smartdns_remove_akd_block();
    FILE *fp = fopen(SMARTDNS_CONF, "a");
    if (!fp) {
        akd_log(ctx, "dns: 写 %s 失败: %s", SMARTDNS_CONF, strerror(errno));
        return -1;
    }

    fprintf(fp, "\n%s\n", SMARTDNS_BEGIN);
    fprintf(fp, "server %s:%d -group %s -exclude-default-group\n",
            node_ip, ctx->cfg.dns_port, SMARTDNS_GROUP);

    int n = 0;
    char buf[AKD_URL] = {0};
    snprintf(buf, sizeof(buf), "%s", domains);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",; \t", &save); tok; tok = strtok_r(NULL, ",; \t", &save)) {
        if (!safe_domain(tok)) continue;
        /* 只写精确域名，不使用 steampowered.com 这类大后缀：
         * 节点 DNS 不可达时大后缀会拖垮整个 Steam 生态解析。 */
        fprintf(fp, "nameserver /%s/%s\n", tok, SMARTDNS_GROUP);
        n++;
    }
    fprintf(fp, "%s\n", SMARTDNS_END);
    fclose(fp);

    if (n == 0) {
        smartdns_remove_akd_block();
        return -1;
    }

    /* SmartDNS 从 custom.conf 读取用户配置；SIGHUP 热加载，不中断 53 端口。 */
    smartdns_reload();
    akd_log(ctx, "dns: SmartDNS 已热加载 %d 个精确域名走节点 DNS %s#%d", n, node_ip, ctx->cfg.dns_port);
    g_dns_on = true;

    /* 邻域外推 nftset 保留给后续策略路由使用（当前 split.c 尚未消费）。 */
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "nft add table inet akd_dns");
    run_cmd_quiet(cmd);
    snprintf(cmd, sizeof(cmd), "nft 'add set inet akd_dns %s { type ipv4_addr; flags interval; }'",
             ctx->cfg.dns_set_name);
    run_cmd_quiet(cmd);
    g_set_on = true;
    return 0;
}

void akd_dns_clear(akd_ctx_t *ctx)
{
    /* 即使本轮因预检跳过了注入（g_dns_on=false），也要检查历史残留块：
     * 旧版本异常退出可能把不可达的 akd server 留在 custom.conf 里，
     * 不清掉就会继续拖垮 SmartDNS 解析。 */
    char check[512] = {0};
    snprintf(check, sizeof(check), "grep -q '%s' %s", SMARTDNS_BEGIN, SMARTDNS_CONF);
    if (g_dns_on || run_cmd_quiet(check) == 0) {
        smartdns_remove_akd_block();
        smartdns_reload();
    }
    g_dns_on = false;
    if (g_set_on) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "nft delete table inet akd_dns");
        run_cmd_quiet(cmd);
        g_set_on = false;
    }
    pthread_mutex_lock(&g_learn_lock);
    g_host_n = 0;
    g_family_n = 0;
    g_added = 0;
    pthread_mutex_unlock(&g_learn_lock);
}

/* 邻域外推：解析出的 IP 过滤后写入 nftset。
 * 闸门：境外 + 非保留段 + 与已收家族同 /16（首个域名作为种子家族）+ 总量上限。 */
int akd_dns_learn(akd_ctx_t *ctx, const char *host, const char *ips_csv)
{
    if (!ctx->cfg.enable_dns || !g_set_on || !ips_csv || !*ips_csv) return 0;
    load_chnroute(ctx);

    pthread_mutex_lock(&g_learn_lock);
    if (g_added >= DNS_LEARN_MAX) { pthread_mutex_unlock(&g_learn_lock); return 0; }

    char addbuf[2048] = {0};
    size_t alen = 0;
    int gained = 0;
    char buf[AKD_URL] = {0};
    snprintf(buf, sizeof(buf), "%s", ips_csv);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",; \t", &save); tok && g_added < DNS_LEARN_MAX;
         tok = strtok_r(NULL, ",; \t", &save)) {
        uint32_t v = ip_to_u32(tok);
        if (!v) continue;
        uint32_t a = (v >> 24) & 0xff;
        /* 私网/回环/链路本地/组播/保留 一律不收 */
        if (a == 0 || a == 10 || a == 127 || a == 169 || a >= 224) continue;
        if (a == 172 && ((v >> 16) & 0xff) >= 16 && ((v >> 16) & 0xff) <= 31) continue;
        if (a == 192 && ((v >> 16) & 0xff) == 168) continue;
        if (a == 100 && ((v >> 16) & 0xff) >= 64 && ((v >> 16) & 0xff) <= 127) continue;
        if (akd_is_china_ip(tok)) continue; /* 大陆留给直连 */

        uint16_t fam = (uint16_t)(v >> 16);
        bool in_family = false;
        for (int i = 0; i < g_family_n; i++) if (g_families[i] == fam) { in_family = true; break; }
        /* 首个境外域名作为种子家族；之后只收同 /16（邻域外推核心闸门） */
        if (g_family_n > 0 && !in_family) continue;
        uint32_t net24 = v & 0xFFFFFF00U;
        int len = snprintf(addbuf + alen, sizeof(addbuf) - alen, "%s%u.%u.%u.%u/24",
                           alen ? ", " : "", (net24 >> 24) & 0xff, (net24 >> 16) & 0xff,
                           (net24 >> 8) & 0xff, net24 & 0xff);
        if (len <= 0 || (size_t)len >= sizeof(addbuf) - alen) break;
        alen += (size_t)len;
        if (!in_family && g_family_n < DNS_LEARN_MAX) g_families[g_family_n++] = fam;
        g_added++;
        gained++;
    }
    pthread_mutex_unlock(&g_learn_lock);

    if (gained > 0) {
        char cmd[4096];
        snprintf(cmd, sizeof(cmd), "nft add element inet akd_dns %s { %s }",
                 ctx->cfg.dns_set_name, addbuf);
        run_cmd_quiet(cmd);
        /* 记录域名（诊断用） */
        pthread_mutex_lock(&g_learn_lock);
        dns_host_t *e = NULL;
        for (int i = 0; i < g_host_n; i++) if (strcmp(g_hosts[i].host, host) == 0) { e = &g_hosts[i]; break; }
        if (!e && g_host_n < DNS_HOST_MAX) { e = &g_hosts[g_host_n++]; snprintf(e->host, sizeof(e->host), "%s", host); }
        if (e) { e->at = time(NULL); e->routed = true; }
        pthread_mutex_unlock(&g_learn_lock);
        akd_log(ctx, "dns: %s → 邻域外推补进 %d 段（累计 %d）", host, gained, g_added);
    }
    return gained;
}

void akd_dns_status(akd_ctx_t *ctx, json_object *out)
{
    (void)ctx;
    pthread_mutex_lock(&g_learn_lock);
    json_object_object_add(out, "enabled", json_object_new_boolean(g_dns_on));
    json_object_object_add(out, "added", json_object_new_int(g_added));
    json_object_object_add(out, "cap", json_object_new_int(DNS_LEARN_MAX));
    json_object_object_add(out, "domains", json_object_new_int(g_host_n));
    pthread_mutex_unlock(&g_learn_lock);
}
