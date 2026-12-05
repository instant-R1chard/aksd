/*
 * dns.c - DNS 判区对齐与邻域外推（OpenWrt 侧）
 *
 * 对齐 Go wincore 已验证结论（dnsroute.go / chnroute.go / spy-protocol-final.md）：
 *
 *  1) 判区对齐：原端靠节点 DNS(5312) 解析游戏域名，使游戏服务器域名解析到
 *     与节点出口同地区的 IP（"加速了还是国区"的根因）。OpenWrt 上直接生成
 *     dnsmasq 配置 server=/域名/节点IP#5312 —— dnsmasq 是所有下游设备的 DNS，
 *     一次配置覆盖全局域网，无需 akd 自己跑 DNS 代理。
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

/* OpenWrt 的 dnsmasq 默认 confdir 是 /tmp/dnsmasq.d（UCI: option confdir），
 * 不是 /etc/dnsmasq.d —— 后者在原生 OpenWrt 上根本不会被加载。 */
#define DNSMASQ_CONF "/tmp/dnsmasq.d/akd.conf"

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

int akd_dns_apply(akd_ctx_t *ctx, const char *domains, const char *node_ip)
{
    if (!ctx->cfg.enable_dns) return 0;
    if (!node_ip || !*node_ip || !domains || !*domains) return -1;
    uint32_t ip = ip_to_u32(node_ip);
    if (!ip) { akd_log(ctx, "dns: 节点 IP 非法 %s", node_ip); return -1; }

    akd_mkdir_p("/tmp/dnsmasq.d");
    FILE *fp = fopen(DNSMASQ_CONF, "w");
    if (!fp) {
        akd_log(ctx, "dns: 写 %s 失败: %s", DNSMASQ_CONF, strerror(errno));
        return -1;
    }
    fprintf(fp, "# akd 生成：加速域名走节点 DNS，判区对齐出口\n");
    int n = 0;
    char buf[AKD_URL] = {0};
    snprintf(buf, sizeof(buf), "%s", domains);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",; \t", &save); tok; tok = strtok_r(NULL, ",; \t", &save)) {
        if (!safe_domain(tok)) continue;
        fprintf(fp, "server=/%s/%s#%d\n", tok, node_ip, ctx->cfg.dns_port);
        n++;
    }
    fclose(fp);
    if (n == 0) { unlink(DNSMASQ_CONF); return -1; }

    /* 让 dnsmasq 重新读取配置（幂等，失败不影响主流程） */
    run_cmd_quiet("/etc/init.d/dnsmasq restart");
    akd_log(ctx, "dns: 已配置 %d 个加速域名走 %s#%d", n, node_ip, ctx->cfg.dns_port);
    g_dns_on = true;

    /* 同时准备邻域外推的 nftset（table + interval set） */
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
    if (g_dns_on) {
        unlink(DNSMASQ_CONF);
        run_cmd_quiet("/etc/init.d/dnsmasq restart");
        g_dns_on = false;
    }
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
