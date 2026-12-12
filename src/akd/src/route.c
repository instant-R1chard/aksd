/*
 * route.c - 按游戏目标集收敛引流（对齐 wincore/routetable.go 已验证算法）
 *
 * 为什么要有这个文件：
 *
 *  C 版旧实现（split.c apply_tun）与 Go 版 OpenWrt 后端（divert_linux.go
 *  tunCommands）一样，是「按设备整机引流」：nft 给绑定设备的所有流量打标，
 *  ip rule 把 mark=1 的包送进 table 100 的默认路由 akd0。诊断实测表明，
 *  数据面一旦不通，这台设备的普通网站、国内 CDN 也全部断掉，游戏同样异常。
 *
 *  Go 版在 Windows 侧早已解决同类问题：按 process_name 只抓游戏进程，
 *  目标集 = route_table_new −（保留段 ∪ chnroute），从不改默认路由。
 *  原端 17 次加速零整机断网，靠的就是这个收敛语义（见 docs/windows-game-routes.md）。
 *
 *  本文件把这套已验证的清洗算法移植到 C 版 OpenWrt：
 *    parse CIDR → promoteTo16 → subtract(reserved ∪ chnroute) → merge → CIDR
 *
 *  注意语义漂移：Go 的 routesw_other.go 明确让 OpenWrt 走整机引流
 *  （platformGameRoutes() = false），本文件是有意偏离该定案，采用 Windows
 *  已验证的收敛方案。取不到游戏表时绝不回退整机引流——宁可提示"未引流"，
 *  也不能让日常流量断网。
 */
#define _GNU_SOURCE
#include "akd.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 主机序 IPv4 闭区间。用 uint64 做减法游标，避免 end==0xFFFFFFFF 时 +1 溢出。 */
typedef struct {
    uint32_t start;
    uint32_t end;
} route_range_t;

#define AKD_ROUTE_RAW_MAX 20000   /* 单条 route_table_new 的 token 上限，防脏数据爆内存 */

/* ---------------------------------------------------------------- 地址/区间工具 */

static bool parse_ipv4(const char *s, uint32_t *out)
{
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (!s || sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    *out = ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
    return true;
}

static void u32_to_ip(uint32_t v, char *out, size_t out_size)
{
    snprintf(out, out_size, "%u.%u.%u.%u",
             (unsigned int)(v >> 24),
             (unsigned int)((v >> 16) & 0xffU),
             (unsigned int)((v >> 8) & 0xffU),
             (unsigned int)(v & 0xffU));
}

/* CIDR → 闭区间；非 IPv4 / 非法前缀返回 false。对齐 Go prefixToRange。 */
static bool cidr_to_range(const char *tok, route_range_t *r)
{
    char buf[96] = {0};
    char *slash = NULL;
    uint32_t base = 0;
    int bits = 0;
    uint64_t size = 0;

    if (!tok || !*tok) return false;
    snprintf(buf, sizeof(buf), "%s", tok);
    slash = strchr(buf, '/');
    if (!slash) return false;
    *slash = '\0';
    bits = atoi(slash + 1);
    if (bits < 0 || bits > 32) return false;
    if (!parse_ipv4(buf, &base)) return false;

    size = (bits == 32) ? 1ULL : (1ULL << (32 - bits));
    base &= (uint32_t)~(uint32_t)(size - 1ULL);
    r->start = base;
    r->end = base + (uint32_t)size - 1U;
    return true;
}

static int cmp_range(const void *a, const void *b)
{
    const route_range_t *x = (const route_range_t *)a;
    const route_range_t *y = (const route_range_t *)b;
    if (x->start < y->start) return -1;
    if (x->start > y->start) return 1;
    if (x->end < y->end) return -1;
    if (x->end > y->end) return 1;
    return 0;
}

/* 原地排序 + 合并重叠/相邻，返回合并后数量（<= n）。对齐 Go mergeRanges。 */
static int merge_ranges(route_range_t *rs, int n)
{
    int m = 0;
    if (n <= 0) return 0;
    qsort(rs, (size_t)n, sizeof(rs[0]), cmp_range);
    for (int i = 0; i < n; i++) {
        if (m > 0) {
            bool adjacent = (rs[m - 1].end != 0xFFFFFFFFU &&
                             rs[i].start == rs[m - 1].end + 1U);
            if (rs[i].start <= rs[m - 1].end || adjacent) {
                if (rs[i].end > rs[m - 1].end) rs[m - 1].end = rs[i].end;
                continue;
            }
        }
        rs[m++] = rs[i];
    }
    return m;
}

/* promoteTo16：比 /16 更细的区间提升到所在 /16。
 * 原端 route_table_new 是 CDN 边缘采样，同一 CDN 的邻居节点落在同 /16 的
 * 不同 /24；只按采样点下发会漏掉真正在用的 /24（Steam 商店 967 段 0 命中，
 * 提升后 83 段且命中）。 */
static route_range_t *promote_to16(route_range_t *rs, int n, int *out_n)
{
    route_range_t *out = NULL;
    int m = 0;

    if (n <= 0) { *out_n = 0; return rs; }
    out = (route_range_t *)malloc(sizeof(route_range_t) * (size_t)n);
    if (!out) { *out_n = n; return rs; }

    for (int i = 0; i < n; i++) {
        uint64_t sz = (uint64_t)rs[i].end - (uint64_t)rs[i].start + 1ULL;
        if (sz >= 65536ULL) {
            out[m++] = rs[i];              /* 已经 >= /16，不再扩张 */
        } else {
            uint32_t base = rs[i].start & 0xFFFF0000U;
            out[m].start = base;
            out[m].end = base | 0x0000FFFFU;
            m++;
        }
    }
    free(rs);
    *out_n = merge_ranges(out, m);
    return out;
}

/* subtractRanges：a − b（两者都要求已排序合并）。对齐 Go subtractRanges，
 * 包括 uint64 游标与「b 段按 start 有序」的提前 break。 */
static route_range_t *subtract_ranges(const route_range_t *a, int na,
                                      const route_range_t *b, int nb, int *out_n)
{
    route_range_t *out = NULL;
    int m = 0;

    if (na <= 0) { *out_n = 0; return NULL; }
    /* 一段 a 最多被 b 切成 nb+1 段；整体上限 na+nb+1 足够 */
    out = (route_range_t *)malloc(sizeof(route_range_t) * (size_t)(na + nb + 1));
    if (!out) { *out_n = 0; return NULL; }

    for (int i = 0; i < na; i++) {
        uint64_t cur = (uint64_t)a[i].start;
        uint64_t end = (uint64_t)a[i].end;
        bool alive = true;

        for (int j = 0; j < nb; j++) {
            uint64_t xs = (uint64_t)b[j].start;
            uint64_t xe = (uint64_t)b[j].end;
            if (xe < cur) continue;
            if (xs > end) break;
            if (xs > cur) {
                out[m].start = (uint32_t)cur;
                out[m].end = (uint32_t)(xs - 1ULL);
                m++;
            }
            if (xe >= end) { alive = false; break; }
            cur = xe + 1ULL;
        }
        if (alive && cur <= end) {
            out[m].start = (uint32_t)cur;
            out[m].end = (uint32_t)end;
            m++;
        }
    }
    *out_n = m;
    return out;
}

/* rangeToPrefixes：连续区间 → 最少量 CIDR。对齐 Go rangeToPrefixes。 */
static int range_to_prefixes(uint32_t start, uint32_t end, akd_cidr_t *out, int cap)
{
    int n = 0;
    while (n < cap) {
        int align = 32;
        uint64_t size = 0;
        uint64_t remain = (uint64_t)end - (uint64_t)start + 1ULL;

        if (start != 0U) align = __builtin_ctz(start);   /* 起点决定能对齐到多大 */
        size = 1ULL << align;
        while (size > remain) { size >>= 1; align--; }

        out[n].network = start;
        out[n].bits = (uint8_t)(32 - align);
        n++;

        if ((uint64_t)start + size - 1ULL >= (uint64_t)end) break;
        start += (uint32_t)size;
    }
    return n;
}

/* ---------------------------------------------------------------- 排除集 */

/* 永远不该进隧道的保留段。复刻 Go chnroute.go reservedPrefixes。 */
static const char *RESERVED_CIDRS[] = {
    "0.0.0.0/8",      /* 本网络 */
    "10.0.0.0/8",     /* 私网 A */
    "100.64.0.0/10",  /* CGNAT */
    "127.0.0.0/8",    /* 回环 */
    "169.254.0.0/16", /* 链路本地 */
    "172.16.0.0/12",  /* 私网 B */
    "192.0.0.0/24",   /* IETF 协议分配 */
    "192.0.2.0/24",   /* TEST-NET-1 */
    "192.88.99.0/24", /* 6to4 中继 */
    "192.168.0.0/16", /* 私网 C */
    "198.18.0.0/15",  /* 我们自己的 akd0 TUN 网段 */
    "224.0.0.0/4",    /* 组播 */
    "240.0.0.0/4",    /* 保留 + 受限广播 */
    NULL
};

static pthread_mutex_t g_ex_lock = PTHREAD_MUTEX_INITIALIZER;
static route_range_t *g_ex = NULL;
static int g_ex_n = 0;

/* 排除集 = 保留段 ∪ chnroute.txt。chnroute 与 dns.c 是同一份数据，但这里
 * 独立加载（dns.c 的 g_cn 是 static），避免跨模块耦合；只在首次调用时读盘。 */
static void load_exclude_ranges(akd_ctx_t *ctx)
{
    pthread_mutex_lock(&g_ex_lock);
    if (g_ex) { pthread_mutex_unlock(&g_ex_lock); return; }

    route_range_t *tmp = (route_range_t *)malloc(sizeof(route_range_t) * (5000 + 32));
    if (!tmp) { pthread_mutex_unlock(&g_ex_lock); return; }
    int n = 0;

    for (int i = 0; RESERVED_CIDRS[i]; i++) {
        if (cidr_to_range(RESERVED_CIDRS[i], &tmp[n])) n++;
    }

    static const char *paths[] = {
        "/usr/share/akd/chnroute.txt",
        "/etc/akd/chnroute.txt",
        NULL,
    };
    FILE *fp = NULL;
    for (int i = 0; paths[i] && !fp; i++) fp = fopen(paths[i], "r");
    if (!fp) {
        char p[AKD_URL] = {0};
        snprintf(p, sizeof(p), "%s/chnroute.txt", ctx->cfg.data_dir);
        fp = fopen(p, "r");
    }
    if (fp) {
        char line[128] = {0};
        while (fgets(line, sizeof(line), fp) && n < 5000) {
            char cidr[96] = {0};
            snprintf(cidr, sizeof(cidr), "%s", line);
            cidr[strcspn(cidr, "\r\n")] = '\0';
            char *hash = strchr(cidr, '#');
            if (hash) *hash = '\0';
            char *p = cidr;
            while (*p && isspace((unsigned char)*p)) p++;
            if (!*p) continue;
            if (cidr_to_range(p, &tmp[n])) n++;
        }
        fclose(fp);
    } else {
        akd_log(ctx, "route: 未找到 chnroute.txt，排除集只含保留段（大陆段不会被挖掉）");
    }

    g_ex_n = merge_ranges(tmp, n);
    g_ex = tmp;
    akd_log(ctx, "route: 排除集已载入（%d 段，含保留段与 chnroute）", g_ex_n);
    pthread_mutex_unlock(&g_ex_lock);
}

/* ---------------------------------------------------------------- 对外 API */

void akd_routes_clear(akd_routeset_t *rs)
{
    if (!rs) return;
    rs->count = 0;
    rs->source[0] = '\0';
    rs->note[0] = '\0';
}

int akd_routes_prepare(akd_ctx_t *ctx, const char *route_csv, akd_routeset_t *out)
{
    route_range_t *rs = NULL;
    route_range_t *kept = NULL;
    int n = 0, raw_n = 0, kept_n = 0;
    char *copy = NULL;

    if (!out) return -1;
    akd_routes_clear(out);
    if (!route_csv || !*route_csv) return -1;

    rs = (route_range_t *)malloc(sizeof(route_range_t) * AKD_ROUTE_RAW_MAX);
    if (!rs) return -1;

    copy = strdup(route_csv);
    if (!copy) { free(rs); return -1; }
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",; \t\r\n", &save);
         tok; tok = strtok_r(NULL, ",; \t\r\n", &save)) {
        raw_n++;
        if (n >= AKD_ROUTE_RAW_MAX) continue;
        if (!cidr_to_range(tok, &rs[n])) continue;
        n++;
    }
    free(copy);
    if (n == 0) { free(rs); return -1; }

    n = merge_ranges(rs, n);
    rs = promote_to16(rs, n, &n);

    load_exclude_ranges(ctx);
    kept = subtract_ranges(rs, n, g_ex, g_ex_n, &kept_n);
    free(rs);
    if (!kept || kept_n == 0) { free(kept); return -1; }

    kept_n = merge_ranges(kept, kept_n);
    for (int i = 0; i < kept_n && out->count < AKD_ROUTE_MAX; i++) {
        out->count += range_to_prefixes(kept[i].start, kept[i].end,
                                        out->list + out->count,
                                        AKD_ROUTE_MAX - out->count);
    }
    free(kept);

    if (out->count <= 0) return -1;
    snprintf(out->source, sizeof(out->source), "game");
    snprintf(out->note, sizeof(out->note), "游戏目标 %d 段（原始 %d 条，已扣保留段/大陆段）",
             out->count, raw_n);
    akd_log(ctx, "route: %s", out->note);
    return 0;
}

int akd_routes_nft_elements(const akd_routeset_t *rs, char *buf, size_t buf_size)
{
    size_t off = 0;
    if (!rs || !buf || buf_size == 0) return -1;
    buf[0] = '\0';
    for (int i = 0; i < rs->count; i++) {
        char ip[32] = {0};
        u32_to_ip(rs->list[i].network, ip, sizeof(ip));
        int k = snprintf(buf + off, buf_size - off, "%s%s/%u",
                         i ? ", " : "", ip, (unsigned int)rs->list[i].bits);
        if (k < 0 || (size_t)k >= buf_size - off) return -1;
        off += (size_t)k;
    }
    return (int)off;
}
