/*
 * latency.c - 前端链路质量与节点延迟探测（对齐 Go wincore latency.go / handlers.go nodePing）
 *
 * 契约（www/app.js）：
 *   GET  /api/accel/latency → {running, delay, loss, local:{ping,loss},
 *                              remote:{ping,loss}, flow_up, flow_down}
 *   POST /api/node/ping     → [{id, delay}, ...]
 *
 * 原则（Go 版明确写下的）：**绝不为了"好看"编一个数**。
 *   - delay/local.ping = 本机到加速节点入口的 TCP 握手耗时（真实测量，与官方"本地网络"同链路）；
 *   - remote = 隧道出口段，C 版没有独立探测点，如实回 -1（前端显示 "—"）；
 *   - loss   = 单次握手测不出丢包率，如实回 -1，不拿 0 冒充。
 * 节点探测用非阻塞 connect + poll 并发，避免上百个节点串行 1.5s 超时把接口拖到分钟级。
 */
#define _GNU_SOURCE
#include "akd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define PING_CONNECT_MS 1200
#define PING_MAX_NODES  256
/* 并发 fd 硬上限：OpenWrt 默认 ulimit -n 常为 1024，256 节点 × 5 端口
 * 会撞 EMFILE；保留余量给 socket/日志，封顶后可分批（此处超限时跳过
 * 多余候选端口，节点本身仍会被探测，只是回退端口少一些）。 */
#define PING_MAX_FDS 768
/* 对齐 Go wincore tcpPing：port<=0 时依次尝试常见端口，9999 连不通时
 * 仍能测出节点延迟。原版只探 9999，导致大部分节点显示"未知"、
 * 偶发只有一个节点被测出延迟。 */
#define PING_PORT_FALLBACK_N 4
static const int PING_PORT_FALLBACK[PING_PORT_FALLBACK_N] = { 9999, 5201, 443, 80 };

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

/* 单目标单端口非阻塞 TCP 握手测延迟（毫秒）；失败 -1。
 * 用 SO_ERROR 区分「连上了」与「超时/拒绝」——poll 可写只表示 fd 就绪，
 * 必须 getsockopt(SO_ERROR) 确认 handshake 真的成功。 */
static long tcp_probe_one(const char *ip, int port)
{
    if (!ip || !*ip || port <= 0) return -1;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) { close(fd); return -1; }

    long long t0 = now_ms();
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0 && errno != EINPROGRESS) { close(fd); return -1; }

    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    int pr = poll(&pfd, 1, PING_CONNECT_MS);
    long long elapsed = now_ms() - t0;
    long result = -1;
    if (pr > 0) {
        int soerr = 0;
        socklen_t slen = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
            result = (long)elapsed;
        }
    }
    close(fd);
    return result;
}

/* 对齐 Go wincore tcpPing：port<=0 时依次尝试常见端口，取第一个可达的。
 * 只探 9999 会让 firewalled 节点全部显示"未知"。 */
long akd_tcp_probe_ms(const char *ip, int port)
{
    if (!ip || !*ip) return -1;
    if (port > 0) return tcp_probe_one(ip, port);
    for (int p = 0; p < PING_PORT_FALLBACK_N; p++) {
        long d = tcp_probe_one(ip, PING_PORT_FALLBACK[p]);
        if (d >= 0) return d;
    }
    return -1;
}

/* 并发探测一组节点。
 * 修复：原实现只 poll 一轮——最快的节点连上时 poll 立即返回，
 * 其余节点 revents 仍为 0 被判 -1，这就是"偶发只有一个节点测速"的根因。
 * 现在循环 poll 直到全部有结果或超时；每个节点并发尝试多个候选端口，
 * 取最快可达端口的延迟（同一节点入口 RTT 各端口近似相同）。 */
static void probe_many(const char **ips, const int *ports, long *delays, int n)
{
    if (n <= 0) return;
    if (n > PING_MAX_NODES) n = PING_MAX_NODES;

    int max_cand = 1 + PING_PORT_FALLBACK_N;
    int total = n * max_cand;
    struct pollfd *pfds = (struct pollfd *)calloc((size_t)total, sizeof(struct pollfd));
    int *slot_node = (int *)calloc((size_t)total, sizeof(int));
    long long *starts = (long long *)calloc((size_t)total, sizeof(long long));
    if (!pfds || !slot_node || !starts) {
        free(pfds); free(slot_node); free(starts);
        for (int i = 0; i < n; i++) delays[i] = akd_tcp_probe_ms(ips[i], ports[i]);
        return;
    }

    int m = 0;
    for (int i = 0; i < n; i++) {
        delays[i] = -1;
        if (!ips[i] || !*ips[i]) continue;
        /* 候选端口：指定端口优先，其后 fallback 序列，去重 */
        int cand[1 + PING_PORT_FALLBACK_N];
        int cn = 0;
        if (ports[i] > 0) cand[cn++] = ports[i];
        for (int p = 0; p < PING_PORT_FALLBACK_N && cn < (int)(sizeof(cand)/sizeof(cand[0])); p++) {
            int fp = PING_PORT_FALLBACK[p], dup = 0;
            for (int q = 0; q < cn; q++) if (cand[q] == fp) { dup = 1; break; }
            if (!dup) cand[cn++] = fp;
        }
        for (int c = 0; c < cn && m < PING_MAX_FDS; c++) {
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) continue;
            struct sockaddr_in addr;
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons((uint16_t)cand[c]);
            if (inet_pton(AF_INET, ips[i], &addr.sin_addr) != 1) { close(fd); continue; }
            int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
            if (rc != 0 && errno != EINPROGRESS) { close(fd); continue; }
            pfds[m].fd = fd;
            pfds[m].events = POLLOUT;
            pfds[m].revents = 0;
            slot_node[m] = i;
            starts[m] = now_ms();
            m++;
        }
    }

    /* 循环 poll：已处理的 fd 置 -1（poll 会忽略），直到全部完成或到 deadline。 */
    long long deadline = now_ms() + PING_CONNECT_MS;
    int remaining = m;
    while (remaining > 0) {
        long long cur = now_ms();
        int wait = (int)(deadline - cur);
        if (wait < 0) wait = 0;
        int pr = poll(pfds, (nfds_t)m, wait);
        if (pr <= 0) break;
        for (int j = 0; j < m; j++) {
            if (pfds[j].fd < 0) continue;
            if (!(pfds[j].revents & (POLLOUT | POLLERR | POLLHUP))) continue;
            int i = slot_node[j];
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            if (getsockopt(pfds[j].fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
                long d = (long)(now_ms() - starts[j]);
                if (delays[i] < 0 || d < delays[i]) delays[i] = d;
            }
            close(pfds[j].fd);
            pfds[j].fd = -1;
            pfds[j].revents = 0;
            remaining--;
        }
        if (now_ms() >= deadline) break;
    }
    for (int j = 0; j < m; j++) if (pfds[j].fd >= 0) close(pfds[j].fd);
    free(pfds); free(slot_node); free(starts);
}

/* ---------------------------------------------------------------- 对外 API */

/* 全区服自动选点（对齐 wincore autoPickNode）：
 * 官方对全区服游戏不让用户挑节点，客户端探测候选后择优（实测同一游戏
 * 多次加速 nodeid 均不同）。取列表前 10 个候选并发 TCP 握手探测，选延迟
 * 最低的；全部探测失败则回退列表首个可用节点——行为等价于 Go 版
 * autoPickNode 退化分支，也等价于旧 findNode(nodeID<=0) 的语义。 */
int akd_node_auto_pick(akd_ctx_t *ctx, json_object *nodes)
{
    if (!ctx || !nodes || !json_object_is_type(nodes, json_type_array)) {
        return 0;
    }
    int n = json_object_array_length(nodes);
    if (n <= 0) {
        return 0;
    }
    int cap = n < 10 ? n : 10;
    akd_node_t *items = (akd_node_t *)calloc((size_t)cap, sizeof(akd_node_t));
    const char **ips = (const char **)calloc((size_t)cap, sizeof(const char *));
    int *ports = (int *)calloc((size_t)cap, sizeof(int));
    long *delays = (long *)calloc((size_t)cap, sizeof(long));
    if (!items || !ips || !ports || !delays) {
        free(items); free(ips); free(ports); free(delays);
        /* 分配失败：退化为列表首个有 node_ip 的节点（功能正确性优先） */
        for (int i = 0; i < n; i++) {
            json_object *m = json_object_array_get_idx(nodes, i);
            if (!m) continue;
            akd_node_t nd;
            akd_node_fill(m, &nd);
            if (nd.node_id > 0 && nd.node_ip[0]) {
                return nd.node_id;
            }
        }
        return 0;
    }

    int m = 0;
    for (int i = 0; i < n && m < cap; i++) {
        json_object *item = json_object_array_get_idx(nodes, i);
        if (!item || !json_object_is_type(item, json_type_object)) {
            continue;
        }
        akd_node_fill(item, &items[m]);
        if (items[m].node_id <= 0 || !items[m].node_ip[0]) {
            continue;
        }
        ips[m] = items[m].node_ip;
        ports[m] = items[m].tcp_port > 0 ? items[m].tcp_port : AKD_NODE_MASTER_PORT;
        delays[m] = -1;
        m++;
    }
    if (m == 0) {
        free(items); free(ips); free(ports); free(delays);
        return 0;
    }

    probe_many(ips, ports, delays, m);
    int best = 0;
    for (int i = 1; i < m; i++) {
        if (delays[i] >= 0 && (delays[best] < 0 || delays[i] < delays[best])) {
            best = i;
        }
    }
    akd_log(ctx, "全区服自动选点：候选 %d 个 → node %d (%s) %ldms",
            m, items[best].node_id, items[best].node_ip, delays[best]);
    int picked = items[best].node_id;
    free(items); free(ips); free(ports); free(delays);
    return picked;
}

/* POST /api/node/ping：body {nodes:[{id, ip, port}]} → [{id, delay}] */
json_object *akd_node_ping(akd_ctx_t *ctx, json_object *req)
{
    (void)ctx;
    json_object *out = json_object_new_array();
    if (!req) return out;

    json_object *nodes = NULL;
    if (!json_object_object_get_ex(req, "nodes", &nodes) ||
        !json_object_is_type(nodes, json_type_array)) {
        return out;
    }

    int n = json_object_array_length(nodes);
    if (n > PING_MAX_NODES) n = PING_MAX_NODES;
    if (n <= 0) return out;

    const char **ips = (const char **)calloc((size_t)n, sizeof(const char *));
    int *ports = (int *)calloc((size_t)n, sizeof(int));
    long *delays = (long *)calloc((size_t)n, sizeof(long));
    json_object **items = (json_object **)calloc((size_t)n, sizeof(json_object *));
    if (!ips || !ports || !delays || !items) {
        free(ips); free(ports); free(delays); free(items);
        return out;
    }

    for (int i = 0; i < n; i++) {
        json_object *it = json_object_array_get_idx(nodes, i);
        items[i] = it;
        ips[i] = NULL;
        ports[i] = 0;
        delays[i] = -1;
        if (!it || !json_object_is_type(it, json_type_object)) continue;
        json_object *v = NULL;
        const char *s = NULL;
        if (json_object_object_get_ex(it, "ip", &v) || json_object_object_get_ex(it, "node_ip", &v)) {
            if (v && json_object_is_type(v, json_type_string)) s = json_object_get_string(v);
        }
        ips[i] = s;
        if (json_object_object_get_ex(it, "port", &v) && v) {
            ports[i] = (int)json_object_get_int(v);
        }
    }

    probe_many(ips, ports, delays, n);

    for (int i = 0; i < n; i++) {
        json_object *e = json_object_new_object();
        json_object *idv = NULL;
        const char *id = "";
        if (items[i] && json_object_object_get_ex(items[i], "id", &idv) && idv) {
            if (json_object_is_type(idv, json_type_string)) id = json_object_get_string(idv);
            else id = json_object_to_json_string_ext(idv, JSON_C_TO_STRING_PLAIN);
        }
        json_object_object_add(e, "id", json_object_new_string(id));
        json_object_object_add(e, "delay", json_object_new_int64((int64_t)delays[i]));
        json_object_array_add(out, e);
    }
    free(ips); free(ports); free(delays); free(items);
    return out;
}

/* GET /api/accel/latency：前端每 2s 轮询的链路质量快照 */
json_object *akd_latency_snapshot(akd_ctx_t *ctx)
{
    json_object *out = json_object_new_object();
    bool running = ctx->accel.running;
    json_object_object_add(out, "running", json_object_new_boolean(running));
    json_object_object_add(out, "delay", json_object_new_int64(-1));
    json_object_object_add(out, "loss", json_object_new_int64(-1));
    json_object_object_add(out, "flow_up", json_object_new_int64(
        (int64_t)__atomic_load_n(&ctx->accel.bytes_up, __ATOMIC_RELAXED)));
    json_object_object_add(out, "flow_down", json_object_new_int64(
        (int64_t)__atomic_load_n(&ctx->accel.bytes_down, __ATOMIC_RELAXED)));

    json_object *local = json_object_new_object();
    json_object_object_add(local, "ping", json_object_new_int64(-1));
    json_object_object_add(local, "loss", json_object_new_int64(-1));
    json_object_object_add(out, "local", local);
    json_object *remote = json_object_new_object();
    json_object_object_add(remote, "ping", json_object_new_int64(-1));
    json_object_object_add(remote, "loss", json_object_new_int64(-1));
    json_object_object_add(out, "remote", remote);

    if (!running || !ctx->accel.node_ip[0]) return out;

    /* 真实测量：本机 → 节点入口的 TCP 握手耗时。前端拿它当"实时延迟/本地网络"。 */
    long d = akd_tcp_probe_ms(ctx->accel.node_ip, ctx->accel.tcp_port > 0
                              ? ctx->accel.tcp_port : AKD_NODE_MASTER_PORT);
    if (d >= 0) {
        json_object_object_add(out, "delay", json_object_new_int64(d));
        json_object_object_add(local, "ping", json_object_new_int64(d));
    }
    /* remote/loss 无独立实测手段，保持 -1（前端显示 "—"），绝不编数 */
    return out;
}
