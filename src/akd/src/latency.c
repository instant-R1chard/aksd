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

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

/* 单目标非阻塞 TCP 握手测延迟（毫秒）；失败 -1。
 * 用 SO_ERROR 区分「连上了」与「超时/拒绝」——poll 可写只表示 fd 就绪，
 * 必须 getsockopt(SO_ERROR) 确认 handshake 真的成功。 */
long akd_tcp_probe_ms(const char *ip, int port)
{
    if (!ip || !*ip) return -1;
    if (port <= 0) port = AKD_NODE_MASTER_PORT; /* 9999，逆向定案的节点 master 端口 */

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

/* 并发探测一组节点：一次 poll 覆盖所有 fd，避免串行超时累加 */
static void probe_many(const char **ips, const int *ports, long *delays, int n)
{
    if (n <= 0) return;
    if (n > PING_MAX_NODES) n = PING_MAX_NODES;

    struct pollfd *pfds = (struct pollfd *)calloc((size_t)n, sizeof(struct pollfd));
    long long *starts = (long long *)calloc((size_t)n, sizeof(long long));
    int *fds = (int *)calloc((size_t)n, sizeof(int));
    if (!pfds || !starts || !fds) {
        free(pfds); free(starts); free(fds);
        /* 分配失败退化为串行（功能正确、只是慢） */
        for (int i = 0; i < n; i++) delays[i] = akd_tcp_probe_ms(ips[i], ports[i]);
        return;
    }

    int active = 0;
    for (int i = 0; i < n; i++) {
        delays[i] = -1;
        fds[i] = -1;
        if (!ips[i] || !*ips[i]) continue;
        int port = ports[i] > 0 ? ports[i] : AKD_NODE_MASTER_PORT;
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) continue;
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons((uint16_t)port);
        if (inet_pton(AF_INET, ips[i], &addr.sin_addr) != 1) { close(fd); continue; }
        int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
        if (rc != 0 && errno != EINPROGRESS) { close(fd); continue; }
        fds[i] = fd;
        pfds[active].fd = fd;
        pfds[active].events = POLLOUT;
        /* 用并行数组映射回 item 下标 */
        pfds[active].revents = 0;
        starts[i] = now_ms();
        active++;
    }

    /* pollfd 顺序与 i 不一定一致（跳过项），重建映射 */
    int *idxmap = (int *)calloc((size_t)n, sizeof(int));
    int k = 0;
    for (int i = 0; i < n; i++) if (fds[i] >= 0) idxmap[k++] = i;

    int pr = poll(pfds, (nfds_t)active, PING_CONNECT_MS);
    if (pr > 0) {
        for (int j = 0; j < active; j++) {
            if (!(pfds[j].revents & (POLLOUT | POLLERR | POLLHUP))) continue;
            int i = idxmap[j];
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            if (getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
                delays[i] = (long)(now_ms() - starts[i]);
            }
        }
    }
    for (int i = 0; i < n; i++) if (fds[i] >= 0) close(fds[i]);
    free(idxmap); free(fds); free(starts); free(pfds);
}

/* ---------------------------------------------------------------- 对外 API */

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
