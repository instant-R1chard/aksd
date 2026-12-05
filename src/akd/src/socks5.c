#define _GNU_SOURCE
#include "akd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

/* 每条隧道一个线程，默认 8MB 栈在 64MB 的路由器上撑不了几条连接 */
#define SOCKS_STACK_SIZE (64 * 1024)
#define SOCKS_MAX_CONN   256

static int g_socks_conn;

static void set_nodelay(int fd)
{
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static int read_full(int fd, void *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, (char *)buf + got, n - got, 0);
        if (r <= 0) {
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t n)
{
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, (const char *)buf + sent, n - sent, 0);
        if (w <= 0) {
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

/* 9997 spy 逐字节混淆：obf(x) = (248 - x) & 0xFF，自逆（编解码同一个函数）。
 * 作用于 wire 字节：握手帧和中继热路径的双向数据都要过。 */
static unsigned char obf_byte(unsigned char b)
{
    return (unsigned char)((248 - (int)b) & 0xff);
}

static void obf_buf(unsigned char *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        buf[i] = obf_byte(buf[i]);
    }
}

static int tcp_connect(const char *host, int port, int timeout_ms)
{
    struct addrinfo hints, *res = NULL;
    char port_str[16];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(port_str, sizeof(port_str), "%d", port);

    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd >= 0) {
        /* SOCKS 协商与游戏流量都是小包，Nagle + 延迟 ACK 最坏能加 40ms */
        set_nodelay(fd);
    }
    return fd;
}

/* 节点不解析域名（ATYP=0x03 会被静默丢弃，隧道"建立成功"但永远没数据），
 * 发给节点前必须在本地解析成 IPv4。Go 版实测定案：同一目标 ipinfo.io，
 * 走 IP 0.35s 拿 200，走域名无响应。 */
static int resolve_ipv4(const char *host, struct in_addr *out)
{
    if (inet_pton(AF_INET, host, out) == 1) {
        return 0;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) {
        return -1;
    }
    int rc = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET && ai->ai_addr) {
            memcpy(out, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, 4);
            rc = 0;
            break;
        }
    }
    freeaddrinfo(res);
    return rc;
}

/* 读节点 CONNECT 应答。节点回非标准短格式（仅 05 00），标准格式是
 * 05 00 RSV ATYP BOUND...。用短超时探测后续字节，兼容两种形态，
 * 又不会把紧接着的应用数据当 BND 吃掉。 */
static int read_connect_reply(int fd)
{
    unsigned char h[2];
    if (read_full(fd, h, 2) != 0 || h[0] != 0x05 || h[1] != 0x00) {
        return -1;
    }

    struct timeval old_tv, tv = {0, 400000}; /* 400ms 探测窗 */
    socklen_t old_len = sizeof(old_tv);
    getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &old_tv, &old_len);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    unsigned char b;
    ssize_t n = recv(fd, &b, 1, 0);
    if (n == 1) {
        unsigned char atyp;
        if (b == 0x00) { /* 标准格式的 RSV，后面才是 ATYP */
            if (read_full(fd, &atyp, 1) != 0) {
                goto restore;
            }
        } else {
            atyp = b; /* 个别实现省略 RSV */
        }
        unsigned char tmp[64];
        if (atyp == 0x01) {
            read_full(fd, tmp, 6); /* BND IPv4 + PORT */
        } else if (atyp == 0x03) {
            unsigned char l = 0;
            if (read_full(fd, &l, 1) == 0) {
                size_t need = (size_t)l + 2;
                if (need > sizeof(tmp)) need = sizeof(tmp);
                read_full(fd, tmp, need);
            }
        } else if (atyp == 0x04) {
            read_full(fd, tmp, 18); /* BND IPv6 + PORT */
        }
    }
restore:
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &old_tv, old_len);
    return 0;
}

/* 9997 spy 数据面：混淆 SOCKS5 变体，每目标一条连接。
 *   obf(0f 01 02) -> obf(05 02) -> obf(01 ULEN U PLEN P) -> obf(01 00)
 *   -> obf(06 01 00 01 IP4 PORT) -> obf(06 00 ...) -> 裸中继（仍逐字节 obf）
 * 详见 docs/spy-protocol-final.md。成功返回 fd，调用方在 relay 里必须对
 * 双向数据做 obf（上行编码、下行解码，自逆）。 */
static int spy_connect(akd_ctx_t *ctx, const char *node_ip,
                       const char *user, const char *pass,
                       const struct in_addr *target, int port)
{
    int fd = tcp_connect(node_ip, AKD_NODE_SPY_PORT, 8000);
    if (fd < 0) {
        return -1;
    }

    unsigned char buf[512];
    size_t off;

    /* greeting: 0f 01 02（VER=0x0f，不是标准的 0x05） */
    buf[0] = 0x0f;
    buf[1] = 0x01;
    buf[2] = 0x02;
    obf_buf(buf, 3);
    if (write_full(fd, buf, 3) != 0 || read_full(fd, buf, 2) != 0) {
        close(fd);
        return -1;
    }
    obf_buf(buf, 2);
    if (buf[0] != 0x05 || buf[1] != 0x02) {
        close(fd);
        return -1;
    }

    /* RFC1929 认证，账密即 verify 下发的 user/password */
    size_t ulen = strlen(user);
    size_t plen = strlen(pass);
    if (ulen > 255) ulen = 255;
    if (plen > 255) plen = 255;
    off = 0;
    buf[off++] = 0x01;
    buf[off++] = (unsigned char)ulen;
    memcpy(buf + off, user, ulen);
    off += ulen;
    buf[off++] = (unsigned char)plen;
    memcpy(buf + off, pass, plen);
    off += plen;
    obf_buf(buf, off);
    if (write_full(fd, buf, off) != 0 || read_full(fd, buf, 2) != 0) {
        close(fd);
        return -1;
    }
    obf_buf(buf, 2);
    if (buf[0] != 0x01 || buf[1] != 0x00) {
        close(fd);
        return -1;
    }

    /* CONNECT: 06 01 00 01 + IPv4 + PORT（VER=0x06，不是 0x05） */
    off = 0;
    buf[off++] = 0x06;
    buf[off++] = 0x01;
    buf[off++] = 0x00;
    buf[off++] = 0x01;
    memcpy(buf + off, target, 4);
    off += 4;
    buf[off++] = (unsigned char)((port >> 8) & 0xff);
    buf[off++] = (unsigned char)(port & 0xff);
    obf_buf(buf, off);
    if (write_full(fd, buf, off) != 0 || read_full(fd, buf, 2) != 0) {
        close(fd);
        return -1;
    }
    obf_buf(buf, 2);
    if (buf[0] != 0x06 || buf[1] != 0x00) {
        akd_log(ctx, "socks: spy CONNECT 被拒绝 (rep=%d)", buf[1]);
        close(fd);
        return -1;
    }

    /* BND: 06 00 00 01 + 4B 地址 + 2B 端口。短超时消费，短格式不卡住。 */
    struct timeval old_tv, tv = {0, 200000};
    socklen_t old_len = sizeof(old_tv);
    getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &old_tv, &old_len);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    unsigned char bnd[8];
    (void)recv(fd, bnd, sizeof(bnd), 0);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &old_tv, old_len);
    return fd;
}

/* 与加速节点建立 TCP 隧道并完成协商。
 * 承载选择（Go 版 A/B 实测定案）：9997 spy 优先、失败回落 master。
 * 域名先本地解析成 IPv4，发往节点固定 ATYP=0x01。
 * obfuscate 输出告诉调用方中继阶段是否需要对双向数据做 obf。 */
static int upstream_connect(akd_ctx_t *ctx, const char *host_addr, int host_port,
                            bool *obfuscate)
{
    *obfuscate = false;

    struct in_addr target;
    if (resolve_ipv4(host_addr, &target) != 0) {
        akd_log(ctx, "socks: 域名解析失败 %s", host_addr);
        return -1;
    }

    /* 1) 9997 spy：官方 TCP 数据面，A/B 实测比 master 快一个数量级 */
    if (ctx->accel.socks_user[0] != '\0' && ctx->accel.node_ip[0] != '\0') {
        int fd = spy_connect(ctx, ctx->accel.node_ip, ctx->accel.socks_user,
                             ctx->accel.socks_pass, &target, host_port);
        if (fd >= 0) {
            *obfuscate = true;
            akd_log(ctx, "socks: spy 9997 隧道已建立 -> %s:%d", host_addr, host_port);
            return fd;
        }
        akd_log(ctx, "socks: spy 9997 不可用，回落 master %d", ctx->accel.tcp_port);
    }

    /* 2) master 9999：兜底标准 SOCKS5（握手与老实现一致） */
    int fd = tcp_connect(ctx->accel.node_ip, ctx->accel.tcp_port, 8000);
    if (fd < 0) {
        akd_log(ctx, "socks: 连接节点 %s:%d 失败", ctx->accel.node_ip, ctx->accel.tcp_port);
        return -1;
    }

    unsigned char buf[300];
    bool need_auth = ctx->accel.socks_user[0] != '\0';

    buf[0] = 0x05;
    buf[1] = 0x01;
    buf[2] = need_auth ? 0x02 : 0x00;
    if (write_full(fd, buf, 3) != 0 || read_full(fd, buf, 2) != 0) {
        close(fd);
        return -1;
    }
    if (buf[0] != 0x05) {
        close(fd);
        return -1;
    }

    if (buf[1] == 0x02) {
        size_t ulen = strlen(ctx->accel.socks_user);
        size_t plen = strlen(ctx->accel.socks_pass);
        if (ulen > 255) ulen = 255;
        if (plen > 255) plen = 255;
        size_t off = 0;
        buf[off++] = 0x01;
        buf[off++] = (unsigned char)ulen;
        memcpy(buf + off, ctx->accel.socks_user, ulen);
        off += ulen;
        buf[off++] = (unsigned char)plen;
        memcpy(buf + off, ctx->accel.socks_pass, plen);
        off += plen;
        if (write_full(fd, buf, off) != 0 || read_full(fd, buf, 2) != 0 || buf[1] != 0x00) {
            akd_log(ctx, "socks: 节点用户密码认证失败");
            close(fd);
            return -1;
        }
    } else if (buf[1] != 0x00) {
        close(fd);
        return -1;
    }

    /* CONNECT 目标固定 IPv4（ATYP=0x01）：节点不解析域名 */
    size_t off = 0;
    buf[off++] = 0x05;
    buf[off++] = 0x01;
    buf[off++] = 0x00;
    buf[off++] = 0x01;
    memcpy(buf + off, &target, 4);
    off += 4;
    buf[off++] = (unsigned char)((host_port >> 8) & 0xff);
    buf[off++] = (unsigned char)(host_port & 0xff);

    if (write_full(fd, buf, off) != 0 || read_connect_reply(fd) != 0) {
        akd_log(ctx, "socks: 节点 CONNECT 失败");
        close(fd);
        return -1;
    }
    akd_log(ctx, "socks: master 隧道已建立 -> %s:%d", host_addr, host_port);
    return fd;
}

static void relay(int client_fd, int upstream_fd, akd_ctx_t *ctx, bool obfuscate)
{
    char buf[8192];
    struct pollfd pfds[2];
    bool client_open = true, upstream_open = true;

    while (client_open || upstream_open) {
        pfds[0].fd = client_open ? client_fd : -1;
        pfds[0].events = POLLIN;
        pfds[1].fd = upstream_open ? upstream_fd : -1;
        pfds[1].events = POLLIN;

        int rc = poll(pfds, 2, 30000);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (rc == 0) {
            continue;
        }

        for (int i = 0; i < 2; i++) {
            if (pfds[i].fd < 0 || !(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
                continue;
            }
            int src = i == 0 ? client_fd : upstream_fd;
            int dst = i == 0 ? upstream_fd : client_fd;
            ssize_t n = recv(src, buf, sizeof(buf), 0);
            if (n <= 0) {
                if (i == 0) {
                    client_open = false;
                } else {
                    upstream_open = false;
                }
                shutdown(dst, SHUT_WR);
                continue;
            }
            /* spy 9997 全程逐字节混淆：上行编码、下行解码，obf 自逆故同一函数 */
            if (obfuscate) {
                for (ssize_t k = 0; k < n; k++) {
                    buf[k] = (char)obf_byte((unsigned char)buf[k]);
                }
            }
            if (write_full(dst, buf, (size_t)n) != 0) {
                if (i == 0) {
                    client_open = false;
                } else {
                    upstream_open = false;
                }
                shutdown(dst, SHUT_WR);
                continue;
            }
            /* 逐包一次互斥锁在高 PPS 下会把 CPU 吃满，改原子加 */
            if (i == 0) {
                __atomic_fetch_add(&ctx->accel.bytes_up, (unsigned long long)n,
                                   __ATOMIC_RELAXED);
            } else {
                __atomic_fetch_add(&ctx->accel.bytes_down, (unsigned long long)n,
                                   __ATOMIC_RELAXED);
            }
        }
    }
}

/* ---------------------------------------------------------------- UDP ASSOCIATE（a5 5a 数据面） */
/*
 * 节点普遍没有标准 SOCKS5 UDP 中继端点（ASSOCIATE 回 05 00 且无 BND），
 * 因此这里直接走私有帧数据面，与 Go 版 handleUDPDataplane 的回落分支语义一致：
 *
 *   tun2socks --(SOCKS5 UDP 报文)--> 本地 UDP 口
 *     -> 拆 SOCKS5 UDP 头 -> a5 5a 外层帧 -> 节点 9999/UDP -> 游戏服务器
 *
 * 控制 TCP 连接只用于保持关联（RFC1928）：它一断，UDP 关联立即结束。
 */

#define UDP_RECV_BUF 65535

struct udp_assoc {
    akd_ctx_t *ctx;
    int ctrl_fd;
    int pc;                          /* 本地 UDP socket */
    akd_udp_client_t *cl;            /* 数据面收件箱 */
    char src_ip[INET_ADDRSTRLEN];    /* 控制连接对端 IP */
    struct sockaddr_in peer;         /* 客户端数据报来源（上行写、下行读） */
    socklen_t peer_len;
    pthread_mutex_t peer_mu;
    volatile int stop;
};

/* parse_socks_udp_hdr：解析 SOCKS5 UDP 请求头（RSV RSV FRAG ATYP ADDR PORT）。
 * 支持 ATYP 0x01/0x03/0x04，域名本地解析为 IPv4；FRAG!=0（分片）不支持。 */
static int parse_socks_udp_hdr(const unsigned char *p, size_t n,
                               unsigned char ip[4], uint16_t *port,
                               const unsigned char **payload, size_t *plen)
{
    if (n < 10 || p[2] != 0) {
        return -1;
    }
    switch (p[3]) {
    case 0x01:
        memcpy(ip, p + 4, 4);
        *port = (uint16_t)((p[8] << 8) | p[9]);
        *payload = p + 10;
        *plen = n - 10;
        return 0;
    case 0x03: {
        size_t l = p[4];
        char host[256];
        struct in_addr a;
        if (l == 0 || n < 5 + l + 2 || l >= sizeof(host)) {
            return -1;
        }
        memcpy(host, p + 5, l);
        host[l] = '\0';
        if (resolve_ipv4(host, &a) != 0) {
            return -1;
        }
        memcpy(ip, &a, 4);
        *port = (uint16_t)((p[5 + l] << 8) | p[6 + l]);
        *payload = p + 7 + l;
        *plen = n - (7 + l);
        return 0;
    }
    case 0x04:
        /* 私有帧 sess 只装 IPv4，IPv6 目的地不支持 */
        return -1;
    }
    return -1;
}

/* build_socks_udp_hdr：回给 tun2socks 的下行 SOCKS5 UDP 报文（ATYP=1 IPv4） */
static size_t build_socks_udp_hdr(const akd_udp_dgram_t *d, unsigned char *out, size_t cap)
{
    size_t need = 10 + d->len;

    if (cap < need) {
        return 0;
    }
    memset(out, 0, need);
    out[3] = 0x01;
    memcpy(out + 4, d->ip, 4);
    out[8] = (unsigned char)(d->port >> 8);
    out[9] = (unsigned char)(d->port & 0xff);
    memcpy(out + 10, d->data, d->len);
    return need;
}

static void reply_assoc(int fd, unsigned char rep)
{
    unsigned char r[10] = {0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    write_full(fd, r, sizeof(r));
}

/* reply_assoc_addr：成功响应，BND 必须是客户端够得着的地址（控制连接的本地 IP） */
static void reply_assoc_addr(int fd, const struct in_addr *addr, uint16_t port)
{
    unsigned char r[10];

    r[0] = 0x05;
    r[1] = 0x00;
    r[2] = 0x00;
    r[3] = 0x01;
    memcpy(r + 4, addr, 4);
    r[8] = (unsigned char)(port >> 8);
    r[9] = (unsigned char)(port & 0xff);
    write_full(fd, r, sizeof(r));
}

/* udp_source_ok：只接受控制连接对端，或本机回环（tun2socks 关联走回环） */
static int udp_source_ok(const struct sockaddr_in *from, const char *src_ip)
{
    char buf[INET_ADDRSTRLEN];

    if (!inet_ntop(AF_INET, &from->sin_addr, buf, sizeof(buf))) {
        return 0;
    }
    if (strcmp(buf, src_ip) == 0 || strcmp(buf, "127.0.0.1") == 0) {
        return 1;
    }
    return 0;
}

/* 控制连接一断就结束 UDP 关联：唤醒阻塞的下行 recv 与上行 recvfrom */
static void *udp_ctrl_watch(void *arg)
{
    struct udp_assoc *ua = (struct udp_assoc *)arg;
    char buf[64];

    while (!ua->stop) {
        ssize_t n = recv(ua->ctrl_fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
    }
    ua->stop = 1;
    akd_udp_client_wakeup(ua->cl);
    shutdown(ua->pc, SHUT_RDWR);
    return NULL;
}

/* 上行：客户端 SOCKS5 UDP 报文 -> 数据面 a5 5a 帧 */
static void *udp_up_thread(void *arg)
{
    struct udp_assoc *ua = (struct udp_assoc *)arg;
    unsigned char *buf;
    struct sockaddr_in from;
    socklen_t from_len;

    /* 本线程栈 64KB，65535 字节缓冲必须走堆 */
    buf = (unsigned char *)malloc(UDP_RECV_BUF);
    if (!buf) {
        return NULL;
    }

    while (!ua->stop) {
        from_len = sizeof(from);
        ssize_t n = recvfrom(ua->pc, buf, UDP_RECV_BUF, 0,
                             (struct sockaddr *)&from, &from_len);
        if (n <= 0) {
            break;
        }
        if (!udp_source_ok(&from, ua->src_ip)) {
            continue;
        }
        unsigned char ip[4];
        uint16_t port = 0;
        const unsigned char *payload = NULL;
        size_t plen = 0;
        if (parse_socks_udp_hdr(buf, (size_t)n, ip, &port, &payload, &plen) != 0) {
            continue;
        }
        pthread_mutex_lock(&ua->peer_mu);
        ua->peer = from;
        ua->peer_len = from_len;
        pthread_mutex_unlock(&ua->peer_mu);

        /* 有效载荷流量在 udp.c 内按 inner 长度累计，这里不重复计数 */
        akd_udp_send(ua->ctx, ua->cl, ip, port, payload, plen);
    }
    free(buf);
    return NULL;
}

static void handle_udp_associate(akd_ctx_t *ctx, int ctrl_fd)
{
    struct udp_assoc ua;
    struct sockaddr_in peeraddr, local_tcp, local;
    socklen_t len;
    pthread_attr_t attr;
    pthread_t ctrl_tid, up_tid;
    int ctrl_ok = 0, up_ok = 0;
    uint16_t udp_port = 0;

    memset(&ua, 0, sizeof(ua));
    ua.ctx = ctx;
    ua.ctrl_fd = ctrl_fd;
    ua.pc = -1;
    pthread_mutex_init(&ua.peer_mu, NULL);

    len = sizeof(peeraddr);
    if (getpeername(ctrl_fd, (struct sockaddr *)&peeraddr, &len) == 0) {
        inet_ntop(AF_INET, &peeraddr.sin_addr, ua.src_ip, sizeof(ua.src_ip));
    } else {
        snprintf(ua.src_ip, sizeof(ua.src_ip), "127.0.0.1");
    }
    len = sizeof(local_tcp);
    if (getsockname(ctrl_fd, (struct sockaddr *)&local_tcp, &len) != 0) {
        memset(&local_tcp, 0, sizeof(local_tcp));
        local_tcp.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (!akd_udp_relay_ready(ctx)) {
        reply_assoc(ctrl_fd, 0x07);
        pthread_mutex_destroy(&ua.peer_mu);
        return;
    }
    ua.cl = akd_udp_client_new(ctx);
    if (!ua.cl) {
        reply_assoc(ctrl_fd, 0x01);
        pthread_mutex_destroy(&ua.peer_mu);
        return;
    }

    ua.pc = socket(AF_INET, SOCK_DGRAM, 0);
    if (ua.pc < 0) {
        reply_assoc(ctrl_fd, 0x01);
        akd_udp_client_free(ctx, ua.cl);
        pthread_mutex_destroy(&ua.peer_mu);
        return;
    }
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port = 0;
    if (bind(ua.pc, (struct sockaddr *)&local, sizeof(local)) != 0) {
        reply_assoc(ctrl_fd, 0x01);
        close(ua.pc);
        akd_udp_client_free(ctx, ua.cl);
        pthread_mutex_destroy(&ua.peer_mu);
        return;
    }
    len = sizeof(local);
    getsockname(ua.pc, (struct sockaddr *)&local, &len);
    udp_port = ntohs(local.sin_port);

    reply_assoc_addr(ctrl_fd, &local_tcp.sin_addr, udp_port);
    {
        char bnd[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &local_tcp.sin_addr, bnd, sizeof(bnd));
        akd_log(ctx, "socks-udp: 数据面关联已建立 BND=%s:%d（a5 5a -> %s:%d）",
                bnd, udp_port, ctx->accel.node_ip, AKD_UDP_PLANE_PORT);
    }

    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, SOCKS_STACK_SIZE);
    if (pthread_create(&ctrl_tid, &attr, udp_ctrl_watch, &ua) == 0) {
        ctrl_ok = 1;
    }
    if (ctrl_ok && pthread_create(&up_tid, &attr, udp_up_thread, &ua) == 0) {
        up_ok = 1;
    }
    pthread_attr_destroy(&attr);

    if (ctrl_ok && up_ok) {
        /* 下行：数据面 -> SOCKS5 UDP 报文 -> tun2socks */
        while (!ua.stop) {
            akd_udp_dgram_t d;
            memset(&d, 0, sizeof(d));
            if (akd_udp_recv(ctx, ua.cl, &d) != 0) {
                break;
            }
            /* 下行缓冲走堆：本函数运行在 64KB 栈的 SOCKS 线程里 */
            size_t need = 10 + d.len;
            unsigned char *out = (unsigned char *)malloc(need);
            if (!out) {
                akd_udp_dgram_free(&d);
                continue;
            }
            size_t olen = build_socks_udp_hdr(&d, out, need);
            akd_udp_dgram_free(&d);
            if (olen == 0) {
                free(out);
                continue;
            }
            pthread_mutex_lock(&ua.peer_mu);
            struct sockaddr_in peer = ua.peer;
            socklen_t peer_len = ua.peer_len;
            pthread_mutex_unlock(&ua.peer_mu);
            if (peer_len == 0) {
                free(out);             /* 客户端还没发过数据报，不知道回给谁 */
                continue;
            }
            sendto(ua.pc, out, olen, 0, (struct sockaddr *)&peer, peer_len);
            free(out);
        }
        ua.stop = 1;
        akd_udp_client_wakeup(ua.cl);
        shutdown(ua.pc, SHUT_RDWR);
        pthread_join(ctrl_tid, NULL);
        pthread_join(up_tid, NULL);
    } else if (ctrl_ok) {
        ua.stop = 1;
        akd_udp_client_wakeup(ua.cl);
        shutdown(ua.pc, SHUT_RDWR);
        pthread_join(ctrl_tid, NULL);
    } else {
        akd_log(ctx, "socks-udp: 关联线程创建失败");
    }

    close(ua.pc);
    akd_udp_client_free(ctx, ua.cl);
    pthread_mutex_destroy(&ua.peer_mu);
}

static void handle_client(akd_ctx_t *ctx, int client_fd)
{
    unsigned char buf[512];

    if (read_full(client_fd, buf, 2) != 0 || buf[0] != 0x05) {
        close(client_fd);
        return;
    }
    int nmethods = buf[1];
    if (nmethods <= 0 || read_full(client_fd, buf, (size_t)nmethods) != 0) {
        close(client_fd);
        return;
    }
    /* 本地代理不做认证 */
    buf[0] = 0x05;
    buf[1] = 0x00;
    if (write_full(client_fd, buf, 2) != 0) {
        close(client_fd);
        return;
    }

    if (read_full(client_fd, buf, 4) != 0 || buf[0] != 0x05) {
        close(client_fd);
        return;
    }
    int cmd = buf[1];
    int atyp = buf[3];
    char target[256] = {0};
    int port = 0;

    if (atyp == 0x01) {
        unsigned char v4[4];
        if (read_full(client_fd, v4, 4) != 0) {
            close(client_fd);
            return;
        }
        snprintf(target, sizeof(target), "%u.%u.%u.%u", v4[0], v4[1], v4[2], v4[3]);
    } else if (atyp == 0x03) {
        unsigned char len = 0;
        if (read_full(client_fd, &len, 1) != 0 || read_full(client_fd, target, len) != 0) {
            close(client_fd);
            return;
        }
        target[len] = '\0';
    } else {
        unsigned char v6[16];
        if (read_full(client_fd, v6, 16) != 0) {
            close(client_fd);
            return;
        }
        inet_ntop(AF_INET6, v6, target, sizeof(target));
    }
    unsigned char p[2];
    if (read_full(client_fd, p, 2) != 0) {
        close(client_fd);
        return;
    }
    port = (p[0] << 8) | p[1];

    unsigned char reply[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    if (cmd == 0x03) {
        /* UDP ASSOCIATE：接入 a5 5a 私有帧数据面（节点标准 UDP 中继普遍不可用，
         * 与 Go 版 handleUDPDataplane 回落分支一致）。BND 由该分支自行回复。 */
        handle_udp_associate(ctx, client_fd);
        close(client_fd);
        return;
    }
    if (cmd != 0x01) {
        reply[1] = 0x07; /* 其它命令不支持 */
        write_full(client_fd, reply, sizeof(reply));
        close(client_fd);
        return;
    }
    if (ctx->accel.node_ip[0] == '\0' || ctx->accel.tcp_port <= 0) {
        reply[1] = 0x01;
        write_full(client_fd, reply, sizeof(reply));
        close(client_fd);
        return;
    }

    bool obfuscate = false;
    int upstream = upstream_connect(ctx, target, port, &obfuscate);
    if (upstream < 0) {
        reply[1] = 0x05;
        write_full(client_fd, reply, sizeof(reply));
        close(client_fd);
        return;
    }

    reply[1] = 0x00;
    if (write_full(client_fd, reply, sizeof(reply)) != 0) {
        close(upstream);
        close(client_fd);
        return;
    }

    relay(client_fd, upstream, ctx, obfuscate);
    close(upstream);
    close(client_fd);
}

struct client_arg {
    akd_ctx_t *ctx;
    int fd;
};

static void *client_thread(void *arg)
{
    struct client_arg *ca = (struct client_arg *)arg;
    set_nodelay(ca->fd);
    handle_client(ca->ctx, ca->fd);
    free(ca);
    __sync_sub_and_fetch(&g_socks_conn, 1);
    return NULL;
}

static void *accept_thread(void *arg)
{
    akd_ctx_t *ctx = (akd_ctx_t *)arg;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, SOCKS_STACK_SIZE);

    while (!ctx->stop) {
        struct sockaddr_in addr;
        socklen_t len = sizeof(addr);
        int fd = accept(ctx->socks_fd, (struct sockaddr *)&addr, &len);
        if (fd < 0) {
            if (ctx->stop) {
                break;
            }
            continue;
        }
        if (__sync_add_and_fetch(&g_socks_conn, 1) > SOCKS_MAX_CONN) {
            __sync_sub_and_fetch(&g_socks_conn, 1);
            close(fd);
            akd_log(ctx, "socks: 连接数已达上限 %d，拒绝新连接", SOCKS_MAX_CONN);
            continue;
        }
        struct client_arg *ca = malloc(sizeof(*ca));
        if (!ca) {
            __sync_sub_and_fetch(&g_socks_conn, 1);
            close(fd);
            continue;
        }
        ca->ctx = ctx;
        ca->fd = fd;
        pthread_t tid;
        if (pthread_create(&tid, &attr, client_thread, ca) != 0) {
            __sync_sub_and_fetch(&g_socks_conn, 1);
            close(fd);
            free(ca);
            continue;
        }
        pthread_detach(tid);
    }
    pthread_attr_destroy(&attr);
    return NULL;
}

int akd_socks_start(akd_ctx_t *ctx)
{
    if (!ctx->cfg.enable_socks || ctx->socks_fd >= 0) {
        return 0;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)ctx->cfg.socks_port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        akd_log(ctx, "socks: bind %d 失败: %s", ctx->cfg.socks_port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }

    ctx->socks_fd = fd;
    if (pthread_create(&ctx->socks_thread, NULL, accept_thread, ctx) != 0) {
        close(fd);
        ctx->socks_fd = -1;
        return -1;
    }
    akd_log(ctx, "socks: 本地 SOCKS5 已监听 0.0.0.0:%d", ctx->cfg.socks_port);
    return 0;
}

void akd_socks_stop(akd_ctx_t *ctx)
{
    if (ctx->socks_fd >= 0) {
        int fd = ctx->socks_fd;
        ctx->socks_fd = -1;
        shutdown(fd, SHUT_RDWR);
        close(fd);
        pthread_join(ctx->socks_thread, NULL);
        akd_log(ctx, "socks: 已停止");
    }
}
