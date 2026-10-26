#define _GNU_SOURCE
#include "akd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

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
    return fd;
}

/* 与加速节点建立 SOCKS5 连接并完成 CONNECT 协商 */
static int upstream_connect(akd_ctx_t *ctx, const char *host_addr, int host_port)
{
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

    /* CONNECT 目标地址（域名或 IPv4） */
    size_t off = 0;
    buf[off++] = 0x05;
    buf[off++] = 0x01;
    buf[off++] = 0x00;

    struct in_addr v4;
    if (inet_pton(AF_INET, host_addr, &v4) == 1) {
        buf[off++] = 0x01;
        memcpy(buf + off, &v4, 4);
        off += 4;
    } else {
        size_t hlen = strlen(host_addr);
        if (hlen > 255) hlen = 255;
        buf[off++] = 0x03;
        buf[off++] = (unsigned char)hlen;
        memcpy(buf + off, host_addr, hlen);
        off += hlen;
    }
    buf[off++] = (unsigned char)((host_port >> 8) & 0xff);
    buf[off++] = (unsigned char)(host_port & 0xff);

    if (write_full(fd, buf, off) != 0) {
        close(fd);
        return -1;
    }
    if (read_full(fd, buf, 4) != 0 || buf[1] != 0x00) {
        akd_log(ctx, "socks: 节点 CONNECT 被拒绝 (rep=%d)", buf[1]);
        close(fd);
        return -1;
    }
    size_t skip = 0;
    if (buf[3] == 0x01) {
        skip = 4 + 2;
    } else if (buf[3] == 0x03) {
        unsigned char len = 0;
        if (read_full(fd, &len, 1) != 0) {
            close(fd);
            return -1;
        }
        skip = (size_t)len + 2;
    } else if (buf[3] == 0x04) {
        skip = 16 + 2;
    }
    if (skip) {
        unsigned char tmp[64];
        if (read_full(fd, tmp, skip > sizeof(tmp) ? sizeof(tmp) : skip) != 0) {
            close(fd);
            return -1;
        }
    }
    akd_log(ctx, "socks: 节点隧道已建立 -> %s:%d", host_addr, host_port);
    return fd;
}

static void relay(int client_fd, int upstream_fd, akd_ctx_t *ctx)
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
            if (write_full(dst, buf, (size_t)n) != 0) {
                if (i == 0) {
                    client_open = false;
                } else {
                    upstream_open = false;
                }
                shutdown(dst, SHUT_WR);
                continue;
            }
            pthread_mutex_lock(&ctx->lock);
            if (i == 0) {
                ctx->accel.bytes_up += (unsigned long long)n;
            } else {
                ctx->accel.bytes_down += (unsigned long long)n;
            }
            pthread_mutex_unlock(&ctx->lock);
        }
    }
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
    if (cmd != 0x01) {
        reply[1] = 0x07; /* 不支持的命令（UDP ASSOCIATE 等） */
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

    int upstream = upstream_connect(ctx, target, port);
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

    relay(client_fd, upstream, ctx);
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
    handle_client(ca->ctx, ca->fd);
    free(ca);
    return NULL;
}

static void *accept_thread(void *arg)
{
    akd_ctx_t *ctx = (akd_ctx_t *)arg;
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
        struct client_arg *ca = malloc(sizeof(*ca));
        if (!ca) {
            close(fd);
            continue;
        }
        ca->ctx = ctx;
        ca->fd = fd;
        pthread_t tid;
        if (pthread_create(&tid, NULL, client_thread, ca) != 0) {
            close(fd);
            free(ca);
            continue;
        }
        pthread_detach(tid);
    }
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
