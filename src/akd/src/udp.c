#define _GNU_SOURCE
#include "akd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/*
 * udp.c - UDP 私有帧数据面（a5 5a），C 版 akd 实现
 *
 * 移植自 Go 版 wincore/udprelay.go（已 E2E 验证 TestUDPRelayPrivateFrameRoundTrip），
 * 链路与 socks.go 的 handleUDPDataplane 回落分支一致：
 *
 *   tun2socks -> 本地 SOCKS5(UDP ASSOCIATE) -> 拆 SOCKS5 UDP 头 -> a5 5a 外层帧
 *     -> node_ip:9999/UDP -> 节点 -> 游戏服务器 -> a5 5a 下行帧 -> SOCKS5 UDP 头 -> tun2socks
 *
 * 三条抓包定案（ak4/ak7/ak8）必须保持，改一处就全链路不通：
 *   1) 内层游戏载荷逐字节透传，不加任何前缀、不套 GTP；
 *   2) 上行外层头 24B，[8] 首帧 0x41 / 后续 0x01；
 *   3) token = verify 下发密码（十进制）的 uint32 大端，也就是 9997 spy 认证密码；
 *      sess = 目的端口 BE + IPv4，每目的地一 socket/session。
 *
 * 下行 20B 外层头，`02 00` 地址反射/控制帧吞掉，其余 inner 原样投递。
 * 每个 session 一个 connect 到节点的 UDP socket（对齐原端每目的地一 socket），
 * 独立 pump 线程读下行；空闲 90s 回收；下行队列满即丢（UDP 语义）。
 */

#define AKD_UDP_SESS_IDLE    90              /* 会话空闲回收（秒），对齐 Go sessIdle */
#define AKD_UDP_KA_INTERVAL  2               /* housekeep 周期（秒），对齐 Go kaInterval */
#define AKD_UDP_DGRAM_QUEUE  128             /* 每客户端下行队列，对齐 Go dgramQueue */
#define AKD_UDP_STACK_SIZE   (64 * 1024)     /* 与 socks5.c 一致，路由器小栈 */
#define AKD_UDP_RECV_BUF     65535
#define AKD_UDP_KEY_SIZE     64

/* 每会话的订阅者（一个 UDP ASSOCIATE 客户端订阅一次） */
typedef struct akd_udp_sub {
    akd_udp_client_t *cl;
    struct akd_udp_sub *next;
} akd_udp_sub_t;

/* 目的地会话：一目的地一 socket，独占源端口 */
typedef struct akd_udp_sess {
    char key[AKD_UDP_KEY_SIZE];       /* "ip:port" */
    unsigned char ip[4];
    uint16_t port;
    unsigned char sess[6];            /* 端口 BE + IPv4，与 sockaddr_in 布局一致 */
    int fd;                           /* connect 到 node:9999 的 UDP socket */
    bool joined;                      /* 已发过首帧（外层 [8]=0x41） */
    time_t last_up;                   /* 最近上行时刻（秒） */
    bool closing;                     /* fd 已关 / 待回收 */
    pthread_t pump_tid;
    bool pump_started;
    akd_udp_sub_t *subs;
    struct akd_udp_sess *next;
    struct akd_udp_relay *relay;
} akd_udp_sess_t;

/* UDP ASSOCIATE 客户端的下行收件箱（对应 Go 的 udpClient.ch） */
struct akd_udp_client {
    struct akd_udp_relay *relay;
    akd_udp_dgram_t q[AKD_UDP_DGRAM_QUEUE];
    int head, tail, count;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool closing;
    struct akd_udp_client *next;
};

/* 加速会话级数据面（对应 Go 的 udpRelay），随加速启停/换节点重建 */
struct akd_udp_relay {
    akd_ctx_t *ctx;
    struct in_addr node;              /* 节点 IPv4 */
    unsigned char token[4];           /* verify 密码 → uint32 大端 */
    pthread_mutex_t mu;               /* 保护 sess / clients / subs 链表 */
    pthread_cond_t cv_stop;           /* housekeep 退出唤醒 */
    akd_udp_sess_t *sess;
    akd_udp_client_t *clients;
    volatile bool stop;
    int refs;                         /* ctx(1) + 每个 client(1)，归零才真正销毁 */
    pthread_t house_tid;
    bool house_started;
};

/* ---------------------------------------------------------------- 帧构造/解析 */

/* outer_up：上行外层帧，24B 头 + inner 原样。first=true 时 [8]=0x41，否则 0x01。 */
static void outer_up(unsigned char *b, const unsigned char token[4],
                     const unsigned char sess[6], const unsigned char *inner,
                     size_t inner_len, bool first)
{
    uint16_t total = (uint16_t)(AKD_UDP_OUTER_UP_HDR + inner_len);

    memset(b, 0, AKD_UDP_OUTER_UP_HDR);
    b[0] = 0xa5;
    b[1] = 0x5a;
    b[4] = (unsigned char)(total >> 8);
    b[5] = (unsigned char)(total & 0xff);
    b[8] = first ? 0x41 : 0x01;
    memcpy(b + 14, token, 4);
    memcpy(b + 18, sess, 6);
    if (inner_len > 0) {
        memcpy(b + AKD_UDP_OUTER_UP_HDR, inner, inner_len);
    }
}

/* token_from_password：verify 下发的十进制密码 → 4B 大端 token。
 * 非法（非纯数字 / 空）返回 -1，数据面不启用——绝不猜 token。 */
static int token_from_password(const char *pass, unsigned char out[4])
{
    const char *p = pass;
    char *end = NULL;
    unsigned long long n;
    uint32_t v;

    if (!p) {
        return -1;
    }
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    if (!*p) {
        return -1;
    }
    errno = 0;
    n = strtoull(p, &end, 10);
    if (errno != 0 || end == p) {
        return -1;
    }
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') {
        end++;
    }
    if (*end) {
        return -1;
    }
    v = (uint32_t)n;
    out[0] = (unsigned char)(v >> 24);
    out[1] = (unsigned char)((v >> 16) & 0xff);
    out[2] = (unsigned char)((v >> 8) & 0xff);
    out[3] = (unsigned char)(v & 0xff);
    return 0;
}

/* sess_id：目的端口 BE + IPv4，与 Go sessID 逐字节一致 */
static void sess_id(unsigned char out[6], const unsigned char ip[4], uint16_t port)
{
    out[0] = (unsigned char)(port >> 8);
    out[1] = (unsigned char)(port & 0xff);
    memcpy(out + 2, ip, 4);
}

/* decode_down：解析下行内层。
 * 返回 1=有游戏数据（*out 须 free），0=控制帧吞掉，-1=无法解析。
 * `02 00 fe|fc` 是地址反射/会话控制帧，不投给应用；其余一律原样透传。 */
static int decode_down(const unsigned char *inner, size_t len,
                       unsigned char **out, size_t *out_len)
{
    if (len == 0) {
        return -1;
    }
    if (len >= 2 && inner[0] == 0x02 && inner[1] == 0x00) {
        return 0;
    }
    *out = (unsigned char *)malloc(len);
    if (!*out) {
        return -1;
    }
    memcpy(*out, inner, len);
    *out_len = len;
    return 1;
}

/* ---------------------------------------------------------------- 投递/会话/保活 */

/* deliver：把下行 inner 投递给订阅该会话的所有客户端（队列满即丢） */
static void deliver(akd_udp_relay_t *r, akd_udp_sess_t *s,
                    const unsigned char *data, size_t len)
{
    pthread_mutex_lock(&r->mu);
    for (akd_udp_sub_t *sub = s->subs; sub; sub = sub->next) {
        akd_udp_client_t *cl = sub->cl;
        pthread_mutex_lock(&cl->mu);
        if (cl->count < AKD_UDP_DGRAM_QUEUE) {
            akd_udp_dgram_t *d = &cl->q[cl->tail];
            d->data = (unsigned char *)malloc(len);
            if (d->data) {
                memcpy(d->ip, s->ip, 4);
                d->port = s->port;
                memcpy(d->data, data, len);
                d->len = len;
                cl->tail = (cl->tail + 1) % AKD_UDP_DGRAM_QUEUE;
                cl->count++;
                pthread_cond_signal(&cl->cv);
            }
        }
        pthread_mutex_unlock(&cl->mu);
    }
    pthread_mutex_unlock(&r->mu);

    __atomic_fetch_add(&r->ctx->accel.bytes_down, (unsigned long long)len,
                       __ATOMIC_RELAXED);
}

/* pump：单会话下行泵。socket 已 connect 到节点，recv 只收节点数据（天然防反射）。 */
static void *pump_thread(void *arg)
{
    akd_udp_sess_t *s = (akd_udp_sess_t *)arg;
    akd_udp_relay_t *r = s->relay;
    unsigned char *buf;
    struct timeval tv;

    /* 本线程栈只有 64KB，65535 字节缓冲必须走堆，不能放栈上 */
    buf = (unsigned char *)malloc(AKD_UDP_RECV_BUF);
    if (!buf) {
        return NULL;
    }

    tv.tv_sec = AKD_UDP_SESS_IDLE;
    tv.tv_usec = 0;
    setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    while (!r->stop && !s->closing) {
        ssize_t n = recv(s->fd, buf, AKD_UDP_RECV_BUF, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                continue;
            }
            break;
        }
        if ((size_t)n < AKD_UDP_OUTER_DN_HDR || buf[0] != 0xa5 || buf[1] != 0x5a) {
            continue;
        }
        unsigned char *data = NULL;
        size_t dlen = 0;
        int rc = decode_down(buf + AKD_UDP_OUTER_DN_HDR,
                             (size_t)n - AKD_UDP_OUTER_DN_HDR, &data, &dlen);
        if (rc > 0) {
            deliver(r, s, data, dlen);
            free(data);
        }
    }
    free(buf);
    return NULL;
}

/* sess_shutdown：关会话 fd，pump 会因 recv 失败退出（幂等） */
static void sess_shutdown(akd_udp_sess_t *s)
{
    if (s->closing) {
        return;
    }
    s->closing = true;
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
}

/* housekeep：空闲回收。不发 UDP 保活帧（ak7 里 01 05 是游戏数据，不是协议保活） */
static void *house_thread(void *arg)
{
    akd_udp_relay_t *r = (akd_udp_relay_t *)arg;
    struct timespec ts;

    while (1) {
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += AKD_UDP_KA_INTERVAL;

        pthread_mutex_lock(&r->mu);
        if (r->stop) {
            pthread_mutex_unlock(&r->mu);
            break;
        }
        pthread_cond_timedwait(&r->cv_stop, &r->mu, &ts);
        if (r->stop) {
            pthread_mutex_unlock(&r->mu);
            break;
        }
        for (akd_udp_sess_t *s = r->sess; s; s = s->next) {
            if (!s->closing && time(NULL) - s->last_up >= AKD_UDP_SESS_IDLE) {
                sess_shutdown(s);
            }
        }
        pthread_mutex_unlock(&r->mu);
    }
    return NULL;
}

/* sess_for：取（或建）目的地会话，并登记订阅。 */
static akd_udp_sess_t *sess_for(akd_udp_relay_t *r, akd_udp_client_t *cl,
                                const unsigned char ip[4], uint16_t port)
{
    char key[AKD_UDP_KEY_SIZE];
    pthread_attr_t attr;
    akd_udp_sess_t *s = NULL;
    bool subscribed = false;

    snprintf(key, sizeof(key), "%u.%u.%u.%u:%u",
             ip[0], ip[1], ip[2], ip[3], (unsigned)port);

    pthread_mutex_lock(&r->mu);
    for (akd_udp_sess_t *it = r->sess; it; it = it->next) {
        if (strcmp(it->key, key) == 0) {
            s = it;
            break;
        }
    }
    /* 已回收的会话：先 join 旧 pump 再重建（同一目的地重新有包） */
    if (s && s->closing) {
        akd_udp_sess_t **pp = &r->sess;
        while (*pp && *pp != s) {
            pp = &(*pp)->next;
        }
        if (*pp) {
            *pp = s->next;
        }
        pthread_mutex_unlock(&r->mu);
        if (s->pump_started) {
            pthread_join(s->pump_tid, NULL);
        }
        free(s->subs);
        free(s);
        pthread_mutex_lock(&r->mu);
        s = NULL;
    }

    if (!s) {
        struct sockaddr_in node_addr;
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) {
            pthread_mutex_unlock(&r->mu);
            return NULL;
        }
        memset(&node_addr, 0, sizeof(node_addr));
        node_addr.sin_family = AF_INET;
        node_addr.sin_addr = r->node;
        node_addr.sin_port = htons((uint16_t)AKD_UDP_PLANE_PORT);
        if (connect(fd, (struct sockaddr *)&node_addr, sizeof(node_addr)) != 0) {
            close(fd);
            pthread_mutex_unlock(&r->mu);
            return NULL;
        }

        s = (akd_udp_sess_t *)calloc(1, sizeof(*s));
        if (!s) {
            close(fd);
            pthread_mutex_unlock(&r->mu);
            return NULL;
        }
        s->relay = r;
        s->fd = fd;
        memcpy(s->ip, ip, 4);
        s->port = port;
        sess_id(s->sess, ip, port);
        snprintf(s->key, sizeof(s->key), "%s", key);
        s->last_up = time(NULL);
        s->next = r->sess;
        r->sess = s;

        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, AKD_UDP_STACK_SIZE);
        if (pthread_create(&s->pump_tid, &attr, pump_thread, s) == 0) {
            s->pump_started = true;
        } else {
            s->pump_started = false;
            sess_shutdown(s);
        }
        pthread_attr_destroy(&attr);
    }

    for (akd_udp_sub_t *sub = s->subs; sub; sub = sub->next) {
        if (sub->cl == cl) {
            subscribed = true;
            break;
        }
    }
    if (!subscribed && !s->closing) {
        akd_udp_sub_t *sub = (akd_udp_sub_t *)calloc(1, sizeof(*sub));
        if (sub) {
            sub->cl = cl;
            sub->next = s->subs;
            s->subs = sub;
        }
    }
    pthread_mutex_unlock(&r->mu);
    return s->closing ? NULL : s;
}

/* ---------------------------------------------------------------- relay 生命周期 */

static akd_udp_relay_t *relay_get(akd_ctx_t *ctx)
{
    akd_udp_relay_t *r;

    pthread_mutex_lock(&ctx->udp_relay_mu);
    r = (akd_udp_relay_t *)ctx->udp_relay;
    pthread_mutex_unlock(&ctx->udp_relay_mu);
    return r;
}

/* relay_destroy：refs 归零后调用。此时 stop=true、ctx 已摘句柄、house 已退出、无 client。 */
static void relay_destroy(akd_udp_relay_t *r)
{
    akd_udp_sess_t *s = r->sess;
    akd_udp_client_t *cl;

    while (s) {
        akd_udp_sess_t *next = s->next;
        sess_shutdown(s);
        if (s->pump_started) {
            pthread_join(s->pump_tid, NULL);
        }
        for (akd_udp_sub_t *sub = s->subs; sub; ) {
            akd_udp_sub_t *sn = sub->next;
            free(sub);
            sub = sn;
        }
        free(s);
        s = next;
    }

    cl = r->clients;
    while (cl) {
        akd_udp_client_t *next = cl->next;
        for (int i = 0; i < AKD_UDP_DGRAM_QUEUE; i++) {
            free(cl->q[i].data);
        }
        pthread_cond_destroy(&cl->cv);
        pthread_mutex_destroy(&cl->mu);
        free(cl);
        cl = next;
    }

    if (r->house_started) {
        pthread_join(r->house_tid, NULL);
    }
    pthread_cond_destroy(&r->cv_stop);
    pthread_mutex_destroy(&r->mu);
    free(r);
}

static void relay_put(akd_udp_relay_t *r)
{
    if (__sync_sub_and_fetch(&r->refs, 1) == 0) {
        relay_destroy(r);
    }
}

/* 唤醒所有阻塞的 client recv 与 housekeep，让它们尽快退出（不持 r->mu 时不安全，
 * 故调用方在持 r->mu 的情况下逐个打信号） */
static void relay_wake_all_locked(akd_udp_relay_t *r)
{
    pthread_cond_broadcast(&r->cv_stop);
    for (akd_udp_sess_t *s = r->sess; s; s = s->next) {
        sess_shutdown(s);
    }
    for (akd_udp_client_t *cl = r->clients; cl; cl = cl->next) {
        pthread_mutex_lock(&cl->mu);
        pthread_cond_broadcast(&cl->cv);
        pthread_mutex_unlock(&cl->mu);
    }
}

int akd_udp_relay_init(akd_ctx_t *ctx)
{
    struct in_addr node;
    akd_udp_relay_t *r;
    akd_udp_relay_t *old = NULL;
    unsigned char token[4];
    pthread_attr_t attr;

    if (!ctx->accel.running || ctx->accel.node_ip[0] == '\0' ||
        ctx->accel.socks_pass[0] == '\0') {
        return -1;
    }
    if (token_from_password(ctx->accel.socks_pass, token) != 0) {
        /* 密码是 verify 下发的敏感凭据，绝不写进日志；只记失败事实 */
        akd_log(ctx, "udp: UDP token 非法（verify 密码非十进制数字，内容已隐去）");
        return -1;
    }
    if (inet_pton(AF_INET, ctx->accel.node_ip, &node) != 1) {
        akd_log(ctx, "udp: 节点地址非 IPv4：%s", ctx->accel.node_ip);
        return -1;
    }

    r = (akd_udp_relay_t *)calloc(1, sizeof(*r));
    if (!r) {
        return -1;
    }
    pthread_mutex_init(&r->mu, NULL);
    pthread_cond_init(&r->cv_stop, NULL);
    r->ctx = ctx;
    r->node = node;
    memcpy(r->token, token, 4);
    r->refs = 1;                /* ctx 持有 */

    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, AKD_UDP_STACK_SIZE);
    if (pthread_create(&r->house_tid, &attr, house_thread, r) == 0) {
        r->house_started = true;
    }
    pthread_attr_destroy(&attr);

    pthread_mutex_lock(&ctx->udp_relay_mu);
    old = (akd_udp_relay_t *)ctx->udp_relay;
    ctx->udp_relay = r;
    pthread_mutex_unlock(&ctx->udp_relay_mu);

    if (old) {
        old->stop = true;
        pthread_mutex_lock(&old->mu);
        relay_wake_all_locked(old);
        pthread_mutex_unlock(&old->mu);
        relay_put(old);
    }

    akd_log(ctx, "udp: 私有帧数据面就绪 node=%s:%d token=%02x%02x%02x%02x",
            ctx->accel.node_ip, AKD_UDP_PLANE_PORT,
            token[0], token[1], token[2], token[3]);
    return 0;
}

void akd_udp_relay_close(akd_ctx_t *ctx)
{
    akd_udp_relay_t *r;

    pthread_mutex_lock(&ctx->udp_relay_mu);
    r = (akd_udp_relay_t *)ctx->udp_relay;
    ctx->udp_relay = NULL;
    pthread_mutex_unlock(&ctx->udp_relay_mu);
    if (!r) {
        return;
    }

    r->stop = true;
    pthread_mutex_lock(&r->mu);
    relay_wake_all_locked(r);
    pthread_mutex_unlock(&r->mu);
    relay_put(r);               /* 释放 ctx 的引用；仍有 client 时等它们自己 put */
}

bool akd_udp_relay_ready(akd_ctx_t *ctx)
{
    akd_udp_relay_t *r = relay_get(ctx);
    return r != NULL && !r->stop;
}

const char *akd_udp_relay_note(akd_ctx_t *ctx)
{
    akd_udp_relay_t *r = relay_get(ctx);

    if (r && !r->stop) {
        return "私有帧 a5 5a 数据面已就绪（节点 UDP 9999，内层游戏载荷原样透传）";
    }
    if (!ctx->accel.socks_pass[0]) {
        return "verify 未下发节点密码，无法生成 UDP token";
    }
    return "UDP 私有帧数据面未就绪";
}

/* ---------------------------------------------------------------- 客户端 API */

akd_udp_client_t *akd_udp_client_new(akd_ctx_t *ctx)
{
    akd_udp_relay_t *r = relay_get(ctx);
    akd_udp_client_t *cl;

    if (!r || r->stop) {
        return NULL;
    }
    cl = (akd_udp_client_t *)calloc(1, sizeof(*cl));
    if (!cl) {
        return NULL;
    }
    cl->relay = r;
    pthread_mutex_init(&cl->mu, NULL);
    pthread_cond_init(&cl->cv, NULL);

    pthread_mutex_lock(&r->mu);
    cl->next = r->clients;
    r->clients = cl;
    __sync_add_and_fetch(&r->refs, 1);
    pthread_mutex_unlock(&r->mu);
    return cl;
}

void akd_udp_client_wakeup(akd_udp_client_t *cl)
{
    if (!cl) {
        return;
    }
    pthread_mutex_lock(&cl->mu);
    cl->closing = true;
    pthread_cond_broadcast(&cl->cv);
    pthread_mutex_unlock(&cl->mu);
}

void akd_udp_client_free(akd_ctx_t *ctx, akd_udp_client_t *cl)
{
    akd_udp_relay_t *r;

    (void)ctx;
    if (!cl) {
        return;
    }
    r = cl->relay;
    if (!r) {
        free(cl);
        return;
    }

    pthread_mutex_lock(&r->mu);
    {
        akd_udp_client_t **pp = &r->clients;
        while (*pp && *pp != cl) {
            pp = &(*pp)->next;
        }
        if (*pp) {
            *pp = cl->next;
        }
        for (akd_udp_sess_t *s = r->sess; s; s = s->next) {
            akd_udp_sub_t **sp = &s->subs;
            while (*sp) {
                if ((*sp)->cl == cl) {
                    akd_udp_sub_t *tmp = *sp;
                    *sp = tmp->next;
                    free(tmp);
                } else {
                    sp = &(*sp)->next;
                }
            }
        }
    }
    pthread_mutex_unlock(&r->mu);

    pthread_mutex_lock(&cl->mu);
    cl->closing = true;
    for (int i = 0; i < AKD_UDP_DGRAM_QUEUE; i++) {
        free(cl->q[i].data);
        cl->q[i].data = NULL;
    }
    cl->count = 0;
    pthread_cond_broadcast(&cl->cv);
    pthread_mutex_unlock(&cl->mu);

    pthread_cond_destroy(&cl->cv);
    pthread_mutex_destroy(&cl->mu);
    free(cl);
    relay_put(r);
}

int akd_udp_send(akd_ctx_t *ctx, akd_udp_client_t *cl,
                 const unsigned char ip[4], uint16_t port,
                 const unsigned char *payload, size_t len)
{
    akd_udp_relay_t *r = relay_get(ctx);
    akd_udp_sess_t *s;
    unsigned char *frame;
    size_t frame_len;
    bool first;
    ssize_t w;

    if (!r || r->stop || !cl) {
        return -1;
    }
    if (!payload || len == 0 || len > 65535 - AKD_UDP_OUTER_UP_HDR) {
        return -1;
    }

    s = sess_for(r, cl, ip, port);
    if (!s) {
        return -1;
    }
    s->last_up = time(NULL);

    first = !s->joined;
    frame_len = AKD_UDP_OUTER_UP_HDR + len;
    frame = (unsigned char *)malloc(frame_len);
    if (!frame) {
        return -1;
    }
    outer_up(frame, r->token, s->sess, payload, len, first);
    w = send(s->fd, frame, frame_len, 0);
    free(frame);
    if (w < 0) {
        return -1;
    }

    __atomic_fetch_add(&ctx->accel.bytes_up, (unsigned long long)len,
                       __ATOMIC_RELAXED);
    if (first) {
        s->joined = true;
        akd_log(ctx, "udp: 会话建立 %u.%u.%u.%u:%u 首帧 %dB [8]=0x41",
                ip[0], ip[1], ip[2], ip[3], (unsigned)port, (int)len);
    }
    return 0;
}

int akd_udp_recv(akd_ctx_t *ctx, akd_udp_client_t *cl, akd_udp_dgram_t *out)
{
    (void)ctx;
    if (!cl || !out) {
        return -1;
    }

    pthread_mutex_lock(&cl->mu);
    while (cl->count == 0 && !cl->closing) {
        pthread_cond_wait(&cl->cv, &cl->mu);
    }
    if (cl->count == 0) {
        pthread_mutex_unlock(&cl->mu);
        return -1;                 /* 关联已关闭 */
    }
    *out = cl->q[cl->head];
    cl->head = (cl->head + 1) % AKD_UDP_DGRAM_QUEUE;
    cl->count--;
    pthread_mutex_unlock(&cl->mu);
    return 0;
}

void akd_udp_dgram_free(akd_udp_dgram_t *d)
{
    if (d) {
        free(d->data);
        d->data = NULL;
        d->len = 0;
    }
}
