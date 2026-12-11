/*
 * split.c - OpenWrt 设备分流/引流（对齐 wincore divert_linux.go / tun.go）
 *
 * 设计来源（Go 版已在 Windows 侧验证、并在 Linux 后端落地过同款命令）：
 *
 *  Windows 端按 process_name 只把游戏进程捞进隧道；OpenWrt 没有进程概念，
 *  改为按「源设备 IP」打标引流。入口固定 br-lan，只处理已绑定设备，
 *  路由器自身与其它设备完全不受影响。
 *
 *  两条数据面，按优先级：
 *    tun      nft 打标 -> ip rule -> akd0 -> tun2socks -> 本地 SOCKS5
 *             TCP/UDP/ICMP 全覆盖；主机联机对战（UDP）必须走这条。
 *    redirect nft REDIRECT -> redsocks -> 本地 SOCKS5
 *             只有 TCP。缺 kmod-tun/tun2socks 时回落，并如实告知。
 *
 *  关键约束（Go 版踩过的坑，C 版必须保留）：
 *    1) DNS(udp 53) 留在本地 dnsmasq —— 先解析出真实游戏服务器 IP 再整机进隧道，
 *       DNS 也进隧道会被节点按「非游戏流量」拒掉；
 *    2) 到节点自身的流量 return，否则 tun2socks 出站被自己再抓一次形成回环；
 *    3) MTU 压到 1400（UDP 无 MSS 钳制，MTU 不对就是丢包卡顿）；
 *    4) 能力探测只读无副作用 —— status 轮询路径也会调用，绝不在探测里改系统。
 */
#define _GNU_SOURCE
#include "akd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define AKD_NFT_TABLE   "akdproxy"
#define AKD_TUN_DEV     "akd0"
#define AKD_TUN_SUBNET  "198.18.0.1/15"
#define AKD_TUN_MTU     1400
#define AKD_ROUTE_TABLE 100
#define AKD_FW_MARK     1
#define AKD_TUN_LOG     "/tmp/akd_tun2socks.log"
#define AKD_TUN2SOCKS_BIN "/usr/libexec/akd-tun2socks"
#define AKD_TUN2SOCKS_PID "/tmp/akd_tun2socks.pid"
#define AKD_REDSOCKS_CONF "/tmp/akd_redsocks.conf"

/* 最近一次下发结论。自有锁，避免和 ctx->lock 形成锁环（status 轮询会读）。 */
static pthread_mutex_t g_split_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_mode[32] = {0};
static char g_plane[32] = {0};
static char g_note[AKD_STR] = {0};
static char g_dev_ip[64] = {0};

static bool file_exists(const char *p)
{
    return p && access(p, F_OK) == 0;
}

/* PATH 扫描，避免 fork；探测在 status 轮询路径上，必须便宜 */
static bool has_binary(const char *name)
{
    const char *path = getenv("PATH");
    char buf[AKD_URL] = {0};
    char cand[AKD_URL] = {0};
    char *save = NULL;
    if (!path || !*path) return false;
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *dir = strtok_r(buf, ":", &save); dir; dir = strtok_r(NULL, ":", &save)) {
        snprintf(cand, sizeof(cand), "%s/%s", dir[0] ? dir : ".", name);
        if (access(cand, X_OK) == 0) return true;
    }
    return false;
}

/* 优先用随 akd 包发布的私有二进制；PATH 中的 tun2socks 只作回退。
 * 返回的是执行命令，而不是展示文案：绝对路径保证不会误用同名脚本。 */
static const char *tun2socks_bin(void)
{
    if (access(AKD_TUN2SOCKS_BIN, X_OK) == 0)
        return AKD_TUN2SOCKS_BIN;
    if (has_binary("tun2socks"))
        return "tun2socks";
    return NULL;
}

static int run_cmd_quiet(const char *cmd)
{
    /* 命令全部由 akd 内部拼装；dev_ip/node_ip 在下发前经 inet_pton 校验，
     * lan_iface/dns_set_name 在配置层限定为接口名/集合名字符，防止注入。 */
    char buf[2048];
    snprintf(buf, sizeof(buf), "%s >/dev/null 2>&1", cmd);
    return system(buf);
}

static bool valid_ipv4(const char *s)
{
    struct in_addr a;
    return s && inet_pton(AF_INET, s, &a) == 1;
}

static int divert_port(akd_ctx_t *ctx)
{
    return ctx->cfg.socks_port > 0 ? ctx->cfg.socks_port + 1 : 12345;
}

/* ---------------------------------------------------------------- 能力探测 */

bool akd_split_caps(akd_ctx_t *ctx, char *note, size_t note_size)
{
    (void)ctx;
    bool root = (geteuid() == 0);
    bool tun_dev, t2s_ok, nft, ip, redsocks;

    if (note && note_size) note[0] = '\0';
    if (!root) {
        if (note) snprintf(note, note_size, "需要 root 权限才能下发 nft 引流规则");
        return false;
    }
    nft = has_binary("nft");
    if (!nft) {
        if (note) snprintf(note, note_size, "未找到 nft（需要 fw4 / nftables）");
        return false;
    }
    tun_dev = file_exists("/dev/net/tun");
    t2s_ok = (tun2socks_bin() != NULL);
    ip = has_binary("ip");
    redsocks = has_binary("redsocks");

    if (tun_dev && t2s_ok && ip) {
        if (note) snprintf(note, note_size, "ok: tun（TCP+UDP 全覆盖，支持主机 UDP 联机）");
        return true;
    }
    if (redsocks) {
        if (note) snprintf(note, note_size,
                           "ok: redirect（仅 TCP；内置 tun2socks 不可用，主机 UDP 联机不会被加速）");
        return true;
    }
    if (note) snprintf(note, note_size,
                       "缺少 tun2socks / redsocks（请安装内置 tun2socks 的 akd 包，或自行提供 redsocks）");
    return false;
}

/* ---------------------------------------------------------------- TUN 数据面 */

static int start_tun2socks(akd_ctx_t *ctx)
{
    char cmd[AKD_URL] = {0};
    const char *bin = tun2socks_bin();

    if (!bin) return -1;

    /* 幂等：先停旧进程（上次异常退出残留）。
     * 私有路径的进程名是 akd-tun2socks，旧版外部进程名是 tun2socks，两者都清。 */
    run_cmd_quiet("killall akd-tun2socks 2>/dev/null");
    run_cmd_quiet("killall tun2socks 2>/dev/null");

    /* $! 是后台进程 PID；写 PID 文件，停止时精确 kill，不再误伤其它进程。 */
    snprintf(cmd, sizeof(cmd),
             "kill $(cat %s 2>/dev/null) 2>/dev/null; "
             "%s -device tun://%s -proxy socks5://127.0.0.1:%d -loglevel warn >%s 2>&1 & echo $! > %s",
             AKD_TUN2SOCKS_PID, bin, AKD_TUN_DEV, ctx->cfg.socks_port,
             AKD_TUN_LOG, AKD_TUN2SOCKS_PID);
    if (system(cmd) != 0) return -1;

    /* 等设备出现（tun2socks 建设备需要一点时间） */
    for (int i = 0; i < 30; i++) {
        snprintf(cmd, sizeof(cmd), "ip link show %s", AKD_TUN_DEV);
        if (run_cmd_quiet(cmd) == 0) return 0;
        usleep(100000);
    }
    return -1;
}

static int apply_tun(akd_ctx_t *ctx, const char *dev_ip, const char *node_ip)
{
    char cmds[16][512];
    int n = 0;

    if (start_tun2socks(ctx) != 0) {
        akd_log(ctx, "split: tun2socks 未能启动（设备 %s 未出现）", AKD_TUN_DEV);
        return -1;
    }

    /* 配 tun 设备：MTU 1400（UDP 无 MSS 钳制） */
    snprintf(cmds[n++], sizeof(cmds[0]), "ip link set dev %s mtu %d", AKD_TUN_DEV, AKD_TUN_MTU);
    snprintf(cmds[n++], sizeof(cmds[0]), "ip addr replace %s dev %s", AKD_TUN_SUBNET, AKD_TUN_DEV);
    snprintf(cmds[n++], sizeof(cmds[0]), "ip link set dev %s up", AKD_TUN_DEV);

    /* nft 打标 + 策略路由 */
    /* nft delete table 在表不存在时返回非 0（Go 版用 tolerateMissing 容忍），
     * 用 `|| true` 兜住，否则首次下发会被这个幂等清理命令误判为失败。 */
    snprintf(cmds[n++], sizeof(cmds[0]), "nft delete table inet %s 2>/dev/null || true", AKD_NFT_TABLE);
    snprintf(cmds[n++], sizeof(cmds[0]), "nft add table inet %s", AKD_NFT_TABLE);
    snprintf(cmds[n++], sizeof(cmds[0]),
             "nft 'add chain inet %s pre { type filter hook prerouting priority mangle; policy accept; }'",
             AKD_NFT_TABLE);
    if (node_ip && *node_ip) {
        snprintf(cmds[n++], sizeof(cmds[0]),
                 "nft add rule inet %s pre iifname \"%s\" ip saddr %s ip daddr %s return",
                 AKD_NFT_TABLE, ctx->cfg.lan_iface, dev_ip, node_ip);
    }
    snprintf(cmds[n++], sizeof(cmds[0]),
             "nft add rule inet %s pre iifname \"%s\" ip saddr %s udp dport 53 return",
             AKD_NFT_TABLE, ctx->cfg.lan_iface, dev_ip);
    snprintf(cmds[n++], sizeof(cmds[0]),
             "nft add rule inet %s pre iifname \"%s\" ip saddr %s meta mark set %#x",
             AKD_NFT_TABLE, ctx->cfg.lan_iface, dev_ip, AKD_FW_MARK);
    snprintf(cmds[n++], sizeof(cmds[0]),
             "ip rule del fwmark %#x table %d 2>/dev/null; ip rule add fwmark %#x table %d",
             AKD_FW_MARK, AKD_ROUTE_TABLE, AKD_FW_MARK, AKD_ROUTE_TABLE);
    snprintf(cmds[n++], sizeof(cmds[0]), "ip route replace default dev %s table %d",
             AKD_TUN_DEV, AKD_ROUTE_TABLE);

    for (int i = 0; i < n; i++) {
        if (run_cmd_quiet(cmds[i]) != 0) {
            akd_log(ctx, "split: TUN 规则下发失败：%s", cmds[i]);
            return -1;
        }
    }
    return 0;
}

/* ---------------------------------------------------------------- REDIRECT 数据面 */

static int apply_redirect(akd_ctx_t *ctx, const char *dev_ip, const char *node_ip)
{
    char cmds[8][512];
    int n = 0;
    int dport = divert_port(ctx);

    FILE *fp = fopen(AKD_REDSOCKS_CONF, "w");
    if (!fp) {
        akd_log(ctx, "split: 写 %s 失败: %s", AKD_REDSOCKS_CONF, strerror(errno));
        return -1;
    }
    fprintf(fp,
        "base {\n"
        " log_debug = off;\n"
        " log_info = off;\n"
        " daemon = on;\n"
        " redirector = iptables;\n"
        "}\n"
        "redsocks {\n"
        " local_ip = 127.0.0.1;\n"
        " local_port = %d;\n"
        " ip = 127.0.0.1;\n"
        " port = %d;\n"
        " type = socks5;\n"
        "}\n",
        dport, ctx->cfg.socks_port);
    fclose(fp);

    run_cmd_quiet("killall redsocks 2>/dev/null");
    if (system("redsocks -c " AKD_REDSOCKS_CONF) != 0) {
        akd_log(ctx, "split: redsocks 启动失败");
        return -1;
    }

    snprintf(cmds[n++], sizeof(cmds[0]), "nft delete table inet %s 2>/dev/null || true", AKD_NFT_TABLE);
    snprintf(cmds[n++], sizeof(cmds[0]), "nft add table inet %s", AKD_NFT_TABLE);
    snprintf(cmds[n++], sizeof(cmds[0]),
             "nft 'add chain inet %s pre { type nat hook prerouting priority -100; policy accept; }'",
             AKD_NFT_TABLE);
    if (node_ip && *node_ip) {
        snprintf(cmds[n++], sizeof(cmds[0]),
                 "nft add rule inet %s pre iifname \"%s\" ip saddr %s ip daddr %s return",
                 AKD_NFT_TABLE, ctx->cfg.lan_iface, dev_ip, node_ip);
    }
    snprintf(cmds[n++], sizeof(cmds[0]),
             "nft add rule inet %s pre iifname \"%s\" ip saddr %s tcp dport != 53 redirect to :%d",
             AKD_NFT_TABLE, ctx->cfg.lan_iface, dev_ip, dport);

    for (int i = 0; i < n; i++) {
        if (run_cmd_quiet(cmds[i]) != 0) {
            akd_log(ctx, "split: REDIRECT 规则下发失败：%s", cmds[i]);
            return -1;
        }
    }
    return 0;
}

/* ---------------------------------------------------------------- 对外 API */

int akd_split_apply(akd_ctx_t *ctx, const char *dev_ip, const char *node_ip,
                    char *mode, size_t mode_size, char *plane, size_t plane_size,
                    char *note, size_t note_size)
{
    if (mode && mode_size) mode[0] = '\0';
    if (plane && plane_size) plane[0] = '\0';
    if (note && note_size) note[0] = '\0';

    if (!ctx->cfg.enable_split) {
        if (mode) snprintf(mode, mode_size, "off");
        if (note) snprintf(note, note_size, "分流已在配置中关闭");
        return 0;
    }
    if (!valid_ipv4(dev_ip)) {
        /* 绑了设备但解析不到 IP：如实报计划态，绝不能当成「不限制来源」——
         * 那等于同网段谁都能蹭隧道（Go 版 applyDivert 明确拒绝这种情况）。 */
        if (mode) snprintf(mode, mode_size, "planned");
        if (note) snprintf(note, note_size,
                           "设备当前 IP 不可用（%s）——主机可能未开机或不在 ARP 表，导流暂未下发",
                           dev_ip && *dev_ip ? dev_ip : "空");
        pthread_mutex_lock(&g_split_lock);
        snprintf(g_mode, sizeof(g_mode), "planned");
        g_plane[0] = '\0';
        snprintf(g_note, sizeof(g_note), "%s", note ? note : "");
        g_dev_ip[0] = '\0';
        pthread_mutex_unlock(&g_split_lock);
        return 0;
    }

    bool root = (geteuid() == 0);
    bool nft = has_binary("nft");
    bool tun_ok = root && nft && has_binary("ip") &&
                  file_exists("/dev/net/tun") && tun2socks_bin() != NULL;
    bool redirect_ok = root && nft && has_binary("redsocks");

    const char *use_mode = "planned";
    const char *use_plane = "";
    char use_note[AKD_STR] = {0};

    if (tun_ok && apply_tun(ctx, dev_ip, node_ip) == 0) {
        use_mode = "active";
        use_plane = "tun";
        snprintf(use_note, sizeof(use_note),
                 "已把 %s 的整机流量（TCP/UDP）导入加速隧道", dev_ip);
    } else if (redirect_ok && apply_redirect(ctx, dev_ip, node_ip) == 0) {
        use_mode = "active";
        use_plane = "redirect";
        snprintf(use_note, sizeof(use_note),
                 "已把 %s 的 TCP 流量导入加速隧道；主机 UDP 联机不受加速", dev_ip);
    } else {
        char capnote[256] = {0};
        akd_split_caps(ctx, capnote, sizeof(capnote));
        /* 不加"导流规则未生效"前缀：前端 toast 会统一加；两处都加会重复。 */
        snprintf(use_note, sizeof(use_note), "%s", capnote);
    }

    if (mode) snprintf(mode, mode_size, "%s", use_mode);
    if (plane) snprintf(plane, plane_size, "%s", use_plane);
    if (note) snprintf(note, note_size, "%s", use_note);

    pthread_mutex_lock(&g_split_lock);
    snprintf(g_mode, sizeof(g_mode), "%s", use_mode);
    snprintf(g_plane, sizeof(g_plane), "%s", use_plane);
    snprintf(g_note, sizeof(g_note), "%s", use_note);
    snprintf(g_dev_ip, sizeof(g_dev_ip), "%s", dev_ip);
    pthread_mutex_unlock(&g_split_lock);

    akd_log(ctx, "split: mode=%s plane=%s note=%s", use_mode, use_plane, use_note);
    return 0;
}

void akd_split_clear(akd_ctx_t *ctx)
{
    char cmd[256] = {0};

    /* 幂等：不存在也无所谓 */
    snprintf(cmd, sizeof(cmd), "nft delete table inet %s", AKD_NFT_TABLE);
    run_cmd_quiet(cmd);
    snprintf(cmd, sizeof(cmd),
             "while ip rule del fwmark %#x table %d 2>/dev/null; do :; done",
             AKD_FW_MARK, AKD_ROUTE_TABLE);
    run_cmd_quiet(cmd);
    snprintf(cmd, sizeof(cmd), "ip route flush table %d", AKD_ROUTE_TABLE);
    run_cmd_quiet(cmd);
    snprintf(cmd, sizeof(cmd), "ip link del %s 2>/dev/null", AKD_TUN_DEV);
    run_cmd_quiet(cmd);
    /* 先按 PID 精确停止我们启动的 tun2socks，再兜底清掉旧版/残留进程。 */
    run_cmd_quiet("kill $(cat " AKD_TUN2SOCKS_PID " 2>/dev/null) 2>/dev/null");
    unlink(AKD_TUN2SOCKS_PID);
    run_cmd_quiet("killall akd-tun2socks 2>/dev/null");
    run_cmd_quiet("killall tun2socks 2>/dev/null");
    run_cmd_quiet("killall redsocks 2>/dev/null");
    unlink(AKD_REDSOCKS_CONF);

    pthread_mutex_lock(&g_split_lock);
    g_mode[0] = '\0';
    g_plane[0] = '\0';
    g_note[0] = '\0';
    g_dev_ip[0] = '\0';
    pthread_mutex_unlock(&g_split_lock);

    if (ctx) akd_log(ctx, "split: 引流规则已清理");
}

void akd_split_status(akd_ctx_t *ctx, json_object *out)
{
    char capnote[256] = {0};
    bool caps = akd_split_caps(ctx, capnote, sizeof(capnote));

    json_object_object_add(out, "enabled", json_object_new_boolean(ctx->cfg.enable_split));
    json_object_object_add(out, "caps", json_object_new_boolean(caps));
    json_object_object_add(out, "caps_note", json_object_new_string(capnote));
    json_object_object_add(out, "lan_iface", json_object_new_string(ctx->cfg.lan_iface));

    pthread_mutex_lock(&g_split_lock);
    json_object_object_add(out, "mode", json_object_new_string(g_mode));
    json_object_object_add(out, "plane", json_object_new_string(g_plane));
    json_object_object_add(out, "note", json_object_new_string(g_note));
    json_object_object_add(out, "device_ip", json_object_new_string(g_dev_ip));
    pthread_mutex_unlock(&g_split_lock);
}
