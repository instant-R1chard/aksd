# -*- coding: utf-8 -*-
"""C 版 akd UDP relay 移植静态校验（本机无 C 编译器时的替代验证）"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
AKD = os.path.normpath(os.path.join(ROOT, "..", "src", "akd"))
FW = os.path.normpath(os.path.join(AKD, "..", ".."))

fail = 0


def report(ok, label, detail=""):
    global fail
    if ok:
        print("[OK]   %s %s" % (label, detail))
    else:
        print("[FAIL] %s %s" % (label, detail))
        fail += 1


def balanced(path):
    """忽略注释/字符串/字符字面量后检查 () [] {} 是否平衡"""
    with open(path, encoding="utf-8", errors="ignore") as f:
        s = f.read()
    stack = []
    pairs = {")": "(", "]": "[", "}": "{"}
    i, line, n = 0, 1, len(s)
    while i < n:
        c = s[i]
        if c == "\n":
            line += 1
        if c == "/" and i + 1 < n and s[i + 1] == "/":
            j = s.find("\n", i + 2)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and s[i + 1] == "*":
            j = s.find("*/", i + 2)
            if j < 0:
                return False, "未闭合块注释 (line %d)" % line
            line += s[i:j + 2].count("\n")
            i = j + 2
            continue
        if c == '"':
            i += 1
            while i < n:
                if s[i] == "\\":
                    i += 2
                    continue
                if s[i] == '"':
                    i += 1
                    break
                if s[i] == "\n":
                    line += 1
                i += 1
            continue
        if c == "'":
            i += 1
            while i < n:
                if s[i] == "\\":
                    i += 2
                    continue
                if s[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        if c in "([{":
            stack.append((c, line))
        elif c in ")]}":
            if not stack or stack[-1][0] != pairs[c]:
                return False, "括号不匹配 '%s' (line %d)" % (c, line)
            stack.pop()
        i += 1
    if stack:
        return False, "未闭合 '%s' (line %d)" % stack[-1]
    return True, ""


print("=== 1. 括号平衡 ===")
targets = ["include/akd.h", "src/udp.c", "src/socks5.c", "src/accel.c",
           "src/main.c", "CMakeLists.txt"]
for rel in targets:
    p = os.path.join(AKD, rel)
    ok, detail = balanced(p)
    report(ok, rel, detail)

print("\n=== 2. UDP API 声明/定义一致 ===")
with open(os.path.join(AKD, "include/akd.h"), encoding="utf-8") as f:
    header = f.read()
decls = sorted(set(re.findall(r"\b(akd_udp_\w+)\s*\(", header)))
sources = ""
for fn in os.listdir(os.path.join(AKD, "src")):
    if fn.endswith(".c"):
        with open(os.path.join(AKD, "src", fn), encoding="utf-8") as f:
            sources += f.read()
for name in decls:
    has_def = re.search(r"\b%s\s*\([^;{]*\)\s*\{" % name, sources, re.S) is not None
    report(has_def, name, "定义存在" if has_def else "缺少定义")

print("\n=== 3. Go 金标帧前 24 字节对齐 ===")
# ak7 首帧金标：a55a 0000 00af 0000 41 0000000000 84c5beed 169612b30dd7
gold = bytes.fromhex("a55a000000af000041000000000084c5beed169612b30dd7")
with open(os.path.join(AKD, "src", "udp.c"), encoding="utf-8") as f:
    uc = f.read()
checks = [
    ("magic a5 5a", "b[0] = 0xa5" in uc and "b[1] = 0x5a" in uc),
    ("首帧 0x41/后续 0x01", "b[8] = first ? 0x41 : 0x01" in uc),
    ("token @14:18", "memcpy(b + 14, token, 4)" in uc),
    ("sess  @18:24", "memcpy(b + 18, sess, 6)" in uc),
    ("outerUpHdr=24", "AKD_UDP_OUTER_UP_HDR  24" in header),
    ("outerDnHdr=20", "AKD_UDP_OUTER_DN_HDR  20" in header),
    ("up token uint32 BE", "out[0] = (unsigned char)(v >> 24)" in uc),
    ("sess port BE + IP", "memcpy(out + 2, ip, 4)" in uc),
    ("02 00 控制帧吞掉", "inner[0] == 0x02 && inner[1] == 0x00" in uc),
    ("90s 空闲回收", "AKD_UDP_SESS_IDLE    90" in uc),
    ("队列 128", "AKD_UDP_DGRAM_QUEUE  128" in uc),
]
for label, ok in checks:
    report(ok, label)
report(len(gold) == 24, "金标长度 24B", "")


def sim_outer_up(token, sess, inner, first):
    b = bytearray(24 + len(inner))
    b[0], b[1] = 0xa5, 0x5a
    total = 24 + len(inner)
    b[4] = (total >> 8) & 0xff
    b[5] = total & 0xff
    b[8] = 0x41 if first else 0x01
    b[14:18] = token
    b[18:24] = sess
    b[24:] = inner
    return bytes(b)


sim = sim_outer_up(bytes.fromhex("84c5beed"),
                   bytes.fromhex("169612b30dd7"), bytes(151), True)
report(sim[:24] == gold, "模拟 outer_up 首帧前24B vs ak7 金标")
report(sim[4:6] == b"\x00\xaf", "总长字段 24+151=175 (0x00af)")
sim2 = sim_outer_up(bytes.fromhex("84c5beed"),
                    bytes.fromhex("169612b30dd7"), bytes(151), False)
report(sim2[8] == 0x01, "后续帧 [8]=0x01")

print("\n=== 4. 接线检查 ===")
with open(os.path.join(AKD, "src", "socks5.c"), encoding="utf-8") as f:
    s5 = f.read()
report("if (cmd == 0x03)" in s5 and "handle_udp_associate" in s5,
       "socks5 UDP ASSOCIATE 分支")
report("akd_udp_send" in s5 and "akd_udp_recv" in s5,
       "socks5 数据面 send/recv 接入")
report("reply_assoc_addr" in s5, "socks5 BND 回复")
report("udp_source_ok" in s5, "socks5 来源校验")

with open(os.path.join(AKD, "src", "accel.c"), encoding="utf-8") as f:
    ac = f.read()
report("akd_udp_relay_init(ctx)" in ac, "accel 启动初始化 relay")
report("akd_udp_relay_close(ctx)" in ac, "accel 停止关闭 relay")
report('"supported"' in ac and "私有帧数据面就绪" in ac, "udp_verdict 真实结论")
report("akd_udp_relay_note(ctx)" in ac, "udp_note 说明接入")

with open(os.path.join(AKD, "src", "main.c"), encoding="utf-8") as f:
    mn = f.read()
report("pthread_mutex_init(&g_ctx.udp_relay_mu, NULL)" in mn, "udp_relay_mu 初始化")
report("pthread_mutex_destroy(&g_ctx.udp_relay_mu)" in mn, "udp_relay_mu 销毁")
report("akd_udp_relay_close(&g_ctx)" in mn, "退出时关闭数据面")

with open(os.path.join(AKD, "CMakeLists.txt"), encoding="utf-8") as f:
    cm = f.read()
report("src/udp.c" in cm, "CMakeLists 纳入 udp.c")

mk = os.path.join(FW, "openwrt", "akd", "Makefile")
if os.path.exists(mk):
    with open(mk, encoding="utf-8") as f:
        mf = f.read()
    report("$(PKG_BUILD_DIR)/src/*.c" in mf, "OpenWrt Makefile 通配 src/*.c（CI 自动纳入 udp.c）")
else:
    report(False, "OpenWrt Makefile 未找到", mk)

print("\n=== 5. status 字段契约未回归 ===")
report('"udp_verdict"' in ac and '"udp_note"' in ac, "accel status 保留 UDP 字段")
report('"forward_mode"' in ac and '"forward_plane"' in ac, "加速转发面字段保留")

print("\n=== 6. 64KB 栈线程内禁止大栈数组 ===")
report("unsigned char buf[AKD_UDP_RECV_BUF]" not in uc,
       "udp.c pump 无 65535B 栈数组")
report("malloc(AKD_UDP_RECV_BUF)" in uc, "udp.c pump 缓冲走堆")
report("unsigned char buf[UDP_RECV_BUF]" not in s5,
       "socks5.c 上行无 65535B 栈数组")
report("unsigned char out[10 + UDP_RECV_BUF]" not in s5,
       "socks5.c 下行无 65545B 栈数组")
report("malloc(UDP_RECV_BUF)" in s5, "socks5.c 上行缓冲走堆")
report("malloc(need)" in s5, "socks5.c 下行缓冲走堆")

print("\n=== 结果 ===")
print("FAILED=%d" % fail)
sys.exit(1 if fail else 0)
