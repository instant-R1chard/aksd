import { readFileSync } from "node:fs";

const BASE = "http://127.0.0.1:8099";
async function j(method, path, body) {
  const r = await fetch(BASE + path, {
    method,
    headers: body ? { "content-type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(120000),
  });
  let d = null;
  try { d = await r.json(); } catch { d = { raw: "non-json" }; }
  return d;
}

// 1) 游戏准确名称：game 51 不在默认 5 列表，直接取上游 yb_new_detail 已确认的值
const gameName = "PUBG绝地求生";
console.log("[1] game51 name =", gameName, "（来自 yb_new_detail 上游确认）");

// 2) 区服名（展示用，尽力而为）
let areaName = "";
try {
  const sv = await j("GET", "/api/game/servers?game_id=51");
  const areas = sv?.data || [];
  const a69 = (Array.isArray(areas) ? areas : areas?.list || []).find((a) => Number(a.id ?? a.area_id) === 69);
  if (a69) areaName = a69.name || a69.area_name || "";
  console.log("[2] area69 name =", areaName || "(未找到)");
} catch (e) { console.log("[2] servers 查询失败:", e.message); }

// 3) 开始加速（exip 线路，首节点 node_id=1 华东电信独享1）
console.log("[3] accel/start 提交中…");
const st = await j("POST", "/api/accel/start", {
  game_id: 51, area_id: 69, node_id: 1,
  game_name: gameName, area_name: areaName, line: "exip",
});
console.log("    ok=", st?.ok, "| msg=", st?.message || "-", "| data=", JSON.stringify(st?.data || {}).slice(0, 300));
if (!st?.ok) { console.log("ACCEL START FAILED — 结束"); process.exit(1); }

// 4) 状态确认
await new Promise((s) => setTimeout(s, 2500));
const s1 = (await j("GET", "/api/status"))?.data || {};
console.log("[4] running:", JSON.stringify({
  running: s1.accel?.running, socks_port: s1.accel?.socks_port, tcp_port: s1.accel?.tcp_port,
  node: s1.accel?.node_ip, game: s1.accel?.game_name, up: s1.accel?.bytes_up, down: s1.accel?.bytes_down,
}));

// 5) 流量验证：SOCKS5 → 公网出口 IP（加速前应为本地出口）
const socks = s1.accel?.socks_port;
if (socks) {
  const { execSync } = await import("node:child_process");
  try {
    const ip = execSync(`curl -s -m 25 --socks5h 127.0.0.1:${socks} http://127.0.0.1:0 2>/dev/null; curl -s -m 25 --socks5h 127.0.0.1:${socks} http://ifconfig.me/ip 2>&1`, { encoding: "utf8" }).trim();
    console.log("[5] 经 SOCKS 隧道出口 IP:", ip);
  } catch (e) { console.log("[5] 隧道流量测试异常:", e.message?.slice(0, 200)); }
  await new Promise((s) => setTimeout(s, 1500));
  const s2 = (await j("GET", "/api/status"))?.data || {};
  console.log("    流量统计: up=", s2.accel?.bytes_up, "down=", s2.accel?.bytes_down);
} else {
  console.log("[5] 无 socks_port，跳过流量验证");
}

// 6) 停止
const stop = await j("POST", "/api/accel/stop", {});
console.log("[6] accel/stop ok=", stop?.ok, "| msg=", stop?.message || "-");
const s3 = (await j("GET", "/api/status"))?.data || {};
console.log("    停止后 running=", s3.accel?.running);
console.log("DONE");
