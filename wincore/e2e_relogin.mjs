import { readFileSync } from "node:fs";

const BASE = "http://127.0.0.1:8099";
const state = JSON.parse(readFileSync("data/state.json", "utf8"));
const phone = state.session?.account || "13983135974";
const CODE = process.argv[2] || "434193";

async function j(method, path, body) {
  const r = await fetch(BASE + path, {
    method,
    headers: body ? { "content-type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(90000),
  });
  let d = null;
  try { d = await r.json(); } catch { d = { raw: "non-json" }; }
  return { status: r.status, data: d };
}

console.log("phone:", phone, "code:", CODE.slice(0, 2) + "****");

// 1) 验证码登录（持有活会话，踢掉官方客户端）
let r = await j("POST", "/api/login/phone", { phone, code: CODE });
console.log("[1] login:", JSON.stringify(r.data).slice(0, 300));
if (!r.data?.ok) { console.log("LOGIN FAILED — 停止"); process.exit(1); }

// 2) 会话状态
r = await j("GET", "/api/status");
const d = r.data?.data || {};
console.log("[2] status: session=", JSON.stringify(d.session), "| left_minute=", d.account?.left_minute);

// 3) 游戏名（sign 需要精确 gameName）
r = await j("GET", "/api/games");
const games = r.data?.data || [];
const g51 = games.find((g) => Number(g.id ?? g.game_id) === 51);
const gameName = g51?.name || g51?.game_name || "绝地求生";
console.log("[3] game51:", g51 ? JSON.stringify(g51).slice(0, 100) : "not found", "| name=", gameName);

// 4) 决定性实验：活会话 + 免费窗口内直打普通线路
r = await j("GET", "/api/node/list?game_id=51&area_id=69&line=normal");
console.log("[4] normal line ok=", r.data?.ok, "| msg=", r.data?.message || "-");
let nodes = r.data?.data || [];
if (Array.isArray(nodes)) {
  console.log("    节点数:", nodes.length);
  if (nodes[0]) console.log("    首节点:", JSON.stringify(nodes[0]).slice(0, 300));
} else {
  console.log("    raw:", JSON.stringify(r.data).slice(0, 300));
}

// 5) 若拿到节点 → 开始加速（顺带验证 sign 实现）
if (Array.isArray(nodes) && nodes.length) {
  const n = nodes[0];
  const nodeID = Number(n.node_id ?? n.id ?? n.nodeId ?? 0);
  r = await j("POST", "/api/accel/start", {
    game_id: 51,
    area_id: 69,
    node_id: nodeID,
    game_name: gameName,
    area_name: n.area_name || "",
    line: "normal",
  });
  console.log("[5] accel/start ok=", r.data?.ok, "| msg=", r.data?.message || "-", "| data=", JSON.stringify(r.data?.data || {}).slice(0, 250));
  if (r.data?.ok) {
    await new Promise((s) => setTimeout(s, 3000));
    const s2 = (await j("GET", "/api/status")).data?.data || {};
    console.log("[6] running:", JSON.stringify({
      running: s2.accel?.running, socks_port: s2.accel?.socks_port,
      node_ip: s2.accel?.node_ip, up: s2.accel?.bytes_up, down: s2.accel?.bytes_down,
    }));
    await j("POST", "/api/accel/stop", {});
    console.log("[7] accel stopped");
  }
}
console.log("DONE");
