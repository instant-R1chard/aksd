/**
 * AK 加速器 Windows 调试服务
 *
 * 与 OpenWrt 上的 akd 暴露完全相同的 REST 契约（见 src/akd/src/rpc.c），
 * 复用同一套 Web UI（src/akd/www）。差别仅在于本服务不实现 SOCKS5 数据面，
 * 因此用于在编译前校验登录 / 游戏 / 区服 / 节点 / 加速鉴权的真实接口行为。
 *
 * 启动：node debug/debug_server.js
 */
"use strict";

const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.AKD_PORT || 8080);
const DATA_DIR = path.join(__dirname, "data");
const STATE_FILE = path.join(DATA_DIR, "state.json");
const CONFIG_FILE = path.join(DATA_DIR, "config.json");
const WEB_DIR = path.resolve(__dirname, "..", "src", "akd", "www");

/* ------------------------------------------------------------ 配置 */

const DEFAULT_CONFIG = {
  client_type: "1",
  client_version: "2.0.3",
  channel_number: "1000",
  vid_hash: "",
  brand: "AK",
  net_bar_id: "0",
  app_flag: "0",
  socks_port: 1080,
  urls: {
    login_send: "https://api-login.akspeedy.com/api/v1/yb_login/gw/login_send",
    login_phone: "https://api-login.akspeedy.com/api/v1/yb_login/gw/login_phone",
    pc_login: "https://api-login.akspeedy.com/api/v1/yb_login/pc/login",
    qr_ticket: "https://api-login.akspeedy.com/api/v1/yb_login/oa/ticket",
    qr_poll: "https://api-login.akspeedy.com/api/v1/yb_login/oa/ticket_user",
    account_flush: "https://api-admin-js.akspeedy.com/api/v1/user/client/flush",
    account_heartbeat: "https://api-admin-js.akspeedy.com/api/v1/user/client/heartbeat",
    account_vip_time: "https://api-admin-js.akspeedy.com/api/v1/user/client/vip_time",
    game_list: "https://new-g-yb.akspeedy.com/api/v1/game/client/list",
    game_default: "https://new-g-yb.akspeedy.com/api/v1/game/yb_default_list",
    game_config: "https://api-common-client.akspeedy.com/api/v1/game/config",
    game_detail: "https://new-g-yb.akspeedy.com/api/v1/game/client/detail",
    nodes: "https://speed-ip.akspeedy.com/api/v1/yb_client/game_speed_ip_node",
    nodes_alt: "https://new-node.akspeedy.com/api/v1/node/by_area_group_node",
    verify: "https://new-g-yb.akspeedy.com/api/v1/verify/accelerate",
    report_start: "https://data-api.akspeedy.com/api/v1/send/start",
    report_data: "https://data-api.akspeedy.com/api/v1/send/data_send",
    report_stop: "https://data-api.akspeedy.com/api/v1/send/yb_stop_speed_data"
  }
};

let config = JSON.parse(JSON.stringify(DEFAULT_CONFIG));

function loadConfig() {
  try {
    const saved = JSON.parse(fs.readFileSync(CONFIG_FILE, "utf8"));
    config = Object.assign({}, DEFAULT_CONFIG, saved);
    config.urls = Object.assign({}, DEFAULT_CONFIG.urls, saved.urls || {});
  } catch (e) {
    config = JSON.parse(JSON.stringify(DEFAULT_CONFIG));
  }
}

function saveConfig(patch) {
  config = Object.assign({}, config, patch);
  config.urls = Object.assign({}, config.urls, patch.urls || {});
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2));
}

function publicConfig() {
  return {
    listen_port: PORT,
    socks_port: config.socks_port,
    enable_socks: false,
    debug: true,
    client_type: config.client_type,
    client_version: config.client_version,
    channel_number: config.channel_number,
    vid_hash: config.vid_hash,
    brand: config.brand,
    net_bar_id: config.net_bar_id,
    app_flag: config.app_flag,
    bits_mode: "plain",
    customer_header: "",
    urls: config.urls
  };
}

/* ------------------------------------------------------------ 状态 */

function randomHex(n) {
  return Array.from({ length: n }, () => Math.floor(Math.random() * 256)
    .toString(16).padStart(2, "0")).join("").toUpperCase();
}

let state = {
  guid: "",
  machineId: "",
  session: { account: "", token: "", uid: "", user_id: "", nick: "", vip_expire: "", left_minute: 0, total_minute: 0, user_type: 0, timing: false },
  accel: { running: false, game_id: 0, area_id: 0, node_id: 0, game_name: "", area_name: "", node_name: "", node_ip: "", tcp_port: 0, started_at: 0 }
};

function loadState() {
  try {
    const saved = JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
    state = Object.assign(state, saved);
    state.session = Object.assign({}, state.session, saved.session || {});
    state.accel = Object.assign({}, state.accel, saved.accel || {});
  } catch (e) { /* 首次运行 */ }

  if (!state.guid) state.guid = cryptoUuid();
  if (!state.machineId) state.machineId = randomHex(16);
  saveState();
}

function saveState() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));
}

function cryptoUuid() {
  return require("crypto").randomUUID();
}

function loggedIn() {
  return !!state.session.token;
}

/* ------------------------------------------------------------ AK 请求 */

function identityHeaders() {
  return {
    "Content-Type": "application/json; charset=utf-8",
    Accept: "application/json",
    "User-Agent": "AKJiaSu/" + config.client_version,
    token: state.session.token || "",
    guid: state.guid,
    ct: String(config.client_type),
    af: String(config.app_flag),
    cv: String(config.client_version),
    cn: String(config.channel_number),
    vid_hash: String(config.vid_hash || ""),
    brand: String(config.brand || ""),
    net_bar_id: String(config.net_bar_id || ""),
    bits: String(Date.now() & 0x7fffffff)
  };
}

function akRequest(method, url, body) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(url); } catch (e) { return reject(new Error("非法接口地址：" + url)); }
    const lib = u.protocol === "http:" ? http : https;
    const payload = body ? JSON.stringify(body) : null;
    const headers = identityHeaders();
    if (payload) headers["Content-Length"] = Buffer.byteLength(payload);

    const req = lib.request({
      hostname: u.hostname,
      port: u.port || (u.protocol === "http:" ? 80 : 443),
      path: u.pathname + u.search,
      method,
      headers,
      timeout: 20000,
      rejectUnauthorized: false
    }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") }));
    });

    req.on("timeout", () => req.destroy(new Error("请求超时")));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function pickError(root) {
  for (const key of ["msg", "errmsg", "message", "info", "result"]) {
    if (typeof root[key] === "string" && root[key]) return root[key];
  }
  return "接口调用失败，code：" + root.code;
}

async function apiCall(method, url, body) {
  const res = await akRequest(method, url, body);
  let root;
  try {
    root = JSON.parse(res.text);
  } catch (e) {
    throw new Error("响应解析失败(HTTP " + res.status + ")：" + res.text.slice(0, 160));
  }
  const code = typeof root.code === "number" ? root.code : -1;
  const hasData = root.data !== undefined && root.data !== null;
  const ok = code >= 0 ? (code === 200 && root.success !== false) : (!!root.success || hasData);
  if (!ok) throw new Error(pickError(root));
  return root;
}

function unwrap(root) {
  return root && root.data && typeof root.data === "object" && !Array.isArray(root.data)
    ? root.data : root;
}

/* ------------------------------------------------------------ 登录 */

function applyLogin(data) {
  if (!data) return false;
  const s = state.session;
  s.account = data.account || data.user_account || data.mobile || s.account || "";
  s.token = data.token || data.login_token || data.ticket || s.token || "";
  s.uid = String(data.uid || data.user_id || s.uid || "");
  s.user_id = String(data.user_id || s.user_id || s.uid || "");
  s.nick = data.nick_name || data.nickname || s.nick || "";
  s.vip_expire = data.expired_pc_time || data.pc_vip_time || s.vip_expire || "";
  if (data.left_minute != null) s.left_minute = Number(data.left_minute) || 0;
  if (data.total_minutes != null) s.total_minute = Number(data.total_minutes) || 0;
  if (data.user_type != null) s.user_type = Number(data.user_type) || 0;
  saveState();
  return !!s.token;
}

async function sendCode(phone) {
  const url = config.urls.login_send +
    "?type=pc_phone_login&phone=" + encodeURIComponent(phone) +
    "&channel_number=" + encodeURIComponent(config.channel_number) +
    "&randstr=&ticket=&guid=" + encodeURIComponent(state.guid);
  await apiCall("GET", url, null);
  return "验证码已发送";
}

async function loginPhone(phone, code) {
  const url = config.urls.login_phone +
    "?type=pc_phone_login&phone=" + encodeURIComponent(phone) +
    "&channel_number=" + encodeURIComponent(config.channel_number) +
    "&randstr=&ticket=&guid=" + encodeURIComponent(state.guid) +
    "&code=" + encodeURIComponent(code) + "&lang=zh";
  const root = await apiCall("GET", url, null);
  if (!applyLogin(unwrap(root))) throw new Error("登录成功但未解析到 token，请抓包校准响应字段");
  return "登录成功";
}

async function loginToken(account, token) {
  const root = await apiCall("POST", config.urls.pc_login, {
    user_account: account,
    login_token: token,
    channel_number: Number(config.channel_number),
    api_version: config.client_version,
    guid: state.guid
  });
  if (!applyLogin(unwrap(root))) throw new Error("登录成功但未解析到 token，请抓包校准响应字段");
  return "登录成功";
}

async function qrStart() {
  const root = await apiCall("POST", config.urls.qr_ticket, {
    type: "pc_wx_login",
    channel_number: Number(config.channel_number),
    api_version: config.client_version,
    guid: state.guid,
    login_type: 2
  });
  const d = unwrap(root);
  const ticket = d.ticket || d.qr_ticket || d.wx_ticket || "";
  if (!ticket) throw new Error("接口未返回 ticket，请用抓包校准 /oa/ticket 参数");
  return { ticket };
}

async function qrPoll(ticket) {
  const root = await apiCall("POST", config.urls.qr_poll, {
    ticket,
    expire_seconds: 1,
    channel_number: Number(config.channel_number),
    guid: state.guid
  });
  const d = unwrap(root);
  const token = d.token || d.login_token || d.ticket || "";
  if (token) {
    const confirmed = applyLogin(d);
    return { state: confirmed ? "confirmed" : "waiting", logged_in: loggedIn(), message: confirmed ? "扫码登录成功" : "登录信息不完整" };
  }
  return { state: Number(d.status) === 2 ? "expired" : "waiting", logged_in: loggedIn(), message: "等待扫码" };
}

async function refreshAccount() {
  if (!loggedIn()) throw new Error("未登录");
  const root = await apiCall("POST", config.urls.account_flush, {
    user_account: state.session.account,
    login_token: state.session.token,
    guid: state.guid,
    channel_number: Number(config.channel_number),
    api_version: config.client_version
  });
  applyLogin(unwrap(root));
  return "账户信息已刷新";
}

/* 时长消耗状态同步（14:00-24:00 手动控制；加速启动时自动同步）
 * 契约来自 AKKernel.dll：POST /api/v1/user/client/vip_time
 *   body: guid/ct/cn/cv/af/type(=1)/status/user_id；token 走请求头
 *   status: 0=启动时长 1=暂停时长 2=恢复时长（与 akd 侧 AKD_TIMING_* 一致） */
async function setTiming(status) {
  const s = state.session;
  if (!loggedIn()) throw new Error("未登录");
  if (!s.user_id) s.user_id = s.uid || "";
  if (!s.user_id) throw new Error("缺少 user_id，请先刷新账户信息");
  if (status !== 0 && status !== 1 && status !== 2) throw new Error("无效的计时状态");
  const root = await apiCall("POST", config.urls.account_vip_time, {
    guid: state.guid,
    ct: Number(config.client_type),
    cn: String(config.channel_number),
    cv: String(config.client_version),
    af: Number(config.app_flag),
    type: 1,
    status: status,
    user_id: s.user_id
  });
  const d = unwrap(root);
  if (d && d.left_minute != null) s.left_minute = Number(d.left_minute) || 0;
  s.timing = status !== 1;
  saveState();
  return status === 0 ? "已启动时长计时" : status === 2 ? "已恢复时长计时" : "已暂停时长计时";
}

/* 北京 00:00-14:00 免费时段（对应 AKKernel!AK_SetClientFreeTime） */
function inFreeWindow() {
  const hour = (new Date().getUTCHours() + 8) % 24;
  return hour < 14;
}

/* ------------------------------------------------------------ 游戏 / 节点 */

async function gameList(keyword, page) {
  const body = { page: page > 0 ? page : 1, page_size: 200, show_position: 1 };
  if (keyword) body.keywords = keyword;
  const root = await apiCall("POST", config.urls.game_list, body);
  if (root.data === undefined) throw new Error("游戏列表响应缺少 data 字段");
  return root.data;
}

let defaultCache = { at: 0, root: null };

async function defaultList(force) {
  const now = Date.now();
  if (!force && defaultCache.root && now - defaultCache.at < 5 * 60 * 1000) {
    return defaultCache.root;
  }
  const root = await apiCall("POST", config.urls.game_default, {});
  defaultCache = { at: now, root };
  return root;
}

async function gameServers(gameId) {
  const root = await defaultList(false);
  const data = Array.isArray(root.data) ? root.data : [];
  const game = data.find((g) => Number(g.id) === Number(gameId));
  if (!game || !Array.isArray(game.game_server_list)) {
    throw new Error("该游戏没有区服信息");
  }
  return game.game_server_list;
}

function nodeRequestBody(gameId, areaId, exip) {
  return {
    game_id: gameId, gameId,
    area_id: areaId, areaId,
    server_id: areaId, serverId: areaId,
    node_type: exip ? 4 : 1, type: exip ? 4 : 1,
    page: 1, page_size: 200,
    guid: state.guid,
    nertbar_id: config.net_bar_id, net_bar_id: config.net_bar_id,
    user_id: state.session.uid || ""
  };
}

function pickNodeArray(root) {
  const paths = [["data"], ["data", "node_list"], ["data", "nodes"], ["result"], ["result", "node_list"]];
  for (const p of paths) {
    let cur = root;
    for (const key of p) {
      cur = cur && typeof cur === "object" ? cur[key] : undefined;
    }
    if (Array.isArray(cur)) return cur;
  }
  if (root.data && typeof root.data === "object" && !Array.isArray(root.data)) {
    return [root.data];
  }
  return null;
}

async function nodeList(gameId, areaId, exip) {
  let root;
  try {
    root = await apiCall("POST", config.urls.nodes, nodeRequestBody(gameId, areaId, exip));
  } catch (e) {
    root = await apiCall("POST", config.urls.nodes_alt, nodeRequestBody(gameId, areaId, exip));
  }
  const nodes = pickNodeArray(root);
  if (!nodes) throw new Error("节点列表响应结构未知（无数组字段）");
  return nodes;
}

function nodeFill(node) {
  const id = node.node_id != null ? node.node_id : (node.id != null ? node.id : node.nodeId);
  return {
    node_id: Number(id),
    node_name: node.node_name || node.name || node.nodeName || "",
    node_ip: node.node_ip || node.ip || node.ip_addr || node.nodeIp || "",
    machine_id: node.MachineId || node.machine_id || node.machineId || "",
    tcp_port: Number(node.tcp_port || node.tcpPort || node.port || 0),
    udp_port: Number(node.udp_port || node.udpPort || 0)
  };
}

async function findNode(gameId, areaId, nodeId) {
  const nodes = await nodeList(gameId, areaId, 0);
  const cands = nodes.map(nodeFill);
  const hit = cands.find((n) => nodeId <= 0 || n.node_id === Number(nodeId));
  if (!hit) throw new Error("未找到指定节点，请刷新节点列表");
  if (!hit.node_ip) throw new Error("节点缺少 node_ip 字段，请抓包校准");
  return hit;
}

/* ------------------------------------------------------------ 加速 */

async function accelStart(body) {
  if (!loggedIn()) throw new Error("未登录");
  const gameId = Number(body.game_id || 0);
  const areaId = Number(body.area_id || 0);
  const nodeId = Number(body.node_id || 0);
  if (gameId <= 0) throw new Error("缺少 game_id");
  if (nodeId <= 0) throw new Error("缺少 node_id");

  const node = await findNode(gameId, areaId, nodeId);

  await apiCall("POST", config.urls.verify, {
    appType: 1,
    channelId: Number(config.channel_number),
    netbarId: config.net_bar_id,
    guid: state.guid,
    version: config.client_version,
    token: state.session.token,
    userId: state.session.uid,
    userType: state.session.user_type,
    user_account: state.session.account,
    login_token: state.session.token,
    gameId, game_id: gameId,
    gameName: body.game_name || "",
    gameAreaId: areaId, areaId,
    nodeId: node.node_id, node_id: node.node_id,
    nodeIp: node.node_ip,
    nodeName: node.node_name,
    nodeMachineId: node.machine_id,
    publicIp: "",
    osVersion: "Windows"
  });

  state.accel = {
    running: true,
    game_id: gameId,
    area_id: areaId,
    node_id: node.node_id,
    game_name: body.game_name || "",
    area_name: body.area_name || "",
    node_name: node.node_name,
    node_ip: node.node_ip,
    tcp_port: node.tcp_port || 443,
    started_at: Math.floor(Date.now() / 1000)
  };
  saveState();

  try {
    await apiCall("POST", config.urls.report_start, {
      ClientType: 1, client_type: 1,
      ClientId: state.session.uid, UserId: state.session.uid,
      user_account: state.session.account,
      guid: state.guid,
      gameId, gameid: gameId,
      gameName: state.accel.game_name,
      gameAreaId: areaId,
      nodeId: node.node_id,
      nodeIp: node.node_ip,
      nodeName: node.node_name,
      gamestatus: 1,
      version: config.client_version
    });
  } catch (e) {
    console.warn("[warn] report start:", e.message);
  }

  /* 与原客户端一致：加速启动即同步时长状态；免费时段发「恢复」，其余发「启动」 */
  try {
    await setTiming(inFreeWindow() ? 2 : 0);
  } catch (e) {
    console.warn("[warn] vip_time start:", e.message);
  }

  return {
    node_id: node.node_id,
    node_name: node.node_name,
    node_ip: node.node_ip,
    tcp_port: state.accel.tcp_port,
    socks_port: 0
  };
}

async function accelStop() {
  const was = state.accel.running;
  if (was) {
    try {
      await apiCall("POST", config.urls.report_stop, {
        appType: 1, channelId: Number(config.channel_number), netbarId: config.net_bar_id,
        guid: state.guid, version: config.client_version,
        token: state.session.token, userId: state.session.uid, userType: state.session.user_type,
        user_account: state.session.account, login_token: state.session.token,
        gameId: state.accel.game_id, gameid: state.accel.game_id,
        nodeId: state.accel.node_id, node_id: state.accel.node_id,
        accel_time: Math.max(0, Math.floor(Date.now() / 1000) - state.accel.started_at),
        accel_flow_up: 0, accel_flow_down: 0
      });
    } catch (e) {
      console.warn("[warn] report stop:", e.message);
    }
  }
  state.accel.running = false;
  state.accel.node_ip = "";
  state.accel.tcp_port = 0;
  saveState();
  return was ? "加速已停止" : "当前未在加速";
}

function statusData() {
  const s = state.session;
  const a = state.accel;
  return {
    version: "3.0.0-debug",
    guid: state.guid,
    machine_id: state.machineId,
    logged_in: loggedIn(),
    account: {
      account: s.account, nick: s.nick, uid: s.uid, vip_expire: s.vip_expire,
      left_minute: s.left_minute, total_minute: s.total_minute, user_type: s.user_type,
      timing: !!s.timing
    },
    accel: {
      running: !!a.running,
      game_id: a.game_id, area_id: a.area_id, node_id: a.node_id,
      game_name: a.game_name, area_name: a.area_name,
      node_name: a.node_name, node_ip: a.node_ip,
      tcp_port: a.tcp_port, socks_port: 0,
      elapsed: a.running ? Math.max(0, Math.floor(Date.now() / 1000) - a.started_at) : 0,
      bytes_up: 0, bytes_down: 0
    },
    config: { listen_port: PORT, socks_port: config.socks_port, enable_socks: false }
  };
}

/* ------------------------------------------------------------ HTTP */

function sendJson(res, status, obj) {
  const text = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(text),
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Cache-Control": "no-store"
  });
  res.end(text);
}

function reply(res, fn) {
  Promise.resolve()
    .then(fn)
    .then((data) => sendJson(res, 200, { ok: true, message: data && data.message ? data.message : "ok", data: data && data.data !== undefined ? data.data : (data || {}) }))
    .catch((e) => sendJson(res, 200, { ok: false, message: e.message || String(e), data: {} }));
}

function ok(data, message) {
  return { message: message || "ok", data: data === undefined ? {} : data };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > 1024 * 1024) {
        reject(new Error("请求体过大"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      if (!text) return resolve({});
      try { resolve(JSON.parse(text)); } catch (e) { resolve({}); }
    });
    req.on("error", reject);
  });
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon"
};

function serveStatic(res, pathname) {
  const rel = pathname === "/" ? "/index.html" : pathname;
  const file = path.normalize(path.join(WEB_DIR, rel));
  if (!file.startsWith(WEB_DIR)) {
    res.writeHead(404, { "Content-Type": "text/plain" });
    return res.end("Not Found");
  }
  fs.readFile(file, (err, data) => {
    if (err) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Not Found");
    }
    res.writeHead(200, {
      "Content-Type": MIME[path.extname(file)] || "application/octet-stream",
      "Content-Length": data.length,
      "Cache-Control": "no-store"
    });
    res.end(data);
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  const pathname = url.pathname;

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    });
    return res.end();
  }

  if (!pathname.startsWith("/api/")) {
    return serveStatic(res, pathname);
  }

  if (req.method === "GET") {
    if (pathname === "/api/status") {
      return sendJson(res, 200, { ok: true, message: "ok", data: statusData() });
    }
    if (pathname === "/api/game/list") {
      const keyword = url.searchParams.get("keyword") || "";
      const page = Number(url.searchParams.get("page") || 1);
      return reply(res, async () => ok(await gameList(keyword, page)));
    }
    if (pathname === "/api/game/servers") {
      const gameId = Number(url.searchParams.get("game_id") || 0);
      if (gameId <= 0) return sendJson(res, 200, { ok: false, message: "缺少 game_id", data: {} });
      return reply(res, async () => ok(await gameServers(gameId)));
    }
    if (pathname === "/api/node/list") {
      const gameId = Number(url.searchParams.get("game_id") || 0);
      const areaId = Number(url.searchParams.get("area_id") || 0);
      const exip = Number(url.searchParams.get("exip") || 0);
      if (gameId <= 0) return sendJson(res, 200, { ok: false, message: "缺少 game_id", data: {} });
      return reply(res, async () => ok(await nodeList(gameId, areaId, exip)));
    }
    if (pathname === "/api/login/qr/poll") {
      const ticket = url.searchParams.get("ticket") || "";
      if (!ticket) return sendJson(res, 200, { ok: false, message: "缺少 ticket", data: {} });
      return reply(res, async () => {
        const d = await qrPoll(ticket);
        return ok(d.logged_in ? Object.assign({ status: statusData() }, d) : d, d.message);
      });
    }
    if (pathname === "/api/config") {
      return sendJson(res, 200, { ok: true, message: "ok", data: publicConfig() });
    }
    return sendJson(res, 200, { ok: false, message: "未知接口", data: {} });
  }

  if (req.method === "POST") {
    readBody(req).then((body) => {
      if (pathname === "/api/login/code") {
        if (!body.phone) return sendJson(res, 200, { ok: false, message: "请输入手机号", data: {} });
        return reply(res, async () => ok({}, await sendCode(body.phone)));
      }
      if (pathname === "/api/login/phone") {
        if (!body.phone || !body.code) return sendJson(res, 200, { ok: false, message: "请输入手机号和验证码", data: {} });
        return reply(res, async () => { await loginPhone(body.phone, body.code); return ok(statusData(), "登录成功"); });
      }
      if (pathname === "/api/login/token") {
        if (!body.account || !body.token) return sendJson(res, 200, { ok: false, message: "请输入账号和 token", data: {} });
        return reply(res, async () => { await loginToken(body.account, body.token); return ok(statusData(), "登录成功"); });
      }
      if (pathname === "/api/login/qr/start") {
        return reply(res, async () => ok(await qrStart(), "二维码已生成"));
      }
      if (pathname === "/api/login/qr/poll") {
        if (!body.ticket) return sendJson(res, 200, { ok: false, message: "缺少 ticket", data: {} });
        return reply(res, async () => {
          const d = await qrPoll(body.ticket);
          return ok(d.logged_in ? Object.assign({ status: statusData() }, d) : d, d.message);
        });
      }
      if (pathname === "/api/logout") {
        state.session = { account: "", token: "", uid: "", user_id: "", nick: "", vip_expire: "", left_minute: 0, total_minute: 0, user_type: 0, timing: false };
        saveState();
        return sendJson(res, 200, { ok: true, message: "已退出登录", data: statusData() });
      }
      if (pathname === "/api/account/refresh") {
        return reply(res, async () => { await refreshAccount(); return ok(statusData(), "账户信息已刷新"); });
      }
      if (pathname === "/api/account/timing") {
        const status = body.status != null ? Number(body.status) : (body.timing ? 2 : 1);
        return reply(res, async () => ok(statusData(), await setTiming(status)));
      }
      if (pathname === "/api/game/list") {
        return reply(res, async () => ok(await gameList(body.keyword || body.keywords || "", Number(body.page || 1))));
      }
      if (pathname === "/api/accel/start") {
        return reply(res, async () => {
          const info = await accelStart(body);
          return ok(info, "加速已启动");
        });
      }
      if (pathname === "/api/accel/stop") {
        return reply(res, async () => ok(statusData(), await accelStop()));
      }
      if (pathname === "/api/config") {
        saveConfig(body || {});
        return sendJson(res, 200, { ok: true, message: "配置已保存", data: publicConfig() });
      }
      return sendJson(res, 200, { ok: false, message: "未知接口", data: {} });
    }).catch((e) => sendJson(res, 200, { ok: false, message: e.message, data: {} }));
    return;
  }

  sendJson(res, 200, { ok: false, message: "不支持的请求方法", data: {} });
});

loadConfig();
loadState();

server.listen(PORT, "0.0.0.0", () => {
  console.log("[debug] AK 调试服务已启动");
  console.log("[debug] UI/API : http://127.0.0.1:" + PORT);
  console.log("[debug] Web 目录: " + WEB_DIR);
  console.log("[debug] guid    : " + state.guid);
  console.log("[debug] 说明    : 本服务不实现 SOCKS5 数据面，仅校验 AK 接口契约");
});
