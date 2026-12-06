'use strict';
'require view';
'require uci';
'require fs';
'require ui';
'require rpc';

/*
 * AK 加速器 LuCI 控制面板
 *
 * 本页直接通过 akd 内置 HTTP API（http://<host>:<listen_port>/api/...）完成
 * 核心加速操作，无需跳转到内置 Web 控制台：
 *   - 选择加速设备        GET  /api/devices
 *   - 加速游戏列表/检索   GET  /api/game/list   （本地按名称/keywords 过滤）
 *   - 区服列表/检索       GET  /api/game/servers?game_id=
 *   - 节点列表/检索/测速  GET  /api/node/list?game_id=&area_id=&line=
 *                        POST /api/node/ping
 *   - 加速启停/状态观察   POST /api/accel/start|stop, GET /api/status,
 *                        GET  /api/accel/latency
 *   - 日志输出            logread -e akd
 * 另外保留：服务启停/开机自启、时长计时、Web/SOCKS 端口与调试配置。
 */

var callUciSet = rpc.declare({
	object: 'uci',
	method: 'set',
	params: [ 'config', 'section', 'option', 'value' ]
});

var callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ]
});

var callUciApply = rpc.declare({
	object: 'uci',
	method: 'apply',
	params: [ 'rollback' ],
	expect: {}
});

var CFG = 'akd';
var SEC = 'main';
var AUTOSTART = '/etc/rc.d/S90akd';

/* uci.get 同步读取内部缓存；若 uci.load 失败（配置缺失 / rpcd 尚未就绪），
 * 缓存里没有 akd 配置时它可能抛错。统一走这个兜底读取，保证本页不会因
 * UCI 读取失败而整体崩溃——核心加速操作走的是 akd 内置 HTTP API。 */
function uciGet(option) {
	try {
		return uci.get(CFG, SEC, option);
	} catch (e) {
		return null;
	}
}

function getPort() {
	var p = parseInt(uciGet('listen_port'), 10);
	return p > 0 ? p : 8080;
}

function getBool(name, def) {
	var v = uciGet(name);
	return (v == null) ? def : (v === '1' || v === 'true');
}

function apiBase(port) {
	return 'http://' + window.location.hostname + ':' + port;
}

function request(port, path, opts) {
	var o = Object.assign({ headers: {} }, opts || {});
	if (o.body && !o.headers['Content-Type']) {
		o.headers['Content-Type'] = 'application/json';
	}
	return fetch(apiBase(port) + path, o).then(function(res) {
		return res.json().then(function(json) {
			return json;
		}, function() {
			throw new Error('HTTP ' + res.status);
		});
	});
}

function apiGet(port, path) {
	return request(port, path);
}

function apiPost(port, path, body) {
	return request(port, path, {
		method: 'POST',
		body: body == null ? '{}' : JSON.stringify(body)
	});
}

function fmtDuration(minutes) {
	var m = Math.max(0, Number(minutes || 0));
	return Math.floor(m / 60) + ' 时 ' + (m % 60) + ' 分';
}

function fmtBytes(n) {
	var b = Number(n || 0);
	if (b < 1024) return b + ' B';
	if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
	if (b < 1024 * 1024 * 1024) return (b / 1024 / 1024).toFixed(1) + ' MB';
	return (b / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

function fmtElapsed(sec) {
	var s = Math.max(0, Number(sec || 0));
	var h = Math.floor(s / 3600);
	var m = Math.floor((s % 3600) / 60);
	var ss = Math.floor(s % 60);
	return (h ? h + ' 时 ' : '') + m + ' 分 ' + ss + ' 秒';
}

function esc(s) {
	return String(s == null ? '' : s)
		.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/* 后端游戏列表是「分组 → 二级分组 → game_list」的嵌套结构，
 * 这里递归摊平成 { id, name, keywords } 供检索/选择使用。 */
function collectGames(node, out, seen) {
	if (!node || typeof node !== 'object') return out;
	if (Array.isArray(node)) {
		for (var i = 0; i < node.length; i++) collectGames(node[i], out, seen);
		return out;
	}
	var name = node.game_name || node.gameName || node.name;
	var id = node.id != null ? node.id : node.game_id;
	if (name && id != null && !(node.second_game_list || node.game_list)) {
		var key = String(id);
		if (!seen[key]) {
			seen[key] = true;
			out.push({ id: Number(id), name: String(name), keywords: node.keywords || '' });
		}
		return out;
	}
	for (var k in node) {
		if (Object.prototype.hasOwnProperty.call(node, k) && node[k] && typeof node[k] === 'object') {
			collectGames(node[k], out, seen);
		}
	}
	return out;
}

/* 节点列表同样可能是嵌套结构，摊平成 { id, name, ip, tcp_port, delay, packet }。 */
function collectNodes(node, out, seen) {
	if (!node || typeof node !== 'object') return out;
	if (Array.isArray(node)) {
		for (var i = 0; i < node.length; i++) collectNodes(node[i], out, seen);
		return out;
	}
	var ip = node.node_ip || node.ip || node.ip_addr || node.nodeIp;
	var id = node.node_id != null ? node.node_id : (node.id != null ? node.id : node.nodeId);
	if (ip && id != null) {
		var key = String(id);
		if (!seen[key]) {
			seen[key] = true;
			out.push({
				id: Number(id),
				name: String(node.node_name || node.name || node.nodeName || ('节点 ' + id)),
				ip: String(ip),
				tcp_port: Number(node.tcp_port || node.tcpPort || node.port || 0),
				delay: node.delay != null && node.delay !== '' ? String(node.delay) : '',
				packet: node.packet != null && node.packet !== '' ? String(node.packet) : ''
			});
		}
		return out;
	}
	for (var k in node) {
		if (Object.prototype.hasOwnProperty.call(node, k) && node[k] && typeof node[k] === 'object') {
			collectNodes(node[k], out, seen);
		}
	}
	return out;
}

return view.extend({
	/* uci.load('akd') 底层是 rpc.call('uci.get', { config: 'akd' })：
	 * /etc/config/akd 缺失或 rpcd 未刷新 ACL 时会以 ubus code 9 reject，
	 * 导致整个 view load 失败并弹 RPCError。这里吞掉错误、用默认值兜底，
	 * 页面核心能力（设备/游戏/区服/节点/加速/日志）均不依赖 UCI 成功。 */
	load: function() {
		return uci.load(CFG).catch(function() { return null; });
	},

	render: function() {
		var port = getPort();
		var socks = uciGet('socks_port') || '1080';
		var enableSocks = getBool('enable_socks', true);
		var debug = getBool('debug', false);

		var self = { port: port };
		var S = {
			devices: [], kinds: [], device: null,
			games: [], game: null,
			areas: [], area: null,
			nodes: [], node: null,
			line: 'normal',
			status: null
		};
		var autoTimer = null;

		/* ---------- DOM 基元 ---------- */
		function notify(text, type) {
			ui.addNotification(null, E('p', {}, text), type || null);
		}

		function execError(err) {
			notify('执行失败：' + (err && err.message ? err.message : err), 'danger');
		}

		function pill(text, color) {
			return E('span', {
				style: 'display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;' +
					'background:rgba(127,127,127,.15);' +
					(color ? 'color:' + color + ';' : '')
			}, text);
		}

		function smallBtn(label, cls, click) {
			return E('button', {
				class: 'cbi-button ' + (cls || 'cbi-button-action'),
				style: 'margin:2px 4px 2px 0;padding:2px 10px;font-size:12px',
				click: function(ev) { ev.preventDefault(); click(); }
			}, label);
		}

		/* 统一紧凑列表渲染：一行一条（序号 + 主标题 + 副信息），点击选中高亮。
		 * 取代此前几百个黑色小按钮平铺——既长又丑，且没有视觉层级。 */
		function renderPickList(box, list, activeId, labelOf, subOf, onPick, emptyText) {
			box.innerHTML = '';
			if (!list.length) {
				box.appendChild(E('div', { style: 'padding:10px;opacity:.6;text-align:center' }, emptyText));
				return;
			}
			for (var i = 0; i < list.length; i++) {
				(function(item, idx) {
					var active = Number(activeId) === Number(item.id);
					var sub = subOf(item);
					var row = E('div', {
						class: 'akd-pick-row',
						style: 'display:flex;align-items:center;gap:8px;padding:5px 8px;cursor:pointer;' +
							'border-radius:3px;font-size:12px;line-height:1.3;' +
							'background:' + (active ? 'rgba(0,128,255,.18)' : (idx % 2 ? 'rgba(127,127,127,.05)' : 'transparent')) + ';' +
							'border-left:3px solid ' + (active ? '#0a84ff' : 'transparent') + ';',
						click: function(ev) { ev.preventDefault(); onPick(item); }
					}, [
						E('span', { style: 'opacity:.45;min-width:24px;text-align:right;font-variant-numeric:tabular-nums' }, String(idx + 1)),
						E('span', { style: 'flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' +
							(active ? 'font-weight:600;color:#0a84ff' : '') }, labelOf(item)),
						sub ? E('span', { style: 'opacity:.55;white-space:nowrap' }, sub) : null
					]);
					row.onmouseover = function() { if (!active) this.style.background = 'rgba(127,127,127,.13)'; };
					row.onmouseout = function() { if (!active) this.style.background = (idx % 2 ? 'rgba(127,127,127,.05)' : 'transparent'); };
					box.appendChild(row);
				})(list[i], i);
			}
		}

		/* ---------- 服务状态 / 登录状态 ---------- */
		var runEl = E('p', { class: 'cbi-section-descr' }, '正在检测 akd 状态…');
		var loginBadgeEl = E('div', {
			style: 'font-size:15px;font-weight:600;margin:4px 0'
		}, '登录状态：检测中…');
		var acctEl = E('div', { class: 'cbi-section-descr', style: 'line-height:1.9' }, '');

		var startBtn = E('button', {
			class: 'cbi-button cbi-button-apply',
			click: function(ev) { ev.preventDefault(); execService([ 'start' ]); }
		}, '启动');
		var stopBtn = E('button', {
			class: 'cbi-button cbi-button-reset',
			click: function(ev) { ev.preventDefault(); execService([ 'stop' ]); }
		}, '停止');
		var restartBtn = E('button', {
			class: 'cbi-button cbi-button-action',
			click: function(ev) { ev.preventDefault(); execService([ 'restart' ]); }
		}, '重启');
		var openBtn = E('a', {
			class: 'cbi-button cbi-button-action',
			href: apiBase(port) + '/',
			target: '_blank',
			rel: 'noopener'
		}, '打开内置控制台');

		var timingStartBtn = E('button', {
			class: 'cbi-button cbi-button-apply', style: 'margin-right:6px',
			click: function(ev) { ev.preventDefault(); setTiming(true); }
		}, '恢复时长计时');
		var timingStopBtn = E('button', {
			class: 'cbi-button cbi-button-reset',
			click: function(ev) { ev.preventDefault(); setTiming(false); }
		}, '暂停时长计时');

		var checkLoginBtn = E('button', {
			class: 'cbi-button cbi-button-action', style: 'margin-right:6px',
			click: function(ev) { ev.preventDefault(); checkLogin(); }
		}, '校验登录状态');
		var loginRefreshBtn = smallBtn('刷新登录状态', 'cbi-button-action', refreshStatus);

		var autostartOn = false;
		var autoInput = E('input', {
			type: 'checkbox',
			change: function(ev) {
				var on = ev.currentTarget.checked;
				fs.exec('/etc/init.d/akd', [ on ? 'enable' : 'disable' ])
					.then(function() { notify(on ? '已设置开机自启' : '已关闭开机自启'); })
					.catch(execError);
			}
		});

		/* ---------- 加速控制面板 ---------- */
		/* 1. 加速设备 */
		var devSelect = E('select', { class: 'cbi-input-select', style: 'min-width:280px', change: onDeviceChange });
		var devInfo = E('div', { class: 'cbi-section-descr', style: 'margin-top:4px' }, '尚未选择设备');
		var devRefreshBtn = smallBtn('刷新设备', 'cbi-button-action', loadDevices);

		/* 2. 游戏库 + 检索 */
		var gameSearch = E('input', {
			type: 'text', class: 'cbi-input-text',
			placeholder: '检索游戏名称 / 关键词',
			style: 'min-width:260px',
			input: function() { renderGames(); }
		});
		var gameBox = E('div', {
			style: 'max-height:230px;overflow:auto;border:1px solid rgba(127,127,127,.25);' +
				'border-radius:4px;padding:4px;margin-top:6px'
		}, '点击「刷新游戏」加载…');
		var gameRefreshBtn = smallBtn('刷新游戏', 'cbi-button-action', loadGames);

		/* 3. 区服 + 节点（含检索） */
		var lineSelect = E('select', { class: 'cbi-input-select', change: onLineChange }, [
			E('option', { value: 'normal' }, '普通线路'),
			E('option', { value: 'exip' }, '独享IP线路')
		]);
		var areaSearch = E('input', {
			type: 'text', class: 'cbi-input-text', placeholder: '检索区服',
			style: 'min-width:180px', input: function() { renderAreas(); }
		});
		var nodeSearch = E('input', {
			type: 'text', class: 'cbi-input-text', placeholder: '检索节点 / IP',
			style: 'min-width:180px', input: function() { renderNodes(); }
		});
		var areaBox = E('div', {
			style: 'max-height:180px;overflow:auto;border:1px solid rgba(127,127,127,.25);' +
				'border-radius:4px;padding:4px;margin:6px 0'
		}, '选择游戏后加载区服');
		var nodeBox = E('div', {
			style: 'max-height:180px;overflow:auto;border:1px solid rgba(127,127,127,.25);' +
				'border-radius:4px;padding:4px;margin:6px 0'
		}, '选择区服后加载节点');
		var probeBtn = smallBtn('节点测速', 'cbi-button-action', probeNodes);

		/* 4. 加速状态 + 启停 */
		var accelStatusEl = E('div', { class: 'cbi-section-descr' }, '尚未加速');
		var accelMetricsEl = E('div', { class: 'cbi-section-descr', style: 'margin-top:6px' }, '');
		var accelStartBtn = E('button', {
			class: 'cbi-button cbi-button-apply',
			click: function(ev) { ev.preventDefault(); accelStart(); }
		}, '开始加速');
		var accelStopBtn = E('button', {
			class: 'cbi-button cbi-button-reset',
			click: function(ev) { ev.preventDefault(); accelStop(); }
		}, '停止加速');
		var accelRefreshBtn = smallBtn('刷新状态', 'cbi-button-action', refreshAll);
		var autoChk = E('input', {
			type: 'checkbox', checked: 'checked',
			change: function(ev) { setupAuto(ev.currentTarget.checked); }
		});

		/* ---------- 基础设置 ---------- */
		var portInput = E('input', { type: 'text', class: 'cbi-input-text', value: port });
		var socksInput = E('input', { type: 'text', class: 'cbi-input-text', value: socks });
		var socksInputEnable = E('input', { type: 'checkbox', checked: enableSocks ? 'checked' : null });
		var debugInput = E('input', { type: 'checkbox', checked: debug ? 'checked' : null });

		/* ---------- 日志 ---------- */
		var logEl = E('pre', {
			style: 'font-family:monospace;white-space:pre-wrap;max-height:320px;' +
				'overflow:auto;background:rgba(127,127,127,.08);padding:8px;' +
				'border-radius:4px;margin:0;font-size:12px'
		}, '…');
		var logBtn = E('button', {
			class: 'cbi-button cbi-button-action',
			click: function(ev) { ev.preventDefault(); refreshLog(); }
		}, '刷新日志');
		var logAutoBtn = smallBtn('自动刷新', 'cbi-button-action', function() {
			refreshLog();
			notify('已刷新日志');
		});

		/* ---------- 服务/时长操作 ---------- */
		function execService(args) {
			return fs.exec('/etc/init.d/akd', args).then(function() {
				notify('指令已执行：/etc/init.d/akd ' + args.join(' '));
				setTimeout(refreshAll, 1500);
			}).catch(execError);
		}

		function setTiming(on) {
			return apiPost(self.port, '/api/account/timing', { timing: !!on }).then(function(r) {
				notify(r.message || (on ? '已恢复时长计时' : '已暂停时长计时'));
				refreshStatus();
			}).catch(function() {
				notify('操作失败：akd 未运行或未登录', 'danger');
			});
		}

		/* ---------- 设备 ---------- */
		function loadDevices() {
			devSelect.innerHTML = '';
			devSelect.appendChild(E('option', { value: '' }, '读取中…'));
			return apiGet(self.port, '/api/devices').then(function(r) {
				if (!r || !r.ok || !r.data) throw new Error((r && r.message) || '设备列表读取失败');
				S.devices = Array.isArray(r.data.devices) ? r.data.devices : [];
				S.kinds = Array.isArray(r.data.kinds) ? r.data.kinds : [];
				renderDevices();
			}).catch(function(err) {
				devSelect.innerHTML = '';
				devSelect.appendChild(E('option', { value: '' }, '读取失败'));
				devInfo.textContent = '设备列表读取失败：' + (err && err.message ? err.message : err);
			});
		}

		function deviceLabel(d) {
			return (d.name || d.hostname || ('设备 ' + d.ip)) +
				'（' + (d.ip || d.mac || d.key) + '）' +
				(d.kind ? ' [' + d.kind + ']' : '');
		}

		function renderDevices() {
			devSelect.innerHTML = '';
			devSelect.appendChild(E('option', { value: '' }, '— 请选择加速设备 —'));
			for (var i = 0; i < S.devices.length; i++) {
				var d = S.devices[i];
				devSelect.appendChild(E('option', { value: d.key || d.ip }, deviceLabel(d)));
			}
			/* 优先回显状态里的设备，其次回显已选设备 */
			var want = '';
			if (S.status && S.status.accel && S.status.accel.device_key) {
				want = S.status.accel.device_key;
			} else if (S.device) {
				want = S.device.key || S.device.ip;
			}
			if (want) {
				for (var j = 0; j < devSelect.children.length; j++) {
					if (devSelect.children[j].value === want) {
						devSelect.value = want;
						break;
					}
				}
			}
			updateDeviceInfo();
		}

		function findDevice(keyOrIp) {
			for (var i = 0; i < S.devices.length; i++) {
				var d = S.devices[i];
				if ((d.key && d.key === keyOrIp) || (d.ip && d.ip === keyOrIp)) return d;
			}
			return null;
		}

		function onDeviceChange() {
			var v = devSelect.value;
			var d = v ? findDevice(v) : null;
			S.device = d ? {
				key: d.key || '', ip: d.ip || '', mac: d.mac || '',
				name: d.name || '', kind: d.kind || ''
			} : null;
			updateDeviceInfo();
			/* 加速中切换设备：实时重绑引流 */
			if (S.status && S.status.accel && S.status.accel.running && S.device) {
				apiPost(self.port, '/api/accel/device', S.device).then(function(r) {
					notify(r.message || '已切换加速设备');
					refreshAll();
				}).catch(execError);
			}
		}

		function updateDeviceInfo() {
			if (!S.device) {
				devInfo.textContent = '尚未选择设备；加速时需指定一台内网设备。';
				return;
			}
			devInfo.innerHTML = '已选：<b>' + esc(S.device.name || S.device.ip) + '</b>' +
				'　IP：' + esc(S.device.ip || '—') +
				'　MAC：' + esc(S.device.mac || '—') +
				'　类型：' + esc(S.device.kind || '—');
		}

		/* ---------- 游戏 ---------- */
		function loadGames() {
			gameBox.innerHTML = '加载中…';
			return apiGet(self.port, '/api/game/list').then(function(r) {
				if (!r || !r.ok) throw new Error((r && r.message) || '游戏列表加载失败');
				S.games = collectGames(r.data, [], {});
				renderGames();
			}).catch(function(err) {
				gameBox.textContent = '游戏列表加载失败：' + (err && err.message ? err.message : err);
			});
		}

		function renderGames() {
			var kw = String(gameSearch.value || '').trim().toLowerCase();
			var list = S.games.filter(function(g) {
				return !kw || String(g.name).toLowerCase().indexOf(kw) !== -1 ||
					String(g.keywords || '').toLowerCase().indexOf(kw) !== -1;
			});
			renderPickList(gameBox, list, S.game ? S.game.id : null,
				function(g) { return g.name; },
				function(g) { return g.keywords ? String(g.keywords).slice(0, 28) : ''; },
				selectGame,
				S.games.length ? '没有匹配的游戏。' : '游戏列表为空，请点击右侧「刷新」。');
		}

		function selectGame(g) {
			S.game = g;
			S.area = null;
			S.nodes = [];
			S.node = null;
			areaBox.textContent = '正在加载区服…';
			nodeBox.textContent = '选择区服后加载节点';
			renderGames();
			renderAccelStatus();
			loadServers();
		}

		/* ---------- 区服 ---------- */
		function loadServers() {
			if (!S.game) {
				areaBox.textContent = '请先选择游戏';
				return;
			}
			return apiGet(self.port, '/api/game/servers?game_id=' + S.game.id).then(function(r) {
				if (!r || !r.ok) throw new Error((r && r.message) || '区服加载失败');
				var raw = Array.isArray(r.data) ? r.data : (r.data ? [ r.data ] : []);
				S.areas = raw.map(function(a) {
					var rawId = a.yb_game_area_id != null ? a.yb_game_area_id
						: (a.server_id != null ? a.server_id
						: (a.area_id != null ? a.area_id : a.id));
					var name = a.name || a.area_name || a.server_name || a.game_server_name ||
						('区服 ' + rawId);
					return {
						id: Number(rawId != null ? rawId : 0),
						name: String(name),
						independent_ip_num: Number(a.independent_ip_num || 0),
						is_all_server: Number(a.is_all_server || 0)
					};
				});
				renderAreas();
				loadNodes();
			}).catch(function(err) {
				areaBox.textContent = '区服加载失败：' + (err && err.message ? err.message : err);
			});
		}

		function renderAreas() {
			var kw = String(areaSearch.value || '').trim().toLowerCase();
			var list = S.areas.filter(function(a) {
				if (kw && String(a.name).toLowerCase().indexOf(kw) === -1) return false;
				/* 独享IP线路只列支持独享的区服 */
				if (S.line === 'exip' && !(a.independent_ip_num > 0)) return false;
				return true;
			});
			if (!list.length) {
				areaBox.innerHTML = '';
				areaBox.appendChild(E('div', { style: 'padding:10px;opacity:.6;text-align:center' },
					S.areas.length ? '没有匹配的区服。' : '该游戏暂无区服数据。'));
				S.area = null;
				return;
			}
			/* 保持已选中区服，否则回落到第一个 */
			var target = null;
			if (S.area) {
				for (var i = 0; i < list.length; i++) {
					if (Number(list[i].id) === Number(S.area.id)) { target = list[i]; break; }
				}
			}
			if (!target) target = list[0];
			S.area = target;
			renderPickList(areaBox, list, target.id,
				function(a) { return a.name; },
				function(a) {
					var bits = [];
					if (a.is_all_server === 1) bits.push('全区服');
					if (a.independent_ip_num > 0) bits.push('独享×' + a.independent_ip_num);
					return bits.join(' · ');
				},
				selectArea, '');
		}

		function selectArea(a) {
			S.area = a;
			S.node = null;
			/* 全区服：免选节点，节点列给提示 */
			if (a.is_all_server === 1) {
				S.nodes = [];
				nodeBox.textContent = '当前为全区服加速，无需选择节点（后端按延迟自动选点）。';
			} else {
				loadNodes();
			}
			renderAreas();
			renderAccelStatus();
		}

		/* ---------- 节点 ---------- */
		function loadNodes() {
			if (!S.game || !S.area) {
				nodeBox.textContent = '请先选择游戏与区服';
				return;
			}
			if (S.area.is_all_server === 1) {
				S.nodes = [];
				nodeBox.textContent = '当前为全区服加速，无需选择节点。';
				return;
			}
			nodeBox.textContent = '正在加载节点…';
			var exip = S.line === 'exip' ? '&exip=1' : '';
			return apiGet(self.port, '/api/node/list?game_id=' + S.game.id +
				'&area_id=' + S.area.id + '&line=' + S.line + exip).then(function(r) {
				if (!r || !r.ok) throw new Error((r && r.message) || '节点加载失败');
				S.nodes = collectNodes(r.data, [], {});
				renderNodes();
			}).catch(function(err) {
				nodeBox.textContent = '节点加载失败：' + (err && err.message ? err.message : err);
			});
		}

		function sortNodes() {
			S.nodes.sort(function(a, b) {
				var da = Number(a.delay || 0), db = Number(b.delay || 0);
				if (da && db) return da - db;
				if (da) return -1;
				if (db) return 1;
				return 0;
			});
		}

		function renderNodes() {
			var kw = String(nodeSearch.value || '').trim().toLowerCase();
			sortNodes();
			var list = S.nodes.filter(function(n) {
				return !kw || String(n.name).toLowerCase().indexOf(kw) !== -1 ||
					String(n.ip).toLowerCase().indexOf(kw) !== -1;
			});
			renderPickList(nodeBox, list, S.node ? S.node.id : null,
				function(n) { return n.name; },
				function(n) {
					var bits = [ n.ip + (n.tcp_port ? ':' + n.tcp_port : '') ];
					if (n.delay) bits.push(n.delay + 'ms');
					return bits.join(' · ');
				},
				selectNode,
				S.nodes.length ? '没有匹配的节点。' : '该区服暂无节点数据。');
		}

		function selectNode(n) {
			S.node = n;
			renderNodes();
			renderAccelStatus();
		}

		function probeNodes() {
			var list = [];
			for (var i = 0; i < S.nodes.length; i++) {
				var n = S.nodes[i];
				if (n.ip) list.push({ id: n.id, ip: n.ip, port: n.tcp_port || 0 });
			}
			if (!list.length) return notify('没有可测速的节点', 'danger');
			return apiPost(self.port, '/api/node/ping', { nodes: list }).then(function(r) {
				if (!r || !r.ok || !Array.isArray(r.data)) throw new Error((r && r.message) || '测速失败');
				var dm = {};
				for (var i = 0; i < r.data.length; i++) dm[r.data[i].id] = Number(r.data[i].delay);
				for (var j = 0; j < S.nodes.length; j++) {
					var d = dm[S.nodes[j].id];
					if (d != null && d >= 0) S.nodes[j].delay = String(d);
				}
				renderNodes();
				notify('节点测速完成');
			}).catch(function(err) {
				notify('节点测速失败：' + (err && err.message ? err.message : err), 'danger');
			});
		}

		function onLineChange() {
			S.line = lineSelect.value;
			S.area = null;
			S.nodes = [];
			S.node = null;
			renderAreas();
			loadServers();
		}

		/* ---------- 加速启停/状态 ---------- */
		function accelStart() {
			if (!S.game) return notify('请先选择游戏', 'danger');
			if (!S.device) return notify('请先选择加速设备', 'danger');
			if (!S.area) return notify('请先选择区服', 'danger');
			if (S.area.is_all_server !== 1 && !S.node) return notify('请先选择节点', 'danger');

			var payload = {
				game_id: S.game.id,
				area_id: S.area.id,
				node_id: S.node ? S.node.id : 0,
				game_name: S.game.name,
				area_name: S.area.name,
				line: S.line,
				device_key: S.device.key || '',
				device_ip: S.device.ip || '',
				device_mac: S.device.mac || '',
				device_name: S.device.name || '',
				device_kind: S.device.kind || ''
			};
			accelStartBtn.disabled = true;
			return apiPost(self.port, '/api/accel/start', payload).then(function(r) {
				accelStartBtn.disabled = false;
				if (!r || !r.ok) throw new Error((r && r.message) || '加速启动失败');
				var d = r.data || {};
				var warmErr = String(d.warm_err || '');
				notify(warmErr ? ('加速已下发，但节点握手异常：' + warmErr) : '加速已启动',
					warmErr ? 'danger' : null);
				refreshAll();
			}).catch(function(err) {
				accelStartBtn.disabled = false;
				notify('加速启动失败：' + (err && err.message ? err.message : err), 'danger');
			});
		}

		function accelStop() {
			return apiPost(self.port, '/api/accel/stop', {}).then(function(r) {
				notify(r.message || '加速已停止');
				refreshAll();
			}).catch(function(err) {
				notify('停止失败：' + (err && err.message ? err.message : err), 'danger');
			});
		}

		/* 主动会话校验：调官方心跳等价接口，把会话三态刷新到登录状态区 */
		function checkLogin() {
			return apiPost(self.port, '/api/account/check', {}).then(function(r) {
				if (!r || !r.data) throw new Error((r && r.message) || '校验失败');
				var st = r.data;
				S.status = st;
				renderLoginState(st);
				notify(r.message || '登录状态已校验', r.ok ? null : 'danger');
				/* 会话状态可能变化，顺带刷新加速状态与设备回显 */
				renderAccelStatus();
			}).catch(function(err) {
				notify('校验失败：' + (err && err.message ? err.message : err), 'danger');
			});
		}

		function renderLoginState(st) {
			var sess = st.session || {};
			var a = st.account || {};
			var state = sess.state || 'unchecked';
			var valid = sess.valid;
			var reason = sess.reason || '';

			if (!st.logged_in) {
				loginBadgeEl.innerHTML = '登录状态：<b style="color:#c00">未登录</b>';
				acctEl.innerHTML = '请到 <a href="' + esc(apiBase(self.port)) +
					'/" target="_blank" rel="noopener">内置控制台</a> 使用手机号 + 图形验证码登录。';
				return;
			}

			var badge, color, tip;
			if (state === 'ok' && valid === true) {
				badge = '已登录 · 会话有效'; color = '#0a0';
				tip = '会话校验通过，可正常加速。';
			} else if (state === 'kicked') {
				badge = '已被其他设备踢下线'; color = '#c00';
				tip = '账号在别处登录，本机会话已失效，请重新登录。';
			} else if (state === 'invalid') {
				badge = '登录已失效'; color = '#c00';
				tip = '请重新登录后再加速。';
			} else {
				badge = '已登录 · 会话未校验'; color = '#c80';
				tip = '点击「校验登录状态」确认会话有效性。';
			}
			loginBadgeEl.innerHTML = '登录状态：<b style="color:' + color + '">' + badge + '</b>';

			var rows = [
				'账号：<b>' + esc(a.nick || a.account || '已登录') + '</b>' +
					(a.account ? '（' + esc(a.account) + '）' : ''),
				'剩余时长：<b>' + fmtDuration(a.left_minute) + '</b>',
				'计时：' + (a.timing ? '<b style="color:#0a0">运行中</b>' : '<b style="color:#c80">已暂停</b>'),
				'会话说明：' + esc(reason || tip)
			];
			acctEl.innerHTML = rows.join('<br>');
		}

		function refreshStatus() {
			return apiGet(self.port, '/api/status').then(function(r) {
				if (!r || !r.ok || !r.data) throw new Error((r && r.message) || '接口返回失败');
				var st = r.data;
				S.status = st;

				/* 服务状态区 */
				runEl.innerHTML = '服务状态：<b style="color:#0a0">运行中</b>（' +
					esc(apiBase(self.port)) + '）';
				renderLoginState(st);

				/* 加速中：从状态回填选择项，让面板与后端一致 */
				var ac = st.accel || {};
				if (ac.running) {
					if (ac.device_key) {
						var dev = findDevice(ac.device_key);
						if (dev) {
							S.device = {
								key: dev.key || '', ip: dev.ip || '', mac: dev.mac || '',
								name: dev.name || '', kind: dev.kind || ''
							};
						} else {
							S.device = {
								key: ac.device_key || '', ip: ac.device_ip || '', mac: ac.device_mac || '',
								name: ac.device_name || '', kind: ac.device_kind || ''
							};
						}
						updateDeviceInfo();
					}
					if (!S.game && ac.game_id) {
						S.game = { id: Number(ac.game_id), name: ac.game_name || ('游戏 ' + ac.game_id), keywords: '' };
					}
					if (ac.game_id && S.game && Number(S.game.id) !== Number(ac.game_id)) {
						S.game = { id: Number(ac.game_id), name: ac.game_name || ('游戏 ' + ac.game_id), keywords: '' };
					}
					if (ac.area_id && (!S.area || Number(S.area.id) !== Number(ac.area_id))) {
						S.area = { id: Number(ac.area_id), name: ac.area_name || ('区服 ' + ac.area_id),
							independent_ip_num: 0, is_all_server: 0 };
					}
					if (ac.node_id && (!S.node || Number(S.node.id) !== Number(ac.node_id))) {
						S.node = { id: Number(ac.node_id), name: ac.node_name || ('节点 ' + ac.node_id),
							ip: ac.node_ip || '', tcp_port: ac.tcp_port || 0, delay: '', packet: '' };
					}
					if (ac.line === 'exip' || ac.line === 'normal') {
						S.line = ac.line;
						lineSelect.value = ac.line;
					}
				}
				renderDevices();
				renderGames();
				renderAreas();
				renderNodes();
				renderAccelStatus();
			}).catch(function() {
				runEl.innerHTML = '服务状态：<b style="color:#c00">未运行或无法连接</b>（' +
					esc(apiBase(self.port)) + '），可点击“启动”。';
				acctEl.textContent = 'AK 账号：无法读取（需 akd 运行）。';
				S.status = null;
				accelStatusEl.innerHTML = '<b style="color:#c00">加速状态不可用</b>（akd 未运行）。';
				accelMetricsEl.textContent = '';
			});
		}

		function renderAccelStatus() {
			var ac = (S.status && S.status.accel) || {};
			if (!ac.running) {
				accelStatusEl.innerHTML = '<b style="color:#c80">未加速</b>' +
					(S.game ? '　当前选择：' + esc(S.game.name) : '');
				accelMetricsEl.textContent = '';
				return;
			}
			var bits = [
				'<b style="color:#0a0">● 加速中</b>',
				'游戏：' + esc(ac.game_name || (S.game && S.game.name) || '—'),
				'区服：' + esc(ac.area_name || (S.area && S.area.name) || '—'),
				'节点：' + esc(ac.node_name || (S.node && S.node.name) || '—') +
					(ac.node_ip ? '（' + esc(ac.node_ip) + '）' : ''),
				'设备：' + esc(ac.device_name || ac.device_ip || (S.device && S.device.name) || '—'),
				'线路：' + esc(ac.line || S.line),
				'已加速：' + fmtElapsed(ac.elapsed),
				'流量：↑' + fmtBytes(ac.bytes_up) + ' ↓' + fmtBytes(ac.bytes_down)
			];
			accelStatusEl.innerHTML = bits.join('　');

			var notes = [];
			if (ac.forward_mode) notes.push('转发模式：' + ac.forward_mode);
			if (ac.forward_plane) notes.push('数据面：' + ac.forward_plane);
			if (ac.node_warm_ms) notes.push('节点握手：' + ac.node_warm_ms + 'ms');
			if (ac.node_warm_err) notes.push('<span style="color:#c00">握手异常：' + esc(ac.node_warm_err) + '</span>');
			if (ac.udp_verdict) notes.push('UDP：' + esc(ac.udp_verdict));
			if (ac.udp_note) notes.push(esc(ac.udp_note));
			accelMetricsEl.innerHTML = notes.length ? notes.join('　') : '';
		}

		function refreshMetrics() {
			if (!S.status || !(S.status.accel && S.status.accel.running)) {
				accelMetricsEl.textContent = '';
				return;
			}
			return apiGet(self.port, '/api/accel/latency').then(function(r) {
				if (!r || !r.ok || !r.data) return;
				var d = r.data;
				var text = '链路：延迟 ' + (d.delay >= 0 ? d.delay + 'ms' : '—') +
					'　丢包 ' + (d.loss >= 0 ? d.loss + '%' : '—') +
					'　流量 ↑' + fmtBytes(d.flow_up) + ' ↓' + fmtBytes(d.flow_down);
				var notes = accelMetricsEl.innerHTML;
				accelMetricsEl.innerHTML = notes + (notes ? '<br>' : '') + esc(text);
			}).catch(function() { /* 指标刷新失败不影响主状态 */ });
		}

		function refreshLog() {
			return fs.exec('/sbin/logread', [ '-e', 'akd' ]).then(function(res) {
				var out = (res && res.stdout) ? res.stdout : '';
				logEl.textContent = out.trim() ? out :
					'（暂无 akd 日志；可在基础设置打开“调试日志”后复现问题）';
			}).catch(function(err) {
				logEl.textContent = '读取日志失败：' + (err && err.message ? err.message : err);
			});
		}

		function refreshAll() {
			refreshStatus().then(function() { refreshMetrics(); });
			refreshLog();
		}

		function setupAuto(on) {
			if (autoTimer) {
				clearInterval(autoTimer);
				autoTimer = null;
			}
			if (on) {
				autoTimer = setInterval(function() {
					refreshStatus().then(function() { refreshMetrics(); });
				}, 3000);
			}
		}

		function saveConfig() {
			var p = String(portInput.value || '').trim();
			var s = String(socksInput.value || '').trim();
			if (!/^\d+$/.test(p) || !/^\d+$/.test(s)) {
				notify('端口必须是数字', 'danger');
				return;
			}
			return callUciSet(CFG, SEC, 'listen_port', p)
				.then(function() { return callUciSet(CFG, SEC, 'socks_port', s); })
				.then(function() { return callUciSet(CFG, SEC, 'enable_socks', socksInputEnable.checked ? '1' : '0'); })
				.then(function() { return callUciSet(CFG, SEC, 'debug', debugInput.checked ? '1' : '0'); })
				.then(function() { return callUciCommit(CFG); })
				.then(function() { return callUciApply(false); })
				.then(function() {
					self.port = parseInt(p, 10) || 8080;
					notify('配置已保存，正在重启 akd…');
					return fs.exec('/etc/init.d/akd', [ 'restart' ]);
				})
				.then(function() { setTimeout(refreshAll, 1500); })
				.catch(execError);
		}

		var saveBtn = E('button', {
			class: 'cbi-button cbi-button-apply',
			click: function(ev) { ev.preventDefault(); saveConfig(); }
		}, '保存并应用');

		/* ---------- 初始加载 ---------- */
		fs.stat(AUTOSTART).then(function() {
			autostartOn = true;
			autoInput.checked = true;
		}).catch(function() {
			autostartOn = false;
			autoInput.checked = false;
		});

		loadDevices();
		loadGames();
		refreshAll();
		setupAuto(true);

		/* 紧凑辅助：字段行（label + 控件），去掉冗长的 cbi-value-description */
		function field(title, control) {
			return E('div', { style: 'display:flex;align-items:center;gap:8px;margin:4px 0' }, [
				E('span', { style: 'min-width:64px;opacity:.7;font-size:12px' }, title),
				control
			]);
		}
		function section(title, children, collapsed) {
			var body = E('div', { style: 'padding:10px 12px' }, children);
			if (!collapsed) {
				return E('div', { class: 'cbi-section', style: 'margin-bottom:10px' }, [
					E('h3', { style: 'margin:0;padding:8px 12px;font-size:14px' }, title), body
				]);
			}
			return E('details', { class: 'cbi-section', style: 'margin-bottom:10px' }, [
				E('summary', { style: 'cursor:pointer;padding:8px 12px;font-weight:600;font-size:14px' }, title),
				body
			]);
		}

		return E('div', { class: 'cbi-map', style: 'max-width:1080px' }, [
			/* 顶部标题 + 紧凑状态徽章条 */
			E('div', { style: 'display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:10px' }, [
				E('h2', { style: 'margin:0' }, 'AK 加速器'),
				runEl,
				loginBadgeEl
			]),

			/* 一行操作条：服务启停 / 时长 / 登录校验 / 控制台 */
			E('div', { class: 'cbi-section', style: 'padding:8px 12px;margin-bottom:10px' }, [
				E('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;align-items:center' }, [
					startBtn, stopBtn, restartBtn, openBtn,
					E('span', { style: 'width:1px;height:18px;background:rgba(127,127,127,.3);margin:0 2px' }),
					checkLoginBtn, loginRefreshBtn, timingStartBtn, timingStopBtn
				]),
				E('div', { style: 'margin-top:6px;font-size:12px;opacity:.75' }, [
					acctEl,
					E('label', { style: 'margin-left:12px' }, [ autoInput, ' 开机自启' ])
				])
			]),

			/* 加速控制：选择链（设备/游戏/区服/节点）+ 状态启停 */
			section('加速控制', [
				E('div', { style: 'display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px' }, [
					/* 左列：设备 + 游戏 */
					E('div', {}, [
						field('设备', E('span', {}, [ devSelect, ' ', devRefreshBtn ])),
						E('div', { style: 'font-size:12px;opacity:.7;margin:2px 0 8px' }, devInfo),
						field('游戏', E('span', {}, [ gameSearch, ' ', gameRefreshBtn ])),
						gameBox
					]),
					/* 右列：线路 + 区服 + 节点 */
					E('div', {}, [
						field('线路', lineSelect),
						field('区服', areaSearch),
						areaBox,
						field('节点', E('span', {}, [ nodeSearch, ' ', probeBtn ])),
						nodeBox
					])
				]),
				E('div', { style: 'border-top:1px solid rgba(127,127,127,.2);margin-top:10px;padding-top:8px' }, [
					accelStatusEl,
					accelMetricsEl,
					E('div', { style: 'margin-top:6px;display:flex;gap:6px;align-items:center' }, [
						accelStartBtn, accelStopBtn, accelRefreshBtn,
						E('label', { style: 'margin-left:8px;font-size:12px' }, [ autoChk, ' 自动刷新' ])
					])
				])
			]),

			/* 基础设置（折叠） */
			section('基础设置', [
				field('Web 端口', portInput),
				field('SOCKS5 端口', socksInput),
				field('启用 SOCKS5', socksInputEnable),
				field('调试日志', debugInput),
				E('div', { class: 'cbi-page-actions', style: 'margin-top:8px' }, saveBtn)
			], true),

			/* 运行日志（折叠） */
			section('运行日志', [
				E('div', { style: 'margin-bottom:6px' }, [ logBtn, ' ', logAutoBtn ]),
				logEl
			], true)
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
