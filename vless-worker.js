// ============================================================================
// 茜茜的自建节点 · Cloudflare Worker 单文件版
// 功能：VLESS over WebSocket 节点 + 优选 IP/域名管理面板（/panel）
// 部署：Cloudflare 后台新建 Worker → 把整个文件粘贴进去 → Deploy，全程不用编译
// 密码：下面那个 UUID 既是节点密码，也是面板登录密码，别外传
// KV：绑定名 NODE_KV（没绑也能用，节点用内置默认顶着；绑了才能在面板里改）
// 域名：不用买域名！只用 Cloudflare 免费的 workers.dev 域名就能工作，
//      客户端地址填优选 IP，SNI/TLS 域名填 workers.dev 域名，面板里一键复制配置。
// ============================================================================
import { connect } from 'cloudflare:sockets';

// ---------------- 配置 ----------------
const UUID = 'eaa92163-13da-4fbd-8d53-c1c1ad11dc96'; // 节点密码 = 面板密码
const WS_PATH_HINT = '/?ed=2048';                  // 客户端填的路径（ed=2048 是 early-data 提示）
const KV_IPS_KEY = 'proxy_ips';                    // KV 里存优选 IP 的 key
const KV_DOMAINS_KEY = 'proxy_domains';            // KV 里存优选域名的 key
const KV_CURRENT_KEY = 'current';                  // KV 里存当前选用地址的 key

// 内置默认优选（KV 为空或没绑 KV 时用这些顶着，保证不断；面板里随时可换）
// 优选 IP：Cloudflare 边缘 IP 段里的地址（104.16.0.0/12、172.64.0.0/13 都是 CF 的）
const DEFAULT_IPS = ['104.16.0.1', '172.67.0.1'];
// 优选域名：解析到 Cloudflare 边缘的域名 + 一个公开出站中继
const DEFAULT_DOMAINS = ['www.shopify.com', 'www.visa.cn', 'proxyip.cmliussss.net'];

// ---------------- 小工具 ----------------
function pickRandom(arr) { return arr[Math.floor(Math.random() * arr.length)]; }

// __VLESS_PARSE_BEGIN__
// "1.2.3.4" / "1.2.3.4:8443" / "example.com" / "[2001:db8::1]:443" → {host, port}
function parseHostPort(entry, defaultPort) {
  entry = (entry || '').trim();
  if (!entry) return null;
  let m = entry.match(/^\[([0-9a-fA-F:]+)\](?::(\d+))?$/);
  if (m) return { host: m[1], port: m[2] ? parseInt(m[2], 10) : defaultPort };
  const idx = entry.lastIndexOf(':');
  if (idx > 0 && /^\d+$/.test(entry.slice(idx + 1)) && entry.indexOf(':') === idx) {
    return { host: entry.slice(0, idx), port: parseInt(entry.slice(idx + 1), 10) };
  }
  return { host: entry, port: defaultPort };
}

// base64url（无填充）→ Uint8Array（early-data 用的就是这种编码）
function base64UrlToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// 带超时的 TCP 连接（直连失败别干等）
async function connectWithTimeout(host, port, ms) {
  let timer;
  try {
    const p = connect({ hostname: host, port });
    const t = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('连接超时')), ms); });
    const sock = await Promise.race([p, t]);
    return sock;
  } finally { if (timer) clearTimeout(timer); }
}

// UUID 转 16 字节（VLESS 包头里比对用）
const UUID_BYTES = (() => {
  const h = UUID.replace(/-/g, '');
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) b[i] = parseInt(h.substr(i * 2, 2), 16);
  return b;
})();

// 解析 VLESS 请求头。
// 包结构：[版本1][UUID16][附加长度1][附加内容][命令1][端口2][地址类型1][地址][数据...]
// 命令：1=TCP，2=UDP，3=MUX；地址类型：1=IPv4，2=域名，3=IPv6
// 返回 { ok, uuidOk, version, command, port, address, addressType, dataIndex, error }
function parseVlessHeader(buf) {
  if (!buf || buf.length < 24) return { ok: false, error: '包太短' };
  const version = buf[0];
  let uuidOk = true;
  for (let i = 0; i < 16; i++) { if (buf[1 + i] !== UUID_BYTES[i]) { uuidOk = false; break; } }
  let off = 17;
  const addonLen = buf[off++];
  off += addonLen;
  if (off >= buf.length) return { ok: false, error: '包不完整' };
  const command = buf[off++];
  if (off + 2 > buf.length) return { ok: false, error: '包不完整' };
  const port = (buf[off] << 8) | buf[off + 1]; off += 2;
  if (off >= buf.length) return { ok: false, error: '包不完整' };
  const addressType = buf[off++];
  let address = '';
  if (addressType === 1) {
    if (off + 4 > buf.length) return { ok: false, error: '包不完整' };
    address = buf[off] + '.' + buf[off + 1] + '.' + buf[off + 2] + '.' + buf[off + 3];
    off += 4;
  } else if (addressType === 2) {
    const len = buf[off++];
    if (off + len > buf.length) return { ok: false, error: '包不完整' };
    address = new TextDecoder().decode(buf.slice(off, off + len));
    off += len;
  } else if (addressType === 3) {
    if (off + 16 > buf.length) return { ok: false, error: '包不完整' };
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(((buf[off + i * 2] << 8) | buf[off + i * 2 + 1]).toString(16));
    address = parts.join(':');
    off += 16;
  } else {
    return { ok: false, error: '地址类型不对: ' + addressType };
  }
  return { ok: true, uuidOk, version, command, port, address, addressType, dataIndex: off };
}
// __VLESS_PARSE_END__

// ---------------- 出站：优选列表 ----------------
// 读 KV 里的优选 IP + 优选域名（KV 没绑或列表为空 → 用内置默认顶着）
async function getProxyPool(env) {
  const kv = env.NODE_KV || null;
  let ips = DEFAULT_IPS.slice();
  let domains = DEFAULT_DOMAINS.slice();
  if (kv) {
    try {
      const a = await kv.get(KV_IPS_KEY, 'json');
      if (Array.isArray(a) && a.length) ips = a;
      const b = await kv.get(KV_DOMAINS_KEY, 'json');
      if (Array.isArray(b) && b.length) domains = b;
    } catch (e) { /* KV 读失败就用默认 */ }
  }
  const pool = [];
  for (const e of ips.concat(domains)) {
    const hp = parseHostPort(e, 443);
    if (hp) pool.push(hp);
  }
  return pool;
}

// 出站连接：先直连目标；直连失败（比如目标站本身在 Cloudflare 边缘上，
// Worker 不让直连）再从优选列表里随机挑中继连过去，字节原样转发，
// 中继读客户端 TLS 握手里的 SNI 就知道真正要去哪。最多换 3 个中继。
async function connectTarget(target, port, env) {
  try {
    return await connectWithTimeout(target, port, 5000);
  } catch (e) { /* 直连失败，走优选中继 */ }
  const pool = await getProxyPool(env);
  if (!pool.length) throw new Error('直连失败且无可用优选中继');
  const tried = new Set();
  for (let i = 0; i < Math.min(3, pool.length); i++) {
    let hp;
    do { hp = pickRandom(pool); } while (tried.has(hp.host + ':' + hp.port) && tried.size < pool.length);
    tried.add(hp.host + ':' + hp.port);
    try {
      return await connectWithTimeout(hp.host, hp.port, 5000);
    } catch (e) { /* 换下一个中继 */ }
  }
  throw new Error('直连和优选中继都连不上');
}

// ---------------- WebSocket → 可读流（含 early-data） ----------------
// 客户端（v2rayNG / NekoBox 等）常把第一个 VLESS 包放进 Sec-WebSocket-Protocol
// 头里当 early-data 发，不处理这个头会连不上。所以先把头里的包排进流最前面。
function makeReadableWebSocketStream(webSocket, earlyDataHeader) {
  let cancelled = false;
  return new ReadableStream({
    start(controller) {
      webSocket.addEventListener('message', (ev) => {
        if (cancelled) return;
        controller.enqueue(ev.data);
      });
      webSocket.addEventListener('close', () => {
        if (cancelled) return;
        try { controller.close(); } catch (e) {}
      });
      webSocket.addEventListener('error', (err) => {
        if (cancelled) return;
        controller.error(err);
      });
      if (earlyDataHeader) {
        try {
          const early = base64UrlToBytes(earlyDataHeader);
          if (early.length) controller.enqueue(early);
        } catch (e) { controller.error(e); }
      }
    },
    cancel() { cancelled = true; }
  });
}

// ---------------- VLESS 节点入口 ----------------
async function handleVless(request, env, ctx) {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  const earlyData = request.headers.get('sec-websocket-protocol') || '';
  const stream = makeReadableWebSocketStream(server, earlyData);
  const reader = stream.getReader();
  let remote = null;
  try {
    const { value, done } = await reader.read();
    if (done || !value) { try { server.close(1002, 'no data'); } catch (e) {} return new Response(null, { status: 101, webSocket: client }); }
    const buf = value instanceof Uint8Array ? value : new Uint8Array(value);
    const h = parseVlessHeader(buf);
    if (!h.ok) { try { server.close(1002, 'bad header'); } catch (e) {} return new Response(null, { status: 101, webSocket: client }); }
    if (!h.uuidOk) { try { server.close(1008, 'bad uuid'); } catch (e) {} return new Response(null, { status: 101, webSocket: client }); }
    if (h.command !== 1) { try { server.close(1003, 'only tcp'); } catch (e) {} return new Response(null, { status: 101, webSocket: client }); }
    reader.releaseLock();
    try {
      remote = await connectTarget(h.address, h.port, env);
    } catch (e) {
      try { server.close(1011, 'connect fail'); } catch (e2) {}
      return new Response(null, { status: 101, webSocket: client });
    }
    // VLESS 响应头：[版本 0][附加长度 0]，要在任何目标数据之前发给客户端
    server.send(new Uint8Array([0, 0]));
    const writer = remote.writable.getWriter();
    const firstData = buf.slice(h.dataIndex);
    if (firstData.length) { try { await writer.write(firstData); } catch (e) {} }
    // 客户端 → 目标
    const wsToRemote = (async () => {
      try {
        for await (const chunk of stream) {
          const b = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
          await writer.write(b);
        }
      } catch (e) {}
      try { writer.close(); } catch (e) {}
    })();
    // 目标 → 客户端
    const remoteToWs = (async () => {
      try {
        for await (const chunk of remote.readable) { server.send(chunk); }
      } catch (e) {}
      try { server.close(); } catch (e) {}
    })();
    ctx.waitUntil(Promise.allSettled([wsToRemote, remoteToWs]));
  } catch (e) {
    try { server.close(1011, 'error'); } catch (e2) {}
    try { if (remote) remote.close(); } catch (e2) {}
  } finally {
    try { reader.releaseLock(); } catch (e) {}
  }
  return new Response(null, { status: 101, webSocket: client });
}

// ---------------- 伪装页（普通访问看到的样子） ----------------
const DISGUISE_HTML = '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
  + '<meta name="viewport" content="width=device-width,initial-scale=1">'
  + '<title>我的小站</title><style>body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;max-width:640px;margin:0 auto;padding:32px 20px;color:#333;line-height:1.8}h1{font-size:26px}a{color:#2563eb;text-decoration:none}nav a{margin-right:16px}.card{border:1px solid #e5e7eb;border-radius:12px;padding:16px;margin:16px 0}.muted{color:#888;font-size:13px}</style></head><body>'
  + '<nav><a href="/">首页</a><a href="/">文章</a><a href="/">关于</a><a href="/">留言</a></nav>'
  + '<h1>欢迎来到我的小站</h1><p>这里记录一些日常、读书笔记和碎碎念，想到什么写什么。</p>'
  + '<div class="card"><h3>最近在读的书</h3><p>断断续续读了几本，有的读完了，有的还躺在书架上。读完再来写几句感想。</p><p class="muted">上次更新：前几天</p></div>'
  + '<div class="card"><h3>随手记</h3><p>今天天气不错，出门走了走。生活就是这样，平平淡淡也挺好。</p><p class="muted">上次更新：上周</p></div>'
  + '<p class="muted">© 2026 我的小站 · 欢迎常来看看</p></body></html>';

// ---------------- 面板：状态 ----------------
async function getState(env, url) {
  const kv = env.NODE_KV || null;
  const bound = !!kv;
  let storedIps = null, storedDomains = null, current = null;
  if (kv) {
    try {
      storedIps = await kv.get(KV_IPS_KEY, 'json');
      storedDomains = await kv.get(KV_DOMAINS_KEY, 'json');
      current = await kv.get(KV_CURRENT_KEY, 'json');
    } catch (e) {}
  }
  // 面板显示存的值；没绑 KV 显示内置默认；某列表存了空数组也显示空（节点会自动用默认顶着）
  const showIps = Array.isArray(storedIps) ? storedIps : DEFAULT_IPS.slice();
  const showDomains = Array.isArray(storedDomains) ? storedDomains : DEFAULT_DOMAINS.slice();
  const effIps = showIps.length ? showIps : DEFAULT_IPS.slice();
  const effDomains = showDomains.length ? showDomains : DEFAULT_DOMAINS.slice();
  let effKind = 'ip', effValue = '';
  if (current && current.value) {
    effKind = current.kind === 'domain' ? 'domain' : 'ip';
    effValue = current.value;
  } else if (effIps.length) { effKind = 'ip'; effValue = effIps[0]; }
  else if (effDomains.length) { effKind = 'domain'; effValue = effDomains[0]; }
  return {
    ok: true, bound, host: url.hostname, uuid: UUID,
    ips: showIps, domains: showDomains, current: current || null,
    effectiveKind: effKind, effectiveAddr: effValue,
    defaults: { ips: DEFAULT_IPS, domains: DEFAULT_DOMAINS },
    readonly: !bound
  };
}

function jsonResp(obj, status) {
  return new Response(JSON.stringify(obj), { status: status || 200, headers: { 'content-type': 'application/json; charset=utf-8' } });
}

// ---------------- 面板：接口 ----------------
async function handlePanel(request, env, url) {
  if (url.pathname === '/panel') {
    return new Response(PANEL_HTML, { headers: { 'content-type': 'text/html; charset=utf-8' } });
  }
  if (url.pathname.indexOf('/panel/api/') !== 0) return new Response('Not Found', { status: 404 });
  // 面板密码就是节点 UUID，放请求头里，不放链接里
  if ((request.headers.get('x-panel-pass') || '') !== UUID) {
    return jsonResp({ ok: false, error: '密码不对' }, 401);
  }
  const action = url.pathname.slice('/panel/api/'.length);
  if (request.method === 'GET' && action === 'state') return jsonResp(await getState(env, url));
  if (request.method !== 'POST') return jsonResp({ ok: false, error: '方法不对' }, 405);
  const kv = env.NODE_KV || null;
  if (!kv) return jsonResp({ ok: false, error: 'no_kv' });
  let body = {};
  try { body = await request.json(); } catch (e) { return jsonResp({ ok: false, error: '请求体不是 JSON' }, 400); }
  const kind = body.kind === 'domain' ? 'domain' : 'ip';
  const key = kind === 'domain' ? KV_DOMAINS_KEY : KV_IPS_KEY;
  if (action === 'add') {
    const items = Array.isArray(body.items) ? body.items : [];
    let list = (await kv.get(key, 'json')) || [];
    if (!Array.isArray(list)) list = [];
    let added = 0;
    for (const raw of items) {
      const v = String(raw || '').trim();
      if (!v || /[\s/?#]/.test(v)) continue;
      if (list.indexOf(v) === -1) { list.push(v); added++; }
    }
    await kv.put(key, JSON.stringify(list));
    const s = await getState(env, url); s.added = added; return jsonResp(s);
  }
  if (action === 'del') {
    const value = String(body.value || '').trim();
    let list = (await kv.get(key, 'json')) || [];
    if (Array.isArray(list)) { list = list.filter((x) => x !== value); await kv.put(key, JSON.stringify(list)); }
    const cur = await kv.get(KV_CURRENT_KEY, 'json');
    if (cur && cur.value === value) await kv.delete(KV_CURRENT_KEY);
    return jsonResp(await getState(env, url));
  }
  if (action === 'clear') {
    await kv.put(key, JSON.stringify([]));
    const cur = await kv.get(KV_CURRENT_KEY, 'json');
    if (cur && cur.kind === kind) await kv.delete(KV_CURRENT_KEY);
    return jsonResp(await getState(env, url));
  }
  if (action === 'set-current') {
    const value = String(body.value || '').trim();
    if (!value) return jsonResp({ ok: false, error: '值为空' }, 400);
    let list = (await kv.get(key, 'json')) || [];
    const eff = (Array.isArray(list) && list.length) ? list : (kind === 'domain' ? DEFAULT_DOMAINS : DEFAULT_IPS);
    if (eff.indexOf(value) === -1) return jsonResp({ ok: false, error: '这个值不在列表里' }, 400);
    await kv.put(KV_CURRENT_KEY, JSON.stringify({ kind, value }));
    return jsonResp(await getState(env, url));
  }
  return jsonResp({ ok: false, error: '未知操作' }, 404);
}

// ---------------- 面板：页面（手机版中文） ----------------
const PANEL_HTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>节点面板</title>
<style>
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:#f3f4f6;color:#222}
.wrap{max-width:640px;margin:0 auto;padding:16px 14px 40px}
h1{font-size:22px;margin:8px 0 4px}h2{font-size:17px;margin:0 0 10px}
.card{background:#fff;border-radius:14px;padding:16px;margin:14px 0;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.warn{background:#fef3c7;border:1px solid #f59e0b}.warn ol{margin:8px 0 0;padding-left:20px;line-height:1.9;font-size:14px}
.muted{color:#888;font-size:13px;line-height:1.7}.err{color:#dc2626;font-size:14px}.ok{color:#16a34a;font-size:14px}
input,textarea{width:100%;padding:12px;border:1px solid #d1d5db;border-radius:10px;font-size:15px;margin:6px 0}
textarea{min-height:76px;resize:vertical}
button{padding:12px 16px;border:0;border-radius:10px;background:#2563eb;color:#fff;font-size:15px;cursor:pointer}
button.secondary{background:#6b7280}button.danger{background:#dc2626}button:disabled{background:#9ca3af}
button.big{width:100%;margin:6px 0}
.row{display:flex;gap:8px}.row>*{flex:1}
.item{display:flex;align-items:center;gap:8px;padding:10px 0;border-bottom:1px solid #f0f0f0}
.item span{flex:1;word-break:break-all;font-size:15px}
.item button{padding:8px 10px;font-size:13px;flex:none}
pre{background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;padding:12px;font-size:14px;line-height:1.9;white-space:pre-wrap;word-break:break-all;margin:8px 0}
.empty{color:#999;font-size:14px}
</style>
</head>
<body>
<div class="wrap">
<h1>节点面板</h1>
<p id="msg" class="muted"></p>
<div id="gate" class="card">
<p>请输入面板密码（就是节点 UUID）：</p>
<input id="passInput" type="password" placeholder="粘贴 UUID" autocomplete="off">
<button id="loginBtn" class="big">进入面板</button>
<p id="gateErr" class="err"></p>
</div>
<div id="main" style="display:none">
<div id="kvBanner" class="card warn" style="display:none">
<b>还没绑定 KV：面板现在只能看、不能改</b><br><span class="muted">节点先用内置默认优选顶着，不会断。想改优选，按下面绑 KV：</span>
<ol>
<li>Cloudflare 后台 → Workers &amp; Pages → KV → Create namespace（名字随便起，比如 node-kv）</li>
<li>回到这个 Worker → Settings → Variables and Secrets → 找到 KV Namespace Bindings → Add binding</li>
<li>Variable name 填 <b>NODE_KV</b> → 选刚建的命名空间 → Save</li>
<li>点 Deploy 重新部署一次，刷新面板就能改了</li>
</ol>
</div>
<div class="card">
<h2>手机客户端配置</h2>
<p class="muted">地址填优选 IP，SNI 填下面的 workers.dev 域名——不用买域名、不用查 DNS，照样连得上。</p>
<pre id="cfgBox"></pre>
<div class="row">
<button id="copyCfgBtn" class="big">复制配置</button>
<button id="copyLinkBtn" class="big secondary">复制 vless 链接</button>
</div>
<input id="linkInput" readonly>
<p id="cfgMsg" class="ok"></p>
</div>
<div class="card">
<h2>优选 IP（<span id="ipCount">0</span> 个）</h2>
<div id="ipList"></div>
<div class="row"><input id="ipAddInput" placeholder="单个添加，如 104.16.0.1"><button id="ipAddBtn">添加</button></div>
<textarea id="ipBatch" placeholder="批量添加：一行一个，可一次贴很多行"></textarea>
<div class="row"><button id="ipBatchBtn">批量添加</button><button id="ipClearBtn" class="danger">清空</button></div>
</div>
<div class="card">
<h2>优选域名（<span id="dmCount">0</span> 个）</h2>
<div id="dmList"></div>
<div class="row"><input id="dmAddInput" placeholder="单个添加，如 www.visa.cn"><button id="dmAddBtn">添加</button></div>
<textarea id="dmBatch" placeholder="批量添加：一行一个，可一次贴很多行"></textarea>
<div class="row"><button id="dmBatchBtn">批量添加</button><button id="dmClearBtn" class="danger">清空</button></div>
</div>
<div class="card">
<h2>说明</h2>
<p class="muted">优选 IP/域名有两个用处：① 客户端地址填优选 IP（SNI 填 workers.dev 域名），不用查 DNS 就能连上；② 节点出站时直连失败，会自动从列表里随机挑一个当中继。列表为空时节点用内置默认顶着。数量不设上限。<br>注意：出站中继只能转发 TLS 流量（靠握手里的 SNI 认路），普通 http 明文走不了中继。</p>
</div>
<p class="muted">面板密码就是节点 UUID，别把面板链接发给别人。</p>
</div>
</div>
<script>
var PASS = sessionStorage.getItem('panel_pass') || '';
var STATE = null;
function $(id) { return document.getElementById(id); }
function showMsg(t) { $('msg').textContent = t; }
function api(path, body) {
  var opt = { headers: { 'x-panel-pass': PASS } };
  if (body) { opt.method = 'POST'; opt.headers['content-type'] = 'application/json'; opt.body = JSON.stringify(body); }
  return fetch(path, opt).then(function (r) {
    return r.json().then(function (j) {
      if (r.status === 401) { var e = new Error('密码不对'); e.code = 401; throw e; }
      return j;
    });
  });
}
function loadState() {
  return api('/panel/api/state').then(function (s) {
    if (!s.ok) { showMsg(s.error || '加载失败'); return; }
    STATE = s; render();
    $('gate').style.display = 'none'; $('main').style.display = 'block';
  }).catch(function (e) {
    if (e.code === 401) {
      PASS = ''; sessionStorage.removeItem('panel_pass');
      $('gate').style.display = 'block'; $('main').style.display = 'none';
      $('gateErr').textContent = '密码不对，再试一次';
    } else showMsg('加载失败：' + e.message);
  });
}
function renderList(kind, items, current) {
  var box = $(kind === 'ip' ? 'ipList' : 'dmList');
  box.innerHTML = '';
  if (!items.length) { box.innerHTML = '<span class="empty">空的（节点用内置默认顶着）</span>'; return; }
  items.forEach(function (v) {
    var row = document.createElement('div'); row.className = 'item';
    var t = document.createElement('span');
    t.textContent = v + ((current && current.value === v && current.kind === kind) ? '（当前用）' : '');
    var b1 = document.createElement('button'); b1.textContent = '设为当前';
    b1.onclick = function () { api('/panel/api/set-current', { kind: kind, value: v }).then(function (s) { if (s.ok) { STATE = s; render(); } else showMsg(s.error || '失败'); }); };
    var b2 = document.createElement('button'); b2.textContent = '删除'; b2.className = 'danger';
    b2.onclick = function () { if (!confirm('删掉 ' + v + '？')) return; api('/panel/api/del', { kind: kind, value: v }).then(function (s) { if (s.ok) { STATE = s; render(); } else showMsg(s.error || '失败'); }); };
    row.appendChild(t); row.appendChild(b1); row.appendChild(b2);
    box.appendChild(row);
  });
}
function render() {
  var s = STATE;
  $('kvBanner').style.display = s.bound ? 'none' : 'block';
  var host = s.host, addr = s.effectiveAddr, uuid = s.uuid || '';
  var cfg = '地址：' + addr + '\n端口：443\nUUID：' + uuid + '\n传输：ws\n路径：/?ed=2048\nTLS：开\nSNI：' + host + '\nHost：' + host;
  $('cfgBox').textContent = cfg;
  var link = 'vless://' + uuid + '@' + addr + ':443?encryption=none&security=tls&sni=' + host + '&type=ws&host=' + host + '&path=%2F%3Fed%3D2048#xixi-node';
  $('linkInput').value = link;
  renderList('ip', s.ips, s.current);
  renderList('domain', s.domains, s.current);
  $('ipCount').textContent = s.ips.length;
  $('dmCount').textContent = s.domains.length;
  var dis = !!s.readonly;
  ['ipAddBtn', 'ipBatchBtn', 'ipClearBtn', 'dmAddBtn', 'dmBatchBtn', 'dmClearBtn'].forEach(function (id) { $(id).disabled = dis; });
}
function copyText(text, okMsg) {
  function done() { $('cfgMsg').textContent = okMsg; }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
  } else { fallbackCopy(text); done(); }
}
function fallbackCopy(text) {
  var ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); } catch (e) {}
  document.body.removeChild(ta);
}
function splitLines(v) {
  return v.split(/[\n,，；;]+/).map(function (x) { return x.trim(); }).filter(function (x) { return x.length > 0; });
}
$('loginBtn').onclick = function () {
  var v = $('passInput').value.trim();
  if (!v) { $('gateErr').textContent = '先输入密码'; return; }
  PASS = v; sessionStorage.setItem('panel_pass', v);
  loadState();
};
$('copyCfgBtn').onclick = function () { copyText($('cfgBox').textContent, '配置已复制，去客户端里照着填就行'); };
$('copyLinkBtn').onclick = function () { copyText($('linkInput').value, 'vless 链接已复制，去客户端里导入就行'); };
$('ipAddBtn').onclick = function () {
  var v = $('ipAddInput').value.trim(); if (!v) return;
  api('/panel/api/add', { kind: 'ip', items: [v] }).then(function (s) { if (s.ok) { STATE = s; render(); $('ipAddInput').value = ''; showMsg('已加 ' + (s.added || 0) + ' 个'); } else showMsg(s.error || '失败'); });
};
$('dmAddBtn').onclick = function () {
  var v = $('dmAddInput').value.trim(); if (!v) return;
  api('/panel/api/add', { kind: 'domain', items: [v] }).then(function (s) { if (s.ok) { STATE = s; render(); $('dmAddInput').value = ''; showMsg('已加 ' + (s.added || 0) + ' 个'); } else showMsg(s.error || '失败'); });
};
$('ipBatchBtn').onclick = function () {
  var items = splitLines($('ipBatch').value); if (!items.length) return;
  api('/panel/api/add', { kind: 'ip', items: items }).then(function (s) { if (s.ok) { STATE = s; render(); $('ipBatch').value = ''; showMsg('批量加了 ' + (s.added || 0) + ' 个'); } else showMsg(s.error || '失败'); });
};
$('dmBatchBtn').onclick = function () {
  var items = splitLines($('dmBatch').value); if (!items.length) return;
  api('/panel/api/add', { kind: 'domain', items: items }).then(function (s) { if (s.ok) { STATE = s; render(); $('dmBatch').value = ''; showMsg('批量加了 ' + (s.added || 0) + ' 个'); } else showMsg(s.error || '失败'); });
};
$('ipClearBtn').onclick = function () {
  if (!confirm('清空全部优选 IP？（节点会改用内置默认顶着）')) return;
  api('/panel/api/clear', { kind: 'ip' }).then(function (s) { if (s.ok) { STATE = s; render(); } else showMsg(s.error || '失败'); });
};
$('dmClearBtn').onclick = function () {
  if (!confirm('清空全部优选域名？（节点会改用内置默认顶着）')) return;
  api('/panel/api/clear', { kind: 'domain' }).then(function (s) { if (s.ok) { STATE = s; render(); } else showMsg(s.error || '失败'); });
};
if (PASS) loadState();
</script>
</body>
</html>`;

// ---------------- 主路由 ----------------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.headers.get('Upgrade') === 'websocket') return handleVless(request, env, ctx);
    if (url.pathname === '/panel' || url.pathname.indexOf('/panel/') === 0) return handlePanel(request, env, url);
    return new Response(DISGUISE_HTML, { headers: { 'content-type': 'text/html; charset=utf-8' } });
  }
};
