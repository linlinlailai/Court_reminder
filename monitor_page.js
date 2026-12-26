// 球經監控後台的網頁（monitor.js 送出去的 /admin）。這裡只有外殼，沒有任何資料；資料要登入後才從 /admin/api/ 拿。
// 整頁包在 String.raw 裡：裡面的程式不要用反引號，也不要寫「錢字號加大括號」。
// 別人取的名字一律先過 h() 再放進頁面。預覽頁會先放好 window.QJ_DEMO（假資料），正式的頁面沒有。
export const MONITOR_PAGE = String.raw`<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<title>球經後台</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<style nonce="__NONCE__">
:root{color-scheme:light dark;
--bg:light-dark(#ffffff,#191919);--ink:light-dark(#14211c,#efefef);--dim:light-dark(#5a6661,#a3aaa7);--line:light-dark(#dfe5e2,#343a37);--soft:light-dark(#f0f5f2,#232826);
--court:light-dark(#0c6b4f,#0b4a38);--court2:light-dark(#0a5a42,#083a2c);--onc:#ffffff;--onc2:#cfe6dc;--shut:#ffe08a;
--good:light-dark(#006c10,#53c556);--bad:light-dark(#b92627,#ff8b8b);--warn:light-dark(#8a5200,#fbb315);
--s1:light-dark(#257de0,#338ced);--s2:light-dark(#f47230,#e76624);--s3:light-dark(#00b894,#00a888);--s4:light-dark(#f2a600,#d28e05);--s5:light-dark(#ee7fac,#e24d8b);--s6:light-dark(#008a17,#0aac23);--s7:light-dark(#6a4ce2,#9887ef);--s0:light-dark(#b9c0bd,#5b625f)}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"PingFang TC","Noto Sans TC","Microsoft JhengHei",sans-serif;overflow-x:clip;padding-bottom:calc(76px + env(safe-area-inset-bottom,0px))}
button,input,select{font:inherit;color:inherit}
button{cursor:pointer}
:focus-visible{outline:3px solid var(--s1);outline-offset:2px}
.w{max-width:880px;margin:0 auto;padding:0 16px}
header{background:var(--court);color:var(--onc)}
header .w{padding-top:2px;padding-bottom:16px}
.top{position:sticky;top:0;z-index:6;background:var(--court);padding-top:env(safe-area-inset-top,0px)}
.bar{display:flex;align-items:center;gap:8px;font-size:14px;color:var(--onc2);min-height:56px}
.bar b{font-size:15px;color:var(--onc);margin-right:auto}
.bar button{background:none;border:1px solid var(--onc2);color:var(--onc);border-radius:8px;min-height:40px;padding:0 14px;font-size:14px}
.bar #bk{border:0;margin:0 auto 0 -10px;padding:0 10px;min-height:44px;font-size:16px;font-weight:700;white-space:nowrap}
.bar #bk:active{background:var(--court2)}
h1{font-size:clamp(26px,7.4vw,38px);line-height:1.18;margin:6px 0 4px;font-weight:800;letter-spacing:-.01em;text-wrap:balance}
header p{margin:0;color:var(--onc2);font-size:15px}
h2{font-size:20px;line-height:1.3;margin:28px 0 8px;font-weight:750}
h3{font-size:16px;margin:20px 0 6px}
.seg{display:flex;background:var(--soft);border-radius:10px;padding:3px;margin:16px 0 4px}
.seg button{flex:1;border:0;background:none;border-radius:8px;min-height:44px;color:var(--dim);font-weight:600}
.seg button[aria-pressed=true]{background:var(--bg);color:var(--ink);box-shadow:0 1px 3px #0003}
nav{position:fixed;left:0;right:0;bottom:0;background:var(--bg);border-top:1px solid var(--line);padding-bottom:env(safe-area-inset-bottom,0px);z-index:5}
nav div{max-width:880px;margin:0 auto;display:grid;grid-template-columns:repeat(5,1fr)}
nav a{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;min-height:60px;font-size:13px;color:var(--dim);text-decoration:none}
nav a svg{width:23px;height:23px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
nav a[aria-current]{color:var(--good);font-weight:700}
.g{margin:22px 0 34px}
.gh{display:flex;flex-wrap:wrap;align-items:baseline;gap:2px 10px;margin-bottom:8px}
.gh h2{margin:0}
.gh .n{margin-left:auto;font-weight:700;font-size:20px;font-variant-numeric:tabular-nums}
.st{font-weight:700;font-size:14px}.ok{color:var(--good)}.no{color:var(--bad)}.mid{color:var(--warn)}
.court{background:var(--court);color:var(--onc);padding:7px;border-radius:4px}
.court div.in{border:2px solid var(--onc)}
.sl{display:grid;grid-template-columns:62px 1fr;border-top:2px solid var(--onc)}
.sl:first-child{border-top:0}
.sl time{padding:9px 0 9px 9px;font-weight:700;font-variant-numeric:tabular-nums;background:var(--court2)}
.sl time small{display:block;font-weight:500;font-size:13px;color:var(--onc2)}
.sl .ps{display:grid;grid-template-columns:1fr 1fr;border-left:2px solid var(--onc)}
.sl a{color:var(--onc);text-decoration:none;padding:9px 10px;min-height:44px;overflow-wrap:anywhere}
.sl a:nth-child(even){border-left:2px dashed #ffffff80}
.sl a small{display:block;font-size:13px;color:var(--shut);line-height:1.3}
.sl a.x{text-decoration:line-through;color:var(--onc2)}
.sl a.x small{display:inline-block;width:100%}
.empty{background:var(--soft);border-radius:8px;padding:14px;color:var(--dim)}
.alert{border:2px solid var(--bad);border-radius:8px;padding:10px 12px;margin:14px 0;font-size:15px}
details{border-bottom:1px solid var(--line)}
summary{min-height:46px;display:flex;align-items:center;cursor:pointer;font-weight:600;list-style:none}
summary::-webkit-details-marker{display:none}
summary::after{content:"";width:8px;height:8px;border-right:2px solid var(--dim);border-bottom:2px solid var(--dim);transform:rotate(45deg);margin:0 6px 4px auto}
details[open] summary::after{transform:rotate(-135deg);margin-bottom:-4px}
.row{display:flex;gap:10px;align-items:baseline;padding:9px 0;border-top:1px solid var(--line);color:inherit;text-decoration:none}
.row:first-child{border-top:0}
.row time{flex:none;width:46px;color:var(--dim);font-variant-numeric:tabular-nums;font-size:14px}
.row .m{flex:1;overflow-wrap:anywhere}
.row small,.sub{color:var(--dim);font-size:14px}
.row .e{flex:none;text-align:right;font-size:14px;color:var(--dim)}
.out{color:var(--warn);font-weight:600}
.f{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:16px 0 6px}
.f .all{grid-column:1/-1}
.f select,.f input,.login input{width:100%;min-height:46px;border:1px solid var(--line);border-radius:9px;background:var(--bg);padding:0 12px;font-size:16px}
.dayn{display:grid;grid-template-columns:46px 1fr 46px;gap:8px}
.dayn button,.btn{min-height:46px;border:1px solid var(--line);border-radius:9px;background:var(--soft);font-weight:600}
.btn{padding:0 18px}
.k{display:inline-block;min-width:3.2em;font-weight:700}
.tag{font-size:13px;color:var(--dim);white-space:nowrap}
.hero{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap}
.hero b{font-size:44px;line-height:1.1;font-weight:800}
.meter{position:relative;height:12px;border-radius:6px;background:var(--soft);margin:10px 0 24px;overflow:visible}
.meter i{position:absolute;left:0;top:0;bottom:0;border-radius:6px;background:var(--s1);min-width:3px}
.meter i.hot{background:var(--bad)}
.meter u{position:absolute;top:-4px;bottom:-4px;width:2px;background:var(--ink)}
.meter span{position:absolute;top:16px;font-size:13px;color:var(--dim);transform:translateX(-50%);white-space:nowrap}
.cols{display:flex;align-items:flex-end;gap:4px;height:170px;border-bottom:1px solid var(--dim);margin-top:12px}
.cols button{flex:1;height:100%;border:0;background:none;padding:0;display:flex;flex-direction:column-reverse;gap:2px;border-radius:4px 4px 0 0}
.cols button i{display:block;width:100%;max-width:24px;margin:0 auto;min-height:2px}
.cols button i:last-child{border-radius:4px 4px 0 0}
.cols button[aria-pressed=true]{background:var(--soft)}
.xl{display:flex;gap:4px;font-size:13px;color:var(--dim)}
.xl span{flex:1;text-align:center;white-space:nowrap;overflow:visible}
.xl span:last-child{display:flex;justify-content:flex-end}
.lg{display:flex;flex-wrap:wrap;gap:4px 16px;font-size:14px;margin:10px 0}
.lg i,.sw{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:6px}
.read{font-size:14px;min-height:22px;margin:10px 0 0}
.b{padding:7px 0}
.b div{display:flex;justify-content:space-between;gap:10px;font-size:15px}
.b div span:last-child{color:var(--dim);font-variant-numeric:tabular-nums;white-space:nowrap;font-size:14px}
.b em{display:block;height:8px;border-radius:0 4px 4px 0;background:var(--s1);margin-top:3px;min-width:2px}
.nums{display:grid;grid-template-columns:repeat(3,1fr);gap:12px 8px;margin:18px 0}
.nums b{display:block;font-size:28px;line-height:1.15}
.nums span{font-size:14px;color:var(--dim)}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px;font-variant-numeric:tabular-nums}
th,td{text-align:right;padding:8px 6px;border-bottom:1px solid var(--line);white-space:nowrap}
th:first-child,td:first-child{text-align:left;white-space:normal;overflow-wrap:anywhere}
th{color:var(--dim);font-weight:600}
.mt th:first-child,.mt td:first-child{min-width:8.5em}
.login{max-width:420px;margin:0 auto;padding:40px 16px}
.login label{display:block;font-weight:600;margin:22px 0 6px}
.login .btn{width:100%;margin-top:12px;background:var(--court);color:var(--onc);border:0}
.msg{color:var(--bad);min-height:24px;margin:10px 0}
dialog{border:0;border-radius:14px;padding:20px;width:min(420px,calc(100vw - 32px));background:var(--bg);color:var(--ink)}
dialog::backdrop{background:#0008}
dialog h2{margin:0 0 6px}
dialog p{margin:0 0 4px;white-space:pre-line;overflow-wrap:anywhere}
dialog textarea{width:100%;min-height:92px;border:1px solid var(--line);border-radius:9px;background:var(--bg);color:inherit;padding:10px 12px;font:inherit;font-size:16px;margin-top:8px}
.act{display:flex;gap:8px;margin-top:18px}
.act .btn{flex:1}
.btn.go{background:var(--court);color:var(--onc);border-color:var(--court)}
.btn.del{background:var(--bad);color:var(--bg);border-color:var(--bad)}
.btn:disabled{opacity:.5}
.ts{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-top:12px}
.lk{display:flex;align-items:center;justify-content:space-between;min-height:48px;padding:0 14px;margin-top:10px;border:1px solid var(--line);border-radius:9px;color:inherit;text-decoration:none;font-weight:600}
.lk::after{content:"›";color:var(--dim);font-size:20px}
.mr{display:flex;align-items:center;gap:8px;padding:8px 0;border-top:1px solid var(--line)}
.mr:first-child{border-top:0}
.mr .m{flex:1;overflow-wrap:anywhere}
.mr small{color:var(--dim);font-size:14px;display:block}
.mr .btn{flex:none;min-height:44px;padding:0 12px;font-size:15px}
.tg{flex:none;width:56px;height:34px;border:0;border-radius:17px;background:var(--s0);position:relative;padding:0}
.tg::before{content:"";position:absolute;inset:-6px}
.tg::after{content:"";position:absolute;left:3px;top:3px;width:28px;height:28px;border-radius:14px;background:#fff}
.tg[aria-checked=true]{background:var(--good)}
.tg[aria-checked=true]::after{left:25px}
.ch{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}
.ch button{border:1px solid var(--line);border-radius:22px;background:var(--bg);min-height:44px;padding:0 14px}
.ch button small{color:var(--dim);font-size:13px;margin-left:4px}
.ch button[aria-pressed=true]{background:var(--court);border-color:var(--court);color:var(--onc)}
.ch button[aria-pressed=true] small{color:var(--onc2)}
dialog .nt{font-size:15px;line-height:1.5;white-space:pre-line;overflow-wrap:anywhere;max-height:52vh;overflow:auto;border:1px solid var(--line);border-radius:9px;padding:10px 12px;margin-top:10px}
.pr{display:grid;grid-template-columns:44px 1fr;gap:4px 12px;align-items:center;padding:12px 0;border-top:1px solid var(--line)}
.pr:first-child{border-top:0}
.pr .pic{width:44px;height:44px;border-radius:22px;background:var(--soft);display:flex;align-items:center;justify-content:center;font-weight:700;color:var(--dim);overflow:hidden}
.pr .pic img{width:100%;height:100%;object-fit:cover}
.pr select{grid-column:2;width:100%;min-height:46px;border:1px solid var(--line);border-radius:9px;background:var(--bg);padding:0 12px;font-size:16px}
.stick{position:sticky;bottom:calc(68px + env(safe-area-inset-bottom,0px));padding:8px 0;background:var(--bg);z-index:3}
.stick .btn{width:100%}
#toast{position:fixed;left:12px;right:12px;bottom:calc(70px + env(safe-area-inset-bottom,0px));z-index:7;max-width:560px;margin:0 auto;background:var(--ink);color:var(--bg);border-radius:12px;padding:6px 6px 6px 16px;display:flex;align-items:center;gap:8px;white-space:pre-line;font-size:15px}
#toast span{flex:1;padding:6px 0;overflow-wrap:anywhere}
#toast button{border:0;background:none;min-width:44px;min-height:44px;font-weight:700;color:inherit}
.demo{background:var(--shut);color:#3a2b00;text-align:center;font-size:14px;font-weight:600;padding:7px 12px}
[hidden]{display:none!important}
@media(min-width:700px){.f{grid-template-columns:1fr 1fr 1fr}.nums{grid-template-columns:repeat(6,1fr)}}
</style>
</head>
<body>
<div id="demo" class="demo" hidden>預覽：名字、數字都是假資料</div>
<div id="login" class="login" hidden>
<h1>球經後台</h1>
<form id="loginForm"><label for="pw">後台密碼</label><input id="pw" type="password" autocomplete="current-password" required>
<button class="btn" type="submit">進入</button><p class="msg" id="loginMsg" role="alert"></p></form>
</div>
<div id="app" hidden>
<div class="top"><div class="w bar"><button id="bk" type="button" hidden></button><b id="nm">球經後台</b><span id="at"></span><button id="re" type="button">更新</button></div></div>
<header><div class="w"><h1 id="t"></h1><p id="s"></p></div></header>
<main class="w" id="v"></main>
<nav aria-label="分頁"><div>
<a href="#groups"><svg viewBox="0 0 24 24"><path d="M4 3h16v18H4zM4 12h16M12 3v6M12 15v6M4 9h16M4 15h16"/></svg>球團</a>
<a href="#timeline"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></svg>時間軸</a>
<a href="#people"><svg viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21c1-5 4-7 8-7s7 2 8 7"/></svg>個人</a>
<a href="#ai"><svg viewBox="0 0 24 24"><path d="M5 20V11M12 20V4M19 20v-6"/></svg>AI</a>
<a href="#system"><svg viewBox="0 0 24 24"><path d="M3 12h4l3-7 4 14 3-7h4"/></svg>系統</a>
</div></nav>
<div id="toast" role="status" hidden><span id="tm"></span><button id="tx" type="button">好</button></div>
</div>
<dialog id="dlg" aria-labelledby="dt"><h2 id="dt"></h2><p id="db"></p><div id="dx"></div><p class="msg" id="dm" role="alert"></p><div class="act"><button class="btn" id="dno" type="button">不要</button><button class="btn go" id="dgo" type="button"></button></div></dialog>
<script nonce="__NONCE__">
{
const $ = id => document.getElementById(id);
const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const h = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ESC[c]);
const num = n => Math.round(Number(n) || 0).toLocaleString('en-US');
const tp = ms => new Date(ms + 8 * 3600e3);
const two = n => String(n).padStart(2, '0');
const hm = ms => two(tp(ms).getUTCHours()) + ':' + two(tp(ms).getUTCMinutes());
const dOf = ms => tp(ms).toISOString().slice(0, 10);
const md = d => Number(d.slice(5, 7)) + '/' + Number(d.slice(8, 10));
const wk = d => '日一二三四五六'[new Date(d + 'T00:00:00Z').getUTCDay()];
const mdw = d => md(d) + '（' + wk(d) + '）';
const add = (d, n) => { const x = new Date(d + 'T00:00:00Z'); x.setUTCDate(x.getUTCDate() + n); return x.toISOString().slice(0, 10); };
const st = { tab: 'groups', day: 0, tl: { day: '', g: '', kind: '' }, q: '', sort: 'up', pg: '', ai: 0, col: -1, mg: '', mq: '', aq: '', pick: [] };
// 返回上一頁：每看一頁，瀏覽器歷史就記第幾頁（history.state.i）；離開時把那一頁的篩選、捲到哪、展開的、資料留在 snaps，回來直接還原
const snaps = new Map();
let cur = -1, jump = null;
let data = null, seq = 0, touched = Date.now();
const gname = k => k === 'dm' ? '私訊' : k === 'web' ? '網站' : ((data.groups || []).find(g => g.key === k) || { name: '其他群組' }).name;
const demo = window.QJ_DEMO || null;

async function api(name, q, fresh) {
    if (demo) return demo(name, q || {});
    const p = new URLSearchParams(q || {});
    if (fresh) p.set('fresh', '1');
    const r = await fetch('/admin/api/' + name + '?' + p, { cache: 'no-store', credentials: 'same-origin' });
    if (r.status === 401) { showLogin(); return null; }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error((j.error || '讀取失敗') + (j.detail ? '（' + j.detail + '）' : ''));
    return j;
}
// 要改東西的都送到這裡。回 { ok, text }；連不上就說不確定
async function post(b) {
    if (demo) return demo('do', b);
    let r;
    try { r = await fetch('/admin/api/do', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }); }
    catch (e) { return { ok: false, text: '連不上，不確定有沒有改到。按「更新」看現在的樣子' }; }
    if (r.status === 401) { if ($('dlg').open) $('dlg').close(); showLogin(); return null; }
    const j = await r.json().catch(() => ({}));
    return r.ok ? j : { ok: false, text: j.error || '沒有做完，按「更新」看現在的樣子再試' };
}
function toast(t) { $('tm').textContent = t || ''; $('toast').hidden = !t; }
// 改完：其他頁留著的資料都算舊的，這一頁重新讀
async function changed(t) { toast(t); for (const s of snaps.values()) s.old = true; await load(false, true); }
// 確認的小視窗。run 回 { ok, text }：成功就關掉並重新讀，沒成功就把原因留在視窗裡
function ask(o) {
    const dl = $('dlg');
    $('dt').textContent = o.title; $('db').textContent = o.body || ''; $('dx').innerHTML = o.html || ''; $('dm').textContent = '';
    $('dno').textContent = o.no || '不要'; $('dgo').textContent = o.yes || ''; $('dgo').hidden = !o.yes; $('dgo').disabled = false; $('dno').disabled = false;
    $('dgo').className = 'btn ' + (o.del ? 'del' : 'go');
    $('dno').onclick = () => dl.close();
    $('dgo').onclick = async () => {
        $('dgo').disabled = true; $('dno').disabled = true; $('dm').textContent = '';
        const r = await o.run();
        $('dgo').disabled = false; $('dno').disabled = false;
        if (!r) return;
        if (!r.ok) { $('dm').textContent = r.text; return; }
        dl.close(); await changed(r.text);
    };
    if (!dl.open) dl.showModal();
}
function showLogin() { toast(''); snaps.clear(); data = null; $('v').innerHTML = ''; $('app').hidden = true; $('login').hidden = false; $('pw').focus(); }
function head(t, s) { $('t').textContent = t; $('s').textContent = s || ''; }
const person = (key, name, extra) => '<a class="' + (extra || '') + '" href="#p-' + h(key) + '">' + h(name) + '</a>';
const bars = (rows, max, color) => rows.length ? rows.map(r => '<div class="b"><div><span>' + h(r[0]) + '</span><span>' + h(r[2]) + '</span></div><em style="width:' + (max ? Math.max(0.5, r[1] / max * 100) : 0) + '%' + (color ? ';background:' + color : '') + '"></em></div>').join('') : '<p class="empty">還沒有紀錄</p>';
const seg = (id, items, cur) => '<div class="seg" role="group" id="' + id + '">' + items.map((x, i) => '<button type="button" data-i="' + i + '" aria-pressed="' + (i === cur) + '">' + h(x) + '</button>').join('') + '</div>';
const sw = (id, nm, on, what) => '<div class="mr"><span class="m"><b>' + h(nm) + '</b><small>' + h(what) + '</small></span><button class="tg" type="button" role="switch" id="' + id + '" aria-label="' + h(nm) + '" aria-checked="' + on + '"></button></div>';
const onSeg = (id, fn) => $(id).querySelectorAll('button').forEach(b => { b.onclick = () => fn(Number(b.dataset.i)); });

const VIEW = {
    groups: {
        load: () => ['overview'],
        draw() {
            const d = data, day = st.day ? d.tmr : d.today, word = st.day ? '明天' : '今天';
            const tot = d.groups.reduce((s, g) => s + g.days[day].n, 0);
            const on = d.groups.filter(g => !g.days[day].noGame && g.days[day].n >= d.need);
            head(tot ? word + ' ' + tot + ' 人報名，' + (on.length ? on.length + ' 團成團' : '還沒有團成團') : word + '還沒有人報名', mdw(day) + '，' + d.groups.length + ' 個球團');
            let o = seg('sd', ['今天 ' + md(d.today), '明天 ' + md(d.tmr)], st.day);
            for (const x of d.dup.filter(x => x.day === day)) o += '<p class="alert"><b>同一張卡排了兩團：</b>' + h(x.name) + '（' + h(x.card) + '），在' + x.g.map(k => h(gname(k))).join('和') + '</p>';
            if (d.stale) o += '<p class="alert">這次沒能跟球經的資料對帳，數字可能少了剛剛的變動。</p>';
            for (const g of d.groups) {
                const x = g.days[day], miss = x.list.filter(r => r.out);
                const s = x.noGame ? ['no', '不成團'] : x.n >= d.need ? ['ok', '成團'] : x.n ? ['mid', '還差 ' + (d.need - x.n) + ' 人'] : ['', '還沒有人'];
                o += '<section class="g"><div class="gh"><h2>' + h(g.name) + '</h2><span class="st ' + s[0] + '">' + s[1] + '</span><span class="n">' + x.n + ' 人</span></div>';
                if (x.slots.length) {
                    o += '<div class="court"><div class="in">' + x.slots.map(sl => '<div class="sl"><time>' + h(sl.t) + (sl.court ? '<small>場地 ' + h(sl.court) + '</small>' : '') + '</time><div class="ps">' +
                        sl.p.map(p => '<a href="#p-' + h(p.c) + '"' + (p.x ? ' class="x"' : '') + '>' + h(p.n) + (p.h ? '<small>人頭卡</small>' : p.x ? '<small>已經取消</small>' : '') + '</a>').join('') + '</div></div>').join('') + '</div></div>' +
                        '<p class="sub">' + (x.manual ? '有人貼的名單' : '生通知排的') + (x.noticeAt ? '，' + hm(x.noticeAt) + ' 更新' : '') + '</p>';
                } else if (x.n) o += '<p class="empty">還沒有生通知，所以還沒排時段。</p>';
                if (miss.length && x.slots.length) o += '<p><span class="out">沒排到：</span>' + miss.map(r => h(r.name) + '（' + h(r.out) + '）').join('、') + '</p>';
                if (x.n) o += '<details><summary>報名順序，誰幾點喊的</summary><div>' + x.list.map(r => '<a class="row" href="#p-' + h(r.key) + '"><time>' + hm(r.at) + '</time><span class="m">' + h(r.name) + (r.by ? ' <small>' + h(r.by) + (r.src === 'schedule' ? ' 貼名單' : ' 幫報') + '</small>' : r.via === 'sticker' ? ' <small>貼圖</small>' : '') + '</span>' + (dOf(r.at) !== day ? '<span class="e">' + md(dOf(r.at)) + ' 喊的</span>' : '') + '</a>').join('') + '</div></details>';
                o += '<p class="sub">AI ' + (g.ai ? '開著' : '關著') + '，喊缺人' + (g.short ? '開著' : '關著') + '，名單 ' + g.players + ' 人' + (g.unpaired ? '，' + g.unpaired + ' 個 LINE 帳號還沒配對' : '') + (g.last ? '，最後動作 ' + (dOf(g.last) === d.today ? '' : md(dOf(g.last)) + ' ') + hm(g.last) : '') + '</p><a class="lk" href="#m-' + h(g.key) + '">改名單、開關功能</a></section>';
            }
            if (d.left.length) o += '<h2>已經離開的群組</h2>' + d.left.map(g => '<div class="row"><span class="m">' + h(g.name) + '</span><span class="e">' + md(dOf(g.at)) + ' 離開</span></div>').join('');
            $('v').innerHTML = o;
            onSeg('sd', i => { st.day = i; draw(); });
        },
    },
    manage: {
        load: () => ['manage', { g: st.mg }],
        draw() {
            const d = data, g = d.group;
            if (!g) { head('找不到這個球團', ''); $('v').innerHTML = '<p class="empty">球經可能已經不在那個群組了。</p>'; return; }
            const day = st.day ? d.tmr : d.today, word = st.day ? '明天' : '今天', x = g.days[day];
            const on = new Set(x.list.map(r => r.key)), heads = new Set(); x.slots.forEach(s => s.p.forEach(p => { if (p.h) heads.add(p.c); }));
            const free = g.players.filter(p => !on.has(p.c));
            st.pick = st.pick.filter(c => free.some(p => p.c === c));
            head(g.name, word + ' ' + mdw(day) + '，' + x.n + ' 人報名');
            let o = seg('sd', ['今天 ' + md(d.today), '明天 ' + md(d.tmr)], st.day);
            if (x.noGame) o += '<p class="alert">' + word + '已經說不成團了，改名單不會恢復成團。</p>';
            o += '<h2>已經報名的</h2>' + (x.list.length ? '<div>' + x.list.map((r, i) => '<div class="mr"><span class="m"><b>' + h(r.name) + '</b><small>' + (r.t ? h(r.t) : x.slots.length ? h(r.out || '還沒排時段') : hm(r.at) + ' 報名') + (heads.has(r.key) ? '，人頭卡' : '') + '</small></span>' +
                (x.slots.length && r.pair && !heads.has(r.key) ? '<button class="btn" type="button" data-mv="' + i + '">改時間</button>' : '') + '<button class="btn" type="button" data-off="' + i + '">取消</button></div>').join('') + '</div>' : '<p class="empty">' + word + '還沒有人報名。</p>');
            o += '<p class="sub">' + (x.slots.length ? '新報名的人還沒排時段、取消的人也還留在排好的名單上，要在群組打「生' + (st.day ? '明天' : '') + '通知」才會更新。' : '還沒生通知，所以還不能改時間。') + '</p>';
            o += '<button class="btn" type="button" id="mp" style="width:100%">預覽' + word + '的生通知</button>';
            o += '<h2>幫人報名</h2>' + (free.length ? '<p class="sub">點名字，可以一次選好幾位。</p><div class="f" style="margin-top:8px"><input class="all" id="mq" type="search" placeholder="找名字或卡號" aria-label="找名字或卡號" value="' + h(st.mq) + '"></div><div class="ch" id="mc"></div><div class="stick" id="ms"><button class="btn go" type="button" id="mu"></button></div>' : '<p class="empty">名單上的人都報名了。</p>');
            o += '<a class="lk" href="#l-' + h(g.key) + '">LINE 配對' + (g.unpaired ? '，' + g.unpaired + ' 個還沒配' : '') + '</a>';
            o += '<h2>這一團的開關</h2><div>' + sw('ma', 'AI 小幫手', g.ai, '看不懂的話會請 AI 幫忙，也會聊天') + sw('mh', '喊缺人', g.short, '有人 +1 或取消後差一位，球經就在回覆裡喊，例如「缺一就成團」') + sw('mz', '撞卡提醒', g.dupSay, '同一張卡今天在別團也排了，就在這個群組說一聲') + '</div>' +
                '<p class="sub">在這裡改的不會在群組發訊息。</p>';
            $('v').innerHTML = o;
            onSeg('sd', i => { st.day = i; st.pick = []; draw(); });
            const each = (a, fn) => $('v').querySelectorAll('[data-' + a + ']').forEach(b => { b.onclick = () => fn(x.list[Number(b.dataset[a])]); });
            each('off', r => ask({ title: '取消 ' + r.name + ' ' + word + '的報名？', body: g.name + '，' + mdw(day) + (r.t ? '\n排好的名單上還會有這個人，要在群組打「生' + (st.day ? '明天' : '') + '通知」才會拿掉。' : ''), yes: '取消報名', no: '留著', del: true, run: () => post({ act: 'off', g: g.key, day, card: r.pair ? r.key : undefined, id: r.id }) }));
            each('mv', r => {
                const send = (to, dry) => post({ act: 'move', g: g.key, day, card: r.key, to, dry });
                ask({ title: r.name + ' 改到幾點？', body: g.name + '，' + mdw(day) + (r.t ? '，現在排 ' + r.t : ''), html: '<div class="ts">' + g.times.map(t => '<button class="btn" type="button" data-t="' + h(t) + '"' + (t === r.t ? ' disabled' : '') + '>' + h(t) + '</button>').join('') + '</div>', no: '不改' });
                $('dx').querySelectorAll('[data-t]').forEach(b => { b.onclick = async () => {
                    const bs = $('dx').querySelectorAll('button'); bs.forEach(y => { y.disabled = true; }); $('dm').textContent = '';
                    const p = await send(b.dataset.t, true);
                    if (!p || !$('dlg').open) return;
                    if (!p.ok) { bs.forEach(y => { y.disabled = y.dataset.t === r.t; }); $('dm').textContent = p.text; return; }
                    ask({ title: '這樣改可以嗎？', body: p.text, yes: '確定改', no: '不改', run: () => send(b.dataset.t, false) });
                }; });
            });
            $('ma').onclick = () => ask({ title: (g.ai ? '關掉' : '打開') + g.name + '的 AI？', body: g.ai ? '關掉後，球經只認固定的說法，也不聊天。' : '打開後，看不懂的話會請 AI 幫忙，也會聊天，會用到每天的 AI 額度。', yes: g.ai ? '關掉' : '打開', run: () => post({ act: 'ai', g: g.key, on: !g.ai }) });
            $('mh').onclick = () => ask({ title: (g.short ? '關掉' : '打開') + g.name + '的喊缺人？', body: g.short ? '關掉後，差一位時球經不會喊。' : '報名 3 人時喊缺一就成團；5、7 人這種單數時，喊再一位可以湊滿一個時段。別人幫人頭卡報的不算人，不成團的日子不喊。', yes: g.short ? '關掉' : '打開', run: () => post({ act: 'short', g: g.key, on: !g.short }) });
            $('mz').onclick = () => ask({ title: (g.dupSay ? '關掉' : '打開') + g.name + '的撞卡提醒？', body: g.dupSay ? '關掉後，同一張卡在別團也排了，球經不會在這個群組說。要不要私訊你，在「系統」頁另外開關。' : '打開後，同一張卡今天在別團也排了，球經會在這個群組說一聲，不會說是哪一團。', yes: g.dupSay ? '關掉' : '打開', run: () => post({ act: 'dupsay', g: g.key, on: !g.dupSay }) });
            $('mp').onclick = async () => {
                const b = $('mp'); b.disabled = true;
                let r = null, err = '';
                try { r = await api('preview', { g: g.key, day }); } catch (e) { err = e.message; }
                b.disabled = false;
                if (!r && !err) return;
                ask({ title: word + '生通知會這樣排', body: err || '只是預覽，沒存、沒記點，群組看不到。', html: r && r.notice ? '<div class="nt" tabindex="0">' + h(r.notice) + (r.notes ? '\n\n' + h(r.notes) : '') + '</div>' : '', no: '好' });
            };
            if (!free.length) return;
            const btn = () => { const n = st.pick.length; $('mu').textContent = '幫 ' + n + ' 人報名' + word; $('ms').hidden = !n; };
            const chips = () => {
                const q = st.mq.trim().toLowerCase(), l = free.filter(p => !q || p.q.toLowerCase().includes(q) || p.c.toLowerCase().includes(q) || st.pick.includes(p.c)).sort((a, b) => (a.h - b.h));
                $('mc').innerHTML = l.map(p => '<button type="button" data-c="' + h(p.c) + '" aria-pressed="' + st.pick.includes(p.c) + '">' + h(p.n) + (p.h ? '<small>人頭卡</small>' : p.b ? '<small>禁用中</small>' : '') + '</button>').join('') || '<p class="empty">找不到這個人。</p>';
                $('mc').querySelectorAll('button').forEach(b => { b.onclick = () => { const c = b.dataset.c, has = st.pick.includes(c); st.pick = has ? st.pick.filter(y => y !== c) : st.pick.concat(c).slice(0, 20); b.setAttribute('aria-pressed', st.pick.includes(c)); btn(); }; });
                btn();
            };
            chips();
            $('mq').oninput = e => { st.mq = e.target.value; chips(); };
            $('mu').onclick = () => {
                const ps = st.pick.map(c => free.find(p => p.c === c)), hs = ps.filter(p => p.h), bs = ps.filter(p => p.b && p.b > day && !p.h);
                ask({ title: '幫 ' + ps.length + ' 人報名' + word + '？', body: g.name + '，' + mdw(day) + '\n' + ps.map(p => p.n).join('、') + (hs.length ? '\n' + hs.map(p => p.n).join('、') + ' 是人頭卡，幫忙報的不會排進時段。' : '') + (bs.length ? '\n' + bs.map(p => p.n).join('、') + ' 的卡還在禁用中，不會排進時段。' : ''), yes: '報名', run: async () => { const r = await post({ act: 'up', g: g.key, day, cards: st.pick }); if (r && r.ok) st.pick = []; return r; } });
            };
        },
    },
    pair: {
        load: () => ['pair', { g: st.mg }],
        draw() {
            const d = data, g = d.group;
            if (!g) { head('找不到這個球團', ''); $('v').innerHTML = '<p class="empty">球經可能已經不在那個群組了。</p>'; return; }
            const wait = d.list.filter(m => m.s === 'unknown'), rest = d.list.filter(m => m.s !== 'unknown'), nm = c => (d.players.find(p => p.c === c) || { n: c }).n;
            head(wait.length ? '還有 ' + wait.length + ' 個帳號沒配對' : '大家都配對好了', g.name + ' 的 LINE 配對');
            const row = m => '<div class="pr"><span class="pic">' + (m.pic ? '<img src="' + h(m.pic) + '" alt="" loading="lazy">' : h([...m.line][0] || '？')) + '</span><span class="m"><b>' + h(m.line) + '</b>' + (m.auto ? ' <small class="tag">球經自己配的</small>' : m.s === 'pending' ? ' <small class="tag">等這個人第一次說話</small>' : '') + '</span>' +
                '<select data-k="' + h(m.key) + '" aria-label="' + h(m.line) + ' 是誰"><option value="">' + (m.s === 'unknown' ? '選這是誰' : '取消配對') + '</option>' + d.players.map(p => '<option value="' + h(p.c) + '"' + (p.c === m.c ? ' selected' : '') + '>' + h(p.n) + (p.u && p.c !== m.c ? '（已配對）' : '') + '</option>').join('') + '<option value="__none"' + (m.s === 'ignored' ? ' selected' : '') + '>不是球員</option></select></div>';
            $('v').innerHTML = (wait.length ? '<div style="margin-top:8px">' + wait.map(row).join('') + '</div>' : '<p class="empty" style="margin-top:16px">說過話的人都配好了。沒在群組說過話的人，LINE 不讓球經看到。</p>') +
                (rest.length ? '<details style="margin-top:16px"><summary>配好的 ' + rest.length + ' 個，要改點這裡</summary><div>' + rest.map(row).join('') + '</div></details>' : '');
            $('v').querySelectorAll('select[data-k]').forEach(s => {
                const m = d.list.find(x => x.key === s.dataset.k), was = s.value;
                s.onchange = () => {
                    const to = s.value, p = d.players.find(x => x.c === to), other = p && p.u && d.list.find(x => x.c === to && x.key !== m.key);
                    s.value = was;
                    ask({ title: p ? '「' + m.line + '」是 ' + p.n + '？' : to ? '「' + m.line + '」不是球員？' : '取消「' + m.line + '」的配對？', body: other ? p.n + ' 現在配的是「' + other.line + '」，改了之後那個帳號會變成沒配對。' : p ? '以後這個帳號 +1，就算 ' + p.n + ' 報名。' : to ? '這個帳號 +1 不會算。' : '這個帳號會變成沒配對。', yes: p ? '對，配起來' : to ? '不是球員' : '取消配對', no: '先不要', run: () => post({ act: 'pair', g: g.key, key: m.key, to }) });
                };
            });
        },
    },
    dmai: {
        load: () => ['dmai'],
        draw() {
            const d = data;
            head(d.list.filter(p => p.on).length + ' 個人開了私訊 AI', '開了的人私訊球經，看不懂的話會請 AI 幫忙，也會陪聊');
            $('v').innerHTML = '<div class="f"><input class="all" id="aq" type="search" placeholder="找名字" aria-label="找名字" value="' + h(st.aq) + '"></div><div id="al"></div><p class="sub">只列得出在群組說過話、或私訊過球經的人。每個人都用同一份每天的 AI 額度。</p>';
            const list = () => {
                const q = st.aq.trim().toLowerCase(), l = d.list.filter(p => !q || p.name.toLowerCase().includes(q) || p.line.toLowerCase().includes(q));
                $('al').innerHTML = l.map((p, i) => sw('a' + i, p.name, p.on, p.line && p.line !== p.name ? 'LINE 名字 ' + p.line : '還沒配對到球員')).join('') || '<p class="empty">找不到這個人。</p>';
                l.forEach((p, i) => { $('a' + i).onclick = () => ask({ title: (p.on ? '關掉 ' : '打開 ') + p.name + ' 的私訊 AI？', body: p.on ? '關掉後，這個人私訊球經只認固定的說法。' : '打開後，這個人私訊球經會用到每天的 AI 額度。', yes: p.on ? '關掉' : '打開', run: () => post({ act: 'dmai', key: p.key, on: !p.on }) }); });
            };
            list();
            $('aq').oninput = e => { st.aq = e.target.value; list(); };
        },
    },
    memory: {
        load: () => ['memory'],
        draw() {
            const d = data, by = new Map();
            for (const e of d.list) by.set(e.where, (by.get(e.where) || []).concat(e));
            head(d.list.length ? '球經記住 ' + d.list.length + ' 件事' : '球經沒有記住任何事', '聊天時會照這些回，不影響報名和排名單');
            $('v').innerHTML = (d.list.length ? [...by].map(x => '<h2>' + h(x[0]) + '</h2><div>' + x[1].map(e => { const i = d.list.indexOf(e); return '<div class="mr"><span class="m">' + h(e.text) + '<small>' + (e.kind === 'note' ? '備註' : '叫法') + (e.at ? '，' + md(dOf(e.at)) + ' 教的' : '') + '</small></span><button class="btn" type="button" data-e="' + i + '">改</button><button class="btn" type="button" data-x="' + i + '">刪</button></div>'; }).join('') + '</div>').join('') : '') +
                '<p class="sub" style="margin-top:20px">要教新的，私訊球經「記住：…」或「以後叫我…」。</p>';
            $('v').querySelectorAll('[data-x]').forEach(b => { const e = d.list[Number(b.dataset.x)]; b.onclick = () => ask({ title: '刪掉這條？', body: e.where + '\n' + e.text, yes: '刪掉', no: '留著', del: true, run: () => post({ act: 'memDel', id: e.id }) }); });
            $('v').querySelectorAll('[data-e]').forEach(b => { const e = d.list[Number(b.dataset.e)], call = e.kind !== 'note'; b.onclick = () => {
                ask({ title: call ? (e.kind === 'call' ? '要叫什麼？' : '不要叫什麼？') : '改這條備註', body: e.where + (call ? '，最多 10 個字' : '，最多 60 個字'), html: '<textarea id="mt" aria-label="內容" maxlength="' + (call ? 10 : 60) + '"></textarea>', yes: '存起來', no: '不改', run: () => post({ act: 'memEdit', id: e.id, text: $('mt').value }) });
                $('mt').value = e.raw;
            }; });
        },
    },
    timeline: {
        load: () => ['timeline', { day: st.tl.day || dOf(Date.now()), g: st.tl.g }],
        draw() {
            const d = data, today = dOf(d.now), ks = KINDS[st.tl.kind];
            const ev = ks ? d.ev.filter(e => ks.includes(e.act)) : d.ev;
            const c = a => d.ev.filter(e => a.includes(e.act)).length;
            head((d.day === today ? '今天' : mdw(d.day)) + '有 ' + d.ev.length + ' 個動作', '報名 ' + c(KINDS.up) + '，取消 ' + c(KINDS.off) + '，改時間 ' + c(KINDS.move));
            const days = d.days.map(x => x.day);
            let o = '<div class="f"><div class="dayn all"><button type="button" id="dp" aria-label="前一天">‹</button><input type="date" id="dd" aria-label="日期" value="' + h(d.day) + '" max="' + today + '"><button type="button" id="dn" aria-label="後一天"' + (d.day >= today ? ' disabled' : '') + '>›</button></div>' +
                '<select id="fg" aria-label="球團"><option value="">全部球團</option>' + d.groups.map(g => '<option value="' + h(g.key) + '"' + (g.key === st.tl.g ? ' selected' : '') + '>' + h(g.name) + '</option>').join('') + '</select>' +
                '<select id="fk" aria-label="動作">' + [['', '全部動作'], ['up', '報名'], ['off', '取消'], ['move', '改時間'], ['notice', '生通知、貼名單'], ['ban', '記點'], ['game', '成團、清空'], ['set', '改設定']].map(x => '<option value="' + x[0] + '"' + (x[0] === st.tl.kind ? ' selected' : '') + '>' + x[1] + '</option>').join('') + '</select></div>';
            if (dOf(d.born) >= d.day) o += '<p class="sub">後台 ' + md(dOf(d.born)) + ' ' + hm(d.born) + ' 才開始記。更早的只看得到還留著的報名，取消、改時間那些查不到。</p>';
            o += ev.length ? '<div>' + ev.map(e => evRow(e, true)).join('') + '</div>' : '<p class="empty">這天沒有' + (st.tl.kind || st.tl.g ? '符合的' : '') + '紀錄。' + (days.length ? '有紀錄的日子：' + days.slice(0, 6).map(md).join('、') : '') + '</p>';
            $('v').innerHTML = o;
            const go = x => { st.tl.day = x; load(); };
            $('dp').onclick = () => go(add(d.day, -1)); $('dn').onclick = () => go(add(d.day, 1));
            $('dd').onchange = e => { if (e.target.value) go(e.target.value); };
            $('fg').onchange = e => { st.tl.g = e.target.value; load(); };
            $('fk').onchange = e => { st.tl.kind = e.target.value; draw(); };
        },
    },
    people: {
        load: () => ['people'],
        draw() {
            const d = data, act = d.people.filter(p => p.up);
            head(act.length + ' 個人報名過', '名單上共 ' + d.people.filter(p => p.card).length + ' 張卡，取消次數從 ' + md(dOf(d.born)) + ' 開始算');
            $('v').innerHTML = '<div class="f"><input class="all" id="pq" type="search" placeholder="找名字或卡號" aria-label="找名字或卡號" value="' + h(st.q) + '">' +
                '<select id="pg" aria-label="球團"><option value="">全部球團</option>' + d.groups.map(g => '<option value="' + h(g.key) + '"' + (g.key === st.pg ? ' selected' : '') + '>' + h(g.name) + '</option>').join('') + '</select>' +
                '<select id="ps" aria-label="排序">' + [['up', '報名最多'], ['cancel', '取消最多'], ['last', '最近有打'], ['ban', '禁用中']].map(x => '<option value="' + x[0] + '"' + (x[0] === st.sort ? ' selected' : '') + '>' + x[1] + '</option>').join('') + '</select></div><div id="pl"></div>';
            const list = () => {
                const q = st.q.trim().toLowerCase();
                let r = d.people.filter(p => (!q || p.name.toLowerCase().includes(q) || (p.card || '').toLowerCase().includes(q)) && (!st.pg || p.groups.includes(st.pg)));
                if (st.sort === 'ban') r = r.filter(p => p.ban).sort((a, b) => a.ban < b.ban ? 1 : -1);
                else if (st.sort === 'last') r = r.filter(p => p.last).sort((a, b) => a.last < b.last ? 1 : -1);
                else r = r.slice().sort((a, b) => b[st.sort] - a[st.sort] || b.up - a.up);
                $('pl').innerHTML = r.length ? r.map(p => '<a class="row" href="#p-' + h(p.key) + '"><span class="m"><b>' + h(p.name) + '</b> <small>' + (p.card ? h(p.card) : '還沒配對') + (p.head ? '，人頭卡' : '') + '</small><br><small>' + p.groups.map(k => h(gname(k))).join('、') + (p.ban ? '，<span class="out">禁用中，' + md(p.ban) + ' 可再用</span>' : '') + '</small></span><span class="e">報名 ' + p.up + '<br>取消 ' + p.cancel + '</span></a>').join('') : '<p class="empty">找不到符合的人。</p>';
            };
            list();
            $('pq').oninput = e => { st.q = e.target.value; list(); };
            $('pg').onchange = e => { st.pg = e.target.value; list(); };
            $('ps').onchange = e => { st.sort = e.target.value; list(); };
        },
    },
    person: {
        load: () => ['person', { key: st.key }],
        draw() {
            const d = data, p = d.person;
            if (!p) { head('找不到這個人', ''); $('v').innerHTML = '<p class="empty">可能是連結舊了，從「個人」再找一次。</p>'; return; }
            head(p.name, [p.card || '還沒配對到名單', p.head ? '人頭卡' : '', p.ban ? '禁用中，' + mdw(p.ban) + '可再用' : '', p.card && !p.paired ? 'LINE 還沒配對' : ''].filter(Boolean).join('，'));
            const sl = Object.entries(p.slots).sort((a, b) => a[0] < b[0] ? -1 : 1), mx = Math.max(0, ...sl.map(x => x[1]));
            let o = '<div class="nums">' + [[p.up, '報名（天）'], [p.cancel, '後來取消'], [p.late, '當天才取消'], [p.proxy, '幫別人報'], [p.top || '無', '最常排'], [p.last ? md(p.last) : '無', '最近一次']].map(x => '<div><b>' + h(x[0]) + '</b><span>' + x[1] + '</span></div>').join('') + '</div>';
            o += '<h2>排過的時段</h2>' + bars(sl.map(x => [x[0], x[1], x[1] + ' 次']), mx);
            const per = Object.entries(p.per);
            if (per.length) o += '<h2>在哪些球團</h2>' + per.map(x => '<div class="row"><span class="m">' + h(gname(x[0])) + '</span><span class="e">報名 ' + x[1].up + '，取消 ' + x[1].cancel + '</span></div>').join('');
            if (d.bans.length) o += '<h2>記點</h2>' + d.bans.map(b => '<div class="row"><span class="m">' + mdw(b.ban) + '起 <small>' + h(gname(b.g)) + (b.auto ? '，自動記的' : '') + '</small></span><span class="e">' + mdw(b.avail) + ' 可再用</span></div>').join('');
            o += '<h2>最近的動作</h2>' + (d.ev.length ? d.ev.map(e => evRow(e, false)).join('') : '<p class="empty">還沒有紀錄。</p>');
            $('v').innerHTML = o;
        },
    },
    ai: {
        load: () => ['ai'],
        draw() {
            const d = data, t = d.total[d.today] || { calls: 0, neu: 0 };
            const n = [1, 7, 30][st.ai], from = add(d.today, 1 - n), inR = x => x.uday >= from;
            head(t.stopped ? '今天的 AI 已經自動停了' : '今天用了 ' + (t.neu / d.free * 100).toFixed(t.neu && t.neu < d.free * 0.1 ? 1 : 0) + '% 的免費額度', '每天早上 8 點重算，到 ' + num(d.stop) + ' 會自動停');
            const color = m => { const i = d.models.indexOf(m); return i < 0 || i > 6 ? 'var(--s0)' : 'var(--s' + (i + 1) + ')'; };
            const short = m => String(m).split('/').pop();
            let o = '<div class="hero" style="margin-top:18px"><b>' + num(t.neu) + '</b><span class="sub">/ ' + num(d.free) + ' neurons，用了 ' + num(t.calls) + ' 次</span></div>' +
                '<div class="meter"><i' + (t.neu >= d.stop * 0.8 ? ' class="hot"' : '') + ' style="width:' + Math.min(100, t.neu / d.free * 100) + '%"></i><u style="left:' + d.stop / d.free * 100 + '%"></u><span style="left:' + d.stop / d.free * 100 + '%">自動停</span></div><p class="sub">neurons 是 Cloudflare 計算 AI 用量的單位。</p><a class="lk" href="#memory">球經記住的叫法和備註</a><a class="lk" href="#dmai">個人私訊 AI 的開關</a>';
            // 每天分模型
            const days = []; for (let i = 13; i >= 0; i--) days.push(add(d.today, -i));
            const by = days.map(u => { const m = {}; let s = 0; for (const r of d.rows) if (r.uday === u) { m[r.model] = (m[r.model] || 0) + r.neu; s += r.neu; } const all = d.total[u] ? d.total[u].neu : 0; const rest = all - s > 1 ? all - s : 0; return { u, m, rest, sum: s + rest }; });
            const mx = Math.max(1, ...by.map(x => x.sum));
            const rest = by.some(x => x.rest);
            o += '<h2>最近 14 天，分模型</h2><div class="cols" id="cols">' + by.map((x, i) => '<button type="button" data-i="' + i + '" aria-pressed="' + (i === st.col) + '" aria-label="' + md(x.u) + '，' + num(x.sum) + ' neurons">' + d.models.filter(m => x.m[m]).map(m => '<i style="height:' + x.m[m] / mx * 100 + '%;background:' + color(m) + '"></i>').join('') + (x.rest ? '<i style="height:' + x.rest / mx * 100 + '%;background:var(--s0)"></i>' : '') + '</button>').join('') + '</div>' +
                '<div class="xl">' + by.map((x, i) => '<span>' + (i % 3 === 1 ? md(x.u) : '') + '</span>').join('') + '</div>' +
                '<div class="lg">' + d.models.map(m => '<span><i style="background:' + color(m) + '"></i>' + h(short(m)) + '</span>').join('') + (rest ? '<span><i style="background:var(--s0)"></i>後台上線前，沒分模型</span>' : '') + '</div><p class="read" id="read" aria-live="polite">點一天看細項。最高的一天是 ' + num(mx) + ' neurons。</p>';
            o += seg('sa', ['今天', '7 天', '30 天'], st.ai);
            const rows = d.rows.filter(inR);
            const sum = (list, f) => { const m = new Map(); for (const r of list) { const k = f(r), x = m.get(k) || { n: 0, neu: 0, tin: 0, tout: 0, bad: 0 }; x.n += r.n; x.neu += r.neu; x.tin += r.tin || 0; x.tout += r.tout || 0; x.bad += r.bad || 0; m.set(k, x); } return [...m].sort((a, b) => b[1].neu - a[1].neu); };
            const list = (title, s, nm) => { const mm = Math.max(0, ...s.map(x => x[1].neu)); return '<h2>' + title + '</h2>' + bars(s.map(x => [nm(x[0], x[1]), x[1].neu, num(x[1].neu) + '，' + num(x[1].n) + ' 次']), mm); };
            const ms = sum(rows, r => r.model);
            o += '<h2>哪個模型</h2>' + (ms.length ? '<div class="scroll"><table class="mt"><thead><tr><th>模型</th><th>次數</th><th>讀進 token</th><th>寫出 token</th><th>neurons</th></tr></thead><tbody>' + ms.map(x => '<tr><td><i class="sw" style="background:' + color(x[0]) + '"></i>' + h(short(x[0])) + (x[1].bad ? ' <span class="out">失敗 ' + x[1].bad + '</span>' : '') + '</td><td>' + num(x[1].n) + '</td><td>' + num(x[1].tin) + '</td><td>' + num(x[1].tout) + '</td><td>' + num(x[1].neu) + '</td></tr>').join('') + '</tbody></table></div>' : '<p class="empty">還沒有分模型的紀錄。</p>');
            o += list('用在哪', sum(rows, r => r.purpose), k => USES[k] || '其他');
            o += list('哪一團', sum(rows, r => r.g), gname);
            const pm = new Map(); for (const r of d.people.filter(inR)) { const x = pm.get(r.key) || { n: 0, neu: 0, who: r.who }; x.n += r.n; x.neu += r.neu; pm.set(r.key, x); }
            o += list('誰的訊息用到 AI', [...pm].sort((a, b) => b[1].neu - a[1].neu).slice(0, 15), (k, x) => x.who);
            $('v').innerHTML = o;
            onSeg('sa', i => { st.ai = i; draw(); });
            const show = i => { const x = by[i]; $('read').textContent = mdw(x.u) + '：' + num(x.sum) + ' neurons' + (x.sum ? '。' : '') + d.models.filter(m => x.m[m]).map(m => short(m) + ' ' + num(x.m[m])).join('，') + (x.rest ? '，沒分模型 ' + num(x.rest) : ''); $('cols').querySelectorAll('button').forEach((b, j) => b.setAttribute('aria-pressed', i === j)); };
            $('cols').querySelectorAll('button').forEach(b => { const i = Number(b.dataset.i); b.onclick = () => { st.col = i; show(i); }; b.onmouseenter = () => show(i); });
            if (st.col >= 0) show(st.col);
        },
    },
    system: {
        load: () => ['system'],
        draw() {
            const d = data, k = {}, t = { r: 0, w: 0, d: 0, l: 0 };
            for (const x of d.kvu) if (x.uday === d.today) { for (const f of ['r', 'w', 'd', 'l']) t[f] += x[f]; k[x.g] = (k[x.g] || 0) + x.w; }
            const top = ['w', 'd', 'l', 'r'].map(f => [f, t[f] / d.limits[f]]).sort((a, b) => b[1] - a[1])[0];
            const bad = d.err.filter(e => e.at > d.now - 86400e3 && e.place !== 'login').length;
            head(bad ? '最近一天出錯 ' + bad + ' 次' : top[1] >= 0.8 ? '資料庫額度快用完了' : '一切正常', '從 ' + md(dOf(d.born)) + ' ' + hm(d.born) + ' 開始記錄');
            const nm = { w: '寫入', d: '刪除', l: '列清單', r: '讀取' };
            let o = '<h2>今天的資料庫額度</h2><p class="sub">Cloudflare 免費額度，早上 8 點重算。用完那一種，+1、生通知就可能失敗。只算後台上線後球經自己用的。</p>' +
                ['w', 'd', 'l', 'r'].map(f => { const p = t[f] / d.limits[f]; return '<div class="b"><div><span>' + nm[f] + '</span><span>' + num(t[f]) + ' / ' + num(d.limits[f]) + '</span></div><div class="meter" style="margin:5px 0 8px"><i' + (p >= 0.8 ? ' class="hot"' : '') + ' style="width:' + Math.min(100, p * 100) + '%"></i></div></div>'; }).join('');
            const kk = Object.entries(k).filter(x => x[1]).sort((a, b) => b[1] - a[1]);
            if (kk.length) o += '<h3>寫入是誰用的</h3>' + bars(kk.map(x => [gname(x[0]), x[1], num(x[1]) + ' 次']), kk[0][1]);
            const ds = [...new Set(d.kvu.map(x => x.uday))].sort().reverse();
            if (ds.length > 1) o += '<details><summary>最近幾天</summary><div class="scroll"><table><thead><tr><th>日期</th><th>寫入</th><th>刪除</th><th>列清單</th><th>讀取</th></tr></thead><tbody>' + ds.map(u => { const s = f => num(d.kvu.filter(x => x.uday === u).reduce((a, x) => a + x[f], 0)); return '<tr><td>' + mdw(u) + '</td><td>' + s('w') + '</td><td>' + s('d') + '</td><td>' + s('l') + '</td><td>' + s('r') + '</td></tr>'; }).join('') + '</tbody></table></div></details>';
            o += '<h2>私訊你的提醒</h2><div>' + sw('dp', '撞卡時私訊我', d.dupPush, '同一張卡同一天排在兩團，球經私訊你是哪幾團，一張卡一天一次') + '</div>';
            o += '<h2>還沒配對的 LINE 帳號</h2>' + (d.unpaired.some(g => g.list.length) ? d.unpaired.filter(g => g.list.length).map(g => '<a class="row" href="#l-' + h(g.key) + '"><span class="m"><b>' + h(g.name) + '</b><br>' + g.list.map(h).join('、') + '</span><span class="e">' + g.list.length + ' 個 ›</span></a>').join('') : '<p class="empty">大家都配對好了。</p>');
            o += '<h2>出錯紀錄</h2>' + (d.err.length ? d.err.map(e => '<div class="row"><time>' + hm(e.at) + '</time><span class="m">' + h(PLACE[e.place] || e.place) + (e.g ? ' <small>' + h(gname(e.g)) + '</small>' : '') + '<br><small>' + h(e.msg) + '</small></span><span class="e">' + md(dOf(e.at)) + '</span></div>').join('') : '<p class="empty">最近 30 天沒有出錯。</p>');
            o += '<h2>這個後台</h2><p class="sub">在這裡改的都會記在時間軸。不記聊天內容。報名和 AI 紀錄留一年，出錯紀錄留 30 天。' + (d.synced ? '上次跟球經對帳：' + md(dOf(d.synced)) + ' ' + hm(d.synced) + '。' : '') + '</p><p><button class="btn" type="button" id="lo">登出</button></p>';
            $('v').innerHTML = o;
            $('dp').onclick = () => ask({ title: d.dupPush ? '撞卡時不要私訊你？' : '撞卡時私訊你？', body: d.dupPush ? '關掉後，要自己在球團頁看，或私訊球經「重複的卡」。' : '會用到 LINE 官方帳號每月的免費則數。', yes: d.dupPush ? '關掉' : '打開', run: () => post({ act: 'duppush', on: !d.dupPush }) });
            $('lo').onclick = async () => { if (demo) return; await fetch('/admin/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {}); showLogin(); };
        },
    },
};
const USES = { intent: '看懂 +1 之類的話', chat: '跟球經聊天', chime: '沒叫它、自己回的', heads: '看懂人頭卡怎麼排' };
const PLACE = { line: '處理 LINE 訊息', reply: '回覆 LINE', web: '網站', ai: 'AI', login: '後台登入', monitor: '後台紀錄' };
const KINDS = { up: ['plus', 'proxy'], off: ['minus', 'pminus', 'gone'], move: ['move'], notice: ['notice', 'renotice', 'sched'], ban: ['ban', 'unban'], game: ['nogame', 'regame', 'clear', 'restore', 'addp'], set: ['set'] };
function evRow(e, showG) {
    const x = e.d || {}, day = dOf(e.at), names = l => (l || []).map(v => typeof v === 'string' ? h(v) : h(v.n || v.c)).join('、');
    const w = e.who ? h(e.who) : e.src === 'web' ? '網站上有人' : 'LINE 用戶', me = e.name ? h(e.name) : '';
    const same = e.wcard && e.wcard === e.card;
    const mv = (x.moves || []).map(m => h(m.n) + ' ' + h(m.from) + ' 換到 ' + h(m.to)).concat((x.put || []).filter(m => e.act === 'move' && m.to).map(m => h(m.n) + ' 排進 ' + h(m.to))).join('，');
    const T = {
        plus: ['ok', '報名', me || w], proxy: ['ok', '報名', w + ' 幫 ' + me + ' 報'], minus: ['no', '取消', me || w], pminus: ['no', '取消', x.src === 'schedule' ? me + '，' + w + ' 貼的新名單沒有他' : w + ' 幫 ' + me + ' 取消'],
        gone: ['no', '取消', me + '，幾點取消的不確定'], move: ['mid', '改時間', w + '：' + mv], notice: ['', '生通知', w + '，排了 ' + x.n + ' 位' + (mv ? '。' + mv : '')], renotice: ['', '重新生', w + '，重排 ' + x.n + ' 位'],
        sched: ['', '貼名單', w + '，' + (x.n || (x.list || []).length) + ' 位'], nogame: ['no', '不成團', w + ' 說的'], regame: ['ok', '恢復成團', w + ' 說的'], clear: ['no', '清空', w + ' 清掉 ' + names(x.list)], restore: ['ok', '復原', w + ' 放回 ' + names(x.list)],
        ban: ['mid', '記點', names(x.list) + (x.list && x.list[0] ? '，' + md(x.list[0].avail) + ' 可再用' : '') + (x.auto ? '（自動）' : '')], unban: ['', '取消記點', names(x.list)], addp: ['', '加球員', w + ' 加了 ' + me], set: ['', '改設定', w + ' ' + h(x.t)],
    }[e.act] || ['', e.act, w];
    const tags = [e.tday && e.tday !== day ? (e.tday === add(day, 1) ? '打明天的' : '打 ' + md(e.tday) + ' 的') : '', x.via === 'sticker' ? '貼圖' : '', x.src === 'ai' ? 'AI 看懂的' : '', e.src === 'dm' ? '私訊' : e.src === 'admin' ? '在後台改的' : ''].filter(Boolean).join('，');
    const key = e.card || e.wcard;
    return '<' + (showG && key ? 'a href="#p-' + h(key) + '"' : 'div') + ' class="row"><time>' + (showG ? hm(e.at) : md(day)) + '</time><span class="m"><span class="k ' + T[0] + '">' + h(T[1]) + '</span> ' + T[2] + (tags ? ' <small>' + tags + '</small>' : '') + '</span><span class="e">' + (showG ? h(gname(e.g)) : hm(e.at)) + '</span></' + (showG && key ? 'a' : 'div') + '>';
}

function draw() { const open = opened(); VIEW[st.tab].draw(); document.querySelectorAll('#v details').forEach((x, i) => { if (open[i]) x.open = true; }); }
async function load(fresh, quiet) {
    const my = ++seq, a = VIEW[st.tab].load();
    if (!quiet) $('at').textContent = '讀取中';
    try {
        const r = await api(a[0], a[1], fresh);
        if (my !== seq || !r) return;
        data = r;
        $('login').hidden = true; $('app').hidden = false;
        draw();
        $('at').textContent = hm(r.now) + ' 的資料';
    } catch (e) {
        if (my !== seq) return;
        $('app').hidden = false; $('at').textContent = '沒更新到';
        if (!data) { head('讀不到資料', ''); $('v').innerHTML = '<p class="alert">' + h(e.message) + '。按「更新」再試一次。</p>'; }
    }
}
const PARENT = { person: 'people', manage: 'groups', pair: 'groups', memory: 'ai', dmai: 'ai' }, UPTEXT = { person: '‹ 所有人', manage: '‹ 所有球團', pair: '‹ 所有球團', memory: '‹ AI', dmai: '‹ AI' };
const opened = () => [...document.querySelectorAll('#v details')].map(x => x.open);
function route() {
    if (cur >= 0 && data) snaps.set(cur, { st: JSON.parse(JSON.stringify(st)), y: window.scrollY, open: opened(), data });
    const hs = history.state, old = hs && Number.isInteger(hs.i);
    cur = old ? hs.i : jump !== null ? jump : cur + 1;
    jump = null;
    if (!old) { try { history.replaceState({ i: cur }, ''); } catch (e) {} for (const k of [...snaps.keys()]) if (k >= cur) snaps.delete(k); }
    let x = location.hash.slice(1);
    try { x = decodeURIComponent(x); } catch (e) {}
    const tab = x.startsWith('p-') ? 'person' : x.startsWith('m-') ? 'manage' : x.startsWith('l-') ? 'pair' : VIEW[x] && !['person', 'manage', 'pair'].includes(x) ? x : 'groups';
    toast('');
    if ($('dlg').open) $('dlg').close();
    const back = old ? snaps.get(cur) : null;
    data = null; $('v').innerHTML = '';
    if (back) Object.assign(st, back.st);
    if (tab === 'person') st.key = x.slice(2);
    if ((tab === 'manage' || tab === 'pair') && !back) { st.mg = x.slice(2); st.mq = ''; st.pick = []; }
    st.tab = tab;
    document.querySelectorAll('nav a').forEach(a => { if (a.hash === '#' + (PARENT[tab] || tab)) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
    // 前面沒有頁可以回：裡面的頁給上一層（「所有人」），五個分頁就不放返回鍵
    $('bk').textContent = cur ? '‹ 返回上一頁' : UPTEXT[tab] || '';
    $('bk').hidden = !cur && !PARENT[tab]; $('nm').hidden = !$('bk').hidden;
    if (!back) { window.scrollTo(0, 0); load(); return; }
    seq++;
    data = back.data;
    draw();
    document.querySelectorAll('#v details').forEach((d, i) => { d.open = !!back.open[i]; });
    $('at').textContent = hm(data.now) + ' 的資料';
    window.scrollTo(0, back.y);
    if (back.old || (!demo && Date.now() - data.now > 60e3)) load(false, true); // 超過一分鐘的、剛剛改過東西的才在背後更新
}
$('bk').onclick = () => { if (cur) history.back(); else { jump = 0; location.replace('#' + PARENT[st.tab]); } };
$('tx').onclick = () => toast('');
$('re').onclick = () => load(true);
$('loginForm').onsubmit = async e => {
    e.preventDefault();
    $('loginMsg').textContent = '';
    try {
        const r = await fetch('/admin/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: $('pw').value }) });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) { $('loginMsg').textContent = j.error || '登入失敗，等一下再試'; return; }
        $('pw').value = '';
        load();
    } catch (x) { $('loginMsg').textContent = '連不上，檢查一下網路'; }
};
for (const t of ['pointerdown', 'keydown']) addEventListener(t, () => { touched = Date.now(); }, true);
// 開著的時候每分鐘自己更新；切走，或半小時沒碰就停，不浪費額度
setInterval(() => { if (!demo && !document.hidden && data && Date.now() - touched < 30 * 60e3 && (st.tab === 'groups' || (st.tab === 'timeline' && data.day === dOf(Date.now())))) load(false, true); }, 60e3);
if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
addEventListener('hashchange', route);
if (demo) $('demo').hidden = false;
route();
}
</script>
</body>
</html>`;
