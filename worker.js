import { AsyncLocalStorage } from 'node:async_hooks';
import { DurableObject } from 'cloudflare:workers';
import { Monitor, handleAdmin, adminReady, ADMIN_PW_RULE, monitorStub, signupRow, slimNotice, uidKey } from './monitor.js';
export { Monitor };

/**
 * Cloudflare Worker - 台元健身中心會員查詢代理
 * 部署：main 有新的 worker.js，Cloudflare Workers Builds 會自動部署（設定在 wrangler.toml；這個檔會載入 monitor.js、monitor_page.js）
 * 後台版本：2026-12-29 貼圖頁也能設表情貼；2026-12-27 搶場打勾格子只寫打勾和場地、分頁列固定在最下面、記點和不成團、設定頁不蓋掉新名單、小學妹會動、管名單、球團名字跟著 LINE、刪時間軸紀錄、貼圖頁、復原、配對頁標出不在群組的人、取消配對按鈕、丹尼斯配對清單只列群組裡的人、備份、球團連結、可愛風、返回上一頁、直接操作、AI 記憶、各種開關、預覽、LINE 配對（Cloudflare 可能只看這個檔有沒有動，改 monitor*.js 時這行也要改）
 * 
 * 部署：Cloudflare Worker → Edit code → 貼上 → Deploy
 */

const GYM_BASE = 'https://www.tyht-fitness.com.tw';
const LOGIN_URL = `${GYM_BASE}/booking/login`;
const CAPTCHA_URL = `${GYM_BASE}/booking/login/captcha`;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

function corsHeaders(origin) {
    return {
        'Access-Control-Allow-Origin': origin || '*',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, X-Club-Password',
    };
}

// 寫入類 API（新增/修改/刪除）需要社團密碼。
// 密碼存在 Cloudflare Worker 的 Secret「CLUB_PASSWORD」，目前是前端驗證問題「團主是誰？」的正確選項（答案不要寫進程式碼）；前端用 encodeURIComponent 編碼後放在 X-Club-Password header（header 不能直接放中文）。
// /login 是健身房會員登入，不需要社團密碼。
// /line-webhook 是 LINE 打進來的，改用 LINE 簽章驗證（見 handleLineWebhook）。
// 別的球團（網址帶 ?g=<代碼>）：可以用那團自己的密碼，也可以用 CLUB_PASSWORD（團主韋伶管理全部的團）。
async function checkClubPassword(request, env, url, origin) {
    const isWrite = ['POST', 'PUT', 'DELETE'].includes(request.method) && url.pathname !== '/login' && url.pathname !== '/line-webhook';
    if (!isWrite) return null;
    if (!env.CLUB_PASSWORD && !env.CLUB) {
        return jsonResp({ success: false, error: '伺服器尚未設定社團密碼 (CLUB_PASSWORD)' }, origin, 500);
    }
    if (!(await passwordOk(request, env))) {
        return jsonResp({ success: false, error: '社團密碼錯誤', authRequired: true }, origin, 401);
    }
    return null;
}

async function sha256Hex(text) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

// 回傳 'master'（CLUB_PASSWORD）、'club'（這團自己的密碼）或 false
const CLUBS_NEED_NO_PASSWORD = true;
async function passwordOk(request, env) {
    const got = request.headers.get('X-Club-Password') || '';
    if (got && env.CLUB_PASSWORD && got === encodeURIComponent(env.CLUB_PASSWORD)) return 'master';
    if (env.CLUB) {
        // 別的球團不用密碼（韋伶 12-23 決定）：拿到那團連結的人就能改那團的資料，連結只貼在那團的群組裡
        if (CLUBS_NEED_NO_PASSWORD) return 'club';
        const info = await kvGetJson(env, CLUB_INFO_KV_KEY, null);
        if (!info || !info.pwHash) return 'setup';
        if (!got) return false;
        let pw = '';
        try { pw = decodeURIComponent(got); } catch (e) { return false; }
        if ((await sha256Hex(env.CLUB.code + ':' + pw)) === info.pwHash) return 'club';
    }
    return false;
}

function jsonResp(data, origin, status = 200) {
    return new Response(JSON.stringify(data), {
        status,
        headers: { 'Content-Type': 'application/json', ...corsHeaders(origin) }
    });
}

// === 球團設定與範圍（同一個可愛球經服務好幾個球團） ===
// 丹尼斯羽球團（主群組）：資料用原本的 KV key，名單在網站 index.html，設定就是下面的 DEFAULT_GROUP_CONFIG。
// 別的球團：韋伶在那個 LINE 群組打「開新團 名字」登記，拿到一個代碼。那團所有資料（名單、設定、報名、記點、帳）
// 都存在 g:<群組ID>: 開頭的 key，網站和設定頁用 ?g=<代碼> 打開，只看得到自己那一份。
// 每個請求、每則 LINE 訊息都在自己的範圍裡跑（scopeStore），cfg() 拿到的是那團的設定。
const GROUP_CONFIG_KV_KEY = 'group_config';
const ROSTER_KV_KEY = 'roster';
const CLUB_INFO_KV_KEY = 'club_info';     // 球團自己的 { name, pwHash }（在那團的範圍裡）
const CLUB_KEY_PREFIX = 'club:';          // club:<代碼> → { gid, name, at }
const CLUB_GID_PREFIX = 'club_gid:';      // club_gid:<群組ID> → 代碼
const DEFAULT_GROUP_CONFIG = {
    groupName: '丹尼斯羽球團',
    botName: '可愛球經',
    organizerName: '韋伶',             // 說明最後的「有問題找〇〇」
    adminCards: ['CK17671'],            // 團主的卡號（綁定這張卡的 LINE 帳號能「重新生通知」、開關 AI…）
    venuePhone: '03-560-1068',          // 場館電話（通知第二行、改時間提醒）
    bookingTime: '14:00',               // 幾點開始打電話約場地
    courtOrder: 'ABCD',                 // 場地預約順序
    noticeHeader: '',                   // 通知開頭整段自訂（空白＝用上面三項組）
    times: ['18:00', '18:30', '19:00', '19:30', '20:00', '20:30'],
    slotOrder: [],                      // 別的球團：照打電話訂場的順序排時段（空白＝照時間先後）；通知照這個順序列，報名的人也照這個順序填
    fixedSlots: {},                     // 別的球團：每人固定時段 { 卡號: 'HH:MM' }，+1 了就排進自己的時段
    slotCourts: {},                     // 別的球團：每個時段訂哪個場地，例如 { '20:00': 'C' }，通知時段後面會寫
    headCardSlot: '18:30',              // 人頭卡排的時段
    firstPlayerSlot: '19:00',           // 報名的人從這個時段開始排
    banDays: 8,                         // 禁用日 + 幾天 = 可使用日
    headCount: 2,                       // 每天排幾張人頭卡（2 張＝原本丹尼斯的排法；別的球團可以多張，從 headCardSlot 起每個時段 headPerSlot 張）
    headPerSlot: 2,                     // 別的球團：人頭卡一個時段排幾張（1 到 4）
    headAuto: true,                     // 別的球團：每天自動排人頭卡（關掉＝只有在群組跟球經說才排）
    shortCall: false,                   // 報名差一個人時，球經在 +1／-1 的回覆後面喊「缺一」（韋伶 12-26：後台每團各自開關，預設關）
    dupSay: true,                       // 同一張卡今天在別團也排了：在這團的群組說一聲（韋伶 12-26：後台每團各自開關）
    dupPush: true,                      // 同上：私訊韋伶哪幾團、哪個時段（只看丹尼斯這份，後台「系統」頁開關）
    grabTick: false,                    // 搶場打勾：通知卡片每個時段有回報按鈕，照平常回報「730c」也算（韋伶 12-27，後台每團各自開關，預設關）
    siteUrl: 'https://linlinlailai.github.io/Court_reminder/', // 網站網址（讀名單、pinyin.txt、產生連結）
    clubQuestion: '',                   // 網站寫入前的驗證題目（空白＝網站內建的）
    clubChoices: [],                    // 題目選項（空白＝網站內建的；別的球團沒填就改成打字輸入密碼）
};
// 新球團一開始的設定：規則跟丹尼斯一樣（同一個場館），團名、團主、電話空白
// 別的球團也都在台元打，場館電話先帶一樣的（設定頁可以改）
const CLUB_DEFAULT_CONFIG = { ...DEFAULT_GROUP_CONFIG, groupName: '', organizerName: '', adminCards: [] };

const TIME_RE = /^\d{2}:\d{2}$/;
const CARD_ONLY_RE = /^[A-Z]{2}[0-9A-Z]{5}$/;

function normalizeGroupConfig(raw, base) {
    const c = { ...base, times: [...base.times], slotOrder: [...(base.slotOrder || [])], slotCourts: { ...(base.slotCourts || {}) }, fixedSlots: { ...(base.fixedSlots || {}) }, adminCards: [...base.adminCards], clubChoices: [...base.clubChoices] };
    const src = raw && typeof raw === 'object' ? raw : {};
    const str = (k, max = 80) => { if (typeof src[k] === 'string') c[k] = src[k].trim().slice(0, max); };
    ['groupName', 'organizerName', 'venuePhone', 'courtOrder', 'clubQuestion'].forEach(k => str(k));
    str('noticeHeader', 300);
    for (const k of ['bookingTime', 'headCardSlot', 'firstPlayerSlot']) {
        if (typeof src[k] === 'string' && TIME_RE.test(src[k].trim())) c[k] = src[k].trim();
    }
    if (Array.isArray(src.slotOrder)) c.slotOrder = [...new Set(src.slotOrder.map(x => String(x).trim()).filter(x => TIME_RE.test(x)))];
    if (src.slotCourts && typeof src.slotCourts === 'object') {
        c.slotCourts = {};
        for (const [k, v] of Object.entries(src.slotCourts)) if (TIME_RE.test(k) && /^[A-Za-z]$/.test(String(v))) c.slotCourts[k] = String(v).toUpperCase();
    }
    if (Array.isArray(src.times)) {
        // 時段可以照打電話訂場的順序寫，後面可以加場地：「20:00C, 19:30C, 20:30C, 19:00C」
        const order = [], courts = {};
        for (const x of src.times) {
            const m = String(x).normalize('NFKC').trim().match(/^(\d{1,2}):?(\d{2})\s*-?\s*([A-Za-z])?$/);
            if (!m || Number(m[1]) > 23 || Number(m[2]) > 59) continue;
            const tm = `${m[1].padStart(2, '0')}:${m[2]}`;
            if (!order.includes(tm)) order.push(tm);
            if (m[3]) courts[tm] = m[3].toUpperCase();
        }
        if (order.length) {
            c.times = [...order].sort().slice(0, 12);
            const inOrder = order.slice(0, 12);
            if (inOrder.join() !== c.times.join()) c.slotOrder = inOrder;
            if (Object.keys(courts).length) c.slotCourts = courts;
        }
    }
    c.slotOrder = c.slotOrder.filter(x => c.times.includes(x));
    if (c.slotOrder.length) c.slotOrder.push(...c.times.filter(x => !c.slotOrder.includes(x)));
    for (const k of Object.keys(c.slotCourts)) if (!c.times.includes(k)) delete c.slotCourts[k];
    if (src.fixedSlots && typeof src.fixedSlots === 'object') {
        c.fixedSlots = {};
        for (const [k, v] of Object.entries(src.fixedSlots).slice(0, 200)) {
            const card = String(k).trim().toUpperCase();
            if (CARD_ONLY_RE.test(card) && TIME_RE.test(String(v))) c.fixedSlots[card] = String(v);
        }
    }
    for (const k of Object.keys(c.fixedSlots)) if (!c.times.includes(c.fixedSlots[k])) delete c.fixedSlots[k];
    if (Array.isArray(src.adminCards)) c.adminCards = src.adminCards.map(x => String(x).trim().toUpperCase()).filter(x => CARD_ONLY_RE.test(x)).slice(0, 10);
    if (Array.isArray(src.clubChoices)) c.clubChoices = src.clubChoices.map(x => String(x).trim().slice(0, 20)).filter(Boolean).slice(0, 12);
    const hc = Number(src.headCount);
    if (Number.isInteger(hc) && hc >= 0 && hc <= 20) c.headCount = hc;
    if (typeof src.headAuto === 'boolean') c.headAuto = src.headAuto;
    for (const k of ['shortCall', 'dupSay', 'dupPush', 'grabTick']) if (typeof src[k] === 'boolean') c[k] = src[k];
    if (['text', 'card', 'both'].includes(src.noticeStyle)) c.noticeStyle = src.noticeStyle; // 通知的樣子（NOTICE_STYLES，這裡比它早跑）
    const hp = Number(src.headPerSlot);
    if (Number.isInteger(hp) && hp >= 1 && hp <= 4) c.headPerSlot = hp;
    // 禁用天數每團都一樣（場館規定 8 天），不給改
    c.banDays = DEFAULT_GROUP_CONFIG.banDays;
    // 球經名字和網站網址是大家共用的，不能各團自己改
    c.botName = DEFAULT_GROUP_CONFIG.botName;
    c.siteUrl = DEFAULT_GROUP_CONFIG.siteUrl;
    return c;
}

const scopeStore = new AsyncLocalStorage();
const MAIN_SCOPE = { cfg: normalizeGroupConfig(null, DEFAULT_GROUP_CONFIG), club: null, roster: null, extras: null, raw: null };
function scope() { return scopeStore.getStore() || MAIN_SCOPE; }
// 會自動配、問「你是誰」的地方：球團，和丹尼斯（韋伶 12-28「怎麼沒給他選…改名的要怎辦」）
const pairScope = () => !!(scope().club || scope().mainGroup);
function cfg() { return scope().cfg; }
function inScope(s, fn) { return scopeStore.run(s, fn); }

// 球團的資料：除了大家共用的快取（LINE 名字、頭像、訊息紀錄、AI 開關和用量、球團登記），全部加上 g:<群組ID>:
const CLUB_GLOBAL_KEY_RE = /^(line_names$|line_pics$|line_prof_seen:|line_ai_|line_msg:|club:|club_gid:|line_main_group$)/;
function clubEnv(env, club) {
    return { ...env, BALL_KV: scopedKV(env.BALL_KV, `g:${club.gid}:`, k => !CLUB_GLOBAL_KEY_RE.test(k)), SCOPE: 'club', CLUB: club };
}

async function findClubByGroup(env, gid) {
    if (!gid) return null;
    const code = await env.BALL_KV.get(CLUB_GID_PREFIX + gid);
    if (!code) return null;
    const club = await kvGetJson(env, CLUB_KEY_PREFIX + code, null);
    return club ? { code, ...club } : null;
}

// 這個請求或這則訊息的範圍：主群組用原本的設定；球團讀自己的設定和名單
async function buildScope(rawEnv, env) {
    if (!env.CLUB) {
        const saved = await kvGetJson(rawEnv, GROUP_CONFIG_KV_KEY, null).catch(() => null);
        // sandbox＝不認得的人私訊球經：他可能是別團的人，回覆不寫韋伶的名字
        // mainGroup＝丹尼斯（或網站、後台這些不分群組的）；別的群組（SCOPE group）、不認得的人私訊（sandbox）都不是
        // 不認得的人私訊：不用丹尼斯的團名、名單（韋伶 12-28：私訊看得到丹尼斯的資料）
        const sandbox = env.SCOPE === 'sandbox';
        return { ...MAIN_SCOPE, cfg: sandbox ? normalizeGroupConfig(null, CLUB_DEFAULT_CONFIG) : normalizeGroupConfig(saved, DEFAULT_GROUP_CONFIG), raw: rawEnv, sandbox, mainGroup: !env.SCOPE, ...dmScopeOf(env) };
    }
    const [saved, roster, extras] = await Promise.all([
        kvGetJson(env, GROUP_CONFIG_KV_KEY, null), kvGetJson(env, ROSTER_KV_KEY, []), kvGetJson(env, KV_EXTRA_PLAYERS, []),
    ]);
    const c = normalizeGroupConfig(saved, CLUB_DEFAULT_CONFIG);
    if (!c.groupName) c.groupName = env.CLUB.name || '';
    return { cfg: c, club: env.CLUB, roster: Array.isArray(roster) ? roster : [], extras: Array.isArray(extras) ? extras : [], raw: rawEnv };
}

function noticeHeader() {
    const c = cfg();
    if (c.noticeHeader) return c.noticeHeader;
    return [`麻煩${c.bookingTime}幫忙一起搶場地`, c.venuePhone, c.courtOrder ? `場地預約順序${c.courtOrder}` : ''].filter(Boolean).join('\n');
}

// 名單一筆：{ id: 卡號+全名+身分證末三碼, label: "中文名 英文名", nick?, bench?, headCard? }
function normalizeRosterEntry(p) {
    if (!p || typeof p !== 'object') return null;
    const id = String(p.id || '').trim().normalize('NFKC');
    const label = String(p.label || '').trim().slice(0, 40);
    if (!/^[A-Z]{2}[0-9A-Z]{5}\S*$/i.test(id) || !label) return null;
    const e = { id: id.slice(0, 7).toUpperCase() + id.slice(7, 40), label };
    const nick = String(p.nick || '').trim().slice(0, 60);
    if (nick) e.nick = nick;
    if (p.bench) e.bench = true;
    if (p.headCard) e.headCard = true;
    return e;
}

// GET /group-config：網站和設定頁用。沒帶對密碼時不回團主卡號。
async function getGroupConfig(env, request, origin) {
    const auth = await passwordOk(request, env);
    const s = scope();
    const { adminCards, ...pub } = s.cfg;
    const info = env.CLUB ? await kvGetJson(env, CLUB_INFO_KV_KEY, null) : null;
    return jsonResp({
        success: true, club: env.CLUB ? env.CLUB.code : null, name: s.cfg.groupName,
        configured: !!(await env.BALL_KV.get(GROUP_CONFIG_KV_KEY)), rosterCount: s.roster ? s.roster.length : 0,
        hasPassword: !CLUBS_NEED_NO_PASSWORD && !!(info && info.pwHash), noPassword: CLUBS_NEED_NO_PASSWORD, authed: !!auth, master: auth === 'master', setup: auth === 'setup',
        config: auth ? s.cfg : pub,
    }, origin);
}

async function saveGroupConfig(env, body, origin) {
    if (!env.CLUB) return jsonResp({ success: false, error: '丹尼斯羽球團的設定寫在程式裡，這裡只能改別的球團' }, origin, 400);
    let c = normalizeGroupConfig(body && body.config, CLUB_DEFAULT_CONFIG);
    // base：這一頁打開時的樣子。沒動過的欄位照現在存的，免得把後台剛改的（開關、團名、固定時段）蓋回去
    if (body && body.base && typeof body.base === 'object') {
        const was = normalizeGroupConfig(body.base, CLUB_DEFAULT_CONFIG), now = normalizeGroupConfig(await kvGetJson(env, GROUP_CONFIG_KV_KEY, null), CLUB_DEFAULT_CONFIG);
        const same = k => JSON.stringify(c[k]) === JSON.stringify(was[k]), T = ['times', 'slotOrder', 'slotCourts'];
        for (const k of Object.keys(c)) if (T.includes(k) ? T.every(same) : same(k)) c[k] = now[k];
        for (const k of Object.keys(c.fixedSlots)) if (!c.times.includes(c.fixedSlots[k])) delete c.fixedSlots[k];
    }
    // 撞卡提醒只有韋伶能在後台開關：設定頁存檔時照舊的留著
    const stored = (await kvGetJson(env, GROUP_CONFIG_KV_KEY, null)) || {};
    c.dupSay = stored.dupSay !== false;
    // 通知的樣子只在後台改：設定頁存檔時照舊的留著
    if (NOTICE_STYLES.includes(stored.noticeStyle)) c.noticeStyle = stored.noticeStyle; else delete c.noticeStyle;
    // 搶場打勾也只在後台開關
    if (stored.grabTick === true) c.grabTick = true; else delete c.grabTick;
    delete c.dupPush;
    await kvPutJson(env, GROUP_CONFIG_KV_KEY, c);
    // 改團名：登記紀錄也跟著改（代碼和連結不變）
    const raw = scope().raw;
    if (c.groupName && raw && c.groupName !== env.CLUB.name) {
        const rec = await kvGetJson(raw, CLUB_KEY_PREFIX + env.CLUB.code, null);
        if (rec) await kvPutJson(raw, CLUB_KEY_PREFIX + env.CLUB.code, { ...rec, name: c.groupName });
    }
    return jsonResp({ success: true, config: c }, origin);
}

async function getRoster(env, origin) {
    if (!env.CLUB) return jsonResp({ success: true, players: [], inline: true }, origin);
    // extras：群組貼名單時球經自動加的人（/extra-players 本來就公開同樣的內容）
    return jsonResp({ success: true, players: scope().roster || [], extras: rosterExtras().map(({ id, label, nick }) => ({ id, label, nick })), ver: await rosterVer() }, origin);
}
const rosterExtras = () => { const have = new Set((scope().roster || []).map(p => cardOf(p.id))); return (scope().extras || []).filter(p => p && p.id && !p.nickOnly && !have.has(cardOf(p.id))); };
// 名單的版本：兩份資料的雜湊。設定頁存檔時帶回來，中間有人改過就不給存
const listHash = async s => (await sha256Hex(s || '[]')).slice(0, 12);
async function rosterVer(strong) {
    const s = scope(), out = [];
    for (const [k, v] of [[ROSTER_KV_KEY, s.roster], [KV_EXTRA_PLAYERS, s.extras]]) out.push((strong && strong[k]) || await listHash(JSON.stringify(v || [])));
    return out.join('.');
}

async function saveRoster(env, body, origin) {
    if (!env.CLUB) return jsonResp({ success: false, error: '丹尼斯羽球團的名單在網站程式裡，這裡只能改別的球團' }, origin, 400);
    const list = Array.isArray(body && body.players) ? body.players : null;
    if (!list) return jsonResp({ success: false, error: '缺少 players' }, origin, 400);
    if (!body.ver) return jsonResp({ success: false, old: true, error: '這一頁開太久了，直接存會蓋掉別人改的，所以沒有存。先把剛填的截圖，重新整理後再填一次' }, origin, 409);
    // KV 最慢一分鐘才看得到別的地方剛改的，所以剛改過的用 Monitor 記的雜湊比
    const stub = monitorStub(env), pre = `g:${env.CLUB.gid}:`;
    const strong = stub ? await stub.hashes([pre + ROSTER_KV_KEY, pre + KV_EXTRA_PLAYERS]).catch(() => ({})) : {};
    const now = await rosterVer({ [ROSTER_KV_KEY]: strong[pre + ROSTER_KV_KEY], [KV_EXTRA_PLAYERS]: strong[pre + KV_EXTRA_PLAYERS] });
    if (body.ver !== now) return jsonResp({ success: false, stale: true, ver: now, error: '剛剛有人改過名單，所以沒有存' }, origin, 409);
    const out = [], seen = new Set(), bad = [];
    list.slice(0, 200).forEach((p, i) => {
        const e = normalizeRosterEntry(p);
        if (!e || seen.has(e.id.slice(0, 7))) { bad.push(i + 1); return; }
        seen.add(e.id.slice(0, 7));
        out.push(e);
    });
    if (bad.length) return jsonResp({ success: false, error: `第 ${bad.join('、')} 筆格式不對或卡號重複` }, origin, 400);
    await kvPutJson(env, ROSTER_KV_KEY, out);
    // 自動加的人這一頁也看得到，存檔時就併進名單，不留兩份
    const extras = (scope().extras || []).filter(p => p && p.nickOnly), clear = extras.length !== (scope().extras || []).length;
    if (clear) await kvPutJson(env, KV_EXTRA_PLAYERS, extras);
    scope().roster = out; scope().extras = extras;
    const ver = await rosterVer();
    if (stub) await stub.setHashes([[pre + ROSTER_KV_KEY, ver.split('.')[0]], ...(clear ? [[pre + KV_EXTRA_PLAYERS, ver.split('.')[1]]] : [])], Date.now()).catch(() => {});
    return jsonResp({ success: true, count: out.length, ver }, origin);
}

// POST /club-password { password }：設定或改這團的密碼（要先用韋伶的密碼或這團原本的密碼）
async function saveClubPassword(env, body, origin) {
    if (!env.CLUB) return jsonResp({ success: false, error: '只有別的球團可以設自己的密碼' }, origin, 400);
    const pw = String((body && body.password) || '').trim();
    if (pw.length < 2 || pw.length > 30) return jsonResp({ success: false, error: '密碼要 2 到 30 個字' }, origin, 400);
    const info = (await kvGetJson(env, CLUB_INFO_KV_KEY, null)) || {};
    info.pwHash = await sha256Hex(env.CLUB.code + ':' + pw);
    info.name = info.name || env.CLUB.name;
    delete info.setupToken; // 設好密碼後，一次性的設定碼就不能用了
    await kvPutJson(env, CLUB_INFO_KV_KEY, info);
    return jsonResp({ success: true }, origin);
}

function clubLinks(code) {
    const base = DEFAULT_GROUP_CONFIG.siteUrl;
    return { site: `${base}?g=${code}`, setup: `${base}setup.html?g=${code}` };
}

function newClubCode() {
    const abc = 'abcdefghjkmnpqrstuvwxyz23456789';
    const bytes = crypto.getRandomValues(new Uint8Array(10));
    return [...bytes].map(b => abc[b % abc.length]).join('');
}

// 群組裡：韋伶打「開新團 名字」把這個群組登記成一個新球團；「這團的連結」再看一次連結
const NEW_CLUB_RE = /^(開新團|新球團|建立球團|新增球團|開新球團)\s*[:：]?\s*(.{1,20})$/;
// 要連結：「這團的連結」「給我設定頁連結」「網站在哪」「設定頁」「連結」都直接回網站和設定頁
const CLUB_LINKS_RE = /^(?:請|麻煩)?(?:給我|給|傳|貼|丟|私我|我要|我想要|想要|求)?(?:一下)?(?:這團的?|我們的?|球團的?)?(?:設定頁|設定頁面|設定|網站|網頁|網址|連結)?(?:的)?(?:連結|網址|link)?(?:在哪裡?|在哪邊|呢)?(?:一下)?(?:謝謝)?[?？!！~～。]*$/i;
const CLUB_LINKS_WORD_RE = /設定|網站|網頁|網址|連結|link/i;
// 丹尼斯群組裡單打一個詞（網站、連結…）多半是在聊天，不回；有叫球經或真的在要（給我、在哪）才回
const MAIN_LINKS_BARE_RE = /^(?:這團的?|我們的?|球團的?)?(?:設定頁|設定頁面|設定|網站|網頁|網址|連結)[?？!！~～。]*$/;
async function maybeClubCommand(rawEnv, env, event) {
    if (event.type === 'join') return await clubOnJoin(rawEnv, event);
    if (event.type === 'leave') return await clubOnLeave(rawEnv, event);
    if (event.type !== 'message' || !event.message || event.message.type !== 'text') return null;
    const src = event.source || {};
    const gid = src.groupId || src.roomId;
    const t = String(event.message.text || '').replace(/@可愛球經/g, '').trim();
    const compact = t.replace(/\s+/g, '');
    // 韋伶私訊球經：看有哪些球團、幫某一團開關 AI（她不用在那個群組裡）
    if (!gid && await isSuperAdmin(rawEnv, src.userId)) {
        if (ADMIN_HELP_RE.test(compact)) return adminAllCard(rawEnv);
        if (CLUB_ALL_RE.test(compact.replace(/[?？!！~～。]+$/, ''))) return [helpAllCard(), adminAllCard(rawEnv)];
        if (DUP_RE.test(compact)) return await dupListText(rawEnv);
        if (ADMIN_LINK_RE.test(compact)) return adminLinkText(rawEnv);
        // 「改 3：新的內容」換掉第 3 條記憶（放在改時間預覽前面，「改 20:00」不會被當成這個）
        const memEdit = aiMemoryEditMatch(t);
        if (memEdit) return await aiMemoryEdit(rawEnv, src.userId, memEdit.n, memEdit.text);
        const peek = await clubPeek(rawEnv, t);
        if (peek) return peek;
        const mv = await dmReschedPreview(rawEnv, src.userId, t);
        if (mv) return mv;
        // 私訊直接打「生通知」：也只是預覽丹尼斯，不存不記點
        if (/^(?:可愛)?(?:球經)?(?:(今天|明天)(?:的)?)?(重新生通知|生通知|產生通知|排通知|排名單)(今天|明天)?$|^(?:可愛)?(?:球經)?(?:重新生|產生|生|排)(?:今天|明天)(?:的)?(?:通知|名單)$/.test(compact)) return await clubPeek(rawEnv, '丹尼斯 ' + compact.replace(/^(?:可愛)?(?:球經)?/, ''));
        if (CLUB_MENU_RE.test(compact.replace(/[?？!！~～。]+$/, ''))) return [helpAllCard(), '🔑 你是管理員：打「管理」看只有你能用的咒語'];
        if (CLUB_LIST_RE.test(compact)) return await clubListText(rawEnv);
        if (AI_LIST_RE.test(compact)) return await aiListText(rawEnv);
        if (AI_MEM_LIST_RE.test(compact)) return await aiMemoryListText(rawEnv);
        const forget = t.replace(/^(?:可愛)?(?:球經)?\s*/, '').match(AI_MEM_FORGET_RE);
        if (forget) return await aiMemoryForget(rawEnv, forget[1].trim());
        const ai = compact.match(/^(?:可愛)?(?:球經)?(開啟|打開|關閉|關掉)ai(?:小幫手)?(.+)$/i);
        if (ai) {
            const target = await aiTargetByName(rawEnv, ai[2]);
            if (!target) return `找不到「${ai[2]}」：可以打球團名字、「丹尼斯」，或某個人的名字（名單上的名字或 LINE 名字）`;
            if (target.err) return target.err;
            const on = /開啟|打開/.test(ai[1]);
            const chats = await kvGetJson(rawEnv, KV_AI_CHATS, {});
            if (on) {
                if (!rawEnv.AI) return 'AI 還沒接上（Cloudflare 的 AI 設定還沒部署），先不能開';
                chats[target.id] = true;
            } else delete chats[target.id];
            await kvPutJson(rawEnv, KV_AI_CHATS, chats);
            return `好，${target.label}${target.dm ? ' ' : '的 '}AI 小幫手${on ? '開了' : '關了'}${target.dm && on ? '（他私訊球經時，看不懂的話會請 AI 幫忙，也可以陪聊；會用到每天的 AI 額度）' : ''}`;
        }
        const rp = compact.match(/^(?:重設|清除|重置|忘記)密碼(.+)$/);
        if (rp && CLUBS_NEED_NO_PASSWORD) return '別的球團現在都不用密碼，拿到那團連結的人就能改，不用重設';
        if (rp) {
            const club = await findClubByName(rawEnv, rp[1]);
            if (!club) return await clubNameMiss(rawEnv, rp[1]);
            const ce = clubEnv(rawEnv, club);
            const info = (await kvGetJson(ce, CLUB_INFO_KV_KEY, null)) || { name: club.name };
            delete info.pwHash; delete info.setupToken;
            await kvPutJson(ce, CLUB_INFO_KV_KEY, info);
            return `好，「${club.name}」的密碼清掉了。請那團的人打開設定頁，最下面重新設一個：\n${clubLinks(club.code).setup}\n（設好之前，有這個連結的人都能改這團的資料）`;
        }
    }
    const m = t.match(NEW_CLUB_RE);
    if (m) {
        // 群組裡任何人都可以開新團（韋伶不一定在那個群組）；第一個打開設定頁的人設這團的密碼
        if (!gid) return '要在那個球團的 LINE 群組裡打「開新團 名字」';
        if (gid === await rawEnv.BALL_KV.get(KV_MAIN_GROUP)) return '這個群組是丹尼斯羽球團（主群組），不能改成別的球團';
        const name = m[2].trim();
        const existing = await findClubByGroup(rawEnv, gid);
        if (existing) return `這個群組已經是「${existing.name}」了\n` + await clubLinksText(clubEnv(rawEnv, existing), existing);
        const code = newClubCode();
        await kvPutJson(rawEnv, CLUB_KEY_PREFIX + code, { gid, name, at: new Date().toISOString() });
        await rawEnv.BALL_KV.put(CLUB_GID_PREFIX + gid, code);
        const club = { code, gid, name };
        const ce = clubEnv(rawEnv, club);
        await kvPutJson(ce, GROUP_CONFIG_KV_KEY, normalizeGroupConfig({ groupName: name }, CLUB_DEFAULT_CONFIG));
        await kvPutJson(ce, CLUB_INFO_KV_KEY, { name });
        return linksCard(`好，這個群組現在是「${name}」🏸 報名、記點、名單都是自己一份，看不到別團的。\n` + await clubLinksText(ce, club), { club, title: `這個群組現在是「${name}」🏸`, lines: ['報名、記點、名單都是自己一份，看不到別團的', '之後打「這團的連結」可以再看一次'] });
    }
    if (compact && CLUB_LINKS_RE.test(compact) && CLUB_LINKS_WORD_RE.test(compact)) {
        const club = env.CLUB;
        if (!club) {
            const called = /@可愛球經/.test(String(event.message.text || ''));
            if (!called && MAIN_LINKS_BARE_RE.test(compact)) return null;
            return linksCard(`網站：${cfg().siteUrl}\n改資料要先答對驗證題；跟我在群組說話不用`, { siteOnly: cfg().siteUrl, title: '網站', lines: ['看今天的 LINE 報名、產生搶場通知、看禁用紀錄、記帳', '改資料要先答對驗證題；跟我在群組說話不用'] });
        }
        return linksCard(`「${cfg().groupName || club.name}」\n` + await clubLinksText(env, club), { club, name: cfg().groupName || club.name, title: `「${cfg().groupName || club.name}」的連結`, lines: ['設定頁：填名單和規則，隨時可以打開來改', '網站：團員看名單、產生搶場通知'] });
    }
    return null;
}

// 設定頁的連結固定不變，隨時都能用這團的密碼打開來改；還沒設密碼時打開就能直接設
async function clubLinksText(ce, club) {
    const l = clubLinks(club.code);
    return `設定頁（填名單和規則，隨時可以打開來改）：${l.setup}\n團員看的網站：${l.site}`;
}

// 球經被拉進一個新的群組：自動開成一個新球團，直接給設定頁連結（他們不知道要打什麼指令）
async function clubOnJoin(rawEnv, event) {
    const src = event.source || {};
    const gid = src.groupId || src.roomId;
    if (!gid) return null;
    const existing = await findClubByGroup(rawEnv, gid);
    // 這個群組是不是主群組（丹尼斯）：看記下來的群組 ID；還沒記下來時，群組名稱有「丹尼斯」才是（mainGroupId 會記下它的 ID）；
    // 查不到 LINE 的話 mainGroupId 會當成主群組，這時就照原本打招呼，不開新團
    const main = existing ? null : await mainGroupId(rawEnv, gid);
    if (!existing && gid === main) return null;
    let club = existing;
    // 被踢掉之後又被拉回來：照原本那份資料（名單、設定、密碼、連結）繼續用
    const wasLeft = !!(club && club.leftAt);
    if (wasLeft) {
        const rec = await kvGetJson(rawEnv, CLUB_KEY_PREFIX + club.code, null);
        if (rec) { delete rec.leftAt; await kvPutJson(rawEnv, CLUB_KEY_PREFIX + club.code, rec); }
        delete club.leftAt;
    }
    if (!club) {
        let name = '';
        try {
            const r = await fetch(`https://api.line.me/v2/bot/group/${gid}/summary`, { headers: { Authorization: `Bearer ${rawEnv.LINE_CHANNEL_ACCESS_TOKEN}` } });
            if (r.ok) name = String((await r.json()).groupName || '').trim();
        } catch (e) { /* 拿不到群組名稱就用預設 */ }
        name = [...name.replace(/\s+/g, ' ')].slice(0, 30).join('').trim() || '新球團';
        const code = newClubCode();
        await kvPutJson(rawEnv, CLUB_KEY_PREFIX + code, { gid, name, lineName: name, at: new Date().toISOString() });
        await rawEnv.BALL_KV.put(CLUB_GID_PREFIX + gid, code);
        club = { code, gid, name };
        const ce0 = clubEnv(rawEnv, club);
        await kvPutJson(ce0, GROUP_CONFIG_KV_KEY, normalizeGroupConfig({ groupName: name }, CLUB_DEFAULT_CONFIG));
        await kvPutJson(ce0, CLUB_INFO_KV_KEY, { name });
    }
    const ce = clubEnv(rawEnv, club);
    if (wasLeft) {
        const back = `歡迎回來 🏸 我還記得這團原本的名單和設定，連結也一樣：\n${await clubLinksText(ce, club)}\n想看我會什麼，打「功能」`;
        return linksCard(back, { club, title: '歡迎回來 🏸', mascot: true, lines: ['我還記得這團原本的名單和設定，連結也一樣', '還沒認過的人在群組打「我是 小明」（換成自己在名單上的名字），我才對得上', '之後打「這團的連結」可以再看一次'] });
    }
    const sc = await buildScope(rawEnv, ce);
    const greet = inScope(sc, () => joinGreeting());
    const ask = inScope(sc, () => askLine().replace(/^\n/, ''));
    const bot = inScope(sc, () => cfg().botName);
    const info = (await kvGetJson(ce, CLUB_INFO_KV_KEY, null)) || {};
    const text = `${greet}\n\n${info.pwHash ? '這團的連結' : '第一次用'}：\n${await clubLinksText(ce, club)}\n之後在群組打「這團的連結」可以再看一次。`;
    // 卡片：網址放進按鈕；卡片送不出去就送上面那段文字（網址照舊寫出來）
    return linksCard(text, { club, title: `大家好，我是${bot}`, mascot: true, lines: [
        '報名、排搶場名單都可以交給我 🏸',
        `① 先按下面「${setupLabel(club.name)}」，填好球員名單和時段`,
        '② 名單填好後，每個人在群組打「我是 小明」（換成自己在名單上的名字，要一樣），我才對得上',
        ask, info.pwHash ? '設定頁要用這團的密碼；之後打「這團的連結」可以再看一次' : '之後打「這團的連結」可以再看一次',
    ] });
}

// === 球經被踢出群組 ===
// LINE 會送 leave 事件：那團標成「已離開」，網站和設定頁的連結停用；資料一直留著（韋伶 12-23 選的），
// 又被拉回來就照原本的繼續用。CLUB_KEEP_DAYS 設成天數的話，離開超過那麼久的會在「球團列表」時刪掉（purgeClub）
const CLUB_KEEP_DAYS = null;
async function markClubLeft(rawEnv, club) {
    const rec = await kvGetJson(rawEnv, CLUB_KEY_PREFIX + club.code, null);
    if (!rec || rec.leftAt) return;
    rec.leftAt = new Date().toISOString();
    await kvPutJson(rawEnv, CLUB_KEY_PREFIX + club.code, rec);
    club.leftAt = rec.leftAt;
    const ai = await kvGetJson(rawEnv, KV_AI_CHATS, {});
    if (ai[club.gid]) { delete ai[club.gid]; await kvPutJson(rawEnv, KV_AI_CHATS, ai); }
}
async function clubOnLeave(rawEnv, event) {
    const src = event.source || {};
    const club = await findClubByGroup(rawEnv, src.groupId || src.roomId);
    if (club) await markClubLeft(rawEnv, club);
    return null;
}
// 這團的資料全部刪掉（g:<群組ID>: 開頭的、球團登記、AI 最近訊息）
async function purgeClub(rawEnv, club) {
    const prefixes = [`g:${club.gid}:`, `line_ai_recent:${club.gid}`, `line_ai_chime:${club.gid}`, `line_ai_mem:c:${club.gid}`];
    try { const st = chatLog(rawEnv, club.gid); if (st) await st.clear(); } catch (e) { /* 清不到就算了，12 小時後也不會再給 AI 看 */ }
    for (const prefix of prefixes) {
        let cursor;
        do {
            const page = await rawEnv.BALL_KV.list({ prefix, cursor });
            for (const k of page.keys) await rawEnv.BALL_KV.delete(k.name);
            cursor = page.list_complete ? null : page.cursor;
        } while (cursor);
    }
    await rawEnv.BALL_KV.delete(CLUB_KEY_PREFIX + club.code);
    if ((await rawEnv.BALL_KV.get(CLUB_GID_PREFIX + club.gid)) === club.code) await rawEnv.BALL_KV.delete(CLUB_GID_PREFIX + club.gid);
}
// 球經還在不在那個群組：LINE 說找不到（404／403）就是不在了；連不上就當作還在
async function botStillInGroup(rawEnv, gid) {
    try {
        const r = await fetch(`https://api.line.me/v2/bot/group/${gid}/summary`, { headers: { Authorization: `Bearer ${rawEnv.LINE_CHANNEL_ACCESS_TOKEN}` } });
        return !(r.status === 404 || r.status === 403);
    } catch (e) { return true; }
}
// 確定還在（LINE 回 200）才算；連不上就不算
async function botSurelyInGroup(rawEnv, gid) {
    try {
        const r = await fetch(`https://api.line.me/v2/bot/group/${gid}/summary`, { headers: { Authorization: `Bearer ${rawEnv.LINE_CHANNEL_ACCESS_TOKEN}` } });
        return r.ok;
    } catch (e) { return false; }
}
const mdOf = iso => { const d = new Date(new Date(iso).getTime() + 8 * 3600 * 1000); return `${d.getUTCMonth() + 1}/${d.getUTCDate()}`; };

// === 誰可以用 AI：只有韋伶私訊球經能開關（群組、球團、個人私訊都是）===
// 私訊預設不開 AI；「開啟AI 名字」幫某個人的私訊開，「AI名單」看全部
const AI_LIST_RE = /^(?:可愛)?(?:球經)?ai(?:名單|清單|列表)$|^(?:誰有|哪些有|哪些開了?)ai$/i;
async function aiTargetByName(rawEnv, raw) {
    const n = String(raw || '').trim();
    if (!n) return null;
    if (/丹尼斯|主群組/.test(n)) {
        const gid = await rawEnv.BALL_KV.get(KV_MAIN_GROUP);
        return gid ? { id: gid, label: '丹尼斯羽球團' } : { err: '還沒記住丹尼斯群組的 ID（群組裡有人說話就會記住），先在丹尼斯群組打「開啟AI」' };
    }
    const clubHits = await findClubsByName(rawEnv, n);
    if (clubHits.length === 1) return { id: clubHits[0].gid, label: `「${clubHits[0].name}」` };
    if (clubHits.length > 1) return { err: await clubNameMiss(rawEnv, n) };
    // 個人：丹尼斯名單上的名字（已經綁定 LINE），或 LINE 名字（私訊過球經、或在任何群組說過話的人）
    const members = await kvGetJson(rawEnv, KV_MEMBERS, {});
    const r = resolveTargets(n, await loadSitePlayers(), await loadPinyin());
    if (r.cards.length > 1) return { err: r.lines[0] || `「${n}」有好幾位，請打全名` };
    if (r.cards.length === 1) {
        const uid = Object.keys(members).find(u => cardOf(members[u].playerId) === r.cards[0]);
        if (uid) return { id: uid, label: `${shortName(members[uid].label)}的私訊`, dm: true };
    }
    // LINE 名字：先找完全一樣的（不管大小寫、空白、表情符號），沒有再找名字裡有這幾個字的
    const names = await kvGetJson(rawEnv, KV_NAMES, {});
    const k = nameKey(n);
    let hits = k ? Object.keys(names).filter(u => nameKey(names[u]) === k) : [];
    if (!hits.length && k.length >= 2) hits = Object.keys(names).filter(u => nameKey(names[u]).includes(k));
    if (hits.length === 1) return { id: hits[0], label: `${names[hits[0]]}（LINE 名字）的私訊`, dm: true };
    if (hits.length > 1) {
        const list = hits.slice(0, 10).map((u, i) => `${i + 1}. ${names[u]}${members[u] ? `（${shortName(members[u].label)}）` : ''}`).join('\n');
        const same = new Set(hits.map(u => nameKey(names[u]))).size < hits.length;
        return { err: `LINE 名字裡有「${n}」的有 ${hits.length} 位：\n${list}${hits.length > 10 ? '\n…' : ''}\n請打完整的 LINE 名字${same ? '；名字一模一樣的，請打他在名單上的名字' : ''}` };
    }
    if (r.cards.length === 1) return { err: `名單上的 ${n} 還沒配對到 LINE。請他先私訊球經說一句話（或在群組說話），再打「開啟AI 他的LINE名字」` };
    return { err: `找不到「${n}」。如果是個人，請他先私訊球經說一句話，我才認得他的 LINE 名字；也可以打球團名字或「丹尼斯」` };
}
async function aiListText(rawEnv) {
    const chats = await kvGetJson(rawEnv, KV_AI_CHATS, {});
    const mainGid = await rawEnv.BALL_KV.get(KV_MAIN_GROUP);
    const clubs = await allClubs(rawEnv);
    const members = await kvGetJson(rawEnv, KV_MEMBERS, {});
    const names = await kvGetJson(rawEnv, KV_NAMES, {});
    const groups = [`• 丹尼斯羽球團：${mainGid && chats[mainGid] ? '開' : '關'}`];
    for (const c of clubs) if (!c.leftAt) groups.push(`• ${c.name}：${chats[c.gid] ? '開' : '關'}`);
    const known = new Set([mainGid, ...clubs.map(c => c.gid)]);
    const people = Object.keys(chats).filter(id => chats[id] && !known.has(id) && /^U/.test(id))
        .map(id => `• ${members[id] ? shortName(members[id].label) : (names[id] || '（不知道名字）')}`);
    return `🤖 AI 開關\n群組：\n${groups.join('\n')}\n私訊開了 AI 的人：\n${people.length ? people.join('\n') : '（沒有，私訊預設都不開）'}\n（私訊我「開啟AI 名字」「關閉AI 名字」，名字可以是球團、丹尼斯、或某個人）`;
}

// 韋伶私訊「管理」：只有她看得到的管理員咒語（別人私訊打不會回）
const ADMIN_HELP_RE = /^(?:可愛)?(?:球經)?(?:管理|管理員|管理員功能|管理功能|管理指令|管理咒語|管理員咒語|管理說明)[?？]?$/;
const ADMIN_HELP_TEXT = '🔑 管理員咒語（只有你私訊我有用）\n\n' +
    '【球團】\n' +
    '• 球團清單：看全部球團、AI 開關、連結，還有已經離開的群組\n' +
    '• 後台：給你後台的網址（看全部球團的報名、每個人、AI 用量，也可以幫人報名、取消、改時間、配對 LINE、預覽生通知、改 AI 記憶、開關 AI 和各種提醒）\n' +
    '• 重複的卡：看今天哪張卡在兩團以上都排了、是哪幾團哪個時段\n' +
    '• 團名 名單：看那團今天和明天誰報名（例如「UC 名單」「丹尼斯 名單」）\n' +
    '• 團名 通知：看那團今天排好的通知；「團名 狀況」兩個一起看（只看不改，群組裡看不到）\n' +
    '• 團名 生通知：看那團今天會怎麼排；「團名 生通知 明天」看明天。都只是預覽，不存、不記點（私訊打「生通知」＝看丹尼斯的預覽）\n\n' +
    '【AI】\n' +
    '• AI名單：看哪些群組和哪些人開了 AI\n' +
    '• 開啟AI 名字／關閉AI 名字：名字可以是團名、丹尼斯，或某個人（他的私訊）\n' +
    '• AI用量：看今天用了多少 AI 額度\n' +
    '• AI記憶：看我記住的事（你教的），有編號\n' +
    '• 改 3：新的內容：直接換掉第 3 條（位置和適用的地方不變；叫法那條就打新的叫法）\n' +
    '• 忘記 3：刪掉第 3 條；「忘記 學妹」刪掉有這兩個字的；「忘記 全部」全刪\n' +
    '• 教我記事情（只有你教的我才記）：私訊或在群組叫我，說「記住：…」或「以後叫我…」；說「記得…」我會先問要不要記\n\n' +
    '【認人（丹尼斯）】\n' +
    '• 誰還沒對應：看誰還沒配到球員\n' +
    '• LINE名字=名字：幫人配對，一行一個，可以一次貼很多行\n\n' +
    '【在群組裡打】\n' +
    '• 開啟AI／關閉AI：開關那個群組的 AI\n' +
    '• 重新生通知：丹尼斯只有你能全部重排\n\n' +
    '一般功能打「功能」';

// 韋伶私訊「後台」：回監控後台的網址（韋伶 12-26）。只有她的私訊會走到這裡；別人私訊、群組裡打都跟以前一樣，不提有後台。
// 網址裡不放密碼，也沒有免密碼的連結；密碼還沒設好就說要先設，不給打不開的網址
const ADMIN_LINK_RE = /^(?:請|麻煩)?(?:給我|我要|我想看|想看|看|打開|開)?(?:一下)?(?:可愛)?(?:球經)?(?:的)?(?:監控)?(?:後台|後臺|監控)(?:的)?(?:網址|連結|網頁|link)?(?:在哪裡?|呢)?[?？!！~～。]*$/i;
const WORKER_URL = 'https://gym-query.linlinlailai.workers.dev';
function adminLinkText(env) {
    const r = adminReady(env);
    if (r === 'ok') return `球經後台在這裡，用你設的後台密碼登入：\n${WORKER_URL}/admin`;
    return (r === 'weak' ? `後台還不能進：密碼要${ADMIN_PW_RULE}` : '後台還沒開，要先設密碼') +
        `\n到 Cloudflare 打開 gym-query → Settings → Variables and Secrets，${r === 'weak' ? '把' : '新增一個'} Secret「ADMIN_PASSWORD」${r === 'weak' ? '換掉' : `，${ADMIN_PW_RULE}`}，按 Deploy，再跟我說一次「後台」（密碼不要傳給我喔）`;
}

// === 同一張卡今天在兩個團都排了 ===
// 名單一改（生通知、貼名單、改時間），比對其他團今天的名單：群組裡只說「這張卡在別的球團也排了」，不說哪一團；
// 韋伶私訊「重複的卡」才看是哪幾團、哪個時段（球經只回話、不主動傳訊息）
const DUP_RE = /^(?:可愛)?(?:球經)?(?:重複的?卡|重複|撞卡|卡重複了?|今天重複的?卡)[?？]?$/;
function noticeCardSlots(n, headSlot = '') {
    const out = new Map();
    if (!n) return out;
    for (const [time, ids] of Object.entries(n.slots || {})) for (const id of ids || []) out.set(cardOf(id), time);
    for (const id of n.head || []) if (!out.has(cardOf(id))) out.set(cardOf(id), `${headSlot} 人頭卡`.trim());
    return out;
}
// 今天每一團（丹尼斯和還在的球團）的名單
async function allNoticesToday(rawEnv) {
    const d = taipeiToday();
    // 各團互不相干：一起讀
    const [mainSaved, mainNotice, clubs] = await Promise.all([kvGetJson(rawEnv, GROUP_CONFIG_KV_KEY, null), kvGetJson(rawEnv, noticeKey(d), null), allClubs(rawEnv)]);
    const mainCfg = normalizeGroupConfig(mainSaved, DEFAULT_GROUP_CONFIG);
    const list = [{ key: 'main', name: '丹尼斯羽球團', headSlot: mainCfg.headCardSlot, notice: mainNotice }];
    const rest = await Promise.all(clubs.filter(c => !c.leftAt).map(async c => {
        const ce = clubEnv(rawEnv, c);
        const [saved, notice] = await Promise.all([kvGetJson(ce, GROUP_CONFIG_KV_KEY, null), kvGetJson(ce, noticeKey(d), null)]);
        return { key: c.gid, name: c.name, headSlot: normalizeGroupConfig(saved, CLUB_DEFAULT_CONFIG).headCardSlot, notice };
    }));
    return [...list, ...rest];
}
function scopeKeyOf(scopedEnv, event) {
    if (scopedEnv.CLUB) return scopedEnv.CLUB.gid;
    return null; // 丹尼斯另外判斷（要比對記住的群組 ID）
}
async function dupWatchStart(rawEnv, scopedEnv, event) {
    if (!event || event.type !== 'message') return null;
    const src = event.source || {};
    const gid = src.groupId || src.roomId;
    if (!gid) return null;
    let key = scopeKeyOf(scopedEnv, event);
    if (!key) { if (gid !== await rawEnv.BALL_KV.get(KV_MAIN_GROUP)) return null; key = 'main'; }
    const t = String((event.message && event.message.text) || '').replace(/@可愛球經|\s+/g, '');
    return { key, notice: /^(重新)?(生通知|產生通知|排名單|排通知|生名單)$/.test(t), before: await scopedEnv.BALL_KV.get(noticeKey(taipeiToday())) };
}
async function dupWatchEnd(rawEnv, scopedEnv, w) {
    if (!w) return null;
    const after = await scopedEnv.BALL_KV.get(noticeKey(taipeiToday()));
    if (!after || (after === w.before && !w.notice)) return null;
    let mine;
    try { mine = noticeCardSlots(JSON.parse(after)); } catch (e) { return null; }
    if (!mine.size) return null;
    const dup = new Set();
    for (const g of await allNoticesToday(rawEnv)) {
        if (g.key === w.key || !g.notice) continue;
        for (const card of noticeCardSlots(g.notice).keys()) if (mine.has(card)) dup.add(card);
    }
    if (!dup.size) return null;
    if (((await kvGetJson(rawEnv, GROUP_CONFIG_KV_KEY, null)) || {}).dupPush !== false) await pushDupToAdmin(rawEnv, [...dup]);
    if (cfg().dupSay === false) return null;
    return `⚠️ ${[...dup].join('、')} 今天在別的球團也排了，請確認一下`;
}
// 主動私訊韋伶（綁定 adminCards 的人）；用 LINE 官方帳號每月的免費推播則數，只用在少數提醒
async function pushToAdmin(rawEnv, text) {
    try {
        const members = await kvGetJson(rawEnv, KV_MEMBERS, {});
        const adminId = Object.keys(members).find(u => DEFAULT_GROUP_CONFIG.adminCards.includes(cardOf(members[u].playerId)));
        if (!adminId) return false;
        const r = await fetch('https://api.line.me/v2/bot/message/push', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rawEnv.LINE_CHANNEL_ACCESS_TOKEN}` },
            body: JSON.stringify({ to: adminId, messages: [{ type: 'text', text }] }),
        });
        if (!r.ok) { console.log('push failed', r.status, await r.text().catch(() => '')); return false; }
        return true;
    } catch (e) { console.log('push error', e && e.message); return false; }
}
// 主動私訊韋伶哪幾團、哪個時段重複（同一張卡一天只傳一次，用 LINE 每月的免費推播額度）
const dupPushedKey = d => `line_dup_pushed:${d}`;
async function pushDupToAdmin(rawEnv, cards) {
    try {
        const d = taipeiToday();
        const sent = await kvGetJson(rawEnv, dupPushedKey(d), {});
        const fresh = cards.filter(c => !sent[c]);
        if (!fresh.length) return;
        const groups = await allNoticesToday(rawEnv);
        const lines = fresh.map(card => {
            const where = groups.map(g => [g, noticeCardSlots(g.notice, g.headSlot).get(card)]).filter(([, slot]) => slot).map(([g, slot]) => `${g.name} ${slot}`);
            return `• ${card}：${where.join('、')}`;
        });
        if (!(await pushToAdmin(rawEnv, `⚠️ 今天有卡在兩團都排了：\n${lines.join('\n')}\n（私訊我「重複的卡」可以再看一次）`))) return;
        for (const c of fresh) sent[c] = true;
        await rawEnv.BALL_KV.put(dupPushedKey(d), JSON.stringify(sent), { expirationTtl: 2 * 86400 });
    } catch (e) { console.log('dup push error', e && e.message); }
}
async function dupCountToday(rawEnv) {
    const seen = new Map();
    for (const g of await allNoticesToday(rawEnv)) for (const card of noticeCardSlots(g.notice).keys()) seen.set(card, (seen.get(card) || 0) + 1);
    return [...seen.values()].filter(n => n > 1).length;
}
async function dupListText(rawEnv) {
    const groups = await allNoticesToday(rawEnv);
    const byCard = new Map();
    for (const g of groups) for (const [card, slot] of noticeCardSlots(g.notice, g.headSlot)) {
        if (!byCard.has(card)) byCard.set(card, []);
        byCard.get(card).push(`${g.name} ${slot}`);
    }
    const lines = [...byCard].filter(([, v]) => v.length > 1).map(([card, v]) => `• ${card}：${v.join('、')}`);
    return lines.length ? `今天在兩團以上都排了的卡：\n${lines.join('\n')}` : '今天沒有卡在兩個團都排到 👍';
}

// 生通知的預覽：照現在的報名排一次，寫入只留在記憶體，什麼都不存、不記點（私訊「團名 生通知」和後台的預覽都用這個）
async function noticePreview(rawEnv, env, tmr, fresh = false) {
    const dry = { ...env, BALL_KV: dryKV(env.BALL_KV) };
    const sc = await buildScope(rawEnv, dry);
    const cards = [];
    // 今天有人借卡的話，預覽也照群組卡片一樣顯示借來的卡
    if (!tmr) sc.swaps = await kvGetJson(dry, swapKey(realToday()), null).catch(() => null);
    const r = await inScope(tmr ? { ...sc, today: addDays(taipeiToday(), 1), tmr: true, noticeCards: cards } : { ...sc, noticeCards: cards }, () => buildNotice(dry, fresh));
    const [notice, rawNotes] = Array.isArray(r) ? r : [r, ''];
    let notes = String(rawNotes || '');
    notes = tmr
        ? notes.replace(/，?今天照常用，系統已自動把卡設成禁用（.*?起可再用）/g, '，明天有人打「生通知」時才記點').replace(/，?系統已自動把卡設成禁用（.*?起可再用）/g, '，明天有人打「生通知」時才記點').replace(/今天/g, '明天')
        : notes.replace(/系統已自動把卡設成禁用/g, '真的排時會把卡設成禁用');
    // 後台預覽：那團選的通知樣子（卡片的話連卡片一起給後台畫）
    const style = NOTICE_STYLES.includes(sc.cfg.noticeStyle) ? sc.cfg.noticeStyle : 'text';
    const n = cards.find(x => String(notice || '').includes(x.text));
    // 開了搶場打勾：卡片上也畫「搶到了」和今天已經有的勾
    if (n && sc.cfg.grabTick === true) n.data.grab = { day: n.data.day, tag: sc.club ? sc.club.code : 'm', courts: grabCourtBase(sc.cfg), ticks: tmr ? {} : await grabRead(dry, env.CLUB ? env.CLUB.gid : 'main', n.data.day).catch(() => ({})) };
    const card = n && style !== 'text' ? noticeFlex(n.data, [], style === 'card' ? notes.split('\n') : []).contents : null;
    return { notice: String(notice || ''), notes, style, card };
}

// 韋伶私訊「UC 名單」「UC 通知」「丹尼斯 狀況」：不用在那個群組裡也能看那團今天、明天的報名和排好的通知（只看不改）
const CLUB_PEEK_RE = /^(.+?)\s*(?:的)?\s*(今天|明天)?\s*(?:的)?\s*(名單|報名名單|報名|誰要打|通知|排的通知|狀況|情況|現況|重新生通知|生通知|產生通知|排通知|排名單)\s*(今天|明天)?[?？]?$/;
async function clubPeek(rawEnv, text) {
    // 「生明天通知」「排明天的名單」＝「生通知 明天」
    const norm = String(text || '').trim().replace(/(重新生|產生|生|排)\s*(今天|明天)\s*(?:的)?\s*(通知|名單)/, '$1$3 $2');
    const m = norm.match(CLUB_PEEK_RE);
    if (!m) return null;
    const name = m[1].trim();
    if (!name || /^(?:可愛)?(?:球經)?(?:今天|明天|今日|報名|打球|看|我的?|全部|禁用|球團|生|產生|排|重新|重新生)$/.test(name)) return null;
    let env, label;
    if (/^(?:丹尼斯|丹尼斯羽球團|主群組?)$/.test(nameKey(name))) { env = rawEnv; label = '丹尼斯羽球團'; }
    else {
        const many = await findClubsByName(rawEnv, name);
        if (!many.length) return /\s/.test(m[0].trim()) ? await clubNameMiss(rawEnv, name) : null;
        if (many.length > 1) return await clubNameMiss(rawEnv, name);
        const c = many[0];
        env = clubEnv(rawEnv, c); label = c.name + (c.leftAt ? '（球經已經被移出這團）' : '');
    }
    const day = m[2] || m[4] || '';
    // 「UC 明天通知」：明天還沒有存好的通知，直接給明天的預覽
    if (/^(重新生通知|生通知|產生通知|排通知|排名單)$/.test(m[3]) || (day === '明天' && /通知/.test(m[3]))) {
        // 韋伶私訊生通知只是預覽（debug 用）：照現在的報名排一次，什麼都不存、不記點
        const tmr = day === '明天';
        const { notice, notes } = await noticePreview(rawEnv, env, tmr, m[3] === '重新生通知');
        return [`👀 ${label} ${tmr ? '明天' : '今天'}的預覽（照現在${tmr ? '報名明天' : '報名'}的人排；只是給你看，沒存、沒記點，群組裡看不到）\n\n${notice}`, ...(notes ? [notes] : []), tmr ? '真的要排，請在那團的群組打「生明天通知」' : '真的要排，請在那團的群組打「生通知」'];
    }
    m[2] = day;
    const what = /通知/.test(m[3]) ? 'notice' : /狀況|情況|現況/.test(m[3]) ? 'both' : 'list';
    return await inScope(await buildScope(rawEnv, env), async () => {
        const today = taipeiToday();
        const parts = [`👀 ${label}`];
        if (what !== 'notice') {
            if (m[2] !== '明天') parts.push(await lineListSignups(env, today));
            if (m[2] !== '今天') parts.push(await lineListSignups(env, addDays(today, 1)));
        }
        if (what !== 'list') {
            const n = await kvGetJson(env, noticeKey(today), null);
            const noGame = !!(await kvGetJson(env, noGameKey(today), null));
            refreshSwaps(await kvGetJson(env, swapKey(today), null).catch(() => null)); // 有人借卡的話照群組卡片一樣顯示
            const has = n && (Object.values(n.slots || {}).some(a => a && a.length) || (n.head || []).length);
            parts.push(has ? `今天排好的通知${n.manual ? '（有人在群組貼的名單）' : ''}：\n` + renderNotice(n.head || [], n.slots || {}, n.courts || {}) : '今天還沒有排好的通知（群組裡還沒人打「生通知」，或打了但今天沒人報名）');
            if (noGame) parts.push('今天標記成不成團');
        }
        parts.push('（只看不改，群組裡看不到這則）');
        return parts.join('\n\n');
    });
}

// 韋伶私訊「UC Roger 改 19:30」「Roger 改 20:00」：只預覽改完會怎樣，不真的改任何一團（12-23：私訊都是預覽）
async function dmReschedPreview(rawEnv, userId, text) {
    if (!/改|換|可以|不行|更晚|來不及|\d{1,2}\s*[:：點]|\d{3,4}/.test(text) || text.length > 60) return null;
    let env = rawEnv, label = '丹尼斯羽球團', rest = text;
    const m = text.match(/^(\S+)\s+(.+)$/);
    if (m) {
        if (/^(?:丹尼斯|丹尼斯羽球團)$/.test(nameKey(m[1]))) rest = m[2];
        else {
            const clubs = await findClubsByName(rawEnv, m[1]);
            if (clubs.length === 1) { env = clubEnv(rawEnv, clubs[0]); label = clubs[0].name; rest = m[2]; }
        }
    }
    const dry = { ...env, BALL_KV: dryKV(env.BALL_KV) };
    const r = await inScope({ ...(await buildScope(rawEnv, dry)), preview: true }, () => maybeRescheduleAnyDay(dry, userId, rest));
    if (!r) return null;
    const lead = `👀 ${label} 改時間的預覽（只是給你看，沒改、沒存，群組裡看不到）`;
    if (typeof r === 'string' && r.startsWith('今天和明天')) return `${lead}\n今天和明天都有他，加上「今天」或「明天」再打一次，例如「${label === '丹尼斯羽球團' ? '' : label + ' '}明天 ${rest}」`;
    const tail = '真的要改，請在那團的群組打一樣的話';
    return Array.isArray(r) ? [`${lead}\n${r[0]}`, ...r.slice(1), tail] : `${lead}\n${r}`;
}

const CLUB_LIST_RE = /^(球團列表|有哪些球團|所有球團|球團清單|列出球團)[?？]?$/;
async function allClubs(rawEnv) {
    const out = [];
    let cursor;
    do {
        const page = await rawEnv.BALL_KV.list({ prefix: CLUB_KEY_PREFIX, cursor });
        for (const k of page.keys) {
            const rec = await kvGetJson(rawEnv, k.name, null);
            if (rec) out.push({ code: k.name.slice(CLUB_KEY_PREFIX.length), ...rec });
        }
        cursor = page.list_complete ? null : page.cursor;
    } while (cursor);
    return out;
}
// 用團名找球團：LINE 群組名稱或設定頁的球團名稱都算，不管空白、大小寫、全形半形；
// 只打一部分（「UC」「晶宏」）也行，剛好一團才算。好幾團都對得到時回 { many: [...] }
async function findClubByName(rawEnv, name) {
    const r = await findClubsByName(rawEnv, name);
    return r.length === 1 ? r[0] : null;
}
// === 球團名字跟著 LINE 群組名字換（韋伶 12-27）===
// 登記紀錄的 lineName = 上次從 LINE 拿到的名字。現在用的名字跟它一樣 → 沒有自己取過，LINE 改了就一起換；不一樣 → 在設定頁自己取的，不動。
// 沒有 lineName 的舊團：名字跟 LINE 一樣就開始跟；不一樣分不出是誰改的，先不動，後台「管理」頁有按鈕可以改用 LINE 的
// 只在後台跟 KV 對帳時問（最多一分鐘一次），變了才寫 KV；問不到就維持原名。丹尼斯只換顯示用的 groupName，認群組還是看群組 ID
async function lineGroupName(raw, gid) {
    try {
        const r = await fetch(`https://api.line.me/v2/bot/group/${gid}/summary`, { headers: { Authorization: `Bearer ${raw.LINE_CHANNEL_ACCESS_TOKEN}` } });
        return r.ok ? [...String((await r.json()).groupName || '').replace(/\s+/g, ' ').trim()].slice(0, 30).join('').trim() || null : null;
    } catch (e) { return null; }
}
async function renameClub(raw, club, name, saved) {
    const rec = await kvGetJson(raw, CLUB_KEY_PREFIX + club.code, null);
    if (!rec) return;
    const was = [...new Set([rec.name, ...(rec.was || [])])].filter(x => x && x !== name).slice(0, 3); // 私訊用舊名字也找得到
    await kvPutJson(raw, CLUB_KEY_PREFIX + club.code, { ...rec, name, lineName: name, was });
    await kvPutJson(clubEnv(raw, club), GROUP_CONFIG_KV_KEY, { ...(saved || {}), groupName: name });
}
async function followNames(raw, clubs) {
    await Promise.all(clubs.filter(c => !c.leftAt).map(async c => {
        const line = await lineGroupName(raw, c.gid);
        if (!line || line === c.lineName) return;
        const saved = await kvGetJson(clubEnv(raw, c), GROUP_CONFIG_KV_KEY, null), name = (saved && saved.groupName) || c.name;
        if (c.lineName && name === c.lineName) { await renameClub(raw, c, line, saved); c.name = line; }
        else { const rec = await kvGetJson(raw, CLUB_KEY_PREFIX + c.code, null); if (rec) await kvPutJson(raw, CLUB_KEY_PREFIX + c.code, { ...rec, lineName: line }); }
        c.lineName = line;
    }));
    const saved = await kvGetJson(raw, GROUP_CONFIG_KV_KEY, null), gid = await raw.BALL_KV.get(KV_MAIN_GROUP);
    const line = gid ? await lineGroupName(raw, gid) : null, now = (saved && saved.groupName) || DEFAULT_GROUP_CONFIG.groupName;
    if (line && line !== now) await kvPutJson(raw, GROUP_CONFIG_KV_KEY, { ...(saved || {}), groupName: line });
    return line || now;
}
async function findClubsByName(rawEnv, name) {
    const n = nameKey(String(name || '').normalize('NFKC'));
    if (!n) return [];
    const clubs = await allClubs(rawEnv);
    const withNames = [];
    for (const c of clubs) {
        const cfgName = ((await kvGetJson(clubEnv(rawEnv, c), GROUP_CONFIG_KV_KEY, null)) || {}).groupName || '';
        withNames.push({ c, keys: [c.name, cfgName].filter(Boolean).map(x => nameKey(String(x).normalize('NFKC'))), was: (c.was || []).map(x => nameKey(String(x).normalize('NFKC'))) });
    }
    const exact = withNames.filter(x => x.keys.includes(n)).map(x => x.c);
    if (exact.length) return exact;
    const part = withNames.filter(x => x.keys.some(k => k && (k.includes(n) || n.includes(k)))).map(x => x.c);
    return part.length ? part : withNames.filter(x => x.was.some(k => k && k.includes(n))).map(x => x.c); // 都沒有才看改名前的
}
async function clubNameMiss(rawEnv, name) {
    const many = await findClubsByName(rawEnv, name);
    if (many.length > 1) return `「${name}」對到 ${many.length} 團：${many.map(c => c.name).join('、')}，請打完整一點的團名`;
    return `找不到「${name}」這個球團，打「球團列表」看看有哪些`;
}
async function clubListText(rawEnv) {
    const clubs = await allClubs(rawEnv);
    // 丹尼斯（主群組）認出來了沒：丹尼斯群組有人說話時，球經會照群組名稱自動記住它的 ID
    const mainLine = (await rawEnv.BALL_KV.get(KV_MAIN_GROUP))
        ? '丹尼斯羽球團：已經記住它的群組 ID ✅'
        : '丹尼斯羽球團：還沒記住，群組裡有人說話就會自動記住';
    // 被踢掉但 leave 事件沒收到的（例如這個功能上線前就踢了）：問 LINE 還在不在
    const left = [];
    const active = [];
    for (const c of clubs) {
        if (!c.leftAt && !(await botStillInGroup(rawEnv, c.gid))) await markClubLeft(rawEnv, c);
        if (!c.leftAt) { active.push(c); continue; }
        if (CLUB_KEEP_DAYS && Date.now() - new Date(c.leftAt).getTime() > CLUB_KEEP_DAYS * 86400 * 1000) { await purgeClub(rawEnv, c); continue; }
        left.push(`• ${c.name}：${mdOf(c.leftAt)} 球經被移出，連結停用，資料留著（再拉球經進去就恢復）`);
    }
    const leftText = left.length ? `\n已經離開的群組：\n${left.join('\n')}` : '';
    if (!active.length) return `${mainLine}\n還沒有別的球團。把球經拉進那團的群組就會自動開一團${leftText}`;
    const ai = await kvGetJson(rawEnv, KV_AI_CHATS, {});
    const lines = [];
    for (const c of active) {
        const info = (await kvGetJson(clubEnv(rawEnv, c), CLUB_INFO_KV_KEY, null)) || {};
        const l = clubLinks(c.code);
        lines.push(`• ${c.name}：${CLUBS_NEED_NO_PASSWORD ? '' : (info.pwHash ? '已設密碼，' : '還沒設密碼，')}AI ${ai[c.gid] ? '開' : '關'}\n  網站 ${l.site}\n  設定頁 ${l.setup}`);
    }
    const dupN = await dupCountToday(rawEnv);
    const dupText = dupN ? `\n⚠️ 今天有 ${dupN} 張卡在兩團以上都排了，打「重複的卡」看` : '';
    return `${mainLine}\n別的球團 ${active.length} 個：\n${lines.join('\n')}${leftText}${dupText}\n（私訊我「開啟AI 團名」「關閉AI 團名」開關 AI，也可以是某個人的名字；「AI名單」看誰開了；「重設密碼 團名」清掉那團的密碼讓他們重設）`;
}

function getRawSetCookies(response) {
    if (typeof response.headers.getSetCookie === 'function') {
        return response.headers.getSetCookie();
    }
    const raw = response.headers.get('set-cookie');
    return raw ? [raw] : [];
}

function buildCookieString(setCookieHeaders) {
    const cookies = [];
    for (const header of setCookieHeaders) {
        const nameValue = header.split(';')[0].trim();
        if (nameValue && nameValue.includes('=')) {
            cookies.push(nameValue);
        }
    }
    return cookies.join('; ');
}

export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);
        // 監控後台（monitor.js）：只有韋伶進得去；ADMIN_PASSWORD 沒設就當作沒有這個網址
        const admin = await handleAdmin(request, env, ctx, adminDeps());
        if (admin) return admin;
        const origin = request.headers.get('Origin');
        if (request.method === 'OPTIONS') {
            return new Response(null, { status: 204, headers: corsHeaders(origin) });
        }
        // LINE 的訊息在 handleLineWebhook 裡一則一則記；其他請求在這裡記
        if (url.pathname === '/line-webhook') return routeRequest(request, env, ctx);
        const audit = newAudit(null);
        const watched = { ...env, BALL_KV: watchKV(env.BALL_KV, audit) };
        const res = await auditStore.run(audit, () => routeRequest(request, watched, ctx));
        const done = auditFlush(env, audit);
        if (ctx && ctx.waitUntil) ctx.waitUntil(done); else await done;
        return res;
    }
};

async function routeRequest(request, env, ctx) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin');
    // 別的球團的網站和設定頁：網址帶 ?g=<代碼>，只讀寫那團自己的一份資料
    const code = url.searchParams.get('g');
    let reqEnv = env;
    if (code) {
        const club = /^[a-z0-9]{6,20}$/.test(code) ? await kvGetJson(env, CLUB_KEY_PREFIX + code, null) : null;
        if (!club) return jsonResp({ success: false, error: '找不到這個球團，連結可能打錯了' }, origin, 404);
        // 標成「已離開」時，再問一次 LINE 球經還在不在：被拉回來了就解鎖（不怕 Cloudflare 各地資料同步慢）
        if (club.leftAt) {
            if (await botSurelyInGroup(env, club.gid)) {
                const rec = await kvGetJson(env, CLUB_KEY_PREFIX + code, null);
                if (rec && rec.leftAt) { delete rec.leftAt; await kvPutJson(env, CLUB_KEY_PREFIX + code, rec); }
                delete club.leftAt;
            } else {
                return jsonResp({ success: false, error: '球經已經不在這團的 LINE 群組了，這個連結暫停使用。再把可愛球經拉進群組就會恢復。' }, origin, 410);
            }
        }
        reqEnv = clubEnv(env, { code, ...club });
    }
    const sc = await buildScope(env, reqEnv);
    return inScope(sc, () => router.fetch(request, reqEnv, ctx));
}

const router = {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);
        const origin = request.headers.get('Origin');
        const authError = await checkClubPassword(request, env, url, origin);
        if (authError) return authError;
        // bot 自動加進來、還沒寫進網站 index.html 的球員（每個請求讀一次，loadSitePlayers 會合併進去）
        if (url.pathname.startsWith('/line') || url.pathname === '/extra-players') {
            EXTRA_PLAYERS = await kvGetJson(env.CLUB ? scope().raw : env, KV_EXTRA_PLAYERS, []).catch(() => []);
        }
        try {
            // === 球團設定、名單、密碼（setup.html） ===
            if (url.pathname === '/group-config' && request.method === 'GET') return await getGroupConfig(env, request, origin);
            if (url.pathname === '/group-config' && request.method === 'POST') return await saveGroupConfig(env, await request.json(), origin);
            if (url.pathname === '/roster' && request.method === 'GET') return await getRoster(env, origin);
            if (url.pathname === '/roster' && request.method === 'POST') return await saveRoster(env, await request.json(), origin);
            if (url.pathname === '/club-password' && request.method === 'POST') return await saveClubPassword(env, await request.json(), origin);

            if (url.pathname === '/captcha') return await handleCaptcha(origin);
            if (url.pathname === '/login' && request.method === 'POST') return await handleLogin(await request.json(), origin);
            if (url.pathname === '/test') return await handleTest();

            // === 買球記帳 API ===
            if (url.pathname === '/ball-purchases' && request.method === 'GET') return await getBallPurchases(env, origin);
            if (url.pathname === '/ball-purchases' && request.method === 'POST') return await addBallPurchase(env, await request.json(), origin);
            if (url.pathname.startsWith('/ball-purchases/') && request.method === 'DELETE') {
                const id = url.pathname.replace('/ball-purchases/', '');
                return await deleteBallPurchase(env, id, origin);
            }

            // === 打球頻率分級 API ===
            if (url.pathname === '/frequency-tiers' && request.method === 'GET') return await getFrequencyTiers(env, origin);
            if (url.pathname === '/frequency-tiers' && request.method === 'POST') return await saveFrequencyTiers(env, await request.json(), origin);

            // === 付款狀態 API ===
            if (url.pathname === '/payment-status' && request.method === 'GET') return await getPaymentStatus(env, origin);
            if (url.pathname === '/payment-status' && request.method === 'POST') return await savePaymentStatus(env, await request.json(), origin);

            // === 球的分配與庫存 API ===
            if (url.pathname === '/ball-inventory' && request.method === 'GET') return await getBallInventory(env, origin);
            if (url.pathname === '/ball-inventory/purchase' && request.method === 'POST') return await addBallInventoryPurchase(env, await request.json(), origin);
            if (url.pathname.startsWith('/ball-inventory/purchase/') && request.method === 'PUT') {
                const id = url.pathname.replace('/ball-inventory/purchase/', '');
                return await updateBallInventoryPurchase(env, id, await request.json(), origin);
            }
            if (url.pathname.startsWith('/ball-inventory/purchase/') && request.method === 'DELETE') {
                const id = url.pathname.replace('/ball-inventory/purchase/', '');
                return await deleteBallInventoryPurchase(env, id, origin);
            }
            if (url.pathname === '/ball-inventory/update-stock' && request.method === 'POST') return await updateBallStock(env, await request.json(), origin);

            // === 公帳紀錄 API ===
            if (url.pathname === '/public-account' && request.method === 'GET') return await getPublicAccount(env, origin);
            if (url.pathname === '/public-account' && request.method === 'POST') return await addPublicAccountRecord(env, await request.json(), origin);
            if (url.pathname.startsWith('/public-account/') && request.method === 'DELETE') {
                const id = url.pathname.replace('/public-account/', '');
                return await deletePublicAccountRecord(env, id, origin);
            }

            if (url.pathname === '/ban-records' && request.method === 'GET') return await getBanRecords(env, origin);
            if (url.pathname === '/ban-records' && request.method === 'POST') return await addBanRecord(env, await request.json(), origin);
            if (url.pathname.startsWith('/ban-records/') && request.method === 'DELETE') {
                const id = url.pathname.replace('/ban-records/', '');
                return await deleteBanRecord(env, id, origin);
            }

            // === LINE 秘書 ===
            if (url.pathname === '/line-webhook' && request.method === 'POST') return await handleLineWebhook(request, env, ctx);
            if (url.pathname === '/line-signups' && request.method === 'GET') return await getLineSignups(env, url, origin);
            // 網站「LINE 配對」分頁：讀取也要社團密碼（有 LINE 名字和大頭照）
            if (url.pathname === '/line-members' && request.method === 'GET') {
                if (!(await passwordOk(request, env))) {
                    return jsonResp({ success: false, error: '社團密碼錯誤', authRequired: true }, origin, 401);
                }
                return await getLineMembers(env, origin);
            }
            if (url.pathname === '/line-members/pair' && request.method === 'POST') return await pairLineMember(env, await request.json(), origin);
            if (url.pathname === '/line-members/import' && request.method === 'POST') {
                const body = await request.json();
                return jsonResp({ success: true, result: (await adminPairLines(env, String(body.text || ''))) || '沒有看到「LINE名字=名字」的行' }, origin);
            }
            if (url.pathname === '/extra-players' && request.method === 'GET') {
                return jsonResp({ success: true, players: currentExtras().filter(p => !p.nickOnly).map(p => ({ id: p.id, label: p.label })) }, origin);
            }
            if (url.pathname === '/line-notice' && request.method === 'GET') {
                const date = url.searchParams.get('date') || taipeiToday();
                // 借卡約場（群組打「韋伶 換卡 裕生」）：只有今天的才給，網站照群組卡片一樣顯示借來的卡
                let swaps = {};
                if (date === realToday()) for (const [c, x] of Object.entries((await kvGetJson(env, swapKey(date), null)) || {})) if (x && x.id) swaps[c] = { id: x.id, by: x.by || '' };
                return jsonResp({ success: true, date, notice: await kvGetJson(env, noticeKey(date), null), noGame: !!(await kvGetJson(env, noGameKey(date), null)), swaps, grab: await siteGrab(env, date), grabOn: cfg().grabTick === true && date === realToday() }, origin);
            }
            if (url.pathname === '/line-nogame' && request.method === 'POST') {
                const body = await request.json();
                const r = await setNoGame(env, !!body.noGame, '網站');
                return jsonResp({ success: true, ...r }, origin);
            }
            if (url.pathname === '/line-signups/bind' && request.method === 'POST') return await bindLineSignup(env, await request.json(), origin);
            if (url.pathname.startsWith('/line-signups/') && request.method === 'DELETE') {
                const [, , date, id] = url.pathname.split('/');
                return await deleteLineSignup(env, date, decodeURIComponent(id || ''), origin);
            }

            return jsonResp({ message: 'API ready', endpoints: ['GET /captcha', 'POST /login', 'GET /test', 'GET /ball-purchases', 'POST /ball-purchases', 'DELETE /ball-purchases/:id', 'GET /frequency-tiers', 'POST /frequency-tiers', 'GET /payment-status', 'POST /payment-status', 'GET /ball-inventory', 'POST /ball-inventory/purchase', 'PUT /ball-inventory/purchase/:id', 'DELETE /ball-inventory/purchase/:id', 'POST /ball-inventory/update-stock', 'GET /public-account', 'POST /public-account', 'DELETE /public-account/:id', 'GET /ban-records', 'POST /ban-records', 'DELETE /ban-records/:id', 'POST /line-webhook', 'GET /line-signups', 'GET /line-notice', 'GET /extra-players', 'POST /line-nogame', 'GET /line-members', 'POST /line-members/pair', 'POST /line-members/import', 'POST /line-signups/bind', 'DELETE /line-signups/:date/:id', 'GET /group-config', 'POST /group-config', 'GET /roster', 'POST /roster', 'POST /club-password'] }, origin);
        } catch (error) {
            auditErr('web', error);
            return jsonResp({ success: false, error: error.message, stack: error.stack }, origin, 500);
        }
    }
};

// === /test 診斷端點 ===
async function handleTest() {
    const log = [];
    log.push('=== 步驟 1：取得登入頁面 ===');
    const pageResp = await fetch(LOGIN_URL, { headers: { 'User-Agent': UA }, redirect: 'follow' });
    const rawPageCookies = getRawSetCookies(pageResp);
    const pageCookieStr = buildCookieString(rawPageCookies);
    log.push(`狀態碼: ${pageResp.status}`);
    log.push(`Set-Cookie: ${rawPageCookies.length} 個`);
    rawPageCookies.forEach((c, i) => log.push(`  [${i}]: ${c}`));
    log.push(`Cookie 字串: ${pageCookieStr}`);

    log.push('\n=== 步驟 2：取得 CAPTCHA ===');
    const imgResp = await fetch(CAPTCHA_URL, {
        headers: { 'Cookie': pageCookieStr, 'Referer': LOGIN_URL, 'User-Agent': UA }
    });
    log.push(`狀態碼: ${imgResp.status}, Content-Type: ${imgResp.headers.get('content-type')}`);
    const imgBuf = await imgResp.arrayBuffer();
    log.push(`圖片大小: ${imgBuf.byteLength} bytes`);
    const captchaCookies = getRawSetCookies(imgResp);
    const allCookies = buildCookieString([...rawPageCookies, ...captchaCookies]);
    log.push(`最終 Cookie: ${allCookies}`);

    log.push('\n=== 步驟 3：模擬登入（假資料） ===');
    const formBody = new URLSearchParams();
    formBody.append('account', 'TEST');
    formBody.append('password', '12345678');
    formBody.append('code', 'XXXX');
    const loginResp = await fetch(LOGIN_URL, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Cookie': allCookies, 'Referer': LOGIN_URL, 'User-Agent': UA, 'Origin': GYM_BASE,
        },
        body: formBody.toString(),
        redirect: 'manual',
    });
    log.push(`狀態碼: ${loginResp.status}`);
    const loginHtml = await loginResp.text();
    log.push(`回應: ${loginHtml}`);

    // 測試 JS redirect 解析
    const jsRedirect = loginHtml.match(/location\.href\s*=\s*["']([^"']+)["']/);
    log.push(`JS 重導向 URL: ${jsRedirect ? jsRedirect[1] : '(無)'}`);
    const alertMsg = loginHtml.match(/alert\s*\(\s*["']([^"']+)["']\s*\)/);
    log.push(`Alert 訊息: ${alertMsg ? alertMsg[1] : '(無)'}`);

    return new Response(log.join('\n'), {
        headers: { 'Content-Type': 'text/plain; charset=utf-8' }
    });
}

// === GET /captcha ===
async function handleCaptcha(origin) {
    const pageResp = await fetch(LOGIN_URL, {
        headers: { 'User-Agent': UA, 'Accept': 'text/html' },
        redirect: 'follow',
    });
    const rawPageCookies = getRawSetCookies(pageResp);
    const pageCookieStr = buildCookieString(rawPageCookies);

    const imgResp = await fetch(CAPTCHA_URL, {
        headers: { 'Cookie': pageCookieStr, 'Referer': LOGIN_URL, 'User-Agent': UA }
    });
    const captchaCookies = getRawSetCookies(imgResp);
    const allCookies = buildCookieString([...rawPageCookies, ...captchaCookies]);

    const imgBuffer = await imgResp.arrayBuffer();
    const bytes = new Uint8Array(imgBuffer);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    const captchaImage = `data:${imgResp.headers.get('content-type') || 'image/png'};base64,${btoa(binary)}`;
    const sessionId = btoa(allCookies);

    return jsonResp({ sessionId, captchaImage }, origin);
}

// === POST /login ===
async function handleLogin(body, origin) {
    const { sessionId, account, password, captcha } = body;
    if (!sessionId || !account || !password || !captcha) {
        return jsonResp({ success: false, error: '缺少必要欄位' }, origin);
    }

    let cookies;
    try { cookies = atob(sessionId); } catch {
        return jsonResp({ success: false, error: '驗證碼已過期，請重新載入' }, origin);
    }

    const formBody = new URLSearchParams();
    formBody.append('account', account);
    formBody.append('password', password);
    formBody.append('code', captcha);

    // POST 登入
    const loginResp = await fetch(LOGIN_URL, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Cookie': cookies,
            'Referer': LOGIN_URL,
            'User-Agent': UA,
            'Origin': GYM_BASE,
        },
        body: formBody.toString(),
        redirect: 'manual',
    });

    // 取得登入後的新 cookies
    const loginCookies = getRawSetCookies(loginResp);
    const oldCookies = cookies.split('; ').filter(c => c.includes('=')).map(c => c + '; path=/');
    const mergedCookies = buildCookieString([...oldCookies, ...loginCookies]);

    let responseHtml = '';

    // 處理 HTTP 302 重導向
    if (loginResp.status >= 300 && loginResp.status < 400) {
        const loc = loginResp.headers.get('location') || '';
        const redirectUrl = loc.startsWith('http') ? loc : GYM_BASE + loc;
        const rResp = await fetch(redirectUrl, {
            headers: { 'Cookie': mergedCookies, 'User-Agent': UA, 'Referer': LOGIN_URL },
        });
        responseHtml = await rResp.text();
    } else {
        responseHtml = await loginResp.text();
    }

    // ★ 重點修正：健身房用 JavaScript 重導向，不是 HTTP 302
    // 回應格式：<script>alert("...");location.href="..."</script>
    // 或成功：<script>location.href="..."</script>

    // 先檢查是否有 alert 錯誤訊息
    const alertMatch = responseHtml.match(/alert\s*\(\s*["']([^"']+)["']\s*\)/);
    if (alertMatch) {
        const alertMsg = alertMatch[1];
        // ★ 「登入成功」不是錯誤，繼續往下處理 JS 重導向
        if (!alertMsg.includes('成功')) {
            if (alertMsg.includes('驗證碼')) {
                return jsonResp({ success: false, error: '驗證碼輸入錯誤，請重新載入驗證碼' }, origin);
            }
            return jsonResp({ success: false, error: alertMsg }, origin);
        }
    }

    // 檢查是否有 JS 重導向（登入成功的情況）
    const jsRedirect = responseHtml.match(/location\.href\s*=\s*["']([^"']+)["']/);
    if (jsRedirect) {
        const redirectUrl = jsRedirect[1];
        // 跟隨 JS 重導向到會員頁面
        const memberResp = await fetch(redirectUrl, {
            headers: { 'Cookie': mergedCookies, 'User-Agent': UA, 'Referer': LOGIN_URL },
        });
        const memberHtml = await memberResp.text();

        // 從會員頁面解析到期日
        const expireMatch = memberHtml.match(/到期日[：:]\s*(\d{4}[-/]\d{2}[-/]\d{2})/);
        if (expireMatch) {
            const mn = memberHtml.match(/姓名[：:]\s*([^・\s<]+)/);
            const mi = memberHtml.match(/會員編號[：:]\s*([^・\s<]+)/);
            return jsonResp({
                success: true,
                expireDate: expireMatch[1],
                memberName: mn ? mn[1] : '',
                memberId: mi ? mi[1] : account,
            }, origin);
        }

        // 有重導向但找不到到期日
        return jsonResp({
            success: false,
            error: '登入似乎成功但無法找到到期日',
            debug: memberHtml.substring(0, 1500),
        }, origin);
    }

    // 直接在回應中找到期日（以防伺服器直接回傳會員頁面）
    const directExpire = responseHtml.match(/到期日[：:]\s*(\d{4}[-/]\d{2}[-/]\d{2})/);
    if (directExpire) {
        const mn = responseHtml.match(/姓名[：:]\s*([^・\s<]+)/);
        const mi = responseHtml.match(/會員編號[：:]\s*([^・\s<]+)/);
        return jsonResp({
            success: true,
            expireDate: directExpire[1],
            memberName: mn ? mn[1] : '',
            memberId: mi ? mi[1] : account,
        }, origin);
    }

    // 未知回應
    return jsonResp({
        success: false,
        error: '無法解析回應',
        loginStatus: loginResp.status,
        debug: responseHtml.substring(0, 1500),
    }, origin);
}

// === 買球記帳 API 處理函數 ===
const BALL_KV_KEY = 'ball_purchases';

async function getBallPurchases(env, origin) {
    const raw = await env.BALL_KV.get(BALL_KV_KEY);
    const purchases = raw ? JSON.parse(raw) : [];
    return jsonResp({ success: true, purchases }, origin);
}

async function addBallPurchase(env, body, origin) {
    const { buyer, brand, qty, amount, date, note } = body;
    if (!buyer || !amount) {
        return jsonResp({ success: false, error: '缺少必要欄位（buyer, amount）' }, origin, 400);
    }
    const raw = await env.BALL_KV.get(BALL_KV_KEY);
    const purchases = raw ? JSON.parse(raw) : [];
    const newRecord = {
        id: Date.now().toString(),
        buyer,
        brand: brand || '',
        qty: qty || 1,
        amount: Number(amount),
        date: date || new Date().toISOString().slice(0, 10),
        note: note || '',
        createdAt: new Date().toISOString(),
    };
    purchases.unshift(newRecord); // 最新的放最前面
    await env.BALL_KV.put(BALL_KV_KEY, JSON.stringify(purchases));
    return jsonResp({ success: true, record: newRecord }, origin);
}

async function deleteBallPurchase(env, id, origin) {
    if (!id) return jsonResp({ success: false, error: '缺少 id' }, origin, 400);
    const raw = await env.BALL_KV.get(BALL_KV_KEY);
    const purchases = raw ? JSON.parse(raw) : [];
    const filtered = purchases.filter(p => p.id !== id);
    await env.BALL_KV.put(BALL_KV_KEY, JSON.stringify(filtered));
    return jsonResp({ success: true }, origin);
}

// === 打球頻率分級 API 處理函數 ===
const TIER_KV_KEY = 'frequency_tiers';

async function getFrequencyTiers(env, origin) {
    const raw = await env.BALL_KV.get(TIER_KV_KEY);
    const tiers = raw ? JSON.parse(raw) : { S: [], A: [], B: [], C: [], unassigned: [] };
    return jsonResp({ success: true, tiers }, origin);
}

async function saveFrequencyTiers(env, body, origin) {
    // body 格式：{ S: [...], A: [...], B: [...], C: [...], unassigned: [...] }
    if (!body || typeof body !== 'object') {
        return jsonResp({ success: false, error: '格式錯誤' }, origin, 400);
    }
    await env.BALL_KV.put(TIER_KV_KEY, JSON.stringify(body));
    return jsonResp({ success: true }, origin);
}

// === 付款狀態 API 處理函數 ===
const PAYMENT_KV_KEY = 'payment_status';

async function getPaymentStatus(env, origin) {
    const raw = await env.BALL_KV.get(PAYMENT_KV_KEY);
    const status = raw ? JSON.parse(raw) : {};
    return jsonResp({ success: true, status }, origin);
}

async function savePaymentStatus(env, body, origin) {
    // body 格式：{ '姓名': true/false, ... }
    if (!body || typeof body !== 'object') {
        return jsonResp({ success: false, error: '格式錯誤' }, origin, 400);
    }
    await env.BALL_KV.put(PAYMENT_KV_KEY, JSON.stringify(body));
    return jsonResp({ success: true }, origin);
}

// === 公帳紀錄 API 處理函數 ===
const PUBLIC_ACCOUNT_KV_KEY = 'public_account';

async function getPublicAccount(env, origin) {
    const raw = await env.BALL_KV.get(PUBLIC_ACCOUNT_KV_KEY);
    const records = raw ? JSON.parse(raw) : [];
    return jsonResp({ success: true, records }, origin);
}

async function addPublicAccountRecord(env, body, origin) {
    const { date, type, description, amount, note } = body;
    if (!type || !description || !amount) {
        return jsonResp({ success: false, error: '缺少必要欄位（type, description, amount）' }, origin, 400);
    }
    if (type !== 'income' && type !== 'expense') {
        return jsonResp({ success: false, error: 'type 必須為 income 或 expense' }, origin, 400);
    }
    const raw = await env.BALL_KV.get(PUBLIC_ACCOUNT_KV_KEY);
    const records = raw ? JSON.parse(raw) : [];
    const newRecord = {
        id: Date.now().toString(),
        date: date || new Date().toISOString().slice(0, 10),
        type,
        description,
        amount: Number(amount),
        note: note || '',
        createdAt: new Date().toISOString(),
    };
    records.unshift(newRecord);
    await env.BALL_KV.put(PUBLIC_ACCOUNT_KV_KEY, JSON.stringify(records));
    return jsonResp({ success: true, record: newRecord }, origin);
}

async function deletePublicAccountRecord(env, id, origin) {
    if (!id) return jsonResp({ success: false, error: '缺少 id' }, origin, 400);
    const raw = await env.BALL_KV.get(PUBLIC_ACCOUNT_KV_KEY);
    const records = raw ? JSON.parse(raw) : [];
    const filtered = records.filter(r => r.id !== id);
    await env.BALL_KV.put(PUBLIC_ACCOUNT_KV_KEY, JSON.stringify(filtered));
    return jsonResp({ success: true }, origin);
}

// === 球的分配與庫存 API 處理函數 ===
const BALL_INVENTORY_KV_KEY = 'ball_inventory';

async function loadInventoryData(env) {
    const raw = await env.BALL_KV.get(BALL_INVENTORY_KV_KEY);
    return raw ? JSON.parse(raw) : { purchases: [], inventoryLogs: [] };
}

async function saveInventoryData(env, data) {
    await env.BALL_KV.put(BALL_INVENTORY_KV_KEY, JSON.stringify(data));
}

async function getBallInventory(env, origin) {
    const data = await loadInventoryData(env);
    return jsonResp({ success: true, ...data }, origin);
}

async function addBallInventoryPurchase(env, body, origin) {
    const { date, totalTubes, totalCost, buyer, note, distributions } = body;
    if (!totalTubes || !distributions || typeof distributions !== 'object') {
        return jsonResp({ success: false, error: '缺少必要欄位（totalTubes, distributions）' }, origin, 400);
    }
    const data = await loadInventoryData(env);
    const purchase = {
        id: 'p_' + Date.now(),
        date: date || new Date().toISOString().slice(0, 10),
        totalTubes: Number(totalTubes),
        totalCost: Number(totalCost) || 0,
        buyer: buyer || '',
        note: note || '',
        distributions,
        createdAt: new Date().toISOString(),
    };
    data.purchases.unshift(purchase);

    // 每位分配到球的人，自動新增一筆庫存紀錄（初始值 = 分配數）
    for (const [player, qty] of Object.entries(distributions)) {
        if (Number(qty) > 0) {
            // 計算該球員在此筆之前已持有的數量
            const prevRemaining = getPlayerRemaining(data, player, purchase.id);
            data.inventoryLogs.push({
                player,
                remaining: prevRemaining + Number(qty),
                date: new Date().toISOString(),
                source: 'purchase',
                purchaseId: purchase.id,
            });
        }
    }

    await saveInventoryData(env, data);
    return jsonResp({ success: true, purchase }, origin);
}

// 計算某球員的最新剩餘數（排除指定 purchaseId）
function getPlayerRemaining(data, player, excludePurchaseId) {
    const logs = data.inventoryLogs
        .filter(l => l.player === player && l.purchaseId !== excludePurchaseId)
        .sort((a, b) => b.date.localeCompare(a.date));
    return logs.length > 0 ? logs[0].remaining : 0;
}

async function updateBallInventoryPurchase(env, id, body, origin) {
    if (!id) return jsonResp({ success: false, error: '缺少 id' }, origin, 400);
    const data = await loadInventoryData(env);
    const idx = data.purchases.findIndex(p => p.id === id);
    if (idx < 0) return jsonResp({ success: false, error: '找不到該筆紀錄' }, origin, 404);

    const old = data.purchases[idx];
    const { date, totalTubes, totalCost, buyer, note, distributions } = body;

    // 更新欄位
    if (date !== undefined) old.date = date;
    if (totalTubes !== undefined) old.totalTubes = Number(totalTubes);
    if (totalCost !== undefined) old.totalCost = Number(totalCost);
    if (buyer !== undefined) old.buyer = buyer;
    if (note !== undefined) old.note = note;

    // 如果分配有變，刪除舊的 purchase 庫存紀錄，重建新的
    if (distributions) {
        old.distributions = distributions;
        data.inventoryLogs = data.inventoryLogs.filter(l => l.purchaseId !== id);
        for (const [player, qty] of Object.entries(distributions)) {
            if (Number(qty) > 0) {
                const prevRemaining = getPlayerRemaining(data, player, id);
                data.inventoryLogs.push({
                    player,
                    remaining: prevRemaining + Number(qty),
                    date: new Date().toISOString(),
                    source: 'purchase',
                    purchaseId: id,
                });
            }
        }
    }

    data.purchases[idx] = old;
    await saveInventoryData(env, data);
    return jsonResp({ success: true, purchase: old }, origin);
}

async function deleteBallInventoryPurchase(env, id, origin) {
    if (!id) return jsonResp({ success: false, error: '缺少 id' }, origin, 400);
    const data = await loadInventoryData(env);
    data.purchases = data.purchases.filter(p => p.id !== id);
    // 刪除該筆進貨產生的庫存紀錄
    data.inventoryLogs = data.inventoryLogs.filter(l => l.purchaseId !== id);
    await saveInventoryData(env, data);
    return jsonResp({ success: true }, origin);
}

// === 禁用卡號 API 處理函數 ===
const BAN_RECORDS_KV_KEY = 'ban_records';

async function getBanRecords(env, origin) {
    const raw = await env.BALL_KV.get(BAN_RECORDS_KV_KEY);
    const records = raw ? JSON.parse(raw) : [];
    return jsonResp({ success: true, records }, origin);
}

async function addBanRecord(env, body, origin) {
    const { playerId, playerLabel, banDate, availDate } = body;
    if (!playerId || !playerLabel || !banDate || !availDate) {
        return jsonResp({ success: false, error: '缺少必要欄位' }, origin, 400);
    }
    const raw = await env.BALL_KV.get(BAN_RECORDS_KV_KEY);
    const records = raw ? JSON.parse(raw) : [];
    // 同一張卡同一天已經記過就不重複（網站自動記點、LINE 記點可能同時發生）
    if (records.some(r => cardOf(r.playerId) === cardOf(playerId) && r.banDate === banDate)) {
        return jsonResp({ success: true, duplicate: true }, origin);
    }
    records.push({ id: Date.now().toString(), playerId, playerLabel, banDate, availDate });
    await env.BALL_KV.put(BAN_RECORDS_KV_KEY, JSON.stringify(records));
    return jsonResp({ success: true }, origin);
}

async function deleteBanRecord(env, id, origin) {
    if (!id) return jsonResp({ success: false, error: '缺少 id' }, origin, 400);
    const raw = await env.BALL_KV.get(BAN_RECORDS_KV_KEY);
    const records = raw ? JSON.parse(raw) : [];
    await env.BALL_KV.put(BAN_RECORDS_KV_KEY, JSON.stringify(records.filter(r => r.id !== id)));
    return jsonResp({ success: true }, origin);
}

// === LINE 秘書（群組記點機器人） ===
// LINE 官方帳號的 Webhook 打到 POST /line-webhook。用 LINE 的簽章（Secret「LINE_CHANNEL_SECRET」）驗證，不用社團密碼。
// 回覆用 reply API（免費、不算訊息額度），需要 Secret「LINE_CHANNEL_ACCESS_TOKEN」。
// 群組指令：
//   記點 裕生（或卡號 CK17678）→ 今天起禁用，第 8 天可再用（和網站手動新增同一規則）
//   記點 裕生 12/21              → 指定禁用日期
//   取消記點 裕生                → 刪掉這個人最新一筆還在禁用中的紀錄
//   名字可以用網站上的中文名、英文名或全名；同名好幾位時 bot 會列出來請你打中文名
//   禁用名單              → 列出目前禁用中的卡
// 主群組的球員名單以網站的 index.html（const players）為準，KV main_roster 有一份一樣的（loadMainRoster）；新增球員只要改網站，不用改這裡。
// 網站網址、禁用天數在 DEFAULT_GROUP_CONFIG（cfg().siteUrl、cfg().banDays），每個球團可以不同
const CARD_RE = /\b([A-Z]{2}[0-9A-Z]{5})\b/gi;

async function handleLineWebhook(request, env, ctx) {
    if (!env.LINE_CHANNEL_SECRET || !env.LINE_CHANNEL_ACCESS_TOKEN) {
        return new Response('LINE secrets not set', { status: 500 });
    }
    const bodyText = await request.text();
    const ok = await verifyLineSignature(bodyText, request.headers.get('X-Line-Signature'), env.LINE_CHANNEL_SECRET);
    if (!ok) return new Response('bad signature', { status: 401 });

    let body;
    try { body = JSON.parse(bodyText); } catch (e) { return new Response('bad json', { status: 400 }); }

    // LINE 等 webhook 回應只等一兩秒，等太久就斷線，Cloudflare 會把還沒做完的工作砍掉（回覆就送不出去）。
    // 所以先回 200，事情放到 waitUntil 裡慢慢做（回覆用 replyToken，一分鐘內有效）。
    const plainEnv = env;
    const t0 = Date.now();
    const work = (async () => {
        const flushes = [];
        for (const event of body.events || []) {
            // 後台的紀錄：看著這則訊息改了 KV 的什麼；回覆完才送出去，記不到也不影響
            const audit = newAudit(event);
            // AI 全部加起來最多用到這個時間，留時間把回覆送出去（waitUntil 大約只能多跑 30 秒）
            audit.aiUntil = t0 + AI_BUDGET_MS;
            // 每一步花多久（毫秒）：生通知那筆時間軸紀錄會帶著，不記內容
            const te = Date.now(), ms = audit.ms = { _t: te };
            // 讀過的先記著、常用的先一起讀（readAhead）
            const ra = audit.ra = readAhead(plainEnv.BALL_KV);
            prefetchStart(ra, event);
            // 不影響回覆的寫入（訊息紀錄、名字快取、用量、插話次數）存不了就略過，照樣回話
            const env = { ...plainEnv, BALL_KV: watchKV(softKV(ra), audit) };
            await auditStore.run(audit, async () => { try {
                takeLineEmojis(event); // 表情貼的替代字（「(love)」）先拿掉，才不會被當成名字或指令
                normalizeBotMention(event);
                // 卡片上點了「好」：換成那個人打了那句話；「幫報名 小明」這種換成「小明+1」（韋伶 12-27「我覺得都可以做成按的欸」）
                helpTapRewrite(event);
                // 同一張確認卡的「好」只算一次：連點不會生兩次通知（韋伶 12-28「球經會一直跳出」）
                if (event._tap && await helpTapUsed(env, event)) { event.type = 'postback'; event.postback = { data: 'help|used' }; delete event.message; delete event._tap; }
                // 只有丹尼斯羽球團動真的資料；登記過的球團用自己那份（名單、配對、設定都分開）；
                // 其他群組（例如測試群組）和不認得的人私訊，各自用一份分開的資料
                const scoped = await envForEvent(env, event);
                prefetchGroup(ra, scoped, event);
                auditGroup(audit, scoped);
                // 配對：球團用自己那份；其他照舊用共用的
                const pairEnv = scoped.CLUB ? scoped : env;
                const list0 = await inScope(await buildScope(env, scoped), async () => {
                    // 這則訊息動到的報名（+1／-1）：先放好，換日、問今天明天這類包一層的也記得到同一份
                    { const sc0 = scopeStore.getStore(); sc0.signupTouched = new Set(); sc0.signupChanges = []; sc0.flags = { tap: !!event._tap, mvok: !!event._mvok }; sc0.ev = event;
                        // 今天借別人的卡約的（「韋伶 換卡 裕生」）：通知和卡片顯示用
                        if (scoped.CLUB || (!scoped.SCOPE && (event.source || {}).groupId)) sc0.swaps = await kvGetJson(scoped, swapKey(taipeiToday()), null).catch(() => null); }
                    // 先認人：團主預先配好的 LINE 名字，第一次說話時自動綁定；對不到的記成「還不認得」
                    await autoBindOrRemember(pairEnv, event, scoped.SCOPE === 'group');
                    // 今天的名單有沒有被這則訊息改到（生通知、貼名單、改時間）：改到了就看有沒有卡在別團也排了
                    // 「幫報名 小明」這種（卡片點了填字）：名單上真的有這個人才換成「小明+1」；名字沒打就問要幫誰
                    const helpAsk = await helpRewriteText(event).catch(() => null);
                    const dupWatch = await dupWatchStart(env, scoped, event);
                    ms.scope = Date.now() - te;
                    const reply = helpAsk || (await maybeAiMemory(env, event)) || (await maybeClubCommand(env, scoped, event)) || (await maybeMainGroupCommand(env, event)) || await handleLineEvent(scoped, event);
                    ms.handle = Date.now() - te;
                    const out = reply ? (Array.isArray(reply) ? reply : [reply]) : [];
                    // 開了搶場打勾的團：通知卡片放「搶到了」，有勾的寫上誰搶到
                    if (out.length && audit.notices.length) await grabShow(scoped, event, out, audit.notices).catch(e => auditErr('grab', e));
                    // 有卡片：先拿現在的訊息給 LINE 檢查，跟後面撞卡提醒這些一起等（送出時卡片沒變就不用再等一次檢查）
                    const early = out.length && event.replyToken ? lineCheckEarly(env, out, audit.notices) : null;
                    // 生過通知的日子：+1／-1 直接排進存好的通知，回覆後面列出幾點是誰（不記點；韋伶 12-27）
                    const placed = await autoPlaceTouched(scoped, audit).catch(e => { console.log('auto place failed', e && e.stack || e); auditErr('autoplace', e); return []; });
                    if (out.length && placed.length) { const i = out.length - 1; if (typeof out[i] === 'string') out[i] += '\n' + placed.join('\n'); else if (out.length < 5) out.push(placed.join('\n')); }
                    // 有人 +1／-1 而且球經有回話：後面接「缺一就成團」這類喊人的話（同一則回覆，不另外推播）
                    if (out.length) {
                        const calls = await shortCallLines(scoped);
                        if (calls.length) { const i = out.length - 1; if (typeof out[i] === 'string') out[i] += '\n' + calls.join('\n'); else if (out.length < 5) out.push(calls.join('\n')); }
                    }
                    const dupLine = await dupWatchEnd(env, scoped, dupWatch);
                    if (dupLine) { if (out.length < 5) out.push(dupLine); else out[out.length - 1] += '\n\n' + dupLine; }
                    // 團主下指令（或私訊 bot）時，順便告訴她還有誰不認得
                    const unknownNote = out.length ? await unknownNoteForAdmin(pairEnv, event) : null;
                    if (unknownNote) out.push(unknownNote);
                    audit.early = early;
                    ms.post = Date.now() - te;
                    return out;
                });
                // 不在丹尼斯的人私訊報名、取消：不記，只回一句請他到群組打
                const list = scoped.DM_GUARD && (scoped.DM_GUARD.hit || dmSignupShape(event)) ? [DM_NO_SIGNUP_TEXT] : list0;
                if (list.length && event.replyToken) {
                    const ts = Date.now();
                    const sent = await lineReplyNotices(env, event.replyToken, list, audit.notices, audit.early, ms);
                    ms.sent = Date.now() - te;
                    // 有叫 AI 的訊息：每段花幾秒記在最後一筆 AI 紀錄的 note（不多寫 KV、不記內容）
                    if (audit.ai.length) {
                        const last = audit.ai[audit.ai.length - 1], s1 = x => (x / 1000).toFixed(1) + 's';
                        last.note = `${last.note || ''} | 叫AI前 ${s1((audit.aiFirst || ts) - t0)}、KV累計 ${s1(audit.kvMs || 0)}、送出 ${s1(Date.now() - ts)}、全部 ${s1(Date.now() - t0)}`.trim();
                    }
                    // 開了 AI 的聊天室：球經回的話（規則的、AI 的都算）也記進最近對話，連 LINE 的訊息 id 一起記
                    if (sent && event.type === 'message') await rememberBotSent(env, event, list, sent);
                }
            } catch (e) {
                console.log('line event failed', event && event.type, e && e.stack || e);
                auditErr('line', e);
                // 在叫球經或下指令時出錯：回一句，不要整個不出聲（真正的資料沒存到，不會說「報名好了」）
                const said = failReplyText(event, e);
                if (said && event.replyToken) { try { await lineReply(plainEnv, event.replyToken, said); } catch (e2) { /* 送不出去就算了 */ } }
            } });
            flushes.push(auditFlush(plainEnv, audit));
        }
        await Promise.all(flushes);
    })();
    if (ctx && ctx.waitUntil) ctx.waitUntil(work); else await work;
    // LINE 只要求回 200；後台「Verify」按鈕送的是空 events，也會走到這裡。
    return new Response('OK', { status: 200 });
}

// === 給監控後台（monitor.js）的紀錄 ===
// 每則 LINE 訊息、每個網站請求各有一份 audit：watchKV() 看著它讀寫了哪些 KV（報名、通知、不成團、記點），
// 做完之後 auditFlush() 比對前後，整理成「誰、幾點、做了什麼」送進 Durable Object Monitor。
// 不記訊息內容；不認得的人私訊（dm: 開頭的 key）不看。這一段任何地方出錯都只是少一筆紀錄，不影響原本的功能。
const auditStore = new AsyncLocalStorage();
const AUDIT_KEY_RE = /^(?:g:([^:]+):)?(line_swap:|line_signup:|line_signup_journal:|line_notice:|line_pretime:|line_nogame:|line_clear_undo$|ban_records$|line_extra_players$|roster$)/;
function newAudit(event) {
    return { event, at: Date.now(), gid: null, act: null, kv: { r: 0, w: 0, d: 0, l: 0 }, first: new Map(), last: new Map(), meta: new Map(), ops: [], ai: [], err: [], admin: null, extra: [], wrote: new Set(), notices: [] };
}
// === 後台的「復原」 ===
// 後台每改一次，就把動到的資料改之前、改之後的樣子放在 Monitor 10 分鐘。這些資料後來又被別人（群組、網站、後台自己）改過就不給復原，免得蓋掉。
// 誰改過看 Monitor 記的（touch），不看 KV，因為 KV 在別的地方會慢一分鐘
const UNDO_KEY_RE = /^(?:g:[^:]+:)?(?:line_swap:|line_signup:|line_notice:|line_pretime:|line_nogame:|line_ai_mem:|line_heads:|(?:ban_records|roster|group_config|line_members|line_unknown|line_ignored|line_pending_names|line_pair_manual|line_extra_players|line_ai_chats|line_stickers)$)/;
function undoKV(kv, rec) {
    const before = async k => {
        if (!UNDO_KEY_RE.test(k) || rec.before.has(k)) return;
        const r = await kv.getWithMetadata(k);
        let old = r.value == null ? null : { v: r.value, m: r.metadata || undefined };
        const m = k.match(/^((?:g:[^:]+:)?)(line_signup:([\d-]+):.+)$/);
        // 剛報名的，KV 可能還看不到：看報名日誌
        if (!old && m) { const j = JSON.parse((await kv.get(`${m[1]}line_signup_journal:${m[3]}`)) || '{}'); if ((j.added || {})[m[2]]) old = { v: '', m: j.added[m[2]] }; }
        rec.before.set(k, old);
    };
    return {
        get: (k, o) => kv.get(k, o), getWithMetadata: (k, o) => kv.getWithMetadata(k, o), list: o => kv.list(o),
        put: async (k, v, o) => { await before(k); await kv.put(k, v, o); if (rec.before.has(k)) rec.after.set(k, { v, m: (o && o.metadata) || undefined }); },
        delete: async k => { await before(k); await kv.delete(k); if (rec.before.has(k)) rec.after.set(k, null); },
    };
}
const UNDO_WHAT = [[/line_notice:|line_heads:/, '排好的名單'], [/line_nogame:/, '成團的狀態'], [/line_signup:/, '這個報名'], [/ban_records$/, '記點'], [/roster$|line_extra_players$/, '球員名單'], [/line_ai_mem:/, 'AI 記憶'], [/line_ai_chats$/, 'AI 的開關'], [/line_stickers$/, '這團的貼圖'], [/group_config$/, '這團的設定']];
const undoWhat = k => (UNDO_WHAT.find(x => x[0].test(k)) || [0, 'LINE 配對'])[1];
async function adminUndo(raw, id, audit) {
    const no = text => ({ ok: false, text });
    const stub = monitorStub(raw);
    const u = stub && await stub.undoGet(String(id || ''));
    if (!u) return no('這一步已經復原過，或超過 10 分鐘了');
    audit.gid = u.gid;
    const clash = what => no(`不能復原：後來又有人動過${what}，復原會把那次的改動蓋掉`);
    if (u.touched.length) return clash(undoWhat(u.touched[0]));
    const pre = u.gid === 'main' || u.gid === 'dm' ? '' : `g:${u.gid}:`;
    const env = pre ? clubEnv(raw, { gid: u.gid, code: u.g }) : raw;
    const put = [], signups = new Map(); // 日期 → { del: [], back: [] }
    for (const [k, was, now] of u.rows) {
        const m = k.match(/^(?:g:[^:]+:)?(line_signup:([\d-]+):.+)$/);
        if (m) {
            const d = signups.get(m[2]) || signups.set(m[2], { del: [], back: [] }).get(m[2]);
            if (was) d.back.push({ key: m[1], meta: was.m }); else if (now) d.del.push(m[1]);
            continue;
        }
        const cur = await raw.BALL_KV.get(k);
        if (cur !== (now ? now.v : null) && cur !== (was ? was.v : null)) return clash(undoWhat(k));
        put.push([k, was]);
    }
    for (const [day, d] of signups) {
        if (!d.back.length) continue;
        const mine = new Set(d.back.map(x => x.key)), list = await loadSignups(env, day, false);
        const want = new Set(d.back.map(x => signupKey({ ...x.meta, key: x.key })));
        if (!d.del.length && list.some(s => !mine.has(s.key) && want.has(signupKey(s)))) return no('不用復原：這個人後來又報名了');
    }
    for (const [day, d] of signups) {
        if (d.del.length) await deleteSignupKeys(env, day, d.del);
        if (d.back.length) await putBackSignups(env, day, d.back);
    }
    for (const [k, was] of put) {
        if (!was) await raw.BALL_KV.delete(k);
        else await raw.BALL_KV.put(k, was.v, /line_nogame:/.test(k) ? { expirationTtl: 3 * 86400 } : undefined);
    }
    await stub.undoDone(u.id);
    audit.extra.push({ gid: u.gid, act: 'set', d: { t: `復原了：${u.t}` } });
    return { ok: true, text: `復原好了：${u.t}` };
}
function auditAct(act) { const a = auditStore.getStore(); if (a) a.act = act; }
function auditErr(place, e) {
    const a = auditStore.getStore();
    // 引號裡可能有別人打的字，拿掉
    if (a) a.err.push({ place, msg: String((e && e.message) || e).replace(/["'「“`][^"'」”`]*["'」”`]/g, '…').slice(0, 160) });
}
function auditAi(model, purpose, u, neu, err, ms) {
    try {
        const a = auditStore.getStore();
        if (!a) return;
        if (err) auditErr('ai', err);
        // note：這次花幾毫秒（不記對話內容）
        a.ai.push({ at: Date.now(), model, purpose, tin: (u && (Number(u.prompt_tokens) || Number(u.input_tokens))) || 0, tout: (u && (Number(u.completion_tokens) || Number(u.output_tokens))) || 0, neu, ok: !err, note: ms != null ? `ms=${ms}` : undefined });
    } catch (e) { /* 記不到不影響回覆 */ }
}
// 這則訊息是哪一團的（丹尼斯＝main，私訊＝dm）
function auditGroup(a, scoped) {
    const src = (a.event && a.event.source) || {};
    const gid = src.groupId || src.roomId;
    a.gid = !gid ? 'dm' : scoped.CLUB || scoped.SCOPE === 'group' ? gid : 'main';
}
function watchKV(kv, a) {
    const see = (k, v) => { try { if (AUDIT_KEY_RE.test(k) && !/^(?:g:[^:]+:)?line_signup:/.test(k) && !a.first.has(k) && !a.last.has(k)) a.first.set(k, v == null ? null : typeof v === 'string' ? v : JSON.stringify(v)); } catch (e) { /* 略過 */ } };
    // 改之前沒讀過的：先看一眼原本是什麼，才比得出改了什麼
    const before = async k => { try { if (AUDIT_KEY_RE.test(k) && !/line_signup/.test(k) && !a.first.has(k) && !a.last.has(k)) a.first.set(k, await kv.get(k)); } catch (e) { /* 略過 */ } };
    return {
        get: async (k, o) => { a.kv.r++; const v = await kv.get(k, o); see(k, v); return v; },
        getWithMetadata: async (k, o) => { a.kv.r++; return kv.getWithMetadata(k, o); },
        put: async (k, v, o) => {
            await before(k);
            a.kv.w++;
            a.wrote.add(k);
            await kv.put(k, v, o);
            if (AUDIT_KEY_RE.test(k)) { a.last.set(k, v); a.ops.push({ op: 'put', k, m: o && o.metadata }); }
        },
        delete: async k => {
            await before(k);
            a.kv.d++;
            a.wrote.add(k);
            await kv.delete(k);
            if (AUDIT_KEY_RE.test(k)) { a.last.set(k, null); a.ops.push({ op: 'del', k }); }
        },
        list: async o => {
            a.kv.l++;
            const r = await kv.list(o);
            for (const k of r.keys || []) if (k.metadata && !a.last.has(k.name) && AUDIT_KEY_RE.test(k.name)) a.meta.set(k.name, k.metadata); // 只記這次動手之前就有的
            return r;
        },
    };
}

async function auditFlush(rawEnv, a) {
    try {
        const stub = monitorStub(rawEnv);
        if (!stub || !(a.kv.w || a.kv.d || a.kv.l || a.ai.length || a.err.length || a.ops.length || (a.grab && a.grab.length))) return;
        const pack = { at: a.at, gid: a.gid, kv: a.kv, err: a.err, su: [], nt: [], ev: [], ai: [], touch: [...a.wrote].filter(k => UNDO_KEY_RE.test(k)), out: !a.admin, stk: a.stk };
        // 球員名單剛寫成什麼樣子（只存雜湊）：設定頁存檔時用來看有沒有人剛改過
        pack.hash = await Promise.all([...a.last].filter(([k]) => /^g:[^:]+:(?:roster|line_extra_players)$/.test(k)).map(async ([k, v]) => [k, await listHash(v)]));
        try { await auditDiff(rawEnv, a, pack); } catch (e) { pack.err.push({ place: 'monitor', msg: String(e && e.message).slice(0, 160) }); }
        await stub.log(pack);
    } catch (e) { console.log('monitor log failed', e && e.message); }
}

// 前後比對：哪些報名新增、取消，誰換了時段，記點加了誰
async function auditDiff(rawEnv, a, pack) {
    // 後台按的、沒有動到報名資料的事（開關 AI、改記憶）
    for (const x of a.extra) pack.ev.push({ at: a.at, src: 'admin', uid: a.admin.uid, who: a.admin.name, wcard: a.admin.card, ...x });
    // 搶場打勾（存在 Durable Object，KV 看不到）：誰幾點勾了哪個時段
    for (const x of a.grab || []) pack.ev.push({ at: a.at, gid: a.gid, ...x });
    if (a.quiet || (!a.ops.length && !a.ai.length)) return; // quiet：後台改名單，紀錄由 Monitor.rekey 一起換，不當成有人取消又報名
    const J = s => { try { return s ? JSON.parse(s) : null; } catch (e) { return null; } };
    const uid = a.admin ? a.admin.uid : a.event && a.event.source && a.event.source.userId;
    const names = await kvGetJson(rawEnv, KV_NAMES, {});
    const src = a.admin ? 'admin' : !a.event ? 'web' : a.gid === 'dm' ? 'dm' : null;
    const gids = [...new Set(a.ops.map(o => (o.k.match(AUDIT_KEY_RE) || [])[1] || 'main'))];
    const d = { cardOf, shortName };
    const membersOf = async gid => (await kvGetJson(rawEnv, (gid === 'main' ? '' : `g:${gid}:`) + KV_MEMBERS, null)) || {};
    const who = members => { if (a.admin) return { uid, who: a.admin.name, wcard: a.admin.card }; const m = uid && members[uid]; return { uid, who: m ? shortName(m.label) : (uid && names[uid]) || null, wcard: m ? cardOf(m.playerId) : null }; };
    if (a.ai.length) {
        const by = who(await membersOf(!a.gid || a.gid === 'dm' ? 'main' : a.gid));
        pack.ai = a.ai.map(x => ({ ...x, gid: a.gid, uid, who: by.who }));
    }
    for (const gid of gids) {
        const pre = gid === 'main' ? '' : `g:${gid}:`;
        const members = await membersOf(gid);
        const by = who(members);
        const ev = (act, o = {}) => pack.ev.push({ at: a.at, gid, act, src, ...by, ...o });
        const ops = a.ops.filter(o => ((o.k.match(AUDIT_KEY_RE) || [])[1] || 'main') === gid).map(o => ({ ...o, k: o.k.slice(pre.length) }));
        const val = (map, k) => J(map.get(pre + k));
        const had = k => map1(a.first, pre + k);
        const map1 = (m, k) => (m.has(k) ? J(m.get(k)) : null);

        // 報名：同一個 key 只看最後的結果
        const lastOp = new Map(), added = [], removed = new Map();
        for (const o of ops) if (o.k.startsWith('line_signup:')) lastOp.set(o.k, o);
        for (const [k, o] of lastOp) {
            const day = k.split(':')[1];
            const j = had(`line_signup_journal:${day}`) || {};
            const gone = (j.removed || []).includes(k);
            const meta = (!gone && (a.meta.get(pre + k) || (j.added || {})[k])) || null;
            if (o.op === 'put') {
                const row = signupRow(k, o.m || {}, members, names, d);
                if (a.admin) row.who = by.who; // 別團沒有韋伶的配對，寫她的名字才看得懂
                pack.su.push({ op: 'put', gid, ...row });
                if (!meta) added.push({ ...row, back: gone });
            } else {
                const m = meta || (ops.find(x => x.k === k && x.op === 'put') || {}).m;
                if (!m) { pack.su.push({ op: 'del', gid, k, day, by: by.who }); continue; }
                const row = signupRow(k, m, members, names, d);
                pack.su.push({ op: 'del', gid, ...row, by: by.who || (src === 'web' ? '網站' : null) });
                if (meta) { const pk = row.day + (row.card || row.uid + (row.raw || '')); if (!removed.has(pk) || row.via !== 'proxy') removed.set(pk, row); }
            }
        }
        const cleared = ops.some(o => o.k === 'line_clear_undo' && o.op === 'put');
        const back = added.filter(x => x.back);
        if (back.length) ev('restore', { tday: back[0].day, d: { list: [...new Set(back.map(x => x.name))] } });
        const fromSched = added.filter(x => !x.back && x.src === 'schedule');
        for (const x of added) {
            if (x.back || x.src === 'schedule') continue;
            ev(x.via === 'proxy' ? 'proxy' : 'plus', { tday: x.day, card: x.card, name: x.name, uid: x.uid, who: x.who || by.who, wcard: x.wcard, d: { via: x.via, src: x.src }, k: gid + '|' + x.k });
        }
        if (cleared && removed.size) ev('clear', { tday: [...removed.values()][0].day, d: { list: [...removed.values()].map(x => x.name) } });
        else for (const x of removed.values()) {
            const self = uid && ((x.via !== 'proxy' && x.uid === uid) || (x.card && x.card === by.wcard));
            ev(self ? 'minus' : 'pminus', { tday: x.day, card: x.card, name: x.name, d: a.act === 'sched' ? { src: 'schedule' } : null });
        }

        // 通知：這次把誰排到哪、誰換了時段
        let noticed = false;
        for (const k of new Set(ops.filter(o => o.k.startsWith('line_notice:')).map(o => o.k))) {
            const day = k.slice('line_notice:'.length);
            const now = val(a.last, k), old = had(k);
            pack.nt.push({ gid, day, j: slimNotice(now, d) });
            if (!now) continue; // 清空名單
            if (back.length) continue;
            const spots = n => { const m = new Map(); if (n) { for (const [t, ids] of Object.entries(n.slots || {})) for (const id of ids || []) m.set(cardOf(id), { t, id }); for (const id of n.head || []) m.set(cardOf(id), { t: '', id }); } return m; };
            const x = spots(old), y = spots(now);
            const nm = id => String(id).slice(7).replace(/\d+$/, '');
            const moves = [...y].filter(([c, s]) => x.has(c) && x.get(c).t && s.t && x.get(c).t !== s.t).map(([c, s]) => ({ c, n: nm(s.id), from: x.get(c).t, to: s.t }));
            const put = [...y].filter(([c]) => !x.has(c)).map(([c, s]) => ({ c, n: nm(s.id), to: s.t }));
            const off = [...x].filter(([c]) => !y.has(c)).map(([c, s]) => ({ c, n: nm(s.id) }));
            const act = a.act || 'move';
            if (act === 'autoplace') continue; // +1／-1 自動排進通知：報名那筆已經記了
            if (act === 'move' && !moves.length && !put.length) continue;
            noticed = act !== 'move';
            // 生通知這筆帶著這則訊息每一步花幾毫秒（讀資料、處理、檢查卡片、送出；不含卡號、名字）
            const msOut = /notice$/.test(act) && a.ms ? Object.fromEntries(Object.entries(a.ms).filter(([k]) => k !== '_t')) : null;
            ev(act, { tday: day, d: { n: y.size, moves, put, off, ...(msOut ? { ms: msOut } : {}) } });
        }
        if (fromSched.length && !noticed) ev('sched', { tday: fromSched[0].day, d: { list: fromSched.map(x => x.name) } });
        // 還沒生通知就記住的時間（取消報名時拿掉的不另外記，取消那筆已經記了）
        for (const k of new Set(ops.filter(o => o.k.startsWith('line_pretime:')).map(o => o.k))) {
            const day = k.slice('line_pretime:'.length), x = had(k) || {}, y = val(a.last, k) || {};
            const nm = id => String(id).slice(7).replace(/\d+$/, '');
            const moves = [], put = [];
            for (const [c, v] of Object.entries(y)) {
                if (!v || !v.t) continue;
                if (!x[c]) put.push({ c, n: nm(v.id), to: v.t });
                else if (x[c].t !== v.t) moves.push({ c, n: nm(v.id), from: x[c].t, to: v.t });
            }
            if (moves.length || put.length) ev('move', { tday: day, d: { pre: 1, moves, put } });
        }

        // 不成團
        for (const k of new Set(ops.filter(o => o.k.startsWith('line_nogame:')).map(o => o.k))) {
            const day = k.slice('line_nogame:'.length), on = !!val(a.last, k), was = !!had(k);
            pack.nt.push({ gid, day, ng: on });
            if (on !== was) ev(on ? 'nogame' : 'regame', { tday: day });
        }
        // 記點
        if (ops.some(o => o.k === 'ban_records')) {
            const x = had('ban_records') || [], y = val(a.last, 'ban_records') || [];
            const slim = r => ({ c: cardOf(r.playerId), n: shortName(r.playerLabel || cardOf(r.playerId)), ban: r.banDate, avail: r.availDate });
            const plus = y.filter(r => !x.some(o => o.id === r.id)), minus = x.filter(r => !y.some(o => o.id === r.id));
            if (plus.length) ev('ban', { d: { list: plus.map(slim), auto: noticed || undefined } });
            if (minus.length) ev('unban', { d: { list: minus.map(slim) } });
        }
        // 群組裡加的新球員（設定頁整份存的不算）
        if (a.event) for (const k of ['line_extra_players', 'roster']) if (ops.some(o => o.k === k)) {
            const x = new Set((had(k) || []).map(p => cardOf(p.id)));
            for (const p of val(a.last, k) || []) if (!x.has(cardOf(p.id))) ev('addp', { card: cardOf(p.id), name: shortName(p.label) });
        }
    }
}

// 後台要用到的函式（給 monitor.js 用）：讀的在這裡，要改資料的只有 act（adminAct）
function adminDeps() {
    return {
        act: adminAct, memory: aiMemoryEntries, loadTimes: playerTimes,
        // 預覽生通知：連共用的 KV 都包成只讀，確定不會寫到任何東西
        preview: async (env, g, tmr) => {
            const raw = { ...env, BALL_KV: dryKV(env.BALL_KV) };
            const t = await adminGroup(raw, g);
            if (!t) return null;
            if (t.gid === 'main') EXTRA_PLAYERS = await kvGetJson(raw, KV_EXTRA_PLAYERS, []).catch(() => []);
            return await noticePreview(raw, t.env, tmr);
        },
        // 還沒生通知的日子：照現在報名的人預排給後台看（韋伶 12-27「為啥我後台還是沒看到不用按生通知就排好的名單」）。
        // 跟這時候在群組打「生通知」同一套排法；整個 KV 包成只讀：不存通知、不記點、群組不發訊息
        plan: async (env, g, tmr) => {
            const raw = { ...env, BALL_KV: dryKV(env.BALL_KV) };
            const t = await adminGroup(raw, g);
            if (!t) return null;
            if (t.gid === 'main') EXTRA_PLAYERS = await kvGetJson(raw, KV_EXTRA_PLAYERS, []).catch(() => []);
            const sc = await buildScope(raw, t.env), cap = {};
            await inScope({ ...sc, cap, preview: true, ...(tmr ? { today: addDays(taipeiToday(), 1), tmr: true } : {}) }, () => buildNotice(t.env));
            if (!cap.slots) return null;
            const pre = await kvGetJson(t.env, pretimeKey(tmr ? addDays(taipeiToday(), 1) : taipeiToday()), null) || {};
            return { notice: { slots: cap.slots, head: cap.head || [], multiHead: cap.multiHead || [] }, over: (cap.overIds || []).map(cardOf), banned: (cap.banned || []).map(cardOf), pin: Object.keys(pre) };
        },
        // 在那一團的範圍裡讀 LINE 配對清單（別團看不到丹尼斯的人，規則在 groupUserIds）
        lineMembers: async env => (await (await getLineMembers(env, null)).json()).members,
        dmPeople: adminDmPeople,
        // 搶場打勾：那一團那天誰搶到哪個時段（gid 'main' 是丹尼斯）
        grabs: (env, genv, gid, day) => grabRead(genv, gid, day).catch(() => ({})),
        // 丹尼斯的名單在 KV 那份跟網站一不一樣（只給狀況和人數，不給名單）
        rosterState: async env => { const r = await inScope(await buildScope(env, env), () => loadMainRoster(true)); return { state: r.state, why: r.why, n: r.n, at: r.at }; },
        followNames, nickList, kvGetJson, allClubs, clubEnv, buildScope, inScope, cardOf, shortName, linksOf: key => (key === 'main' ? { site: DEFAULT_GROUP_CONFIG.siteUrl } : clubLinks(key)), mainName: DEFAULT_GROUP_CONFIG.groupName, aiFree: AI_FREE_NEURONS, aiStop: AI_STOP_NEURONS,
        loadPlayers: async (rawEnv, env) => {
            if (!env.CLUB) EXTRA_PLAYERS = await kvGetJson(rawEnv, KV_EXTRA_PLAYERS, []).catch(() => []);
            return loadSitePlayers();
        },
    };
}

// === 後台直接操作（韋伶 12-26）===
// 後台登入後按的按鈕：開關 AI、喊缺人、撞卡提醒，幫人報名或取消、改時間、配對 LINE、改或刪 AI 記憶。
// 全部用 LINE 打字那一套函式，結果跟在群組打「名字+1」「名字-1」「名字 改 20:00」一樣；不在群組發訊息，紀錄寫「韋伶在後台改的」。
// 登入、同源檢查在 monitor.js 的 handleAdmin 做完才會到這裡。回 { ok, text }，text 直接給韋伶看。
async function adminAct(env, b) {
    const audit = newAudit(null), rec = { before: new Map(), after: new Map() };
    const raw = { ...env, BALL_KV: watchKV(undoKV(env.BALL_KV, rec), audit) };
    const mine = Object.entries(await kvGetJson(raw, KV_MEMBERS, {})).find(([, m]) => m && DEFAULT_GROUP_CONFIG.adminCards.includes(cardOf(m.playerId)));
    audit.admin = mine ? { uid: mine[0], name: shortName(mine[1].label), card: cardOf(mine[1].playerId) } : { uid: 'admin', name: SUPER_ADMIN_NAME, card: null };
    let res;
    try {
        res = await auditStore.run(audit, () => (b && b.act === 'undo' ? adminUndo(raw, b.id, audit) : adminDo(raw, b || {}, audit)));
    } finally {
        await auditFlush(env, audit); // 等它寫完，後台重新讀才看得到
    }
    const rows = [...rec.after].map(([k, now]) => [k, rec.before.get(k), now]).filter(([, was, now]) => JSON.stringify(was) !== JSON.stringify(now));
    const stub = monitorStub(env);
    if (res && res.ok && rows.length && b.act !== 'undo' && !audit.noUndo && stub) {
        const gone = rows.filter(([k, was, now]) => /line_signup:/.test(k) && was && !now).map(([, was]) => (was.m.label ? shortName(was.m.label) : was.m.displayName || was.m.rawName || '這個人'));
        const word = b.day === taipeiToday() ? '今天' : '明天';
        const t = b.act === 'off' ? `取消 ${[...new Set(gone)].join('、')} ${word}的報名` : audit.what || (audit.extra[0] && audit.extra[0].d.t) || res.text;
        const undoText = String(t).split('\n')[0].slice(0, 80);
        try { res = { ...res, undo: await stub.undoAdd({ gid: audit.gid, g: b.g || null, t: undoText, rows }), undoText }; } catch (e) { /* 存不了就只是不能復原 */ }
    }
    return res;
}
// 哪一團：main＝丹尼斯，其他是球團代碼；球經已經離開的團不能改
async function adminGroup(raw, g) {
    if (g === 'main') return { env: raw, gid: 'main' };
    const club = /^[a-z0-9]{6,20}$/.test(String(g || '')) ? await kvGetJson(raw, CLUB_KEY_PREFIX + g, null) : null;
    return !club || club.leftAt ? null : { env: clubEnv(raw, { code: g, ...club }), gid: club.gid };
}
// === 備份 ===
// 要存的資料：只收認得的，以後多了新的一種會列在檔案的 unknown，不會不見也不會誤存。
// 不存：聊天內容（line_msg、AI 最近訊息）、暫存（*_pending、清空的備份）、用量、陌生人的私訊（dm:）、球團密碼
const BACKUP_KEY_RE = /^(?:g:[^:]+:)?(?:(?:group_config|roster|main_roster|club_info|ball_purchases|frequency_tiers|payment_status|public_account|ball_inventory|ban_records|line_members|line_names|line_pics|line_unknown|line_ignored|line_pending_names|line_pair_manual|line_who_asked|line_stickers|line_extra_players|line_eng_pending|line_ai_chats|line_main_group)$|line_ai_mem:|line_signup:|line_signup_journal:|line_notice:|line_pretime:|line_swap:|line_nogame:|line_heads:|club:|club_gid:)/;
const BACKUP_SKIP_RE = /^(?:dm:|(?:g:[^:]+:)?(?:line_msg:|line_prof_seen:|line_[a-z_]+_pending(?::|$)|line_clear_|line_grab:|line_meta:|line_ai_recent:|line_ai_chime:|line_ai_usage:|line_dup_pushed:|line_elsewhere$|line_here$))/;
async function backupKV(raw) {
    const kv = raw.BALL_KV, keys = [], unknown = [];
    let cursor;
    do {
        const page = await kv.list({ cursor });
        for (const k of page.keys) if (BACKUP_KEY_RE.test(k.name)) keys.push(k); else if (!BACKUP_SKIP_RE.test(k.name)) unknown.push(k.name);
        cursor = page.list_complete ? null : page.cursor;
    } while (cursor);
    const rows = new Map();
    const isSignup = k => /^(?:g:[^:]+:)?line_signup:/.test(k);
    for (const k of keys) if (isSignup(k.name)) rows.set(k.name, { k: k.name, v: '', m: k.metadata || undefined, exp: k.expiration });
    const rest = keys.filter(k => !isSignup(k.name));
    for (let i = 0; i < rest.length; i += 40) {
        await Promise.all(rest.slice(i, i + 40).map(async k => {
            let v = await kv.get(k.name);
            if (v == null) return; // 列出來之後剛好被刪掉
            if (/(?:^|:)club_info$/.test(k.name)) { const o = JSON.parse(v); delete o.pwHash; v = JSON.stringify(o); }
            rows.set(k.name, { k: k.name, v, m: k.metadata || undefined, exp: k.expiration });
        }));
    }
    // KV 的清單會慢一分鐘：剛報名、剛取消的照報名日誌補
    for (const { k, v } of [...rows.values()]) {
        const m = k.match(/^((?:g:[^:]+:)?)line_signup_journal:/);
        if (!m) continue;
        const j = JSON.parse(v);
        for (const [name, meta] of Object.entries(j.added || {})) if (!rows.has(m[1] + name)) rows.set(m[1] + name, { k: m[1] + name, v: '', m: meta, exp: Math.floor(Date.now() / 1000) + 14 * 86400 });
        for (const name of j.removed || []) rows.delete(m[1] + name);
    }
    const clubs = [...rows.values()].filter(r => r.k.startsWith(CLUB_KEY_PREFIX)).map(r => ({ code: r.k.slice(CLUB_KEY_PREFIX.length), ...JSON.parse(r.v) }));
    const kvRows = [...rows.values()].sort((a, b) => (a.k < b.k ? -1 : 1));
    return {
        format: 'qiujing-backup', version: 1, at: new Date().toISOString(),
        groups: [{ key: 'main', name: DEFAULT_GROUP_CONFIG.groupName }, ...clubs.map(c => ({ key: c.code, gid: c.gid, name: c.name, left: c.leftAt || undefined }))],
        count: kvRows.length, kv: kvRows, unknown,
    };
}
// 只改那一團設定裡的一格，其他照舊（shortCall 用 setShortCall）
async function setGroupFlag(raw, target, field, on) {
    const { key } = await shortCallConfigKey(raw, target);
    const saved = (await kvGetJson(raw, key, null)) || {};
    saved[field] = !!on;
    await kvPutJson(raw, key, saved);
}
async function setAiChat(raw, id, on) {
    const chats = await kvGetJson(raw, KV_AI_CHATS, {});
    if (!!chats[id] === on) return false;
    if (on) chats[id] = true; else delete chats[id];
    await kvPutJson(raw, KV_AI_CHATS, chats);
    return true;
}
// 可以開私訊 AI 的人：球經認得 LINE 名字的（在任何群組說過話、或私訊過）。uid 只在這裡用，網頁只拿 key
async function adminDmPeople(raw) {
    const [names, members, chats] = await Promise.all([KV_NAMES, KV_MEMBERS, KV_AI_CHATS].map(k => kvGetJson(raw, k, {})));
    const uids = new Set([...Object.keys(names), ...Object.keys(members), ...Object.keys(chats).filter(id => chats[id])].filter(id => /^U/.test(id)));
    return [...uids].map(uid => ({ uid, key: uidKey(uid), name: members[uid] ? shortName(members[uid].label) : names[uid] || '（不知道名字）', line: names[uid] || '', on: !!chats[uid], me: !!members[uid] && DEFAULT_GROUP_CONFIG.adminCards.includes(cardOf(members[uid].playerId)) }));
}
const playerTimes = async () => { const t = (await loadSiteData()).times; return (t.length ? t : cfg().times).filter(x => x >= cfg().firstPlayerSlot); };
async function adminDo(raw, b, audit) {
    const no = text => ({ ok: false, text });
    const me = audit.admin;
    if (b.act === 'memEdit' || b.act === 'memDel') {
        audit.gid = 'dm';
        const all = await aiMemoryEntries(raw);
        const n = all.findIndex(e => e.id === b.id);
        if (n < 0) return no('這條剛剛被改過或刪掉了，按「更新」再看一次');
        const text = String(b.text || '').trim().slice(0, 200);
        if (b.act === 'memEdit' && !text) return no('內容是空的，寫一點再存');
        const said = b.act === 'memDel' ? await aiMemoryForget(raw, String(n + 1), all) : await aiMemoryEdit(raw, me.uid, n + 1, text, all);
        if (!said.startsWith('好，')) return no(said.replace(/，例如「改 .*$/, ''));
        audit.extra.push({ gid: 'dm', act: 'set', d: { t: `${b.act === 'memDel' ? '刪了' : '改了'}一條 AI 記憶：${all[n].where}` } });
        return { ok: true, text: b.act === 'memDel' ? '刪掉了，球經之後聊天不會再照這條' : '改好了，球經下次聊天就照新的' };
    }
    if (b.act === 'dmai') {
        audit.gid = 'dm';
        const p = (await adminDmPeople(raw)).find(x => x.key === b.key);
        if (!p) return no('找不到這個人，按「更新」再試一次');
        const on = b.on === true;
        if (on && !raw.AI) return no('AI 還沒接上，先不能開');
        if (p.on !== on) {
            await setAiChat(raw, p.uid, on);
            audit.extra.push({ gid: 'dm', act: 'set', d: { t: `${on ? '打開' : '關掉'} ${p.name} 的私訊 AI` } });
        }
        return { ok: true, text: `${p.name} 的私訊 AI ${on ? '開了' : '關了'}，最慢一分鐘後生效` };
    }
    if (b.act === 'backup') {
        audit.gid = 'dm';
        const data = await backupKV(raw);
        // 丹尼斯現在用的名單（含球經自己加的人、後台加的綽號），只看這個檔就知道卡號是誰；KV 的 main_roster 也在 kv 裡
        data.mainRoster = (await loadSiteData()).players;
        audit.extra.push({ gid: 'dm', act: 'backup', d: { n: data.count } });
        return { ok: true, text: `${data.count} 筆`, lists: audit.kv.l, data };
    }
    // 刪時間軸的紀錄：只刪 Monitor 裡給後台看的那幾筆，報名、名單、記點都不動，也不能復原
    if (b.act === 'evdel') {
        const stub = monitorStub(raw);
        if (!stub) return no('紀錄現在讀不到，等一下再試');
        if (b.id !== undefined) {
            if (!Number.isInteger(b.id)) return no('找不到這筆紀錄，按「更新」再試一次');
            return await stub.evDelete({ id: b.id }) ? { ok: true, text: '這筆紀錄刪掉了' } : no('這筆紀錄已經刪掉了');
        }
        if (!/^\d{4}-\d{2}-\d{2}$/.test(String(b.day || '')) || !Number.isInteger(b.max)) return no('日期不對，按「更新」再試一次');
        const g = b.g ? (await stub.state()).groups.find(x => x.key === b.g) : null;
        if (b.g && !g) return no('找不到這個球團，按「更新」再試一次');
        const n = await stub.evDelete({ day: b.day, gid: g ? g.gid : null, max: b.max });
        return n ? { ok: true, text: `刪掉了 ${n} 筆紀錄` } : no('這天沒有紀錄可以刪');
    }
    if (b.act === 'duppush') {
        audit.gid = 'dm';
        await setGroupFlag(raw, 'main', 'dupPush', b.on === true);
        audit.extra.push({ gid: 'dm', act: 'set', d: { t: `${b.on === true ? '打開' : '關掉'}撞卡時的私訊` } });
        return { ok: true, text: b.on === true ? '開了，撞卡時會私訊你' : '關了，撞卡時不會私訊你' };
    }
    const target = await adminGroup(raw, b.g);
    if (!target) return no('找不到這個球團，或球經已經不在那個群組了');
    const { env, gid } = target;
    audit.gid = gid;
    if (b.act === 'ai') {
        const id = gid === 'main' ? await raw.BALL_KV.get(KV_MAIN_GROUP) : gid;
        if (!id) return no('還沒記住丹尼斯群組的 ID，群組裡有人說話就會記住');
        const on = b.on === true;
        if (on && !raw.AI) return no('AI 還沒接上，先不能開');
        if (await setAiChat(raw, id, on)) audit.extra.push({ gid, act: 'set', d: { t: `${on ? '打開' : '關掉'} AI` } });
        return { ok: true, text: `AI ${on ? '開了' : '關了'}，群組最慢一分鐘後生效` };
    }
    if (b.act === 'short') {
        const on = b.on === true;
        const res = await setShortCall(raw, b.g, on);
        if (!res.ok) return no(res.error);
        audit.extra.push({ gid, act: 'set', d: { t: `${on ? '打開' : '關掉'}喊缺人` } });
        return { ok: true, text: `喊缺人${on ? '開了' : '關了'}，群組最慢一分鐘後生效` };
    }
    if (b.act === 'grab') {
        const on = b.on === true;
        await setGroupFlag(raw, b.g, 'grabTick', on);
        audit.extra.push({ gid, act: 'set', d: { t: `${on ? '打開' : '關掉'}搶場打勾` } });
        return { ok: true, text: `搶場打勾${on ? '開了：之後生的通知卡片每個時段下面有場地按鈕' : '關了：卡片不放按鈕，打「730c」照舊不回'}，最慢一分鐘後生效` };
    }
    if (b.act === 'nstyle') {
        const v = NOTICE_STYLES.includes(b.v) ? b.v : null;
        if (!v) return no('沒有這個樣子');
        const { key } = await shortCallConfigKey(raw, b.g);
        const saved = (await kvGetJson(raw, key, null)) || {};
        if ((saved.noticeStyle || 'text') === v) return no('本來就是這個樣子');
        saved.noticeStyle = v;
        await kvPutJson(raw, key, saved);
        const word = { text: '文字', card: '表格卡片', both: '卡片加文字' }[v];
        audit.extra.push({ gid, act: 'set', d: { t: `通知改成${word}` } });
        return { ok: true, text: `通知改成「${word}」了，最慢一分鐘後生效` };
    }
    if (b.act === 'dupsay') {
        const on = b.on === true;
        await setGroupFlag(raw, b.g, 'dupSay', on);
        audit.extra.push({ gid, act: 'set', d: { t: `${on ? '打開' : '關掉'}撞卡時在群組說` } });
        return { ok: true, text: `撞卡時${on ? '會' : '不會'}在這個群組說，最慢一分鐘後生效` };
    }
    // 記點、取消記點、不成團、恢復成團：用群組打字那一套（handleLineCommand、setNoGame）
    if (['ban', 'unban', 'nogame'].includes(b.act)) {
        const stub = monitorStub(raw), pre = gid === 'main' ? '' : `g:${gid}:`, today = taipeiToday();
        for (const k of [BAN_RECORDS_KV_KEY, ...(b.act === 'nogame' ? [noticeKey(today), noGameKey(today)] : [])]) if (stub && await stub.touchedOut(pre + k, Date.now() - 65e3)) return no('群組剛剛有人記點或改名單，等一分鐘再按，免得蓋掉');
        return await inScope(await buildScope(raw, env), async () => {
            if (gid === 'main') EXTRA_PLAYERS = await kvGetJson(raw, KV_EXTRA_PLAYERS, []).catch(() => []);
            if (b.act === 'nogame') {
                if (b.day !== today) return no('已經換一天了，按「更新」再看一次');
                const on = b.on === true;
                if (!!(await kvGetJson(env, noGameKey(today), null)) === on) return no(on ? '今天已經是不成團了' : '今天本來就沒有標不成團');
                const r = await setNoGame(env, on, '後台');
                audit.what = on ? '今天不成團' : '今天恢復成團';
                return { ok: true, text: on ? `今天標成不成團了${r.removed.length ? `，已取消人頭卡記點：${r.removed.join('、')}` : await usesHeadCards(env, today) ? '，人頭卡今天不會記點' : ''}` : `今天恢復成團了${r.rebanned.length ? `，人頭卡重新記點：${r.rebanned.map(shortName).join('、')}` : ''}` };
            }
            const card = String(b.card || '').toUpperCase(), day = b.day || today;
            if (!CARD_ONLY_RE.test(card)) return no('沒有選到人');
            const mine = (await loadBanRecords(env)).some(r => cardOf(r.playerId) === card && r.availDate > today);
            if (b.act === 'unban') {
                if (!mine) return no('這張卡現在沒有在禁用，按「更新」再看一次');
            } else {
                if (mine) return no('這張卡已經在禁用中了');
                if (!(await loadSitePlayers()).some(p => cardOf(p.id) === card)) return no('名單上找不到這個人，按「更新」再試一次');
                if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || day > today || addDays(day, cfg().banDays) <= today) return no(`日期要在今天和前 ${cfg().banDays - 1} 天之間，再早的已經可以用了`);
            }
            const said = await handleLineCommand(env, b.act === 'unban' ? `取消記點 ${card}` : `記點 ${card} ${Number(day.slice(5, 7))}/${Number(day.slice(8))}`);
            const done = (await loadBanRecords(env)).some(r => cardOf(r.playerId) === card && r.availDate > today) === (b.act === 'ban');
            audit.what = String(said || '').split('\n')[0].replace(/，設成禁用：/, '：').replace(/^已/, '');
            return { ok: b.act === 'unban' || done, text: `${said || '沒有做完，按「更新」再看一次'}${b.act === 'unban' && !done ? '\n這張卡還有另一筆記點，要再取消一次' : ''}` };
        });
    }
    // 名單：加人；改名字、綽號、卡號
    if (b.act === 'addplayer' || b.act === 'player') {
        return await inScope(await buildScope(raw, env), async () => {
            if (gid === 'main') EXTRA_PLAYERS = await kvGetJson(raw, KV_EXTRA_PLAYERS, []).catch(() => []);
            const players = await loadSitePlayers(), nf = s => String(s || '').normalize('NFKC').replace(/\s+/g, ' ').trim();
            if (!players.length && gid === 'main') return no('現在讀不到網站的名單，等一下再試');
            const card = nf(b.act === 'player' ? b.to || b.card : b.card).toUpperCase(), stub = monitorStub(raw);
            if (!CARD_ONLY_RE.test(card)) return no('卡號要兩個英文字母加五碼，例如 CK55677');
            const me = b.act === 'player' ? players.find(p => cardOf(p.id) === b.card) : null;
            if (b.act === 'player' && !me) return no('名單上找不到這個人，按「更新」再試一次');
            const other = players.filter(p => p !== me), had = other.find(p => cardOf(p.id) === card);
            if (had) return no(`${card} 已經是${shortName(had.label)}的卡了`);
            const full = nf(b.full), name = nf(b.name) || (b.act === 'player' ? me.label : full.length >= 3 && /^[\u4e00-\u9fff]+$/.test(full) ? full.slice(1) : full);
            // 韋伶 12-27：「5倫」這種數字開頭的名字可以（只是改綽號時被擋）；只擋整個都是數字的名字（群組打「5+1」會變成報 5 個人）。
            // 名字沒動就不再檢查，只改綽號、卡號的時候不會因為舊名字被擋
            if (!(b.act === 'player' && name === me.label)) {
                if (!name || name.length > 24) return no('名字要填，最多 24 個字，例如「佳佳 Ann」');
                if (!/^[\p{L}\p{N} .'()（）-]+$/u.test(name)) return no('名字只能用中英文字、數字、空格，例如「佳佳 Ann」「5倫」');
                if (!/\p{L}/u.test(name)) return no('名字不能只有數字，要有中文或英文字，例如「5倫」可以，「5」不行');
            }
            const nicks = [...new Set(nickList(nf(b.nick)))];
            if (nicks.some(x => x.length > 12 || !/^[\p{L}\p{N} .'-]+$/u.test(x) || /^\d+$/.test(x)) || nicks.length > 6) return no('綽號最多 6 個，每個最多 12 個字，用逗號分開');
            // 跟別人同名的話，群組打「名字+1」就分不出是誰
            const wordsOf = p => [...String(p.label).split(/\s+/), fullNameOf(p), ...p.nicks].map(nameKey).filter(Boolean);
            const mine = [...(b.act === 'player' && name === me.label ? [] : [shortName(name)]), ...nicks].map(nameKey), clash = other.find(p => wordsOf(p).some(w => mine.includes(w)));
            if (clash) return no(`跟${shortName(clash.label)}的名字或綽號一樣，球經會分不出是誰，換一個`);
            if (b.act === 'addplayer') {
                if (!/^(?:[\u4e00-\u9fff]{2,5}|[A-Za-z][A-Za-z .'-]{1,24})$/.test(full)) return no('全名要填，例如 朋佳佳');
                const last3 = nf(b.last3);
                if (last3 && !/^\d{3}$/.test(last3)) return no('身分證末三碼是 3 個數字，沒有就留空白');
                if (!(await addPlayerEntry(env, `${card}${full.replace(/ /g, '')}${last3}`, name))) return no('這筆資料格式不對，檢查一下再試');
                audit.extra.push({ gid, act: 'set', d: { t: `把 ${name} 加進名單` } });
                audit.quiet = true;
                return { ok: true, text: `${name} 加進名單了，在群組打「${shortName(name)}+1」就能報名` };
            }
            const inRoster = !!scope().club && (await kvGetJson(env, ROSTER_KV_KEY, [])).some(p => cardOf(p.id) === b.card), key = inRoster ? ROSTER_KV_KEY : KV_EXTRA_PLAYERS;
            const list = await kvGetJson(env, key, []), at = list.findIndex(p => p && cardOf(p.id) === b.card), row = list[at], moved = card !== b.card, renamed = name !== me.label;
            audit.quiet = true;
            if (!row || row.nickOnly) {
                if (moved || renamed) return no('這位寫在網站程式裡，後台只能加綽號。名字和卡號要改的話跟我說，我改網站');
                const same = nickList(row && row.nick).join() === nicks.join();
                if (same) return no('沒有改到東西');
                const rest = list.filter((_, i) => i !== at);
                if (nicks.length) rest.push({ id: me.id, label: me.label, nick: nicks.join(','), nickOnly: true });
                await kvPutJson(env, key, rest);
                audit.extra.push({ gid, act: 'set', d: { t: `改了 ${shortName(me.label)} 的綽號` } });
                return { ok: true, text: `${shortName(me.label)} 的綽號改好了，最慢一分鐘後生效` };
            }
            if (!moved && !renamed && nickList(row.nick).join() === nicks.join()) return no('沒有改到東西');
            const entry = { ...row, id: card + String(row.id).slice(7), label: name };
            if (nicks.length) entry.nick = nicks.join(','); else delete entry.nick;
            if (moved || renamed) {
                // 群組剛有人報名或改名單的話，這裡可能還看不到，等一下免得漏掉
                if (stub && await stub.touchedGroup(gid, Date.now() - 65e3)) return no('群組剛剛有人報名或改名單，等一分鐘再改，免得漏掉');
                await rewritePlayer(env, row, entry, me.label);
                if (stub) await stub.rekey(gid, b.card, card, shortName(name));
                audit.noUndo = true;
            }
            list[at] = entry;
            await kvPutJson(env, key, list);
            const what = [moved ? `卡號從 ${b.card} 改成 ${card}` : '', renamed ? `名字改成 ${name}` : '', nickList(row.nick).join() !== nicks.join() ? '改了綽號' : ''].filter(Boolean).join('，');
            audit.extra.push({ gid, act: 'set', d: { t: `${shortName(me.label)}：${what}` } });
            return { ok: true, text: `改好了，${shortName(me.label)}：${what}。最慢一分鐘後生效` };
        });
    }
    if (b.act === 'linename') {
        if (gid === 'main') return no('丹尼斯本來就跟著 LINE 的名字');
        const club = env.CLUB, line = await lineGroupName(raw, gid);
        if (!line) return no('現在問不到 LINE 的群組名字，等一下再試');
        await renameClub(raw, club, line, await kvGetJson(env, GROUP_CONFIG_KV_KEY, null));
        const stub = monitorStub(raw);
        if (stub) await stub.rename(b.g, line);
        audit.noUndo = true; // 想換回來就在設定頁改名字
        audit.extra.push({ gid, act: 'set', d: { t: `把球團名字換成 LINE 的「${line}」` } });
        return { ok: true, text: `名字換成「${line}」了，以後 LINE 改名也會跟著換` };
    }
    // 哪張貼圖在這團算 +幾（0 = 不算）。跟在群組回覆「算+1」「取消貼圖」存在同一個地方，各團分開
    if (b.act === 'sticker') {
        const n = Number(b.n), id = { packageId: String(b.p || ''), stickerId: String(b.s || '') };
        // 表情貼也在這裡設：packageId 是 'emoji:<productId>'（或只有替代字的 'emoji-text'）
        const okId = /^\d{1,20}$/.test(id.stickerId) && /^\d{0,20}$/.test(id.packageId) || /^emoji:[0-9A-Za-z]{1,40}$/.test(id.packageId) && /^\d{1,6}$/.test(id.stickerId) || id.packageId === EMOJI_TEXT_PKG && /^\([^()\n]{1,24}\)$/.test(id.stickerId);
        if (!okId || ![0, 1, 2, 3, 4, 5].includes(n)) return no('沒有選到貼圖，按「更新」再試一次');
        // KV 最慢一分鐘才看得到別的地方剛改的：群組剛有人設過貼圖就等一下，免得把那一張蓋掉
        const stub = monitorStub(raw), key = (gid === 'main' ? '' : `g:${gid}:`) + KV_STICKERS;
        if (stub && await stub.touchedOut(key, Date.now() - 65e3)) return no('群組剛剛有人設過貼圖，等一分鐘再改，免得蓋掉');
        const list = await kvGetJson(env, KV_STICKERS, []), same = s => String(s.packageId || '') === id.packageId && String(s.stickerId) === id.stickerId;
        const old = list.find(same), was = old ? old.count || 1 : 0, what = /^emoji/.test(id.packageId) ? '這個表情貼' : '這張貼圖';
        if (was === n) return no(n ? `${what}在這團本來就算 +${n}` : `${what}在這團本來就不算`);
        await kvPutJson(env, KV_STICKERS, n ? (old ? list : [...list, id]).map(s => same(s) ? { packageId: s.packageId, stickerId: s.stickerId, ...(s.text ? { text: s.text } : {}), ...(n > 1 ? { count: n } : {}) } : s) : list.filter(s => !same(s)));
        if (!n) audit.stk = { p: id.packageId, s: id.stickerId }; // 關掉的還留在「最近傳過」，想開再開
        const one = /^emoji/.test(id.packageId) ? '一個表情貼' : '一張貼圖';
        audit.extra.push({ gid, act: 'set', d: { t: n ? `把${one}設成算 +${n}` : `把${one}設成不算報名` } });
        return { ok: true, text: `${n ? `設好了，${what}在這團算 +${n}` : `設好了，${what}在這團不算報名`}，最慢一分鐘後生效` };
    }
    if (b.act === 'pair') {
        return await inScope(await buildScope(raw, env), async () => {
            if (gid === 'main') EXTRA_PLAYERS = await kvGetJson(raw, KV_EXTRA_PLAYERS, []).catch(() => []);
            // 只認這一團清單上看得到的帳號，不會配到別團的人
            const m = (await (await getLineMembers(env, null)).json()).members.find(x => uidKey(x.key) === b.key);
            if (!m) return no('找不到這個 LINE 帳號，按「更新」再試一次');
            const to = b.to === '__none' || b.to === '' ? b.to : CARD_ONLY_RE.test(String(b.to)) ? b.to : null;
            if (to === null) return no('沒有選到人');
            const before = await kvGetJson(env, KV_MEMBERS, {});
            const res = await (await pairLineMember(env, { key: m.key, playerId: to }, null)).json();
            if (!res.success) return no(res.error || '沒有配成功');
            // 取消配對的、被換掉的帳號放回「還不認得」，清單上才找得到（不然別團要等他再說話才會出現）
            const now = await kvGetJson(env, KV_MEMBERS, {}), unknown = await kvGetJson(env, KV_UNKNOWN, {}), lost = Object.keys(before).filter(u => !now[u] && !(u === m.key && to === '__none') && !unknown[u]);
            if (lost.length) { const names = await kvGetJson(raw, KV_NAMES, {}); for (const u of lost) unknown[u] = names[u] || 'LINE 用戶'; await kvPutJson(env, KV_UNKNOWN, unknown); }
            const p = to && to !== '__none' ? (await loadSitePlayers()).find(x => cardOf(x.id) === to) : null;
            const said = p ? `配成 ${shortName(p.label)}` : to ? '標成不是球員' : m.status === 'ignored' ? '改回沒配對' : '取消配對';
            audit.extra.push({ gid, act: 'set', d: { t: `把 LINE「${m.lineName}」${said}` } });
            return { ok: true, text: `「${m.lineName}」${said}了` };
        });
    }
    return await inScope(await buildScope(raw, env), async () => {
        scopeStore.getStore().signupChanges = []; // 幫報名、取消後排進存好的通知要知道是誰
        const today = taipeiToday(), tmr = addDays(today, 1);
        if (b.day !== today && b.day !== tmr) return no('日期已經換了，按「更新」再試一次');
        const word = b.day === today ? '今天' : '明天';
        if (gid === 'main') EXTRA_PLAYERS = await kvGetJson(raw, KV_EXTRA_PLAYERS, []).catch(() => []);
        const isCard = c => /^[A-Z]{2}[0-9A-Z]{5}$/.test(String(c));
        if (b.act === 'off') {
            let n = 0;
            if (isCard(b.card)) n = await removePlayerSignups(env, { id: b.card }, b.day);
            else {
                const list = await loadSignups(env, b.day, false);
                const target = list.find(s => s.id === String(b.id || ''));
                const keys = target ? list.filter(s => signupKey(s) === signupKey(target)).map(s => s.key) : [];
                await deleteSignupKeys(env, b.day, keys);
                n = keys.length;
            }
            if (!n) return no('這個人' + word + '已經沒有報名了，按「更新」看現在的名單');
            await autoPlaceDays(env, [b.day]).catch(e => auditErr('autoplace', e));
            return { ok: true, text: `取消好了，${word}剩 ${(await loadSignups(env, b.day)).length} 人` };
        }
        const players = await loadSitePlayers();
        if (!players.length) return no('讀不到球員名單，等一下再試');
        if (b.act === 'up') {
            const cards = [...new Set(Array.isArray(b.cards) ? b.cards : [])].filter(isCard).slice(0, 20);
            const picked = cards.map(c => players.find(p => cardOf(p.id) === c)).filter(Boolean);
            if (!picked.length) return no('沒有選到人');
            const members = await kvGetJson(env, KV_MEMBERS, {});
            const at = Date.now(), done = [], dup = [];
            let self = null;
            for (const [i, p] of picked.entries()) {
                // 幫自己按＝自己 +1；幫別人按＝「名字+1」
                const own = !!members[me.uid] && cardOf(members[me.uid].playerId) === cardOf(p.id);
                const res = await addSignup(env, { userId: me.uid, msgId: `admin${at}_${i}`, via: own ? 'text' : 'proxy', player: p, date: b.day, src: 'admin' });
                if (res) (res.status === 'added' ? done : dup).push(res);
                if (own && res && b.day === today) self = await unbanSelfHead(env, me.uid);
            }
            if (done.length) await autoPlaceDays(env, [b.day]).catch(e => auditErr('autoplace', e));
            const list = await loadSignups(env, b.day);
            const lines = [];
            if (done.length) lines.push(`幫 ${done.map(x => x.name).join('、')} 報名${word}了，現在 ${list.length} 人`);
            audit.what = `幫 ${done.map(x => x.name).join('、')} 報名${word}`;
            if (dup.length) lines.push(`${dup.map(x => x.name).join('、')} 本來就報名了`);
            if (self) lines.push(self);
            return { ok: done.length > 0, text: lines.join('\n') || '沒有報名成功' };
        }
        if (b.act === 'move') {
            const player = players.find(p => cardOf(p.id) === b.card);
            const site = await loadSiteData(), times = await playerTimes();
            if (!player || !(times.includes(b.to) || OPEN_SLOT_OK(b.to))) return no('找不到這個人或這個時段，按「更新」再試一次');
            // KV 在別的地方剛改過，這裡最慢一分鐘才看得到：群組剛有人動過排好的名單就先等一下，免得蓋掉
            // 等到可以改的時候，後台自己再試一次（wait 秒）
            const stub = monitorStub(raw);
            if (stub) {
                const since = Date.now() - 65e3, pre = gid === 'main' ? '' : `g:${gid}:`;
                const last = Math.max(await stub.busyLast(gid, b.day, since), await stub.touchedLast(pre + noticeKey(b.day), since), await stub.touchedLast(pre + pretimeKey(b.day), since));
                if (last) { const wait = Math.max(1, Math.ceil((last + 65e3 - Date.now()) / 1000)); return { ok: false, text: `群組剛剛有人動過這天的名單，${wait} 秒後可以改，免得蓋掉`, wait }; }
            }
            const e = b.dry ? { ...env, BALL_KV: dryKV(env.BALL_KV) } : env;
            const run = () => inScope({ ...scope(), preview: !!b.dry }, () => rescheduleMoves(e, site, times, [{ player, target: b.to }], { userId: me.uid }));
            const said = await (b.day === today ? run() : inTomorrow(run));
            const clean = String(Array.isArray(said) ? said[0] : said || '沒有改').replace(/（打「[^）]*）/g, '').replace('，先打「生通知」再幫人改時間', '，要先在群組打「生通知」');
            if (!Array.isArray(said)) return no(b.day === today ? clean : clean.replace(/今天/g, '明天'));
            return { ok: true, text: b.dry ? clean.replace(/^已/gm, '會').replace(/^記住了，/gm, '會記住：').replace(/，順便幫他報名了/g, '，會順便幫他報名') : clean };
        }
        return no('沒有這個動作');
    });
}

// === 分群組的資料 ===
// 丹尼斯羽球團（主群組）用原本的 KV key，網站看到的也是這份。
// 其他群組：報名、通知、記點、貼圖、不成團這些 key 前面加 g:<群組ID>:，自己一份，球員名單（網站的）共用；
// 私訊：已經配對成球員的人照舊動主群組的資料（例如私訊幫自己 +1）；還不認得的人放在他自己的一份（dm:<userId>:），怎麼試都不會動到真的。
// LINE 帳號↔球員的配對、名字、頭像、AI 開關和用量是全部共用的。
const KV_MAIN_GROUP = 'line_main_group';
const SCOPED_KEY_RE = /^(line_swap:|line_meta:|line_addp_pending:|line_resched_pending:|line_renotice_pending$|line_clear_|line_grab:|line_signup:|line_signup_journal:|line_notice:|line_pretime:|line_nogame:|line_plus_pending:|ban_records$|line_stickers$|line_extra_players$|line_eng_pending$)/;
// 預覽用：寫入只留在記憶體裡，不會真的存到 KV（不存通知、不記點）
function dryKV(kv) {
    const mem = new Map();
    const parse = (v, o) => (v != null && (o === 'json' || (o && o.type === 'json')) ? JSON.parse(v) : v);
    return {
        dry: true,
        get: async (k, o) => mem.has(k) ? parse(mem.get(k).v, o) : kv.get(k, o),
        getWithMetadata: async (k, o) => mem.has(k) ? { value: parse(mem.get(k).v, o), metadata: mem.get(k).m || null } : kv.getWithMetadata(k, o),
        put: async (k, v, o) => { mem.set(k, { v, m: o && o.metadata }); },
        delete: async k => { mem.set(k, { v: null }); },
        list: opt => kv.list(opt),
    };
}

function scopedKV(kv, prefix, shouldScope = k => SCOPED_KEY_RE.test(k)) {
    const sc = k => (shouldScope(k) ? prefix + k : k);
    return {
        get: (k, o) => kv.get(sc(k), o),
        getWithMetadata: (k, o) => kv.getWithMetadata(sc(k), o),
        put: (k, v, o) => kv.put(sc(k), v, o),
        delete: k => kv.delete(sc(k)),
        list: async (opt = {}) => {
            const p = opt.prefix || '';
            if (!shouldScope(p)) return kv.list(opt);
            const r = await kv.list({ ...opt, prefix: prefix + p });
            return { ...r, keys: r.keys.map(k => ({ ...k, name: k.name.slice(prefix.length) })) };
        },
    };
}

// 主群組：記在 KV line_main_group（LINE 群組 ID），記下來之後只看 ID。還沒記的話，群組名稱有「丹尼斯」的就是主群組並記下它的 ID；
// 也可以由韋伶在丹尼斯群組打「設為主群組」直接記。其他 ID 都是別的群組。
async function mainGroupId(env, gid) {
    const main = await env.BALL_KV.get(KV_MAIN_GROUP);
    if (main || !gid) return main;
    const auth = { headers: { Authorization: `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}` } };
    let asked = false;
    try {
        const r = await fetch(`https://api.line.me/v2/bot/group/${gid}/summary`, auth);
        const name = r.ok ? ((await r.json()).groupName || '') : '';
        const isMain = /丹尼斯/.test(name);
        asked = r.ok;
        if (isMain) { await env.BALL_KV.put(KV_MAIN_GROUP, gid); return gid; }
    } catch (e) { /* 下面處理 */ }
    // LINE 查不到這個群組（兩個都失敗）：先照舊當主群組用、不記下來，下次再查，免得真的群組的報名跑到別的地方
    return asked ? null : gid;
}

async function envForEvent(env, event) {
    const src = (event && event.source) || {};
    const gid = src.groupId || src.roomId;
    if (gid) {
        // 登記過的球團（韋伶在那個群組打過「開新團」）：全部資料自己一份
        const club = await findClubByGroup(env, gid);
        if (club) return clubEnv(env, club);
        if (gid === await mainGroupId(env, gid)) return env;
        return { ...env, BALL_KV: scopedKV(env.BALL_KV, `g:${gid}:`), SCOPE: 'group' };
    }
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const homes = await dmHomes(env, src.userId);
    // 配到丹尼斯、而且真的在丹尼斯群組：私訊照舊動丹尼斯的資料（韋伶的卡一律照舊）。
    // 配到丹尼斯卻不在群組的人（像只在別團的坤哥），私訊不再看到、記到丹尼斯（韋伶 12-28）
    if (src.userId && members[src.userId] && (homes.some(h => h.key === 'main') || adminCardSet().has(cardOf(members[src.userId].playerId)))) return { ...env, DM_HOMES: homes };
    // 不在丹尼斯的人私訊報名、取消：一律不記，請他回自己球團的群組打（韋伶 12-28「合併 A」）
    const guard = { hit: false };
    return { ...env, BALL_KV: dmSignupGuard(scopedKV(env.BALL_KV, `dm:${src.userId || 'unknown'}:`), guard), SCOPE: 'sandbox', DM_HOMES: homes, DM_GUARD: guard };
}
// 私訊報名的鑰匙：寫、刪都不做，只記下「他想報名或取消」
const DM_SIGNUP_KEY_RE = /^line_(?:signup|signup_journal|plus_pending):/;
function dmSignupGuard(kv, guard) {
    return {
        ...kv,
        put: (k, v, o) => { if (DM_SIGNUP_KEY_RE.test(k)) { guard.hit = true; return Promise.resolve(); } return kv.put(k, v, o); },
        delete: k => { if (DM_SIGNUP_KEY_RE.test(k)) { guard.hit = true; return Promise.resolve(); } return kv.delete(k); },
    };
}
// 看起來是報名、取消的話（+1、-1、明天+1、+2、打球嗎、算我一個、我今天不打了…）
function dmSignupShape(event) {
    const m = event && event.message;
    if (!m || m.type !== 'text') return false;
    const t = String(m.text || '').normalize('NFKC').replace(/@可愛球經/g, '').replace(/\s+/g, '');
    return /[+＋][1-9]|\+\+|[-－]1(?!\d)/.test(t) || OPENER_RE.test(t) || NATURAL_PLUS_RE.test(t) || (NATURAL_MINUS_RE.test(t) && !NOT_OK_ONLY_RE.test(t) && !NOT_OK_CHAT_RE.test(t) && !LEAVE_ONLY_RE.test(t));
}
const DM_NO_SIGNUP_TEXT = '私訊這裡報名、取消都不會算喔 🙈 請到你們球團的 LINE 群組打，大家才看得到～';
// 丹尼斯球友私訊打不成團、記點、改時間：不改丹尼斯的資料，請他到群組打（韋伶 12-28「那些也改」）
const DM_NO_PASTE_TEXT = '私訊這裡不會改到名單喔 🙈 名單請貼到群組，大家才看得到～';
const DM_NO_CHANGE_TEXT = what => `私訊這裡不會改到名單喔 🙈「${what}」請到群組打，大家才看得到～`;
// 這則是丹尼斯球友的私訊嗎（不是韋伶、不是不認得的人）
async function memberDmOf(env, event) {
    const src = (event && event.source) || {};
    if (src.groupId || src.roomId || scope().sandbox || !scope().dm) return false;
    return !(await isSuperAdmin(scope().raw || env, src.userId));
}
// 「記點 小明」「取消記點 小明」「禁用 小明」：會改記點的那種（單打「記點」、「禁用名單」不算）
function dmBanWord(text) {
    const t = banAlias(text);
    const m = t.match(/^(取消)?記點\s*\S/);
    if (m) return m[1] ? '取消記點' : '記點';
    const p = banNameFirstShape(t);
    return p ? (p.cancel ? '取消記點' : '記點') : null;
}

// === 私訊的人真的在哪些群組（韋伶 12-28「私訊球經的功能 網站竟然給丹尼斯的」）===
// 丹尼斯和每個還在的球團都問 LINE 這個人在不在群組；LINE 回不了時才看配對、說過話的紀錄（丹尼斯另外看「LINE 說不在」的紀錄）。
// 球經已經離開的團不算。一個人十分鐘內不重查；球團清單五分鐘讀一次（KV 的 list 一天有次數限制）
const DM_HOME_MS = 10 * 60e3, DM_CLUBS_MS = 5 * 60e3;
const dmHomeCache = new Map();
let dmClubsCache = { at: 0, list: null };
async function dmClubs(rawEnv) {
    if (dmClubsCache.list && Date.now() - dmClubsCache.at < DM_CLUBS_MS) return dmClubsCache.list;
    const list = (await allClubs(rawEnv)).filter(c => !c.leftAt && c.gid);
    dmClubsCache = { at: Date.now(), list };
    return list;
}
async function dmHomes(rawEnv, uid) {
    if (!uid) return [];
    const hit = dmHomeCache.get(uid);
    if (hit && Date.now() - hit.at < DM_HOME_MS) return hit.list;
    const [mainGid, clubs, mainSaved] = await Promise.all([rawEnv.BALL_KV.get(KV_MAIN_GROUP), dmClubs(rawEnv).catch(() => []), kvGetJson(rawEnv, GROUP_CONFIG_KV_KEY, null).catch(() => null)]);
    const check = async (gid, kvEnv, isMain) => {
        let v = await inGroupNow(rawEnv, gid, uid);
        // 丹尼斯：LINE 說不在，要球經自己確定還在群組才算（不然大家都會變成不在）
        if (v === false && isMain && !(await botSurelyInGroup(rawEnv, gid))) v = null;
        if (v !== null) return v;
        const [members, unknown] = await Promise.all([KV_MEMBERS, KV_UNKNOWN].map(k => kvGetJson(kvEnv, k, {})));
        if (!members[uid] && !unknown[uid]) return false;
        if (!isMain) return true;
        const gone = await kvGetJson(kvEnv, KV_ELSEWHERE, {});
        return !(gone[uid] && Date.now() - gone[uid] < ELSEWHERE_MS);
    };
    const tasks = [];
    if (mainGid) tasks.push(check(mainGid, rawEnv, true).then(ok => ok && { key: 'main', name: normalizeGroupConfig(mainSaved, DEFAULT_GROUP_CONFIG).groupName || '丹尼斯羽球團', site: DEFAULT_GROUP_CONFIG.siteUrl }));
    for (const c of clubs) tasks.push(check(c.gid, clubEnv(rawEnv, c), false).then(ok => ok && { key: c.code, name: c.name || '球團', site: clubLinks(c.code).site }));
    const list = (await Promise.all(tasks.map(t => t.catch(() => null)))).filter(Boolean);
    dmHomeCache.set(uid, { at: Date.now(), list });
    if (dmHomeCache.size > 500) dmHomeCache.delete(dmHomeCache.keys().next().value);
    return list;
}
function dmScopeOf(env) {
    return env && env.DM_HOMES ? { dm: true, dmHomes: env.DM_HOMES } : {};
}
// 私訊時：這個人在的球團（群組裡回 null）
const dmChoice = () => (scope().dm ? scope().dmHomes || [] : null);
const DM_NO_LIST_TEXT = '私訊這裡沒有球團的名單，生通知請在你們球團的 LINE 群組打';
const DM_NO_SITE_TEXT = '我還認不出你是哪一團的，回你們球團的 LINE 群組打「功能」，裡面的網站工具就是你們團的';

// 團主在群組打「設為主群組」：之後這個群組動真的資料；私訊或群組打「主群組」：看現在哪個是主群組
async function maybeMainGroupCommand(env, event) {
    const t = String((event.message && event.message.text) || '').replace(/@可愛球經|\s+/g, '');
    if (!/^(設為主群組|這是主群組|主群組是哪個|哪個是主群組|主群組)[?？]?$/.test(t)) return null;
    const src = event.source || {};
    if (!(await isAdmin(env, src.userId))) return `只有${await adminName()}可以設定主群組`;
    const gid = src.groupId || src.roomId;
    if (/設為|這是/.test(t)) {
        if (!gid) return '要在群組裡打「設為主群組」才行';
        await env.BALL_KV.put(KV_MAIN_GROUP, gid);
        return '好，這個群組就是主群組：報名、生通知、記點都會記在這裡，網站看到的也是這邊';
    }
    const main = await env.BALL_KV.get(KV_MAIN_GROUP);
    if (!main) return '還沒認出主群組，在丹尼斯羽球團裡有人說話就會自動認出來（也可以在那裡打「設為主群組」）';
    return gid ? (gid === main ? '這個群組就是主群組（動真的資料）' : '這個群組不是主群組，這裡的報名、記點都是另外一份，不會動到丹尼斯') : '主群組已經設好了；其他群組各自一份資料';
}

async function verifyLineSignature(bodyText, signature, secret) {
    if (!signature) return false;
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(bodyText)));
    let bin = '';
    for (const b of mac) bin += String.fromCharCode(b);
    const expected = btoa(bin);
    if (expected.length !== signature.length) return false;
    let diff = 0;
    for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ signature.charCodeAt(i);
    return diff === 0;
}

// 回覆：字串＝一般文字；物件＝直接送（例如 textV2 可以 @ 人）。一次最多 5 則。
// KV 一天能寫 1,000 次（免費方案，台北早上 8 點重算）。寫滿了 put 會丟錯：
// 這些只是紀錄或快取，存不了就略過；報名、名單、記點這些真正的資料照常丟錯，讓外層老實說存不了
const SOFT_KV_RE = /^(?:(?:g|dm):[^:]+:)?(?:line_msg:|line_names$|line_pics$|line_prof_seen:|line_ai_usage:|line_ai_chime:|line_ai_recent:|line_unknown$|line_elsewhere$|line_here$)/;
function softKV(kv) {
    // 順便算這則訊息 KV 一共花多少時間（同時發的會重複算，看大概就好）
    const timed = (fn) => async (...args) => {
        const t1 = Date.now();
        try { return await fn(...args); } finally { const a = auditStore.getStore(); if (a) a.kvMs = (a.kvMs || 0) + (Date.now() - t1); }
    };
    return new Proxy(kv, { get(t, prop) {
        const f = t[prop];
        if (typeof f !== 'function') return f;
        if (prop === 'put' || prop === 'delete') return timed(async (key, ...rest) => {
            try { return await f.call(t, key, ...rest); }
            catch (e) { if (SOFT_KV_RE.test(String(key))) { console.log('kv soft write skipped', key, e && e.message); auditErr('kv-soft', e); return; } throw e; }
        });
        return timed(f.bind(t));
    } });
}
// === 一則訊息裡的 KV 讀取：讀過的先記著、常用的先一起讀（韋伶 12-27「生卡片可以快一點嗎」）===
// 一則訊息從頭到尾會把同一個 key 讀好幾次（配對表、今天的通知），每次都要等一趟 KV。
// 這一層：同一則訊息裡讀過的 key 直接用剛剛讀到的；寫過、刪過的 key 就忘掉重讀；排名單的鎖拿到之後全部忘掉重讀（別人剛改的要看得到）。
// prefetch：先把等一下一定會讀的幾個 key 一起發出去讀（一次等一趟，不是一個一個等）。順序、寫入、鎖都不動，結果跟原本一樣。
function readAhead(kv) {
    const memo = new Map();
    const read = k => { let p = memo.get(k); if (!p) { p = kv.get(k).catch(e => { memo.delete(k); throw e; }); memo.set(k, p); } return p; };
    return new Proxy(kv, { get(t, prop) {
        if (prop === 'prefetch') return keys => { for (const k of keys) if (k && !memo.has(k)) read(k).catch(() => {}); };
        if (prop === 'forget') return () => memo.clear();
        const f = t[prop];
        if (typeof f !== 'function') return f;
        if (prop === 'get') return (k, o) => {
            const type = typeof o === 'string' ? o : o && o.type;
            if (type && type !== 'text' && type !== 'json') return f.call(t, k, o);
            return read(k).then(v => (type === 'json' && v != null ? JSON.parse(v) : v));
        };
        if (prop === 'put' || prop === 'delete') return async (k, ...rest) => { memo.delete(k); try { return await f.call(t, k, ...rest); } finally { memo.delete(k); } };
        return f.bind(t);
    } });
}
// 這則訊息一進來就先一起讀的 key（一般 +1、生通知、改時間都會讀到的）
function prefetchStart(ra, event) {
    const src = (event && event.source) || {}, gid = src.groupId || src.roomId, uid = src.userId;
    ra.prefetch([GROUP_CONFIG_KV_KEY, KV_EXTRA_PLAYERS, KV_MAIN_GROUP, KV_MEMBERS, 'line_names', 'line_ai_chats', gid && `club_gid:${gid}`, uid && `line_prof_seen:${uid}`]);
}
// 知道是哪一團之後：那團的資料一起讀（球團 g:群組ID: 開頭；丹尼斯沒有前綴；其他群組、私訊不先讀）
function prefetchGroup(ra, scoped, event) {
    const src = (event && event.source) || {}, uid = src.userId;
    let p;
    if (scoped.CLUB) p = `g:${scoped.CLUB.gid}:`;
    else if (!scoped.SCOPE && (src.groupId || src.roomId)) p = '';
    else return;
    const t = taipeiToday(), m = addDays(t, 1);
    const keys = [KV_MEMBERS, noticeKey(t), noticeKey(m), CLEAR_PENDING_KEY, 'line_ignored', `line_signup_journal:${t}`, BAN_RECORDS_KV_KEY, noGameKey(t), pretimeKey(t), swapKey(t)];
    if (uid) keys.push(`line_addp_pending:${uid}`, `line_who_pending:${uid}`);
    if (scoped.CLUB) keys.push(headsKey(t));
    ra.prefetch(keys.map(k => p + k));
}
const KV_FULL_RE = /limit|exceed|quota|429|too many/i;
// 這則訊息出錯時要不要回一句：叫了球經，或看起來是指令才回；聊天就安靜
const FAIL_CMD_RE = /^(?:可愛)?球經|@可愛球經|[+＋][1-9１-９]|[-－][1１]|\+\+|名單|通知|記點|禁用|報名|取消|成團|人頭|改\s*\d|加入球員|我是/;
function failReplyText(event, e) {
    const msg = (event && event.message) || {};
    if (event.type !== 'message' || msg.type !== 'text') return null;
    const t = String(msg.text || '');
    if (!FAIL_CMD_RE.test(t) && !(msg.mention && (msg.mention.mentionees || []).some(m => m.isSelf))) return null;
    if (KV_FULL_RE.test(String((e && e.message) || e))) return '今天能存的次數用完了，這則我沒有存到 🙏 早上 8 點後再打一次';
    return '我剛剛當機了一下 😵 這則沒有做到，再打一次試試';
}

// 要送給 LINE 的訊息：文字包成 { type: 'text' }（太長截斷），卡片原樣；一次最多 5 則。
// 檢查（validate）和真的送出（reply）都用這一個，兩邊送的才會一樣（韋伶 12-27：卡片加文字送出去只剩文字，就是檢查時文字沒包）
function lineWire(textOrList) {
    return (Array.isArray(textOrList) ? textOrList : [textOrList]).filter(Boolean).slice(0, 5).map(t => typeof t === 'string' ? { type: 'text', text: t.slice(0, 4900) } : t);
}
// LINE 回的錯誤原因（哪一則、哪個欄位不對），記到後台錯誤紀錄；不記內容，卡號樣子的字也拿掉
async function lineWhy(resp) {
    try {
        const j = await resp.json();
        const parts = [j.message, ...(j.details || []).map(d => [d.property, d.message].filter(Boolean).join(' '))].filter(Boolean);
        return parts.join('；').replace(/[A-Z]{2}[0-9A-Z]{5}/g, '…').slice(0, 300);
    } catch (e) { return ''; }
}
async function lineReply(env, replyToken, textOrList) {
    const messages = lineWire(textOrList);
    const resp = await fetch('https://api.line.me/v2/bot/message/reply', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}`,
        },
        body: JSON.stringify({ replyToken, messages }),
    });
    if (!resp.ok) { const why = await lineWhy(resp); console.log('line reply failed', resp.status, why); auditErr('reply', new Error(`LINE 沒收下回覆（${resp.status}）${why ? '：' + why : ''}`)); return null; }
    // 回傳 LINE 給的 sentMessages（每則的 id）：別人「回覆」球經的話時，quotedMessageId 就是這個 id
    try { const j = await resp.json(); return (j && j.sentMessages) || []; } catch (e) { return []; }
}

// 回傳要回覆的文字；不是指令就回 null（bot 不出聲）。
async function handleLineCommand(env, rawText) {
    // 「禁用 裕生」＝「記點 裕生」，「取消禁用 裕生」＝「取消記點 裕生」（單打「禁用」還是看禁用名單）
    // 「設禁用 裕生」「解除禁用 裕生」也一樣（韋伶 12-29）
    let text = banAlias(rawText);
    // 「禁用要怎麼設」「記點怎麼用」是在問用法：交給後面的教學回答，不要當成名字去找
    if (/(怎麼|怎樣|如何)/.test(text)) return null;
    // 別的球團：「記點說明」「禁用要幾天」是在問用法，不是要記點
    { const ch = clubHelpReply(String(rawText || '').replace(/\s+/g, '')); if (ch) return ch; }
    { const aw = adminWhoReply(String(rawText || '').replace(/\s+/g, '')); if (aw) return aw; }
    if (/^(看)?(禁用|禁用名單|禁用中|記點名單|誰被禁用|誰禁用|誰在禁用)[?？]?$/.test(text.replace(/\s+/g, ''))) return await lineListBans(env);

    // 名字在前面：「富翔 設禁用 昨天」「富翔 記點」「昨天記點 富翔」（整句只有名字、動作、日期才算，韋伶 12-29）
    if (!/^(取消)?記點/.test(text)) {
        const nf = await banNameFirst(text);
        if (!nf) return null;
        text = nf;
    }
    const cancel = /^取消記點/.test(text);
    // 只有單打「記點」才提示格式
    if (/^(取消)?記點$/.test(text)) {
        return cancel
            ? '要取消誰？請打「取消記點 名字」，例如「取消記點 裕生」'
            : '要記誰？請打「記點 名字」，例如「記點 裕生」（可加日期，例如「記點 裕生 12/21」，也可以用卡號）';
    }

    const players = await loadSitePlayers();
    // 日期另外拿出來（「昨天」「前天」「12/28」「12月28日」），不要當成名字
    const toks = banSplit(text.replace(/^(取消)?記點/, '')).split(/[\s,，、]+/).filter(Boolean);
    const dateToks = toks.filter(t => BAN_DATEISH_RE.test(t));
    const rest = toks.filter(t => !BAN_DATEISH_RE.test(t)).join(' ');
    if (!rest) return cancel ? '要取消誰？請打「取消記點 名字」，例如「取消記點 裕生」' : '要記誰？請打「記點 名字 日期」，例如「記點 裕生 昨天」或「記點 裕生 12/21」';
    const { cards, lines: problems, any, sound } = resolveTargets(rest, players, await loadPinyin());
    const soundNote = card => sound[card] ? `（「${sound[card]}」照讀音對到${fullNameOf(players.find(p => cardOf(p.id) === card))}）` : '';
    // 「記點了嗎」這種聊天：什麼都對不到就不出聲
    if (!any) return null;
    if (cards.length === 0) return problems.join('\n');

    const records = await loadBanRecords(env);
    const today = taipeiToday();
    const lines = [...problems];

    if (cancel) {
        for (const card of cards) {
            const idx = findLastIndex(records, r => cardOf(r.playerId) === card && r.availDate > today);
            if (idx === -1) { const p = players.find(x => cardOf(x.id) === card); lines.push(`${p ? p.label : card}：目前沒有禁用中的紀錄`); continue; }
            const [removed] = records.splice(idx, 1);
            lines.push(`已取消 ${removed.playerLabel} 的記點${soundNote(card)}`);
        }
        await saveBanRecords(env, records);
        return lines.join('\n');
    }

    // 日期看不懂（「明天」「上週五」）或寫了兩個：先問，不記（以前會照記成今天，韋伶 12-29）
    const banDate = dateToks.length === 1 ? banDateOf(dateToks[0], today) : dateToks.length ? null : today;
    if (!banDate) {
        const who = shortName((players.find(p => cardOf(p.id) === cards[0]) || {}).label || cards[0]);
        const y = addDays(today, -1), md = `${Number(y.slice(5, 7))}/${Number(y.slice(8))}`;
        return `${dateToks.length > 1 ? '日期寫了兩個' : `「${dateToks[0]}」我看不懂是哪一天`}，這次沒有記點。請打「記點 ${who} 昨天」或「記點 ${who} ${md}」`;
    }
    const availDate = addDays(banDate, cfg().banDays);
    let changed = false;
    for (const card of cards) {
        const player = players.find(p => cardOf(p.id) === card);
        // 名單有抓到卻找不到這張卡 → 多半是打錯，不記。名單抓不到時才只用卡號記。
        if (!player && players.length > 0) { lines.push(`網站名單裡找不到 ${card}，沒有記點，請確認卡號`); continue; }
        const label = player ? `${player.label}（${card}）` : card;
        const active = records.find(r => cardOf(r.playerId) === card && r.availDate > today);
        if (active) { lines.push(`${label} 已經在禁用中，${fmtMD(active.availDate)} 可再用${soundNote(card)}`); continue; }
        records.push({
            id: `${Date.now()}${lines.length}`,
            playerId: player ? player.id : card,
            playerLabel: player ? player.label : card,
            banDate,
            availDate,
            source: 'line',
        });
        changed = true;
        lines.push(`已記點，設成禁用：${label}，${fmtMD(availDate)} 起可再用${soundNote(card)}`);
    }
    if (changed) await saveBanRecords(env, records);
    return lines.join('\n');
}

// 把「裕生 仁武 12/21」「CK17678」這種字串換成卡號。
// 回傳 cards（對到的卡號）、lines（對不到或有好幾位同名時要回覆的話）、any（是否看起來像在指名誰）
function resolveTargets(rest, players, py = null) {
    const cards = [];
    const lines = [];
    const sound = {}; // 卡號 → 照讀音對到時使用者打的字
    let any = false;
    let tokens = String(rest).split(/[\s,，、]+/).filter(Boolean).filter(t => !/^\d{1,2}\/\d{1,2}$/.test(t));
    // 從通知複製的「XJ12A34 TOM 123」：有卡號時，後面的末三碼不是名字
    if (tokens.some(t => /^[A-Za-z]{2}[0-9A-Za-z]{5}$/.test(t))) tokens = tokens.filter(t => !/^\d{3}$/.test(t));
    for (const raw of tokens) {
        const cardMatch = raw.match(/^([A-Za-z]{2}[0-9A-Za-z]{5})$/);
        if (cardMatch) { any = true; cards.push(cardMatch[1].toUpperCase()); continue; }
        const { matches, bySound } = findPlayersByName(raw, players, py);
        if (matches.length === 1) { any = true; cards.push(cardOf(matches[0].id)); if (bySound) sound[cardOf(matches[0].id)] = raw; continue; }
        if (matches.length > 1) {
            any = true;
            lines.push(`「${raw}」有 ${matches.length} 位：${matches.map(p => `${p.label}（${String(p.id).slice(7).replace(/[0-9\s]+/g, '')}）`).join('、')}，請打中文名`);
            continue;
        }
        // 短短的又不像聊天語助詞，多半是打錯名字
        if (raw.length <= 4 && !/[了嗎呢吧啊喔耶哦啦嘛囉]/.test(raw)) { any = true; lines.push(`找不到「${raw}」，請確認名字`); }
    }
    return { cards: [...new Set(cards)], lines, any, sound };
}

// === 記點的講法（韋伶 12-29：「富翔 設禁用 昨天」沒反應、「記點 富翔 昨天」記成今天）===
// 開頭的別名：「禁用 X」「設禁用 X」「設定禁用 X」「加入禁用名單 X」＝記點；「取消禁用 X」「解除禁用 X」「解禁 X」＝取消記點
function banAlias(raw) {
    return String(raw || '').trim()
        .replace(/^(取消禁用|解除禁用|解禁)(?=\s*\S)/, '取消記點')
        .replace(/^(設定?[成為]?禁用|加[入進]禁用)(名單)?(?=\s*\S)/, '記點')
        .replace(/^禁用(?!\s*(名單|中|的|了|嗎|[?？]|$))(?=\s*\S)/, '記點');
}
const BAN_VERB_RE = /(取消記點|取消禁用|解除禁用|解禁|設定?[成為]?禁用(?:名單)?|加[入進]禁用(?:名單)?|記點|禁用)/g;
const BAN_DAY_WORDS = { 今天: 0, 今日: 0, 昨天: 1, 昨日: 1, 前天: 2 };
// 看起來是日期的字：看得懂的（今天、昨天、前天、12/28、12月28日）和看不懂的（明天、大前天、上週五）都算，不會被當成名字
const BAN_DATEISH_RE = /^(大前天|大後天|今天|今日|昨天|昨日|前天|明天|明日|後天|[上這下]?個?(週|星期|禮拜)[一二三四五六日天]|\d{1,2}[\/／.\-月]\d{1,2}[日號]?|\d{1,2}[日號])$/;
function banSplit(s) {
    return String(s || '').replace(/(大前天|大後天|今天|今日|昨天|昨日|前天|明天|明日|後天|[上這下]?個?(?:週|星期|禮拜)[一二三四五六日天])/g, ' $1 ')
        .replace(/(\d{1,2}[\/／]\d{1,2}|\d{1,2}月\d{1,2}[日號]?)/g, ' $1 ');
}
function banDateOf(tok, today) {
    if (tok in BAN_DAY_WORDS) return addDays(today, -BAN_DAY_WORDS[tok]);
    const m = String(tok).match(/^(\d{1,2})[\/／.\-月](\d{1,2})[日號]?$/);
    return m ? parseMonthDay(`${m[1]}/${m[2]}`, today) : null;
}
// 名字在前面的講法：拆成動作、日期、其他字；問句、「被」、聊天都不算
function banNameFirstShape(text) {
    const t = String(text || '').trim().replace(/[。!！~～]+$/, '');
    if (!t || t.length > 30 || /[?？嗎呢吧]|被|為什麼|是不是|有沒有|誰|怎麼|如何|要不要|會不會|了$/.test(t)) return null;
    const toks = banSplit(t.replace(BAN_VERB_RE, ' $1 ')).split(/[\s,，、]+/).filter(Boolean);
    const verbs = toks.filter(x => new RegExp('^' + BAN_VERB_RE.source + '$').test(x));
    if (verbs.length !== 1 || new RegExp('^' + BAN_VERB_RE.source + '$').test(toks[0])) return null;
    const dates = toks.filter(x => BAN_DATEISH_RE.test(x));
    const names = toks.filter(x => x !== verbs[0] && !BAN_DATEISH_RE.test(x));
    if (!names.length) return null;
    return { cancel: /^(取消|解除|解禁)/.test(verbs[0]), dates, names };
}
// 每個名字都要剛好對到一位（只比字，不比讀音）才當成記點；有一個對不到就當聊天，不出聲
async function banNameFirst(text) {
    const p = banNameFirstShape(text);
    if (!p) return null;
    const players = await loadSitePlayers();
    for (const n of p.names) {
        if (/^[A-Za-z]{2}[0-9A-Za-z]{5}$/.test(n)) continue;
        if (findPlayersByName(n, players, null).matches.length !== 1) return null;
    }
    return (p.cancel ? '取消記點 ' : '記點 ') + p.names.join(' ') + (p.dates.length ? ' ' + p.dates.join(' ') : '');
}

async function lineListBans(env) {
    const today = taipeiToday();
    const active = (await loadBanRecords(env)).filter(r => r.availDate > today);
    if (active.length === 0) return '目前沒有禁用中的卡';
    // 依可用日期分組，一天一行：「12/23（週三）可用：富翔、宇溢」
    const byDay = {};
    for (const r of active) {
        const name = shortName(r.playerLabel || cardOf(r.playerId));
        (byDay[r.availDate] = byDay[r.availDate] || []);
        if (!byDay[r.availDate].includes(name)) byDay[r.availDate].push(name);
    }
    const count = new Set(active.map(r => cardOf(r.playerId))).size;
    return `目前禁用 ${count} 張：\n` + Object.keys(byDay).sort().map(d => `${fmtMD(d)}可用：${byDay[d].join('、')}`).join('\n');
}

// 「裕生 Victor（CK17658）」→「裕生」：拿掉卡號，只留第一個名字，訊息比較好讀
function shortName(label) {
    const clean = String(label || '').replace(/[（(]\s*[A-Z]{2}[0-9A-Z]{5}\s*[)）]/gi, '').trim();
    return clean.split(/\s+/)[0] || clean;
}

async function loadBanRecords(env) {
    const raw = await env.BALL_KV.get(BAN_RECORDS_KV_KEY);
    return raw ? JSON.parse(raw) : [];
}

async function saveBanRecords(env, records) {
    await env.BALL_KV.put(BAN_RECORDS_KV_KEY, JSON.stringify(records));
}

// === bot 自動加的新球員 ===
// 有人貼的名單裡有網站上沒有的卡號（例如「CK17812林杰凱808」），bot 先把他存在 KV line_extra_players，
// 網站和 bot 都會把他當成球員（網站放在板凳）；英文名會問團主。要正式寫進 index.html 再請人改網站。
const KV_EXTRA_PLAYERS = 'line_extra_players';
const KV_ENG_PENDING = 'line_eng_pending';
let EXTRA_PLAYERS = [];
// 球團用自己那份新球員；主群組用 EXTRA_PLAYERS
function currentExtras() {
    const s = scope();
    return (s.club ? s.extras : EXTRA_PLAYERS) || [];
}
const nickList = s => String(s || '').split(/[,，、]/).map(x => x.trim()).filter(Boolean);
function withExtraPlayers(players) {
    if (!players.length && !scope().club) return players; // 讀不到網站時不要只剩新球員
    // nickOnly：名字和卡號寫在網站程式裡的人（丹尼斯），後台只幫他多加綽號
    const more = new Map(currentExtras().filter(p => p && p.nickOnly && p.id).map(p => [cardOf(p.id), nickList(p.nick)]));
    if (more.size) players = players.map(p => (more.has(cardOf(p.id)) ? { ...p, nicks: [...new Set([...p.nicks, ...more.get(cardOf(p.id))])] } : p));
    const have = new Set(players.map(p => cardOf(p.id)));
    const extra = currentExtras().filter(p => p && p.id && !p.nickOnly && !have.has(cardOf(p.id)))
        .map(p => ({ id: p.id, label: p.label, headCard: false, nicks: String(p.nick || '').split(/[,，、]/).map(x => x.trim()).filter(Boolean), extra: true }));
    return [...players, ...extra];
}

// 球團的名單（setup.html 填的，存在那團的 KV）
function clubRosterPlayers() {
    return (scope().roster || []).map(p => ({ id: p.id, label: p.label, headCard: !!p.headCard, nicks: String(p.nick || '').split(/[,，、]/).map(x => x.trim()).filter(Boolean) }));
}

async function loadSitePlayers() {
    if (scope().club) return withExtraPlayers(clubRosterPlayers());
    // 不認得的人私訊：不給丹尼斯的名單（不然生通知、找名字會露出丹尼斯的卡號；韋伶 12-28）
    if (scope().sandbox) return [];
    return withExtraPlayers((await loadMainRoster()).players);
}

// === 主群組名單在 KV 的那一份（韋伶 12-27：先複製一份，網站不動）===
// main_roster = { v: 1, at, n, players: [跟 index.html 一模一樣的欄位和順序], times, sum }。sum 是內容的雜湊，少人、改壞都對不上。
// 平常讀這一份。每個 Worker 最多一分鐘跟網站比一次，比完一分鐘內直接用記在記憶體的，不再讀：
//   一樣 → 用 KV；網站讀不到或名單怪怪的 → 用 KV；不一樣 → 以網站為準，並把 KV 更新成跟網站一樣。
//   KV 沒有、壞掉、讀不到 → 跟以前一樣讀網站，再補寫一份。
// 只給球經自己用，API（/roster、/group-config…）不回傳這一份。
const KV_MAIN_ROSTER = 'main_roster';
const MAIN_ROSTER_CHECK_MS = 60e3;          // 比過之後（或網站讀不到時），多久再比一次
const MAIN_ROSTER_WAIT_MS = 2500;           // 手上有 KV 那份時，最多等網站多久
const MAIN_ROSTER_WRITE_GAP_MS = 10 * 60e3; // 兩次寫入至少隔這麼久（KV 一天只能寫 1,000 次）
let mainRosterSeen = { copy: null, state: '', until: 0 }, mainRosterWrote = 0;
const mainRosterTold = new Map();

function tellRoster(msg) {
    const now = Date.now();
    if (!auditStore.getStore() || now - (mainRosterTold.get(msg) || 0) < 3600e3) return; // 同一件事一小時記一次就好
    mainRosterTold.set(msg, now);
    auditErr('roster', msg);
}
const rosterSum = (players, times) => sha256Hex(JSON.stringify([players, times]));
const botPlayer = p => ({ id: p.id, label: p.label, headCard: !!p.headCard, nicks: String(p.nick || '').split(/[,，、]/).map(x => x.trim()).filter(Boolean) });

// 讀 KV 那份並檢查；{ copy } 或 { why: 'none' | 'bad' | 'fail' }
async function readMainRoster(env) {
    let raw;
    try { raw = await env.BALL_KV.get(KV_MAIN_ROSTER); } catch (e) { tellRoster('KV 的名單讀不到，先用網站的'); return { why: 'fail' }; }
    if (!raw) return { why: 'none' };
    try {
        const c = JSON.parse(raw);
        if (c && c.v === 1 && Array.isArray(c.players) && c.players.length > 0 && c.n === c.players.length && Array.isArray(c.times) && c.sum === await rosterSum(c.players, c.times)) return { copy: c };
    } catch (e) { /* 不是 JSON，當成壞掉 */ }
    tellRoster('KV 的名單不完整，先用網站的');
    return { why: 'bad' };
}

// 網站的 index.html：players、times 是一直以來的讀法；full 是可以存進 KV 的完整內容（有一個字看不懂就是 null）
async function fetchMainSite() {
    try {
        const resp = await fetch(cfg().siteUrl + 'index.html', { cf: { cacheTtl: 300 } });
        if (!resp.ok) return null;
        const html = await resp.text();
        const tm = html.match(/const times = \[([^\]]*)\]/);
        const times = tm ? [...tm[1].matchAll(/"(\d{2}:\d{2})"/g)].map(m => m[1]) : [];
        const players = parsePlayersFromHtml(html);
        const start = html.indexOf('const players = ['), block = start < 0 ? '' : html.slice(start, html.indexOf('];', start));
        const full = fullRosterFromBlock(block.slice('const players = ['.length));
        const ok = full && times.length > 0 && JSON.stringify(full.map(botPlayer)) === JSON.stringify(players);
        return { players, times, whole: players.length > 0 && (block.match(/\bid:/g) || []).length === players.length, full: ok ? full : null };
    } catch (e) {
        return null;
    }
}
function fullRosterFromBlock(block) {
    const out = [], cards = new Set();
    const rest = block.replace(/^\s*\/\/.*$/gm, '').replace(/\{\s*id:\s*"([^"\\]+)"\s*,\s*label:\s*"([^"\\]+)"((?:\s*,\s*(?:nick:\s*"[^"\\]*"|bench:\s*true|headCard:\s*true))*)\s*,?\s*\}/g, (all, id, label, more) => {
        const p = { id, label }, nick = more.match(/nick:\s*"([^"]*)"/);
        if (nick) p.nick = nick[1];
        if (/bench:/.test(more.replace(/"[^"]*"/g, ''))) p.bench = true;
        if (/headCard:/.test(more.replace(/"[^"]*"/g, ''))) p.headCard = true;
        out.push(p); cards.add(cardOf(id));
        return '';
    });
    return !/[^\s,]/.test(rest) && out.length && cards.size === out.length && out.every(p => /^[A-Z]{2}[0-9A-Z]{5}/.test(p.id)) ? out : null;
}

// force＝後台要看現在的狀況：不管剛剛有沒有比過，都重比一次
async function loadMainRoster(force) {
    const env = scope().raw, now = Date.now();
    const useCopy = (copy, state) => {
        mainRosterSeen = { copy, state, until: now + MAIN_ROSTER_CHECK_MS };
        return fromCopy(copy, state);
    };
    const fromCopy = (copy, state) => ({ players: copy.players.map(botPlayer), times: [...copy.times], state, n: copy.n, at: copy.at });
    if (!force && mainRosterSeen.copy && now < mainRosterSeen.until) return fromCopy(mainRosterSeen.copy, mainRosterSeen.state);
    // KV 和網站同時讀，所以不會比以前慢
    const siteP = fetchMainSite();
    const { copy, why } = env ? await readMainRoster(env) : { why: 'none' };
    let timer;
    const site = copy ? await Promise.race([siteP, new Promise(r => { timer = setTimeout(() => r(null), MAIN_ROSTER_WAIT_MS); })]) : await siteP;
    clearTimeout(timer);
    if (!site) return copy ? useCopy(copy, 'site-down') : { players: [], times: [], state: 'nothing', why };
    // 網站的名單讀不完整，或一下少了三分之一以上的人：多半是改壞了，先用 KV 那份
    if (copy && (!site.whole || site.players.length * 3 < copy.n * 2)) {
        tellRoster('網站的名單不完整或少了很多人，先用 KV 的');
        return useCopy(copy, 'site-odd');
    }
    mainRosterSeen = { copy: null, state: '', until: 0 };
    const fromSite = (state, n) => ({ players: site.players, times: site.times, state, n, why });
    if (!site.full) { tellRoster('網站的名單有看不懂的寫法，沒有複製到 KV'); return fromSite('odd-format'); }
    const sum = await rosterSum(site.full, site.times);
    if (copy && copy.sum === sum) return useCopy(copy, 'same');
    // 不一樣或還沒有：這次用網站的，順便寫一份新的
    if (!env || env.BALL_KV.dry || now - mainRosterWrote < MAIN_ROSTER_WRITE_GAP_MS || (copy && now - copy.at < MAIN_ROSTER_WRITE_GAP_MS)) return fromSite('wait', site.full.length);
    mainRosterWrote = now;
    try {
        await kvPutJson(env, KV_MAIN_ROSTER, { v: 1, at: now, n: site.full.length, players: site.full, times: site.times, sum });
        return fromSite('wrote', site.full.length);
    } catch (e) {
        tellRoster('名單複製到 KV 沒成功，先用網站的');
        return fromSite('wait', site.full.length);
    }
}

function parsePlayersFromHtml(html) {
    const start = html.indexOf('const players = [');
    if (start === -1) return [];
    const end = html.indexOf('];', start);
    const block = html.slice(start, end);
    const players = [];
    for (const m of block.matchAll(/id:\s*"([^"]+)"\s*,\s*label:\s*"([^"]+)"([^}]*)\}/g)) {
        // nick: "奧斯卡"（逗號分隔可以放好幾個）：群組裡的綽號，打綽號也認得
        const nick = (m[3].match(/nick:\s*"([^"]*)"/) || [])[1] || '';
        players.push({ id: m[1], label: m[2], headCard: /headCard:\s*true/.test(m[3]), nicks: nick.split(/[,，、]/).map(x => x.trim()).filter(Boolean) });
    }
    return players;
}

// 卡號 = playerId 前 7 碼（例如 CK17678廖顯德467 → CK17678）
function cardOf(playerId) {
    return String(playerId || '').slice(0, 7).toUpperCase();
}

function taipeiToday() {
    const sc = scopeStore.getStore();
    if (sc && sc.today) return sc.today; // 預覽明天的通知時，把「今天」當成明天
    return new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
}

function addDays(dateStr, n) {
    const d = new Date(dateStr + 'T00:00:00Z');
    d.setUTCDate(d.getUTCDate() + n);
    return d.toISOString().slice(0, 10);
}

// 「12/21」→ 今年的日期；如果比今天晚超過 30 天，當成去年（例如 1 月初打 12/31）。
function parseMonthDay(text, today) {
    const m = text.match(/(?:^|[^\d])(\d{1,2})\/(\d{1,2})(?!\d)/);
    if (!m) return null;
    const month = Number(m[1]), day = Number(m[2]);
    if (month < 1 || month > 12 || day < 1 || day > 31) return null;
    let year = Number(today.slice(0, 4));
    let candidate = `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
    if (candidate > addDays(today, 30)) {
        year -= 1;
        candidate = `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
    }
    return candidate;
}

function fmtMD(dateStr) {
    const d = new Date(dateStr + 'T00:00:00Z');
    const wd = ['日', '一', '二', '三', '四', '五', '六'][d.getUTCDay()];
    return `${d.getUTCMonth() + 1}/${d.getUTCDate()}（週${wd}）`;
}

function findLastIndex(arr, fn) {
    for (let i = arr.length - 1; i >= 0; i--) if (fn(arr[i])) return i;
    return -1;
}

async function updateBallStock(env, body, origin) {
    const { player, remaining } = body;
    if (!player || remaining === undefined || remaining === null) {
        return jsonResp({ success: false, error: '缺少必要欄位（player, remaining）' }, origin, 400);
    }
    if (Number(remaining) < 0) {
        return jsonResp({ success: false, error: '剩餘數不能為負數' }, origin, 400);
    }
    const data = await loadInventoryData(env);
    data.inventoryLogs.push({
        player,
        remaining: Number(remaining),
        date: new Date().toISOString(),
        source: 'manual',
    });
    await saveInventoryData(env, data);
    return jsonResp({ success: true }, origin);
}

// === LINE 秘書：報名（+1）、貼圖登記、LINE 帳號綁定 ===
// 群組裡：
//   +1、++、我也+1         → 自己報名今天
//   打球嗎、打球不？       → 開團的人也算 +1（要先綁定才知道是誰；沒綁定的會在網站上顯示 LINE 名字，團主可以在網站綁定）
//   Will 也+1、德謙+1      → 幫網站名單裡的那個人報名
//   -1、我-1               → 取消自己今天的報名
//   富翔-1                 → 取消那個人今天的報名（誰報的都取消）
//   登記過的貼圖           → 算 +1
//   報名名單、打球名單、名單 → 列出今天報名的人
// LINE 帳號 ↔ 球員的對應由團主在網站上配對（POST /line-signups/bind），配一次就記住。
// 團主自己要先綁：私訊 bot 打「我是 韋伶」或「我是 CK17671」（只有這張卡還沒被綁過時才有效）。
// 大家都可以：長按貼圖「回覆」打「算+1」或「算開團」 → 以後傳這張貼圖的人算報名；「取消貼圖」反過來
// 只有團主（ADMIN_CARDS 裡的卡綁定的 LINE 帳號）能做：
//   重新生通知                 → 今天的通知全部重排（「生通知」大家都可以打，見下面 buildNotice）
// 時間＋場地的回覆（730a、6:30 b、19:30 A）是搶到場地的回報，不算報名。
// bot 不會主動發訊息，只在指令時回覆（回覆不算 LINE 免費額度）。
// 團主的卡號在 DEFAULT_GROUP_CONFIG.adminCards；別的球團在那團的設定頁填
const KV_MEMBERS = 'line_members';   // { userId: { playerId, label } }
const KV_NAMES = 'line_names';       // { userId: LINE 顯示名稱 }
const KV_STICKERS = 'line_stickers'; // 算 +1 的貼圖 [{ packageId, stickerId }]
// 每則訊息、每筆報名各存一個 key（同時有很多人 +1 也不會互相蓋掉）：
//   line_msg:<訊息id>              → { userId, type, packageId, stickerId }，3 天後自動刪，給「回覆」指令查是誰、哪張貼圖
//   line_signup:<日期>:<報名id>    → 值是空的，資料放在 metadata：{ id, userId, playerId?, label?, displayName?, rawName?, via, at }，14 天後自動刪
const MSG_TTL = 3 * 86400;
const SIGNUP_TTL = 14 * 86400;
// 開團問句也算 +1：打球嗎、今天有人要打嗎、有沒有人要打球、今晚打嗎、要打嗎
const OPENER_RE = /^(今天|今晚|晚上)?(有沒有人|有人|大家)?(要|想)?打(球)?(嗎|不|嘛|ㄇ|沒|否)[?？!！~～]*$|^(今天|今晚|晚上)?有沒有人(要|想)?打(球)?[?？!！~～]*$|^(今天|今晚|晚上)?(要)?打不打(球)?[?？!！~～]*$/;
// 「我今天++」「我今天可能也可以+1」「我也要+1」：+1 前面只有這些字就是本人報名，不是幫叫「我今天」的人報名
const SELF_FILLER_RE = /^(我|今天|今晚|晚上|也|都|可能|應該|可以|會|要|去|來|有|打|算|一個|ok|好|那|那我|欸|喔|啦|吧|~|～|!|！|,|，|。)*$/i;
// 「我今天-1」「今天先-1」「我今天不行-1」
const SELF_MINUS_FILLER_RE = /^(我|今天|今晚|晚上|也|先|可能|應該|不行|不打|不能|沒辦法|要|算|了|喔|啦|吧|抱歉|sorry|,|，|。|~|～)*$/i;
// 看報名名單：報名名單、打球名單、名單、今天名單、誰報名、誰要打、誰+1
// 「我今天不打了」「我先不去了」「今天請假」：自己取消（只有已經報名的人才會被取消）
const NATURAL_MINUS_RE = /^(我)?(今天|今晚|晚上)?(先|還是)?(不打|不去|不來|不行|不能打|不能去|沒辦法打|沒辦法去|請假)(了|啦|喔|囉)?[,，]?(抱歉|sorry|不好意思|歹勢)?[!！~～。]*$/i;
// 只打「我不行」：不直接取消（韋伶 12-28「我不行 不要反應或是問他是要減一嗎」）。那天有報名才問一句、附「對，取消」，
// 群組裡只有本人按才算，本人接著打「對」或「-1」也算；沒回就不動、不追問。「我不行了」「我不行啦」這種口氣當聊天不出聲
const NOT_OK_ONLY_RE = /^(我)?(今天|今晚|晚上)?(先|還是)?不行[,，]?(抱歉|sorry|不好意思|歹勢)?[!！~～。]*$/i;
const NOT_OK_CHAT_RE = /^(我)?(今天|今晚|晚上)?(先|還是)?不行(了|啦|喔|囉)/;
// 「今天請假」「我請假」「明天請假」也先問（韋伶 12-28「今天請假要問」：可能是工作請假）；「我今天請假在家」這種長句不出聲
const LEAVE_ONLY_RE = /^(我)?(今天|今晚|晚上|明天)?(我)?(先|要)?請假(了|啦|喔|囉)?[,，]?(抱歉|sorry|不好意思|歹勢)?[!！~～。]*$/i;
const MINUS_ASK_MS = 10 * 60 * 1000;
const MINUS_YES_RE = /^(對|對啊|對阿|對的|對呀|是|是的|是啊|嗯|嗯嗯|沒錯|對取消|對,取消|對，取消)[!！~～。]*$/;
async function askMinus(env, event, userId, groupId, day) {
    const today = taipeiToday(), d = day || today, tmr = d !== today;
    if (!(await userSignedOn(env, userId, d))) return null; // 沒報名：當聊天
    await chatMetaSet(env, event, `minusask:${userId}`, { day: d, asked: today }, MINUS_ASK_MS).catch(() => {});
    const who = (await tapName(env, userId, groupId || '')) || '你';
    const q = `${who}是要取消${tmr ? '明天' : '今天'}的報名嗎？要取消就點「對，取消」或打「-1」${groupId && who !== '你' ? `（只有${who}按才算）` : ''}`;
    const said = tmr ? '明天-1' : '今天-1';
    return regQuick(q, [['對，取消', said, ...(groupId ? [`minus|${userId}|${tmr ? 'tmr' : 'today'}|${today}`] : [])]]);
}
// 「對，取消」按鈕：別人按的、前一天的
async function minusAskPostback(env, event) {
    const p = String((event.postback || {}).data || '').split('|');
    const src = event.source || {}, uid = src.userId || '', gid = src.groupId || src.roomId || '';
    const owner = p[1] || '';
    if (owner && owner !== uid) {
        if (gid && uid && await helpTapRepeat(env, event, `minus|${owner}`, 10 * 60 * 1000)) return null;
        const who = gid ? await tapName(env, uid, gid) : '';
        const asked = gid ? await tapName(env, owner, gid) : '';
        return `${who ? who + '，' : ''}這是問${asked || '別人'}的，你點了不算；要取消自己的打「-1」`;
    }
    return '這個按鈕過期了，要取消就打「-1」';
}
// 「算我一個」「加我」「我要打」「我也要打」：自己報名
const NATURAL_PLUS_RE = /^(那)?(也)?(算我(一個|一份)?|加我(一個)?|\+我|我(也)?((要|會|可以)(打|去|來)|打)(球)?)(～|~|!|！|喔|啦|吧)*$/;
// 「晚到+1」「7點後+1」「晚點+1」「下班+1」：+1 前面講的是時間，不是人名
const LATE_PREFIX_RE = /^(我)?(也)?(會|可能|應該)?(晚(點|一點|些)?(到|來)?|遲到|\d{1,2}(點|:\d{2})(半)?(多)?(後|以後|前|到|來|才到)?|下班(後)?(才)?(到|來)?)$/;
// 叫名字跟球經講謝謝、早安（沒有 @）：回一句
const THANKS_RE = /^(謝謝|謝啦|感謝|3q|thx|thanks|早安|晚安|午安|辛苦了|你好可愛|好可愛|好棒|太強了|愛你)?(可愛)?球經(你)?(好)?(謝謝|謝啦|感謝|3q|早安|晚安|午安|辛苦了|可愛|好可愛|好棒|太強了|愛你)?[!！~～❤️🥰😍👍]*$/i;
const THANKS_WORDS_RE = /^(謝謝|謝啦|感謝|3q|thx|thanks|早安|晚安|午安|辛苦了|你好可愛|好可愛|好棒|太強了|愛你|厲害)(你)?[!！~～❤️🥰😍👍]*$/i;
const CUTE_THANKS = [
    '不客氣～ 🥰',
    '嘿嘿 有幫上忙就好 😊',
    '球經隨時待命 🫡',
    '應該的應該的 🏸',
];
const CUTE_SHY = [
    '欸嘿 被誇了 ☺️',
    '你也很可愛啊 😳',
    '收到愛心 💕 一起打球吧',
    '害羞 🙈',
];
// 看對方講什麼回什麼：早安回早安、謝謝回不客氣、誇獎回害羞
function cuteThanks(compact) {
    const c = String(compact || '').replace(/^@?(可愛)?球經/, '').replace(/(可愛)?球經$/, '');
    if (/^(你好|妳好|哈囉|嗨|hi|hello)/i.test(c)) return pickOne(['你好呀～ 👋 今天要打球嗎？', '嗨嗨 😊 有事叫我喔', '哈囉～ 球經在這裡 🏸']);
    compact = c || compact;
    if (/早安/.test(compact)) return pickOne(['早安～ ☀️ 今天要打球嗎？', '早呀 😊', '早安 🏸 今天也要元氣滿滿']);
    if (/午安/.test(compact)) return pickOne(['午安～ 🍱', '午安 😊 吃飽了嗎']);
    if (/晚安/.test(compact)) return pickOne(['晚安 🌙 好好休息', '晚安～ 明天見 👋']);
    if (/可愛|好棒|太強|愛你|厲害/.test(compact)) return pickOne(CUTE_SHY);
    return pickOne(CUTE_THANKS);
}
const CUTE_LATE = [
    '晚點到沒關係，慢慢來 🚗',
    '晚到也歡迎 😊',
    '路上小心，等你喔 🏸',
];
// 「明天名單」「明天 名單」「名單 明天」「明天的報名名單」「明天幾個人」「明天誰要打」：看明天的報名（不用 AI）
const TOMORROW_LIST_RE = /^(看)?明天(的)?(報名|打球)?名單(呢)?[?？]?$|^(報名|打球)?名單明天(的)?[?？]?$|^明天(的)?(人數|幾個人|幾人|幾位|多少人)(了|呢|啊)?[?？]*$|^明天(有)?誰(報名|要打|要打球|\+1|會來|來)?(了|呢|啊)?[?？]?$/;
const LIST_SIGNUPS_RE = /^(看)?(今天|今晚)?(的)?(報名|打球)?名單(呢)?[?？]?$|^(今天|今晚|現在|目前)?(的)?(人數|幾個人|幾人|幾位|多少人)(了|呢|啊)?[?？]*$|^(今天|今晚)?誰(有)?(報名|要打|要打球|\+1|會來|來)(了|呢|啊)?[?？]?$|^(今天|今晚)?有誰(報名|要打|要打球|\+1|會來|來)?(了|呢|啊)?[?？]?$|^(今天|今晚)誰(了|呢|啊)?[?？]?$/;
// === 星期幾、日期報名（韋伶 12-29「一週內都記」：UC 的 Carol 週二打「週三+1，週四+1」）===
// 「週三+1」「星期四-1」「禮拜五+1」「12/31+1」「1月2日+1」「31號+1」「小明 週四+1」：今天起一週內（今天～第 6 天）的都記在那天，
// 到那天就是那天的名單。剛好是今天就是今天、是明天就是明天。超過一週、已經過了、看不懂的日子：不記，回一句。
// 一則裡只有一個日子才算（「本週打球改週三或週四」是聊天）；名單上真的有人叫這個名字，人名優先。
const DAY_EXPR_SRC = '(?:(下|這|本)個?)?(?:週|周|星期|禮拜|拜)([一二三四五六日天1-7])|(\\d{1,2})[/／](\\d{1,2})(?!\\d)|(?:(\\d{1,2})月)?(\\d{1,2})[日號号]';
const DAY_EXPR_ALL = new RegExp(DAY_EXPR_SRC, 'g');
const DAY_AHEAD_MAX = 6; // 今天起第 6 天（一週內）
function wdIndexMon(dateStr) { return (new Date(dateStr + 'T00:00:00Z').getUTCDay() + 6) % 7; } // 週一 0 … 週日 6
function dayOfMonthDay(month, d, today) {
    const y0 = Number(today.slice(0, 4));
    let best = null;
    for (const y of [y0 - 1, y0, y0 + 1]) {
        const s = `${y}-${String(month).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
        const dt = new Date(s + 'T00:00:00Z');
        if (isNaN(dt) || dt.getUTCMonth() + 1 !== month || dt.getUTCDate() !== d) return null; // 2/30 這種沒有的日子
        const diff = Math.round((dt - new Date(today + 'T00:00:00Z')) / 86400000);
        if (!best || Math.abs(diff) < Math.abs(best.diff)) best = { date: s, diff };
    }
    return best;
}
// 一個日子的字 → { date, diff } 或 { bad }
function resolveDayExpr(m, today) {
    if (m[2]) {
        const idx = '一二三四五六'.indexOf(m[2]) >= 0 ? '一二三四五六'.indexOf(m[2]) : /[日天7]/.test(m[2]) ? 6 : Number(m[2]) - 1;
        const w0 = wdIndexMon(today);
        let diff;
        if (m[1] === '下') diff = 7 - w0 + idx;
        else if (m[1]) { diff = idx - w0; if (diff < 0) return { bad: 'past' }; }
        else diff = (idx - w0 + 7) % 7;
        return { date: addDays(today, diff), diff };
    }
    const month = Number(m[3] || m[5] || 0), d = Number(m[4] || m[6]);
    if (!month) { // 「31號」：這個月的，過了就是下個月的
        const t = new Date(today + 'T00:00:00Z');
        const mo = d >= t.getUTCDate() ? t.getUTCMonth() + 1 : (t.getUTCMonth() + 1) % 12 + 1;
        return dayOfMonthDay(mo, d, today) || { bad: 'invalid' };
    }
    if (month < 1 || month > 12) return { bad: 'invalid' };
    return dayOfMonthDay(month, d, today) || { bad: 'invalid' };
}
function dayExprsIn(s) { return [...String(s).matchAll(DAY_EXPR_ALL)]; }
// 這句話裡唯一的一個日子（名單上有人叫這個名字的不算）：{ expr, date, diff } / { expr, bad } / null
async function dayExprOf(s, today = taipeiToday()) {
    const ms = dayExprsIn(s);
    if (ms.length !== 1 || /今天|今晚|今日|明天|明日/.test(s)) return null;
    const expr = ms[0][0];
    const players = await loadSitePlayers().catch(() => []);
    if (players.some(p => playerNameTokens(p).includes(expr.toLowerCase()))) return null;
    const r = resolveDayExpr(ms[0], today);
    if (r.bad) return { expr, bad: r.bad };
    if (r.diff < 0) return { expr, bad: 'past' };
    if (r.diff > DAY_AHEAD_MAX) return { expr, bad: 'far', date: r.date };
    return { expr, date: r.date, diff: r.diff };
}
function dayBadText(dd, today = taipeiToday()) {
    if (dd.bad === 'past') return `「${dd.expr}」已經過了，這次沒有記`;
    if (dd.bad === 'invalid') return `「${dd.expr}」沒有這一天喔，這次沒有記`;
    return `「${dd.expr}」${dd.date ? `是 ${fmtMD(dd.date)}，` : ''}超過一週了，只能先報到 ${fmtMD(addDays(today, DAY_AHEAD_MAX))}，這次沒有記；前一週再報就好`;
}
// 回覆裡的「今天／明天／週四（12/31）」
function dayWordOf(date) {
    const today = taipeiToday();
    if (!date || date === today) return '今天';
    const d = new Date(date + 'T00:00:00Z');
    const wd = '日一二三四五六'[d.getUTCDay()];
    if (date === addDays(today, 1)) { const sc = scopeStore.getStore(); return sc && sc.daySaid ? `明天（週${wd}）` : '明天'; }
    return `週${wd}（${d.getUTCMonth() + 1}/${d.getUTCDate()}）`;
}
// 「週三+1，週四+1」「週三週四+1」「週三、週四都+1」「週三+1 週四+1」：拆成一天一段
const DAY_MULTI_SEP = '[\\s、,，和跟及/／&]*';
function daySplitSegs(text) {
    const t = String(text).trim().replace(/＋/g, '+').replace(/－/g, '-').replace(/１/g, '1');
    if (dayExprsIn(t).length < 2 || /今天|今晚|明天/.test(t)) return null;
    const each = new RegExp(`^(?:(?:${DAY_EXPR_SRC})${DAY_MULTI_SEP}(?:也|我)?\\s*(?:\\+1|-1)${DAY_MULTI_SEP})+$`);
    if (each.test(t)) return [...t.matchAll(new RegExp(`(${DAY_EXPR_SRC})${DAY_MULTI_SEP}((?:也|我)?\\s*(?:\\+1|-1))`, 'g'))].map(m => m[1] + m[8].replace(/\s+/g, ''));
    const shared = t.match(new RegExp(`^((?:(?:${DAY_EXPR_SRC})${DAY_MULTI_SEP}){2,7})(?:都|我都|我)?\\s*(\\+1|-1)$`));
    if (shared) return dayExprsIn(shared[1]).map(m => m[0] + shared[shared.length - 1]);
    return null;
}
// 「週四名單」「12/31 幾個人」「週四有誰」
const DAY_LIST_TAIL_RE = /^(的)?(報名|打球)?名單(呢)?[?？]?$|^(的)?(人數|幾個人|幾人|幾位|多少人)(了|呢|啊)?[?？]*$|^(有)?誰(報名|要打|要打球|\+1|會來|來)?(了|呢|啊)?[?？]?$/;
async function dayListAsk(env, compact) {
    const m = compact.match(/^看?(.+)$/);
    const ms = dayExprsIn(m[1]);
    if (ms.length !== 1 || ms[0].index !== 0 || !DAY_LIST_TAIL_RE.test(m[1].slice(ms[0][0].length))) return null;
    const dd = await dayExprOf(m[1]);
    if (!dd) return null;
    if (dd.bad) return dd.bad === 'far' ? `${dd.date ? fmtMD(dd.date) : `「${dd.expr}」`}超過一週，還沒開放報名` : dayBadText(dd);
    return await lineListSignups(env, dd.date);
}

async function kvGetJson(env, key, fallback) {
    const raw = await env.BALL_KV.get(key);
    return raw ? JSON.parse(raw) : fallback;
}
async function kvPutJson(env, key, value) {
    await env.BALL_KV.put(key, JSON.stringify(value));
}

// bot 被拉進群組時的自我介紹（團主定的版本，12/22）
const joinGreeting = () => scope().club ? clubJoinGreeting() : `大家好，我是${cfg().botName} 🏸\n` +
    '• 要打球就打 +1，不打了打 -1\n' +
    '• 打「生通知」我就排好搶場地名單\n' +
    '• 排到的時間不行，說「這時間我不行」或「7:30 可以」我幫你換\n' +
    '• 今天人不夠就說「今天不成團」' +
    (scope().club ? '\n• 人頭卡跟我說就好，例如「排8個人頭 從19:00開始 一個時段排3個」\n• 打「功能」可以看我會做的所有事' : '') +
    askLine();
// 「有問題找〇〇」：別的球團沒填就不寫（韋伶不一定在那個群組）
const askLine = () => {
    if (scope().sandbox) return '';
    const who = cfg().organizerName || (scope().club ? '' : DEFAULT_GROUP_CONFIG.organizerName);
    return who ? `\n有問題找${who}～` : '';
};

// LINE 上球經的名字是「可愛球經 💛」，@ 它時訊息裡是「@可愛球經 💛 給我連結」：
// 先把整個 @（照 LINE 給的位置，再加上名字後面的表情符號）換成「@可愛球經 」，後面的規則才認得
// LINE 表情貼（韋伶 12-29「目前只有貼圖可以算+1 表情貼不行」）：LINE 把表情貼當文字送來，文字裡是「(love)」這種替代字，
// emojis 欄位有位置和編號（productId、emojiId）。先把替代字拿掉（標人的位置跟著往前移），整則只有表情貼就記成 _emoOnly：
// 登記過的才算報名，沒登記的不出聲，也不會被當成名字、指令或交給 AI。
// Android 內建的表情貼 LINE 不給編號（官方文件），只有替代字：整則只有「(xxx)」也當表情貼。
// 登記存在貼圖同一份 line_stickers：packageId 寫 'emoji:<productId>'、stickerId 寫 emojiId、text 是替代字；只有替代字的寫 'emoji-text'
const EMOJI_PKG = 'emoji:', EMOJI_TEXT_PKG = 'emoji-text';
const EMOJI_TOKEN_RE = /\([^()\n]{1,24}\)/g;
const EMOJI_ONLY_TEXT_RE = /^\s*(?:\([^()\n]{1,24}\)\s*)+$/;
function takeLineEmojis(event) {
    const msg = event && event.message;
    if (!msg || msg.type !== 'text' || typeof msg.text !== 'string' || msg._emoDone) return;
    msg._emoDone = true;
    const raw = msg.text, spans = [];
    let end = 0;
    for (const x of (Array.isArray(msg.emojis) ? msg.emojis : []).filter(x => x && Number.isInteger(x.index) && Number.isInteger(x.length) && x.length > 0 && x.index >= 0 && x.index + x.length <= raw.length).sort((a, b) => a.index - b.index)) {
        if (x.index < end) continue;
        spans.push(x); end = x.index + x.length;
    }
    if (spans.length) {
        let text = raw;
        for (const x of [...spans].reverse()) text = text.slice(0, x.index) + text.slice(x.index + x.length);
        const cut = i => spans.filter(x => x.index + x.length <= i).reduce((s, x) => s + x.length, 0);
        if (msg.mention && Array.isArray(msg.mention.mentionees)) for (const m of msg.mention.mentionees) if (m && Number.isInteger(m.index)) m.index -= cut(m.index);
        msg._emo = spans.map(x => {
            const t = raw.substr(x.index, x.length), p = String(x.productId || ''), e = String(x.emojiId || '');
            return p && e ? { p, e, t } : { t };
        });
        msg.text = text;
        if (!text.trim()) { msg._emoOnly = true; msg.text = ''; }
        return;
    }
    if (EMOJI_ONLY_TEXT_RE.test(raw)) { msg._emo = raw.match(EMOJI_TOKEN_RE).map(t => ({ t })); msg._emoOnly = true; msg.text = ''; }
}
function emojiKey(tk) { return tk.p && tk.e ? tk.p + '/' + tk.e : 't:' + tk.t; }
function emojiSame(s, tk) { return tk.p && tk.e ? s.packageId === EMOJI_PKG + tk.p && String(s.stickerId) === tk.e : s.packageId === EMOJI_TEXT_PKG && s.stickerId === tk.t; }
function emojiEntry(list, tk) {
    if (tk.p && tk.e) return list.find(s => emojiSame(s, tk)) || null;
    // 沒有編號的（Android 內建）：對替代字，登記時記下的也算
    return list.find(s => emojiSame(s, tk) || (String(s.packageId || '').startsWith(EMOJI_PKG) && s.text === tk.t)) || null;
}
// 一則裡好幾個表情貼：每一個都要登記過、算的數一樣才算，而且只算一次（三個愛心不會變 +3）；有一個沒登記就不算
function emojiCount(list, toks) {
    if (!Array.isArray(toks) || !toks.length) return 0;
    const ns = new Set();
    for (const tk of toks) { const s = emojiEntry(list, tk); if (!s) return 0; ns.add(s.count || 1); }
    return ns.size === 1 ? [...ns][0] : 0;
}
function emojiPicked(toks) { // 登記用：只有一種表情貼才知道要登記哪一個
    const m = new Map();
    for (const tk of toks || []) if (!m.has(emojiKey(tk))) m.set(emojiKey(tk), tk);
    return [...m.values()];
}
// 回覆一則表情貼打「算+1」「算+2」「算開團」「取消貼圖」：跟貼圖一樣登記，大家都可以
async function registerEmoji(env, quoted, compact, groupId) {
    // 球經更新前收到的那則沒有記編號：請他再傳一次
    if (!quoted.ev) return '這則是我學會表情貼之前收到的，請再傳一次那個表情貼，再回覆新的那則';
    const picked = emojiPicked(quoted.em);
    if (picked.length > 1) return '這則有好幾種表情貼，我不知道要登記哪一個；請傳一則只有那個表情貼的，再回覆它';
    const tk = picked[0], stickers = await kvGetJson(env, KV_STICKERS, []), same = s => emojiSame(s, tk);
    if (/^取消/.test(compact)) {
        if (!stickers.some(same)) return '這個表情貼本來就沒有登記';
        await kvPutJson(env, KV_STICKERS, stickers.filter(s => !same(s)));
        return '已取消，這個表情貼不再算 +1';
    }
    const count = compact === '算開團' ? 1 : Number(compact.slice(-1));
    const old = stickers.find(same);
    if (old && (old.count || 1) === count) return `這個表情貼已經登記過了（算 +${count}）`;
    if (old) {
        if (count > 1) old.count = count; else delete old.count;
        await kvPutJson(env, KV_STICKERS, stickers);
        return `改好了，以後這個表情貼算 +${count} ✨`;
    }
    const entry = tk.p ? { packageId: EMOJI_PKG + tk.p, stickerId: tk.e, text: String(tk.t || '').slice(0, 30) } : { packageId: EMOJI_TEXT_PKG, stickerId: tk.t };
    stickers.push(count > 1 ? { ...entry, count } : entry);
    await kvPutJson(env, KV_STICKERS, stickers);
    const undo = '（登記錯了就回覆它打「取消貼圖」；要整則只有表情貼才算）';
    if (count > 1) return `已登記，以後傳這個表情貼算 +${count}，我會問另外 ${count - 1} 位是誰 ✨${undo}`;
    // 被回覆的那則整則只有表情貼的話，本身也算報名
    if (quoted.eo && quoted.userId) await addSignup(env, { userId: quoted.userId, groupId, msgId: quoted.id, via: 'emoji' });
    return (compact === '算開團' ? '已登記，以後傳這個表情貼開團的人算 +1' : '已登記，以後這個表情貼算 +1') + undo;
}
function normalizeBotMention(event) {
    const msg = event && event.message;
    if (!msg || msg.type !== 'text' || typeof msg.text !== 'string') return;
    let text = msg.text;
    const self = msg.mention && (msg.mention.mentionees || []).filter(m => m.isSelf && Number.isInteger(m.index) && Number.isInteger(m.length));
    if (self && self.length) {
        // 從後面換，前面的位置才不會跑掉
        for (const m of [...self].sort((a, b) => b.index - a.index)) {
            text = text.slice(0, m.index) + '@' + BOT_NAME + ' ' + text.slice(m.index + m.length);
        }
    }
    // 沒有位置資料時：「@可愛球經」後面接的表情符號一起拿掉
    text = text.replace(new RegExp('@' + BOT_NAME + '[\\s\\u00a0]*(?:[^\\s\\p{L}\\p{N}+＋\\-－]+[\\s\\u00a0]*)?', 'gu'), '@' + BOT_NAME + ' ');
    msg.text = text.replace(/\s+$/, '');
}

// 有人 @可愛球經：先把 @ 拿掉照一般訊息處理（「@可愛球經 生通知」照樣能用）；沒有對到任何功能就回完整說明
const BOT_NAME = DEFAULT_GROUP_CONFIG.botName; // 大家共用同一個球經
const CUTE_HELLO = [
    '叫我嗎～ 🏸',
    '在這裡 🙋 今天要打球嗎？',
    '可愛球經報到 ✨',
    '嗨嗨 👋 記得 +1 喔',
    '球拍準備好了嗎 🏸💨',
    '我在～ 有什麼需要幫忙的 😊',
    '今天也要好好流汗 💦',
    '欸嘿 😆 被你發現了',
];
const HELP_RE = /^(功能|說明|功能說明|使用說明|指令|怎麼用|help|教學|你會什麼|你會做什麼|可愛球經功能)[?？!！]?$/i;

// 有人問「怎麼報名」「要怎麼取消」「怎麼改時間」：簡單回一句怎麼做（不用開 AI 也會回）
const HOWTO_Q_RE = /(怎麼|怎樣|如何|要打什麼|要說什麼|要講什麼|該怎麼|能不能|可以怎麼)/;
const BAN_HOWTO_TEXT = '打「記點 名字」或「禁用 名字」就設成禁用；記昨天的加日期，例如「記點 富翔 昨天」或「記點 富翔 12/28」。取消打「取消記點 名字」，看禁用中的打「禁用名單」🚫';
const HOWTO_FAQ = [
    [/(報名|\+1|參加|加入|報到|要打球)/, '想打球就在群組打「+1」就報名囉 🏸\n幫別人報打「名字+1」，例如「冠勳+1」；明天的打「明天+1」'],
    [/(取消|不去|不打|請假|-1|退出)/, '不能來打「-1」就取消了 🥲\n幫別人取消打「名字-1」，例如「富翔-1」'],
    [/(改時間|換時間|改時段|換時段|改到|換到|晚一點|調時間)/, '自己打「改 20:00」或「這時間我不行」；幫別人打「名字 改 20:00」，例如「Roger 改 8點」。還沒生通知也可以，我先記住，生通知時照這個時間排⏰'],
    [/(名單|誰報名|幾個人|看報名)/, '打「名單」就能看今天誰報名，「明天名單」看明天的 📋'],
    [/(生通知|排名單|通知|排時間|排場)/, '打「生通知」我就幫大家排好搶場地的名單 📝'],
    [/(記點|禁用)/, BAN_HOWTO_TEXT],
    [/(貼圖|表情貼)/, '長按那張貼圖或表情貼按「回覆」，打「算+1」，之後傳它就算 +1 ✨（表情貼要整則只有它才算）'],
    [/(不成團|流團|滅團)/, '人不夠就打「今天不成團」，人頭卡今天就不記點；弄錯打「恢復成團」'],
];
// 要像在問用法：「(請問)(要)怎麼報名(呢)？」「報名要怎麼弄」「貼圖怎麼設定」；「怎麼報名的人這麼少」這種不算
const HOWTO_SHAPE_RE = /^(請問|想問|問一下|那)?(我|我們|大家|明天|今天)?(要|該|可以)?(怎麼|怎樣|如何)(才能|才可以|要|可以|來)?(.{1,6}?)(呢|啊|啦|嗎|勒)?[?？!！~～。]*$|^(請問|想問|問一下|那)?(.{1,6}?)(要|該|可以)?(怎麼|怎樣|如何)(弄|用|設定|設|做|打|講|說|報|處理|操作|看|查)?(呢|啊|啦|勒)?[?？!！~～。]*$/;
function howToAnswer(compact) {
    // 「怎麼把人設成禁用名單」「要怎麼加進禁用名單」「禁用要怎麼設」：直接教記點（韋伶 12-29，AI 回了「沒辦法」）
    if (compact.length <= 20 && /(怎麼|怎樣|如何)/.test(compact) && /(禁用|記點)/.test(compact) && !/(被|為什麼|為何|誰|幾天|多久)/.test(compact)) return localizeExamples(BAN_HOWTO_TEXT) + '\n（全部功能打「功能」）';
    if (compact.length > 16 || !HOWTO_Q_RE.test(compact)) return null;
    const m = compact.match(HOWTO_SHAPE_RE);
    if (!m) return null;
    const topic = m[6] || m[9] || '';
    const hit = HOWTO_FAQ.find(([re]) => re.test(topic));
    return hit ? localizeExamples(hit[1]) + '\n（全部功能打「功能」）' : null;
}

// 說明和教學句子裡的例子用丹尼斯的團員名字；在別的球團換成一般的名字
const EXAMPLE_NAMES = [['富翔', '小明'], ['宇溢', '阿華'], ['裕生', '大雄'], ['冠勳', '小美'], ['友志', '阿志'], ['顯德', '阿傑'], ['Roger', 'Leo']];
function localizeExamples(text) {
    if (!scope().club) return text;
    let t = text;
    for (const [a, b] of EXAMPLE_NAMES) t = t.split(a).join(b);
    return t;
}
const helpText = () => localizeExamples(HELP_TEXT
    .replace('• 生通知（或排名單）：排好搶場地名單，18:30 自動排兩張可用的人頭卡，並自動設成禁用', scope().club ? '• 生通知（或排名單）：排好搶場地名單，人頭卡照下面【人頭卡】的方式排，排到的會自動設成禁用' : '$&')
    .replace('18:30 自動排兩張', `${cfg().headCardSlot} 自動排兩張`)
    .replace('（14:00 後換的', `（${cfg().bookingTime} 後換的`)
    .replace('第 8 天可再用', `第 ${cfg().banDays} 天可再用`)
    .replace('有問題找韋伶～', askLine().replace(/^\n/, ''))
    + (scope().club ? '\n\n' + headsHelp() : '')
    + (cfg().grabTick === true ? '\n\n【搶場打勾】\n• 搶到場地：按通知卡片上那個時段下面的場地按鈕（搶到哪一面按哪一面），或直接打「730c」（時間＋場地），效果一樣\n• 按錯了：按那個時段旁邊的「取消」，或打「取消搶到 730c」\n• 搶場狀況：看哪些時段搶到了、還差哪些' : ''));
// === 別的球團：球經自己說明 ===
// 「功能」回短選單；「報名說明」「排名單說明」「人頭卡說明」「記點說明」「網站說明」回細項；「全部功能」回完整指令表
const CLUB_MENU_RE = /^(功能|說明|功能說明|使用說明|指令|指令表|怎麼用|怎麼使用|help|教學|選單|菜單|咒語|你會什麼|你會做什麼|你會幹嘛|你會幹麻|你能做什麼|你可以做什麼|你有什麼功能|有什麼功能|有哪些功能|球經功能|球經說明|可愛球經功能|可愛球經說明|球經會什麼|球經可以做什麼)[?？!！~～。]*$/i;
const CLUB_ALL_RE = /^(全部功能|所有功能|全部指令|所有指令|完整說明|完整功能|詳細說明)[?？!！~～。]*$/;
const CLUB_TOPICS = [
    { re: /^(報名|\+1|加一|取消|請假|-1)(的)?(說明|教學|怎麼用|規則|方式)$|^(怎麼|如何)(報名|取消|請假)(呢)?$/, key: 'signup' },
    { re: /^(排時間|換時間|改時間|時段)(的)?(說明|教學|怎麼用|規則|方式)$|^(改時間|換時間)怎麼用$/, key: 'resched' },
    { re: /^(排名單|生通知|通知|名單)(的)?(說明|教學|怎麼用|規則|方式)$|^(生通知|排名單)怎麼用$/, key: 'notice' },
    { re: /^(人頭|人頭卡)(的)?(說明|教學|怎麼用|規則|指令|怎麼排|用法)$|^人頭卡?要?怎麼(用|排|設定|說)$/, key: 'head' },
    { re: /^(記點|禁用|禁卡)(的)?(說明|教學|怎麼用|規則|幾天|多久)$|^(記點|禁用)要?幾天$|^禁用規則$/, key: 'ban' },
    { re: /^(搶場|搶場打勾|搶到|搶場地)(的)?(說明|教學|怎麼用|規則)$/, key: 'grab' },
    { re: /^(貼圖|表情貼|加球員|加人|新球員|加入球員)(的)?(說明|教學|怎麼用|規則)$/, key: 'more' },
    { re: /^(網站|設定頁|設定|密碼|配對)(的)?(說明|教學|怎麼用|在哪|在哪裡|連結)?$|^(網站|設定頁)在哪(裡)?$/, key: 'site' },
    { re: /^(ai|AI|Ai)(的)?(說明|教學|怎麼用|是什麼)$|^(聽不懂|看不懂)怎麼辦$/, key: 'ai' },
];
// 丹尼斯也用：「功能」短選單、細項說明（「怎麼報名」這種一句話的教學照舊，網站說明要講「網站說明」才回）
function clubHelpReply(compact) {
    const t = String(compact || '').replace(/[?？!！~～。]+$/, '');
    if (CLUB_MENU_RE.test(t)) return helpAllCard();
    if (TOOLS_RE.test(t)) return helpToolsCard();
    if (CLUB_ALL_RE.test(t)) return helpAllCard();
    if (!scope().club && howToAnswer(compact)) return null;
    const hit = CLUB_TOPICS.find(x => x.re.test(t));
    if (!hit) return null;
    if (!scope().club && hit.key === 'site' && !/說明|教學|怎麼用|在哪|連結/.test(t)) return null;
    // 每個主題一張卡片（總覽點了也是送這些字）；沒用人頭卡的團問人頭卡、AI 照舊是文字；沒開搶場打勾的團不回搶場說明
    if (hit.key === 'grab') return cfg().grabTick === true ? helpTopicCard('grab') : null;
    const card = { signup: 'signup', notice: 'notice', resched: 'resched', ban: 'ban', more: 'more', site: 'site' }[hit.key];
    if (card) return helpTopicCard(card);
    if (hit.key === 'head' && helpUsesHeads()) return helpTopicCard('ban');
    return clubTopicText(hit.key);
}
function headsSummary() {
    const c = cfg();
    return c.headAuto !== false && c.headCount > 0
        ? `每天自動排 ${c.headCount} 張，從 ${c.headCardSlot} 開始`
        : '平常不排，要排時跟我說';
}
function clubMenuText() {
    return `我是${cfg().botName} 🏸 這些都可以交給我：\n\n` +
        '🙋 報名：+1、-1、名單\n' +
        '📝 排搶場地名單：生通知\n' +
        '⏰ 時間不行：「改 20:00」\n' +
        `👤 人頭卡：${headsSummary()}\n` +
        `🚫 記點：「記點 名字」，禁用 ${cfg().banDays} 天\n` +
        '🙅 人不夠：「今天不成團」\n\n' +
        '想看詳細，打下面任一句：\n' +
        '「報名說明」「排名單說明」「人頭卡說明」\n「記點說明」「網站說明」「AI說明」\n' +
        '全部指令一次看：打「全部功能」' + askLine();
}
function clubTopicText(key) {
    const c = cfg();
    const T = {
        signup: '🙋 報名說明\n' +
            '• +1：報名今天（晚到+1、算我一個、我要打 也可以）\n' +
            '• +2、+3：自己加帶朋友，我會問名字\n' +
            '• 宇溢+1、宇溢 裕生 +1：幫別人報名\n' +
            '• -1：取消自己的；幫別人取消打「宇溢-1」\n' +
            '• 明天+1、明天-1：先報明天的\n' +
            '• 週四+1、12/31+1：先報一週內的那天；週四名單：看那天的\n' +
            '• 名單、今天有誰：看誰報名；明天名單：看明天的\n' +
            '• 今天全部取消、明天全部取消：清掉一整天（要回「確定」，30 分鐘內「復原名單」）\n' +
            '• 今天有成團嗎：4 個人以上就成團\n' +
            '• 名單上沒有的新球員：「加入球員 CK55677 朋佳佳 佳佳 193」（卡號 全名 要叫的名字 身分證末三碼），少了什麼我會問\n' +
            '• 第一次用先打「我是 自己的名字」，我才認得你',
        notice: '📝 排名單說明\n' +
            '• 生通知：照報名排好搶場地名單，誰都可以打；生過之後有人 +1／-1，我會直接排進去，回覆裡列出每個時段是誰\n' +
            (scope().club ? '• 重新生通知：全部重排\n' : `• 重新生通知：全部重排（只有${DEFAULT_GROUP_CONFIG.organizerName}可以）\n`) +
            '• 時間不行：「這時間我不行」「7:30 可以」「改 20:00」，我幫你換\n' +
            '• 幫別人換：「裕生 改 20:00」「把富翔換到7:30」\n' +
            '• 還沒生通知也可以改時間：我先記住，生通知時照這個時間排（不排整份通知、不記點）\n' +
            '• 生明天通知：先排明天的（人頭卡明天打「生通知」才記點）；今天明天都排到的人改時間，我會問改哪天，也可以打「明天 裕生 改 20:00」\n' +
            '• 我自己排的時候一個時段最多 4 位（兩面場）；改時間指定的時段不限人數，可以約到第三面\n' +
            `• 也可以直接貼改好的名單（時段＋卡號），我照那份排\n• ${c.bookingTime} 後換時間，記得打給場館改`,
        head: '👤 人頭卡說明\n' + (scope().club ? headsHelp().replace(/^【人頭卡】\n/, '') :
            `• 打「生通知」時，${c.headCardSlot} 自動排兩張可用的人頭卡，排到的會自動設成禁用\n` +
            `• 人頭卡不夠兩張時，${c.headCardSlot} 由最早 +1 的人補上\n` +
            '• 人頭卡本人自己 +1，就照一般人排、不記點\n' +
            '• 今天不成團：今天人頭卡的記點都取消'),
        ban: '🚫 記點說明\n' +
            `• 記點 名字：今天起禁用，第 ${c.banDays} 天可以再用（可加日期，例如「記點 裕生 昨天」「記點 裕生 12/21」）\n` +
            '• 取消記點 名字：記錯時刪掉\n' +
            '• 禁用名單：看誰還在禁用、幾號可用\n' +
            '• 生通知排到的人頭卡我會自動記點，但這些時候不記：\n' +
            '  　今天還沒人 +1（有人 +1 後再打一次生通知才記）\n' +
            '  　今天說了「不成團」\n' +
            '  　人頭卡本人自己 +1（當一般人排）',
        site: !scope().club ? '🌐 網站說明\n' +
            (dmChoice() ? (dmChoice().length ? dmChoice().map(x => `• ${x.name}的網站：${x.site}\n`).join('') : `• ${DM_NO_SITE_TEXT}\n`) : `• 網站：${c.siteUrl}\n`) +
            '• 可以看今天的 LINE 報名、產生搶場地通知、看禁用紀錄、記帳、LINE 配對\n' +
            '• 改資料要先答對驗證題；跟我在群組說話不用' : '🌐 網站說明\n' +
            (scope().club ? `• 網站：${clubLinks(scope().club.code).site}\n• 設定頁：${clubLinks(scope().club.code).setup}\n` : '• 打「這團的連結」看網站和設定頁\n') +
            '• 網站：看名單、產生搶場地通知、看禁用紀錄、記帳\n' +
            '• 設定頁：改團名、時段、人頭卡規則、球員名單，隨時可以打開來改\n' +
            '• 不用密碼，有連結的人都能改，所以連結貼在群組裡就好',
        ai: !scope().club ? '🤖 AI說明\n' +
            '• 開了 AI 的群組，報名、取消、改時間的說法不標準時，我會請 AI 幫忙看，回覆前面會寫「我理解成…」\n' +
            '• 叫「球經」問問題，我會照今天的報名和名單回答，也看得懂你回覆的是哪一句\n' +
            '• 沒叫我也可能回：有人在群組問大家問題、或回覆我說的話，我覺得幫得上忙才回（10 分鐘最多插一次話）\n' +
            '• AI 不會幫人記點\n' +
            `• 開關 AI 只有${DEFAULT_GROUP_CONFIG.organizerName}可以` : '🤖 AI說明\n' +
            '• 人頭卡的說法不標準時，我會請 AI 幫忙看，回覆前面會寫「我理解成…」，理解錯就換個說法再講一次\n' +
            '• AI 只幫忙排人頭卡，不會幫人記點\n' +
            `• 想讓我用 AI 陪聊、看懂更多報名說法，要請球經的管理員${SUPER_ADMIN_NAME}幫你們開`,
    };
    return localizeExamples(T[key]);
}
// === 功能說明做成卡片（韋伶 12-27「功能/全部功能超級難閱讀 可以改形式嗎」）===
// 「功能」＝一張卡片，最常用的 6 件事＋「看全部功能」按鈕；「全部功能」＝可以左右滑的卡片，一張一個主題；
// 「報名說明」這些細項回那一張。左邊粗體寫要打什麼，右邊短短寫會怎樣。
// 程式裡照舊是文字（短行版），送出前才換成卡片（regHelpCard → audit.notices，lineMessages 換）；LINE 不收就送文字。
// 丹尼斯、別團各自的內容：別團不提丹尼斯；禁用天數、人頭卡時段照設定；沒在用人頭卡的團不放人頭卡；開了搶場打勾才有那張。
const HELP_PINK = '#C22D63', HELP_INK = '#4A1C38', HELP_SUB = '#6B2D52';
// 每個主題一個顏色（標題底色、標題字色；字色在底色上對比都超過 7:1）（韋伶 12-27「還有哪裡可用更fancy方式改善？」）
const HELP_THEME = {
    overview: ['#FFE3EC', '#4A1C38'], signup: ['#FFC7D6', '#4A1C38'], notice: ['#FFE7A8', '#4A3200'], resched: ['#CFE4FF', '#14335C'],
    ban: ['#E3D6FF', '#2E1B5C'], grab: ['#C9F0DA', '#0F4228'], more: ['#FFD9C2', '#5A2A0E'], site: ['#D3EEF3', '#0F3F47'],
    tools: ['#FFC7D6', '#4A1C38'], admin: ['#E8E2F4', '#2E1B5C'], ask: ['#FFF1C7', '#4A3200'],
};
const helpTheme = key => HELP_THEME[key] || HELP_THEME.overview;
// 總覽最上面會動的小羽球（APNG，300KB 以內才會動；放在網站上，跟網站一起更新）。不要動的話把 HELP_MASCOT 改成 false
const HELP_MASCOT = true;
const HELP_MASCOT_URL = DEFAULT_GROUP_CONFIG.siteUrl + 'help-mascot.png';
// +1 之後回覆下面的「我要取消」（LINE 的快速回覆，下一則訊息出來就消失）。不要的話改成 false
const HELP_QUICK_UNDO = true;
// 卡片上每一行可以點（韋伶 12-27「我覺得都可以做成按的欸」）：
// do＝點了就跟打那句一樣；pick＝點了選時間；fill＝點了把字填好在輸入框，補名字再送出；ask＝點了先問一次，確定才做
const HELP_KIND = { do: ['點', '#C22D63'], pick: ['選時間', '#1F5FAF'], fill: ['填字', '#6B4FB8'], ask: ['先問', '#A85A00'] };
const R = (c, d, k = null, t = null) => ({ c, d, k, t: t == null ? c : t });
// 點了先問一次的指令：key → [要打的字, 問句, 說明]
function helpAsks() {
    const t = taipeiToday(), md = fmtMD(t), tm = fmtMD(addDays(t, 1));
    const heads = helpUsesHeads();
    return {
        notice: ['生通知', `要排今天 ${md} 的搶場名單嗎？`, heads ? '照現在報名的人排，排到的人頭卡會記點' : '照現在報名的人排'],
        renotice: ['重新生通知', `要把今天 ${md} 的名單全部重排嗎？`, '改過的時間會照報名重排'],
        tnotice: ['生明天通知', `要先排明天 ${tm} 的名單嗎？`, heads ? '明天的人頭卡明天生通知時才記點' : '過了半夜就是那天的名單'],
        rtnotice: ['重新生明天通知', `要把明天 ${tm} 的名單全部重排嗎？`, '改過的時間會照報名重排'],
        nogame: ['今天不成團', `要把今天 ${md} 標成不成團嗎？`, heads ? '今天人頭卡的記點會取消' : '又能打了打「恢復成團」'],
        regame: ['恢復成團', `今天 ${md} 又成團了嗎？`, heads ? '人頭卡的記點會記回去' : '取消不成團'],
        noheads: ['今天不用人頭', `今天 ${md} 不排人頭卡嗎？`, '要排再跟我說'],
        resetheads: ['取消人頭', `今天 ${md} 的人頭卡回到平常排法嗎？`, '今天另外說的張數不算了'],
        forgetall: ['忘記 全部', '要把我記住的事全部忘掉嗎？', '忘了就回不來'],
    };
}
// 點了把字填好：key → [填進輸入框的字, 送出前要補什麼]
const HELP_FILLS = {
    proxyplus: ['幫報名 ', '打名字送出，例如「幫報名 小明」（也可以打「小明+1」）'],
    proxyminus: ['幫取消 ', '打名字送出，例如「幫取消 小明」（也可以打「小明-1」）'],
    proxymove: ['幫改 ', '打名字和時間送出，例如「幫改 小明 20:00」（也可以打「小明 改 20:00」）'],
    anytime: ['改 ', '打時間送出，例如「改 18:00」'],
    ban: ['記點 ', '打名字送出，例如「記點 小明」，可以加日期「記點 小明 昨天」或「12/21」'],
    unban: ['取消記點 ', '打名字送出，例如「取消記點 小明」'],
    heads: ['排8個人頭 從19:00', '改成要的張數和時間送出，例如「排6個人頭 從19:30 一個時段排3個」'],
    ungrab: ['取消搶到 ', '打時間和場地送出，例如「取消搶到 700d」'],
    addp: ['加入球員 ', '照順序打卡號、全名、要叫的名字、身分證末三碼，少了什麼我會問'],
    casual: ['幫我加', '打名字送出，例如「幫我加小明」，我會問要報名還是加進名單'],
    iam: ['我是 ', '打你在名單上的名字送出，例如「我是 小明」'],
    ask: ['球經 ', '打你想問的送出（這團要開了 AI 才會聊天）'],
    aion: ['開啟AI ', '打團名或人名送出，例如「開啟AI UC」'],
    aioff: ['關閉AI ', '打團名或人名送出'],
    remember: ['記住：', '打要我記的事送出'],
    callme: ['以後叫我', '打要我怎麼叫你送出'],
    nocall: ['不要叫我', '打不要的叫法送出'],
    memedit: ['改 ', '打編號和新的內容送出，例如「改 3：週四比較難搶」'],
    forget: ['忘記 ', '打編號或字送出，例如「忘記 3」'],
    dmmove: ['UC Roger 改 19:30', '改成要看的團、名字、時間送出'],
};
function helpUsesHeads() {
    const c = cfg();
    return !scope().club || (c.headAuto !== false && c.headCount > 0);
}
function helpPages() {
    const c = cfg(), club = !!scope().club, admin = DEFAULT_GROUP_CONFIG.organizerName;
    const pages = [];
    pages.push({ key: 'signup', title: '報名', say: '報名說明', sum: '+1、-1、幫別人報、看名單', rows: [
        R('+1', '報名今天', 'do'), R('-1', '取消自己的', 'do'), R('明天+1', '報名明天', 'do'), R('明天-1', '取消明天的', 'do'),
        R('幫報名 富翔', '幫別人報名（富翔+1 也行）', 'fill', 'proxyplus'), R('幫取消 富翔', '幫別人取消（富翔-1 也行）', 'fill', 'proxyminus'),
        R('+2', '帶一位朋友，我問名字', 'do'), R('名單', '看今天誰報名', 'do'), R('明天名單', '看明天誰報名', 'do'),
    ], notes: ['晚到+1、算我一個、開團問「打球嗎」都算報名', '我今天不打了、今天請假 也算 -1', '週四+1、12/31+1 先報一週內的那天，週四名單看那天'] });
    pages.push({ key: 'notice', title: '排名單', say: '排名單說明', sum: '生通知、明天的名單、不成團', rows: [
        ...(scope().dm ? [
            // 私訊裡點：跟打字一樣只給預覽，不用先問
            R('生通知', '看今天的預覽（不會存）', 'do'), R('重新生通知', '看全部重排的預覽', 'do'),
            R('生明天通知', '看明天的預覽（不會存）', 'do'), R('明天通知', '看明天排好的', 'do'),
            R('重新生明天通知', '看明天全部重排的預覽', 'do'),
        ] : [
            R('生通知', '排好搶場名單', 'ask', 'notice'), R('重新生通知', club ? '全部重排' : `全部重排（${admin}）`, 'ask', 'renotice'),
            R('生明天通知', '先排明天的', 'ask', 'tnotice'), R('明天通知', '看明天排好的', 'do'),
            R('重新生明天通知', club ? '明天全部重排' : `明天全部重排（${admin}）`, 'ask', 'rtnotice'),
        ]),
        R('今天不成團', '人頭卡不記點', 'ask', 'nogame'), R('今天全部取消', '清掉一整天，會問「確定」', 'do'),
        R('復原名單', '清錯了 30 分鐘內放回去', 'do'), R('貼時段＋卡號', '照你貼的名單排'),
    ], notes: ['生過通知後有人 +1、-1，我直接排進去'] });
    pages.push({ key: 'resched', title: '改時間', say: '改時間說明', sum: '換時段、幫別人換', rows: [
        R('改 20:00', '自己換時段', 'pick', 'today'), R('明天改 20:00', '換明天的時段', 'pick', 'tmr'), R('這時間我不行', '問你要改到幾點', 'do'),
        R('改 18:00', '設定頁沒有的時段也行', 'fill', 'anytime'), R('幫改 富翔 20:00', '幫別人換（富翔 改 20:00 也行）', 'fill', 'proxymove'),
        R('20:00 富翔', '時間寫前面也行'),
    ], notes: ['一個時段不限人數；還沒生通知我先記住', `${c.bookingTime} 後改時間，記得打給場館改`] });
    if (helpUsesHeads()) {
        const rows = club
            ? [R(`排8個人頭 從${c.firstPlayerSlot || '19:00'}`, '今天改張數和時間', 'fill', 'heads'), R('今天幾個人頭', '看今天怎麼排', 'do'), R('今天不用人頭', '今天不排', 'ask', 'noheads'), R('取消人頭', '回到平常排法', 'ask', 'resetheads')]
            : [R('生通知', `${c.headCardSlot} 排兩張人頭卡`, 'ask', 'notice')];
        rows.push(R('記點 富翔', `禁用 ${c.banDays} 天`, 'fill', 'ban'), R('取消記點 富翔', '記錯了刪掉', 'fill', 'unban'), R('禁用名單', '看誰還在禁用', 'do'),
            R('今天不成團', '取消今天記點', 'ask', 'nogame'), R('恢復成團', '記回去', 'ask', 'regame'));
        pages.push({ key: 'ban', title: '人頭卡和記點', say: '人頭卡說明', sum: club ? '排幾個人頭、記點、禁用' : '人頭卡、記點、禁用', rows, notes: ['人頭卡本人自己 +1，照一般人排、不記點', '記點可以加日期，例如「記點 富翔 昨天」或「12/21」'] });
    } else {
        pages.push({ key: 'ban', title: '記點', say: '記點說明', sum: '記點、禁用名單', rows: [R('記點 富翔', `禁用 ${c.banDays} 天`, 'fill', 'ban'), R('取消記點 富翔', '記錯了刪掉', 'fill', 'unban'), R('禁用名單', '看誰還在禁用', 'do'), R('恢復成團', '取消不成團', 'ask', 'regame')], notes: ['可以加日期，例如「記點 富翔 昨天」或「12/21」'] });
    }
    if (c.grabTick === true) pages.push({ key: 'grab', title: '搶場打勾', say: '搶場說明', sum: '搶到哪面按哪面', rows: [
        R('按 A B C D', '搶到哪面按哪面'), R('700d', '跟按按鈕一樣'), R('取消搶到 700d', '按錯了取消', 'fill', 'ungrab'), R('搶場狀況', '看還差哪些', 'do'),
    ], notes: ['按鈕在生通知的卡片上，每個時段下面'] });
    pages.push({ key: 'more', title: '貼圖和加球員', say: '貼圖說明', sum: '貼圖算報名、加新球員', rows: [
        R('回覆貼圖打 算+1', '這張貼圖算 +1'), R('回覆貼圖打 算+2', '算帶一位朋友'), R('回覆貼圖打 取消貼圖', '不算了'),
        R('加入球員', '卡號 全名 暱稱 末三碼', 'fill', 'addp'), R('幫我加小明', '問要報名還是加名單', 'fill', 'casual'), R('我是 富翔', club ? '先認我，名字跟名單上一樣' : '第一次用先認我', 'fill', 'iam'),
    ], notes: ['長按貼圖或表情貼按「回覆」'] });
    pages.push({ key: 'site', title: '網站和其他', say: '網站說明', sum: '網站、成團了沒、問球經', rows: [
        club ? R('這團的連結', '網站和設定頁', 'do') : R('網站說明', '網站在哪、能做什麼', 'do'), R('工具', '網站小工具按鈕', 'do'), R('今天有成團嗎', '4 人以上就成團', 'do'),
        R('管理員是誰', '問誰管球經', 'do'), R('球經 問問題', 'AI 開著時陪聊、回答', 'fill', 'ask'), R('功能', '再看一次這組卡片', 'do'),
    ], notes: ['名字打中文名、英文名、綽號、卡號都可以', `每團的 AI 要找${admin}開`] });
    const L = s => localizeExamples(s);
    return pages.map(p => ({ ...p, sum: L(p.sum), rows: p.rows.map(r => ({ ...r, c: L(r.c), d: L(r.d), t: r.k === 'do' ? L(r.t) : r.t })), notes: p.notes.map(L) }));
}
// 這一行點了會怎樣（LINE 的 action）；沒有就是只能看
function helpRowAction(row) {
    const lab = s => [...String(s)].slice(0, 20).join('');
    if (row.k === 'do') return { type: 'message', label: lab(row.c), text: row.t };
    if (row.k === 'pick') return { type: 'postback', label: lab(row.c), data: `help|t|${row.t}`, displayText: row.t === 'tmr' ? '我要改明天的時間' : '我要改時間' };
    if (row.k === 'fill') { const f = HELP_FILLS[row.t] || []; return { type: 'postback', label: lab(row.c), data: `help|f|${row.t}`, inputOption: 'openKeyboard', fillInText: localizeExamples(f[0] || '') }; }
    if (row.k === 'ask') return { type: 'postback', label: lab(row.c), data: `help|a|${row.t}`, displayText: `點了「${(helpAsks()[row.t] || [row.c])[0]}」` };
    return null;
}
// 一行：左邊要打的字（粗體），右邊會怎樣，最右邊一個小標籤說點了會怎樣；整行都可以點
const HELP_CHIP_W = '40px';
function helpRowBox(row) {
    const act = helpRowAction(row), kind = HELP_KIND[row.k];
    const contents = [
        fText(row.c, { size: 'sm', weight: 'bold', color: act ? HELP_PINK : HELP_INK, flex: 6 }),
        fText(row.d, { size: 'sm', color: '#555555', flex: 5 }),
    ];
    // 小標籤固定寬度、字置中：「選時間」三個字也放得下，四種標籤上下對齊
    if (kind) contents.push({ type: 'box', layout: 'vertical', width: HELP_CHIP_W, flex: 0, backgroundColor: kind[1], cornerRadius: '8px', paddingAll: '2px', contents: [{ type: 'text', text: kind[0], size: 'xxs', color: '#FFFFFF', weight: 'bold', align: 'center' }] });
    else contents.push({ type: 'box', layout: 'vertical', width: HELP_CHIP_W, contents: [] }); // 沒有標籤的行也留一樣寬，說明才對得齊
    // alignItems：說明換成兩行時，小標籤不要被撐高
    // 四邊各留 4px 都算在這一行裡：手機上比較好點（只有一行字的只有 20px 高）；用 paddingAll 最省字，整排卡片才不會超過 LINE 的上限
    const box = { type: 'box', layout: 'horizontal', spacing: 'sm', paddingAll: '4px', alignItems: 'flex-start', contents };
    if (act) box.action = act;
    return box;
}
// 電腦版 LINE 點「填字」不會把字放進輸入框，群組裡球經也不出聲，所以卡片上說一次
const HELP_FILL_NOTE = '「填字」會把字放進你的輸入框，補好再送出；電腦版不會填，照左邊的字自己打';
function helpBubble(title, rows, notes = [], footer = null, sub = '', theme = 'overview') {
    const [bg, ink] = helpTheme(theme);
    const body = rows.map(helpRowBox);
    for (const n of notes) body.push(fText(n, { size: 'xs', color: '#8A8A8A', margin: 'md', offsetStart: '4px' }));
    if (rows.some(r => r.k === 'fill')) body.push(fText(HELP_FILL_NOTE, { size: 'xxs', color: '#8A8A8A', margin: 'md', offsetStart: '4px' }));
    const header = [fText(title, { size: 'lg', weight: 'bold', color: ink })];
    if (sub) header.push(fText(sub, { size: 'xs', color: ink }));
    const b = {
        type: 'bubble', size: 'kilo',
        styles: { header: { backgroundColor: bg }, body: { backgroundColor: '#FFFFFF' }, footer: { backgroundColor: '#FFFFFF' } },
        header: { type: 'box', layout: 'vertical', paddingAll: '12px', spacing: 'xs', contents: header },
        body: { type: 'box', layout: 'vertical', paddingAll: '8px', contents: body },
    };
    if (footer) b.footer = { type: 'box', layout: 'vertical', paddingAll: '10px', spacing: 'sm', contents: Array.isArray(footer) ? footer : [footer] };
    return b;
}
const helpButton = (label, text, style = 'primary') => ({ type: 'button', style, color: style === 'link' ? HELP_PINK : style === 'secondary' ? '#F2E6EB' : HELP_PINK, height: 'sm', action: { type: 'message', label, text } });
const uriButton = (label, uri, style = 'primary') => ({ type: 'button', style, color: style === 'secondary' ? '#F2E6EB' : HELP_PINK, height: 'sm', adjustMode: 'shrink-to-fit', action: { type: 'uri', label, uri } });
// 文字版（卡片送不出去時用）：一行一件，左邊要打的字，右邊會怎樣
const helpLines = (rows, notes = []) => [...rows.map(r => `${r.c}　${r.d}`), ...notes.map(n => `（${n}）`)].join('\n');
function regHelpCard(text, flex, extraFirst = false) {
    const a = auditStore.getStore();
    if (a && a.notices) a.notices.push({ text, style: 'card', flex, keepExtra: true, extraFirst });
    return text;
}
// 回覆下面的快速按鈕（LINE 的快速回覆；手機才有，下一則訊息出來就消失）。items: [[按鈕上的字, 點了送出的字]]
function regQuick(text, items) {
    const a = auditStore.getStore();
    if (a && a.notices && text && items.length) a.notices.push({ text, style: 'quick', quick: items.slice(0, 13) });
    return text;
}
function helpMascotBox() {
    if (!HELP_MASCOT) return null;
    return { type: 'image', url: HELP_MASCOT_URL, animated: true, size: '72px', aspectRatio: '6:7', aspectMode: 'fit', flex: 0 };
}
// 總覽：最上面小羽球，下面每個主題一塊（點了就回那一張）。
// 以前最後還有「最常用」幾行，跟第一塊「報名」和右邊那張重複，手機矮一點會超出畫面，拿掉了（UC 坤哥、韋伶 12-28）
function helpOverviewBubble(pages, tools) {
    const [bg, ink] = helpTheme('overview');
    const pic = helpMascotBox();
    const head = { type: 'box', layout: 'horizontal', spacing: 'md', contents: [
        ...(pic ? [pic] : []),
        { type: 'box', layout: 'vertical', flex: 1, spacing: 'xs', contents: [
            fText(`我是${cfg().botName}`, { size: 'lg', weight: 'bold', color: ink }),
            fText('點下面的主題，或往左滑一張一張看 👉', { size: 'xs', color: ink }),
        ] },
    ] };
    const topic = (key, title, sum, say) => {
        const [tb, ti] = helpTheme(key);
        return { type: 'box', layout: 'horizontal', backgroundColor: tb, cornerRadius: '10px', paddingAll: '8px', spacing: 'sm',
            action: { type: 'message', label: [...title].slice(0, 20).join(''), text: say },
            contents: [
                { type: 'box', layout: 'vertical', flex: 1, contents: [fText(title, { size: 'sm', weight: 'bold', color: ti }), fText(sum, { size: 'xxs', color: ti })] },
                fText('›', { size: 'lg', weight: 'bold', color: ti, flex: 0 }),
            ] };
    };
    const body = pages.map(p => topic(p.key, p.title, p.sum, p.say));
    if (tools) body.push(topic('tools', '網站工具', '計分板、戰術板、分帳…', '工具'));
    body.push(fText('往左滑的每一行都可以點：「點」做了就算，「先問」會再問一次', { size: 'xxs', color: '#8A8A8A', margin: 'md' }));
    const ask = askLine().replace(/^\n/, '');
    if (ask) body.push(fText(ask, { size: 'xxs', color: '#8A8A8A' }));
    return {
        type: 'bubble', size: 'kilo',
        styles: { header: { backgroundColor: bg }, body: { backgroundColor: '#FFFFFF' } },
        header: { type: 'box', layout: 'vertical', paddingAll: '12px', contents: [head] },
        body: { type: 'box', layout: 'vertical', paddingAll: '12px', spacing: 'sm', contents: body },
    };
}
// 只標了球經：後面空白、表情符號、標點都算沒講事情；回覆別人的訊息時標球經照舊
const BARE_TAG_REST_RE = /^[\p{P}\p{S}\p{Z}\p{Extended_Pictographic}\uFE0F\u200D\s]*$/u;
const BARE_TAG_GAP_MS = 10 * 60 * 1000;
async function bareTagCard(env, event, msg, rest) {
    const src = event.source || {};
    if (!src.groupId && !src.roomId) return null;
    if (msg.quotedMessageId) return null;
    if (!(msg.mention && (msg.mention.mentionees || []).some(m => m.isSelf))) return null;
    if (!BARE_TAG_REST_RE.test(String(rest || ''))) return null;
    if (await chatMetaGet(env, event, 'baretag')) return null; // 10 分鐘內出過了：照舊回一句
    await chatMetaSet(env, event, 'baretag', Date.now(), BARE_TAG_GAP_MS);
    return bareTagFlex();
}
function bareTagFlex() {
    const [bg, ink] = helpTheme('overview');
    const pick = helpRowAction(R('改時間', '換時段', 'pick', 'today'));
    const btn = (label, action, style = 'primary') => ({ type: 'button', style, color: style === 'secondary' ? '#F2E6EB' : HELP_PINK, height: 'sm', action: { ...action, label } });
    const top = [fText('叫我嗎？🏸', { size: 'lg', weight: 'bold', color: ink }), fText('可以點下面，或直接跟我說', { size: 'sm', color: ink, wrap: true })];
    const m = helpMascotBox();
    const flex = { type: 'flex', altText: '叫我嗎？可以點下面，或直接跟我說', contents: {
        type: 'bubble', size: 'kilo',
        styles: { header: { backgroundColor: bg }, body: { backgroundColor: '#FFFFFF' } },
        header: { type: 'box', layout: 'horizontal', paddingAll: '12px', spacing: 'md', contents: [...(m ? [{ ...m, size: '56px' }] : []), { type: 'box', layout: 'vertical', justifyContent: 'center', spacing: 'xs', contents: top }] },
        body: { type: 'box', layout: 'vertical', paddingAll: '10px', spacing: 'sm', contents: [
            btn('我要報名', { type: 'message', text: '+1' }),
            btn('看名單', { type: 'message', text: '名單' }, 'secondary'),
            btn('改時間', pick, 'secondary'),
            btn('看全部功能', { type: 'message', text: '功能' }, 'link'),
        ] },
    } };
    const text = '叫我嗎？🏸 可以直接跟我說，或打：\n+1　我要報名\n名單　看誰報名\n改 20:00　換時段\n功能　看我會什麼';
    return regHelpCard(text, flex);
}
// 「功能」「全部功能」：一整排可以左右滑的卡片，第一張是總覽（韋伶 12-27「可不可以以後就全部功能了但第一張是總覽」「不要寫1/7 2/7會以為是日期」）
function helpAllCard() {
    const pages = helpPages();
    const tools = /^https:\/\//.test(String(helpSiteBase() || ''));
    const dmh = dmChoice();
    const toolsBubble = tools ? [helpToolsBubble(dmh && dmh.length === 1 ? `${dmh[0].name}的網站工具` : '網站工具')] : dmh ? [dmPickBubble(dmh)] : [];
    const text = `${cfg().botName}會做這些\n\n` + pages.map(p => `【${p.title}】\n` + helpLines(p.rows, p.notes)).join('\n\n') +
        '\n\n只看一個主題打「報名說明」「排名單說明」「改時間說明」「記點說明」「網站說明」' + askLine();
    const flex = { type: 'flex', altText: `${cfg().botName}會做這些：報名、排名單、改時間…，可以左右滑`, contents: { type: 'carousel', contents: [
        helpOverviewBubble(pages, tools || !!dmh),
        ...pages.map(p => helpBubble(p.title, p.rows, p.notes, null, '', p.key)),
        ...toolsBubble,
    ] } };
    return regHelpCard(text, flex);
}
// 「報名說明」這種：只回那一張（網站那張多兩個打開網站的按鈕）
function helpTopicCard(key) {
    const p = helpPages().find(x => x.key === key);
    if (!p) return null;
    const extra = key === 'notice' ? ['改時間打「改時間說明」'] : [];
    const notes = [...p.notes, ...extra];
    const foot = [];
    const dmh = key === 'site' ? dmChoice() : null;
    if (dmh && !dmh.length) notes.push(DM_NO_SITE_TEXT);
    if (dmh) {
        // 私訊：給這個人在的那幾團的網站；認不出來不給（韋伶 12-28）
        dmh.slice(0, 4).forEach((x, i) => foot.push(uriButton(dmh.length === 1 ? '打開網站' : dmGroupLabel(x.name), x.site, i ? 'secondary' : 'primary')));
    } else if (key === 'site') {
        const club = scope().club;
        if (club) { const l = clubLinks(club.code); foot.push(uriButton(setupLabel(cfg().groupName || club.name), l.setup), uriButton('打開網站', l.site, 'secondary')); }
        else if (/^https:\/\//.test(String(cfg().siteUrl || ''))) foot.push(uriButton('打開網站', cfg().siteUrl));
    }
    foot.push(helpButton('看全部功能', '功能', foot.length ? 'link' : 'primary'));
    let text = `${p.title}\n` + helpLines(p.rows, notes) + '\n\n全部指令打「功能」';
    if (dmh) text = (dmh.length === 1 && dmh[0].key === 'main' ? `網站：${dmh[0].site}\n改資料要先答對驗證題；跟我在群組說話不用` : dmh.length ? dmh.map(x => `${x.name}的網站：${x.site}`).join('\n') : DM_NO_SITE_TEXT) + '\n\n' + text;
    else if (key === 'site') text = (scope().club ? `網站：${clubLinks(scope().club.code).site}\n設定頁：${clubLinks(scope().club.code).setup}` : `網站：${cfg().siteUrl}\n改資料要先答對驗證題；跟我在群組說話不用`) + '\n\n' + text;
    const flex = { type: 'flex', altText: `${p.title}怎麼用`, contents: helpBubble(p.title, p.rows, notes, foot, '', key) };
    return regHelpCard(text, flex);
}
// 「工具」：網站上的小工具，按了直接打開那一頁（韋伶 12-27「也可以做卡片給網站的有用工具連結」）。網址只用這團自己的網站，# 後面是分頁
const HELP_TOOLS = [['generator', '搶場通知', '產生搶場名單'], ['membership', '會員到期日', '查會員卡到期'], ['scoreboard', '計分板', '比賽記分'], ['tactical', '戰術板', '畫站位、跑位'], ['splitcalc', '分帳計算', '算球錢'], ['publicaccount', '公帳紀錄', '公費收支']];
const TOOLS_RE = /^(?:工具|網站工具|小工具|網站的工具|網站小工具|工具連結)[?？!！~～。]*$/;
function helpSiteBase() {
    // 私訊：只在一團就給那一團的；好幾團先讓他選；認不出來不給（丹尼斯不再當預設，韋伶 12-28）
    const h = dmChoice();
    if (h) return h.length === 1 ? h[0].site : '';
    return scope().club ? clubLinks(scope().club.code).site : cfg().siteUrl;
}
const dmGroupLabel = name => { const g = [...String(name || '球團')]; return g.length > 20 ? g.slice(0, 19).join('') + '…' : g.join(''); };
// 私訊、在好幾團：先選哪一團，點了再給那團的網站工具
function dmPickBubble(homes) {
    const [bg, ink] = helpTheme('tools');
    const body = homes.length ? [fText('你在好幾個球團，先選一團', { size: 'sm', color: '#555555', wrap: true }),
        ...homes.slice(0, 10).map(h => ({ type: 'button', style: 'primary', color: HELP_PINK, height: 'sm', adjustMode: 'shrink-to-fit', action: { type: 'postback', label: dmGroupLabel(h.name), data: `tools|${h.key}`, displayText: `${h.name}的網站工具` } }))]
        : [fText(DM_NO_SITE_TEXT, { size: 'sm', color: '#555555', wrap: true })];
    return {
        type: 'bubble', size: 'kilo',
        styles: { header: { backgroundColor: bg }, body: { backgroundColor: '#FFFFFF' } },
        header: { type: 'box', layout: 'vertical', paddingAll: '12px', contents: [fText('網站工具', { size: 'lg', weight: 'bold', color: ink })] },
        body: { type: 'box', layout: 'vertical', paddingAll: '12px', spacing: 'md', contents: body },
    };
}
function dmPickText(homes) {
    return homes.length ? '🧰 網站工具：你在好幾個球團，打「工具」再點要哪一團\n' + homes.map(h => `${h.name}：${h.site}`).join('\n') : DM_NO_SITE_TEXT;
}
// 私訊點了「選哪一團」：再確認一次他在那團，才給那團的網站工具
async function dmToolsPostback(env, event) {
    const key = String((event.postback || {}).data || '').split('|')[1] || '';
    const h = (dmChoice() || []).find(x => x.key === key);
    if (!h) return DM_NO_SITE_TEXT;
    const sc = scopeStore.getStore();
    const keep = sc.dmHomes;
    sc.dmHomes = [h];
    try { return helpToolsCard(`🧰 ${h.name}的網站工具`); } finally { sc.dmHomes = keep; }
}
function helpToolsBubble(title) {
    const base = String(helpSiteBase() || '').split('#')[0];
    const [bg, ink] = helpTheme('tools');
    const cell = ([tab, label, what]) => ({ type: 'box', layout: 'vertical', flex: 1, spacing: 'xs', contents: [
        { type: 'button', style: 'primary', color: HELP_PINK, height: 'sm', adjustMode: 'shrink-to-fit', action: { type: 'uri', label, uri: `${base}#${tab}` } },
        fText(what, { size: 'xxs', color: '#8A8A8A', align: 'center' }),
    ] });
    const rows = [];
    for (let i = 0; i < HELP_TOOLS.length; i += 2) rows.push({ type: 'box', layout: 'horizontal', spacing: 'sm', contents: HELP_TOOLS.slice(i, i + 2).map(cell) });
    return {
        type: 'bubble', size: 'kilo',
        styles: { header: { backgroundColor: bg }, body: { backgroundColor: '#FFFFFF' } },
        header: { type: 'box', layout: 'vertical', paddingAll: '12px', spacing: 'xs', contents: [fText(title, { size: 'lg', weight: 'bold', color: ink }), fText('按了直接打開那一頁', { size: 'xs', color: ink })] },
        body: { type: 'box', layout: 'vertical', paddingAll: '12px', spacing: 'md', contents: rows },
    };
}
function helpToolsCard(title) {
    const h = dmChoice();
    if (!title) title = h && h.length === 1 ? `🧰 ${h[0].name}的網站工具` : '🧰 網站工具';
    if (h && h.length !== 1) return h.length ? regHelpCard(dmPickText(h), { type: 'flex', altText: '網站工具：先選哪一團', contents: dmPickBubble(h) }) : DM_NO_SITE_TEXT;
    const base = String(helpSiteBase() || '').split('#')[0];
    if (!/^https:\/\//.test(base)) return null;
    const text = title + '\n' + HELP_TOOLS.map(([tab, label, what]) => `${label}（${what}）\n${base}#${tab}`).join('\n');
    return regHelpCard(text, { type: 'flex', altText: '網站工具：搶場通知、會員到期日、計分板、戰術板、分帳計算、公帳紀錄', contents: helpToolsBubble(title) });
}

// === 卡片上點了的處理（postback「help|…」）===
// 時段：這團設定的時段，加上今天名單上已經有的（有人指定過的時段）
async function helpPickTimes(env, tmr) {
    const day = tmr ? addDays(taipeiToday(), 1) : taipeiToday();
    const n = await kvGetJson(env, noticeKey(day), null);
    const all = new Set([...(cfg().times || []), ...Object.keys((n && n.slots) || {})]);
    return [...all].filter(t => /^\d{2}:\d{2}$/.test(t)).sort().slice(0, 13);
}
// 問「要改到幾點？」附時間按鈕（功能卡片點「改 20:00」那行，或有人說「我想改晚一點」沒說幾點時）
// 群組裡這排時間大家都看得到：做成只有被問的本人按才算（韋伶 12-28「時間也改」）；私訊照舊
async function askPickTime(env, uid, gid, tmr) {
    const times = await helpPickTimes(env, tmr);
    const who = gid ? await tapName(env, uid, gid) : '';
    if (!times.length) return `${who ? who + '，' : ''}打「${tmr ? '明天改' : '改'} 20:00」這樣就好`;
    const q = who ? `${who}要把${tmr ? '明天的' : ''}時間改到幾點？點下面的時間（改的是${who}自己）` : `要${tmr ? '把明天的' : ''}改到幾點？點下面的時間（改的是點的人自己）`;
    const day0 = taipeiToday();
    return regQuick(q, times.map(t => [t, `${tmr ? '明天改' : '改'} ${t}`, ...(gid && uid ? [`help|m|${uid}|${tmr ? 'tmr' : 'today'}|${t}|${day0}`] : [])]));
}
// 點了「好，排吧」：先在 webhook 一開始換成那個人打了那句話（跟打字一模一樣，權限、今天明天、鎖都照舊）
// 只有點的那個人、而且同一天按才算；別人按、隔天才按的，交給 helpPostback 說明
function helpTapRewrite(event) {
    if (!event || event.type !== 'postback' || !event.postback) return false;
    const p = String(event.postback.data || '').split('|');
    // 群組裡選時間的按鈕：本人、當天按的＝自己打「改 19:30」
    if (p[0] === 'help' && p[1] === 'm') {
        const [, , owner, which, t, day] = p;
        if (!owner || owner !== ((event.source || {}).userId || '') || day !== taipeiToday() || !/^\d{2}:\d{2}$/.test(t || '')) return false;
        event.type = 'message';
        event.message = { type: 'text', id: `tap${event.timestamp || Date.now()}`, text: `${which === 'tmr' ? '明天改' : '改'} ${t}` };
        delete event.postback;
        return true;
    }
    // 打勾的場要搬人先問本人：「確定改」＝本人當天再打一次那句（韋伶 12-28「都照建議」）
    if (p[0] === 'mvok') {
        const [, owner, day, ...rest] = p;
        const text = rest.join('|');
        if (!owner || owner !== ((event.source || {}).userId || '') || day !== taipeiToday() || !text) return false;
        event.type = 'message';
        event.message = { type: 'text', id: `tap${event.timestamp || Date.now()}`, text };
        event._mvok = true;
        delete event.postback;
        return true;
    }
    // 「是要取消今天的報名嗎？」的「對，取消」：本人、當天按的＝自己打「今天-1」
    if (p[0] === 'minus') {
        const [, owner, which, day] = p;
        if (!owner || owner !== ((event.source || {}).userId || '') || day !== taipeiToday()) return false;
        event.type = 'message';
        event.message = { type: 'text', id: `tap${event.timestamp || Date.now()}`, text: which === 'tmr' ? '明天-1' : '今天-1' };
        delete event.postback;
        return true;
    }
    if (p[0] !== 'help' || p[1] !== 'y') return false;
    const [, , key, day, uid, n] = p;
    if (!uid || uid !== ((event.source || {}).userId || '') || day !== taipeiToday()) return false;
    event._tapCard = `${key}|${day}|${n || ''}`;
    const cmd = ({ notice: '生通知', renotice: '重新生通知', tnotice: '生明天通知', rtnotice: '重新生明天通知', nogame: '今天不成團', regame: '恢復成團', noheads: '今天不用人頭', resetheads: '取消人頭', forgetall: '忘記 全部' })[key];
    if (!cmd) return false;
    event.type = 'message';
    event.message = { type: 'text', id: `tap${event.timestamp || Date.now()}`, text: cmd };
    event._tap = true;
    delete event.postback;
    return true;
}
async function helpTapUsed(env, event) {
    const k = `tapok:${((event && event.source) || {}).userId || ''}:${event._tapCard || ''}`;
    if (await chatMetaGet(env, event, k).catch(() => null)) return true;
    await chatMetaSet(env, event, k, Date.now(), /\|$/.test(event._tapCard || '') ? 10 * 60 * 1000 : 24 * 3600 * 1000).catch(() => {});
    return false;
}
// 同一個人在同一個群組、短時間內點同一個東西：第二次起不出聲（記在群組自己的 Durable Object，不多寫 KV）
const HELP_TAP_GAP_MS = 60 * 1000;
// 點的人叫什麼：配對過的用名單上的名字，否則 LINE 名字；都不知道就空白（句子照原本的寫法）
const tapName = async (env, uid, gid) => { const n = await nameOfUser(env, uid, gid).catch(() => ''); return n && n !== '你' ? n : ''; };
async function helpTapRepeat(env, event, what, gap = HELP_TAP_GAP_MS) {
    const uid = ((event && event.source) || {}).userId || '';
    const k = `tap:${uid}:${what}`;
    if (await chatMetaGet(env, event, k).catch(() => null)) return true;
    await chatMetaSet(env, event, k, Date.now(), gap).catch(() => {});
    return false;
}
async function helpPostback(env, event) {
    const p = String((event.postback || {}).data || '').split('|');
    if (p[0] !== 'help') return null;
    const src = event.source || {}, uid = src.userId || '', gid = src.groupId || src.roomId || '';
    const kind = p[1], key = p[2] || '';
    // 群組裡人多（韋伶 12-28「如果群組人很多是不是別人不知道誰點了什麼球經會一直跳出」）：
    // 填字只填進點的人自己的輸入框，球經不出聲；其他會回話的，同一個人短時間內連點只回第一次
    // 丹尼斯球友在私訊點選時間、記點、幫改、不成團：跟打字一樣，請他到群組打
    if (!gid && await memberDmOf(env, event)) {
        if (kind === 't' || (kind === 'f' && (key === 'anytime' || key === 'proxymove'))) return DM_NO_CHANGE_TEXT('改時間');
        if (kind === 'f' && (key === 'ban' || key === 'unban')) return DM_NO_CHANGE_TEXT(key === 'ban' ? '記點' : '取消記點');
        if (kind === 'a' && (key === 'nogame' || key === 'regame')) return DM_NO_CHANGE_TEXT(key === 'nogame' ? '今天不成團' : '恢復成團');
    }
    if (kind === 'f') {
        if (gid) return null;
        const f = HELP_FILLS[key];
        return f ? localizeExamples(f[1]) : null;
    }
    if (gid && uid && kind !== 'c' && kind !== 'y' && kind !== 'x' && kind !== 'm' && await helpTapRepeat(env, event, `${kind}|${key}`)) return null;
    if (kind === 'm') {
        // 走到這裡的是不能算的時間按鈕：別人的，或前一天的
        const owner = p[2] || '', when = p[3] === 'tmr' ? '明天改' : '改';
        if (owner && owner !== uid) {
            if (gid && uid && await helpTapRepeat(env, event, `m|${owner}`, 10 * 60 * 1000)) return null;
            const who = gid ? await tapName(env, uid, gid) : '';
            const asked = gid ? await tapName(env, owner, gid) : '';
            return `${who ? who + '，' : ''}這排時間是給${asked || '點卡片的人'}選的，你點了不算；要改自己的時間打「${when} 20:00」`;
        }
        return `這排時間過期了，要改就打「${when} 20:00」`;
    }
    if (kind === 't') return await askPickTime(env, uid, gid, key === 'tmr');
    if (kind === 'a') {
        const a = helpAsks()[key];
        if (!a) return null;
        if (!gid && /^(?:re|rt|t)?notice$/.test(key)) {
            // 私訊裡點生通知那幾行：跟打字一樣只給預覽（韋伶的私訊照她打「生通知」的預覽）
            if (await isSuperAdmin(env, uid)) return await clubPeek(env, '丹尼斯 ' + a[0]);
            return await dmNoticePreview(env, /tnotice$/.test(key), /^r/.test(key));
        }
        if (!gid && key !== 'forgetall') return `要在群組裡點才算（私訊裡打「${a[0]}」只是預覽）`;
        if (!scope().club && (key === 'renotice' || key === 'rtnotice') && !(await isAdmin(env, uid))) return `只有${await adminName()}可以${a[0]}`;
        const who = (await nameOfUser(env, uid, gid)) || '你';
        const day = taipeiToday();
        const [bg, ink] = helpTheme('ask');
        const flex = { type: 'flex', altText: a[1], contents: {
            type: 'bubble', size: 'kilo',
            styles: { body: { backgroundColor: bg } },
            body: { type: 'box', layout: 'vertical', paddingAll: '14px', spacing: 'sm', contents: [
                fText(a[1], { size: 'md', weight: 'bold', color: ink }),
                fText(a[2], { size: 'xs', color: ink }),
                fText(`只有${who}按才算`, { size: 'xxs', color: '#8A6A2A' }),
                { type: 'box', layout: 'horizontal', spacing: 'sm', margin: 'md', contents: [
                    { type: 'button', style: 'primary', color: HELP_PINK, height: 'sm', action: { type: 'postback', label: '好', data: `help|y|${key}|${day}|${uid}|${Number(event.timestamp || Date.now()).toString(36)}`, displayText: `好，${a[0]}` } },
                    { type: 'button', style: 'secondary', color: '#FFFFFF', height: 'sm', action: { type: 'postback', label: '不用了', data: `help|x|${uid}`, displayText: '不用了' } },
                ] },
            ] } } };
        return regHelpCard(`${a[1]}（${a[2]}）\n要的話打「${a[0]}」`, flex);
    }
    if (kind === 'y') {
        // 走到這裡的是不能算的「好」（換成打字的那種已經在 webhook 一開始處理掉了）
        const [, , k, day, owner] = p;
        const a = helpAsks()[k];
        if (owner && owner !== uid) {
            // 別人的「好」：同一個人一張卡只說一次，很多人亂按也不會一直跳
            if (gid && uid && await helpTapRepeat(env, event, `y|${k}|${owner}|${day}`, 10 * 60 * 1000)) return null;
            const me = gid ? await tapName(env, uid, gid) : '';
            return `${me ? me + '，' : ''}這是${await nameOfUser(env, owner, gid) || '別人'}點的，要的話自己點一次「${a ? a[0] : '那個指令'}」`;
        }
        if (day && day !== taipeiToday()) return `這是 ${fmtMD(day)} 問的，已經過了；要的話再點一次「${a ? a[0] : '那個指令'}」`;
        return null;
    }
    if (kind === 'x') {
        if (key && key !== uid) return null;
        if (gid && uid && await helpTapRepeat(env, event, `x|${key}`)) return null;
        const me = gid ? await tapName(env, uid, gid) : '';
        return me ? `好，${me}先不用` : '好，先不用';
    }
    // 私訊：韋伶點「UC 名單」這種，先選哪一團
    if (kind === 'c') {
        if (gid || !(await isSuperAdmin(env, uid))) return null;
        const suffix = p.slice(2).join('|');
        const clubs = (await allClubs(env)).filter(c => !c.leftAt).map(c => c.name).filter(Boolean);
        const names = ['丹尼斯', ...clubs].slice(0, 13);
        return regQuick(`要看哪一團的「${suffix}」？點下面`, names.map(n => [n, `${n} ${suffix}`]));
    }
    return null;
}
// 卡片上「幫報名 小明」這種（點了填字用的說法）：後面真的是名單上的人，才換成球經原本就懂的「小明+1」「小明-1」「小明 改 20:00」。
// 沒寫名字（填好字就送出）回一句要幫誰；後面不是名單上的人（「幫報名一下」「幫取消 今天的」這種聊天）一個字都不動，照以前處理
const HELP_TIME_RE = /^(.*?)\s*([0-9０-９]{1,2}[:：.][0-9０-９]{2}|[0-9０-９]{3,4}|[0-9０-９]{1,2}點半?)$/;
async function helpRewriteText(event) {
    if (!event || event.type !== 'message' || !event.message || event.message.type !== 'text') return null;
    const raw = String(event.message.text || '');
    const lead = (raw.match(/^@可愛球經\s*/) || [''])[0];
    const t = raw.slice(lead.length).trim();
    const m = t.match(/^幫(?:忙)?(報名|取消(?:報名)?|改(?:時間)?)(?![了嗎沒吧啊呢喔])(.*)$/s);
    if (!m) return null;
    const kind = m[1].startsWith('報名') ? 'plus' : m[1].startsWith('取消') ? 'minus' : 'move';
    let rest = m[2].trim();
    const tmr = /^明天(?=\s|$|[^天])/.test(rest);
    if (tmr) rest = rest.replace(/^明天\s*/, '');
    let time = '';
    if (kind === 'move') { const tm = rest.match(HELP_TIME_RE); if (tm) { rest = tm[1].trim(); time = tm[2]; } }
    else rest = rest.replace(kind === 'plus' ? /\s*[+＋]\s*1$/ : /\s*[-－]\s*1$/, '').trim();
    const who = kind === 'plus' ? '報名' : kind === 'minus' ? '取消' : '改時間';
    const eg = kind === 'move' ? `幫改 ${localizeExamples('富翔')} 20:00` : `幫${who} ${localizeExamples('富翔')}`;
    // 「幫報名」「幫改 20:00」：名字沒寫 → 什麼都不改，問要幫誰
    if (!rest) return `要幫誰${who}？名字也要打，例如「${eg}」`;
    const names = rest.split(/[\s、，,]+/).filter(Boolean);
    const players = await loadSitePlayers().catch(() => []);
    if (!players || !players.length || !names.every(n => findPlayersByName(n, players, null).matches.length)) return null;
    if (kind === 'move' && !time) return `要把${names.join('、')}改到幾點？例如「幫改 ${names.join(' ')} 20:00」`;
    const day = tmr ? '明天' : '';
    event.message.text = lead + (kind === 'plus' ? `${names.join(' ')}${day}+1` : kind === 'minus' ? `${names.join(' ')}${day}-1` : `${day ? '明天 ' : ''}${names.join(' ')} 改 ${time}`);
    return null;
}

// 管理員（韋伶）私訊才有的卡片：「管理」回這組滑動卡片，「全部功能」在一般的後面再多這組（韋伶 12-27「我管理員的也要喔」）
// 只有她的帳號私訊會走到這裡（maybeClubCommand 的韋伶私訊區），別人打「管理」、群組裡打都不會出現
const C = (c, d, suffix) => ({ c, d, k: 'club', t: suffix });
function adminPages() {
    return [
        { title: '看各團', rows: [R('球團清單', '全部球團、連結', 'do'), C('UC 名單', '那團今天、明天誰報名', '名單'), C('UC 明天名單', '只看明天的', '明天名單'), C('UC 通知', '那團排好的通知', '通知'), C('UC 狀況', '名單和通知一起看', '狀況'), R('重複的卡', '哪張卡兩團都排了', 'do')], notes: ['點了先選哪一團；團名打一部分也行，「丹尼斯」就是主群組', '只看不改，群組裡看不到'] },
        { title: '預覽（不會存）', rows: [C('UC 生通知', '看那團會怎麼排', '生通知'), C('UC 生通知 明天', '看明天會怎麼排', '生通知 明天'), C('UC 重新生通知', '看全部重排會怎樣', '重新生通知'), R('生通知', '看丹尼斯的', 'do'), R('UC Roger 改 19:30', '看改時間會怎樣', 'fill', 'dmmove')], notes: ['私訊裡都只是預覽：不存、不記點、不排人頭卡'] },
        { title: 'AI 開關', rows: [R('開啟AI UC', '開那團的 AI', 'fill', 'aion'), R('關閉AI 名字', '關某個人私訊的 AI', 'fill', 'aioff'), R('AI名單', '看誰開了 AI', 'do'), R('AI用量', '今天用了多少額度', 'do'), R('群組裡打 開啟AI', '開這個群組的 AI')], notes: ['每天 9,000 neurons 用完就停到早上 8 點'] },
        { title: 'AI 記憶', rows: [R('記住：…', '記一件事', 'fill', 'remember'), R('以後叫我…', '改叫你的方式', 'fill', 'callme'), R('不要叫我…', '不要這樣叫', 'fill', 'nocall'), R('AI記憶', '看記住的，有編號', 'do'), R('改 3：新的內容', '換掉第 3 條', 'fill', 'memedit'), R('忘記 3', '刪掉第 3 條', 'fill', 'forget'), R('忘記 全部', '全部刪掉', 'ask', 'forgetall')], notes: ['在群組叫我說「記住：…」也可以；說「記得…」我會先問'] },
        { title: '丹尼斯', rows: [R('重新生通知', '只有你能全部重排'), R('重新生明天通知', '只有你能重排明天'), R('誰還沒對應', '看誰還沒配到球員', 'do'), R('LINE名字=名字', '幫人配對，可貼很多行'), R('回英文名（例如 Adam）', '新球員的英文名'), R('主群組', '看哪個是主群組', 'do')], notes: ['重新生通知要在丹尼斯群組裡打', '貼名單有新卡號時，我會問你英文名'] },
        { title: '其他', rows: [R('後台', '給你後台網址', 'do'), R('設為主群組', '在丹尼斯群組裡打'), R('開新團 名字', '已經在的群組開成新團')], notes: ['加球經進新群組會自動開團，不用打開新團'] },
    ];
}
// 管理員卡的一行：「UC 名單」這種點了先選哪一團
function adminRowBox(row) {
    if (row.k !== 'club') return helpRowBox(row);
    const box = helpRowBox({ ...row, k: 'pick', t: 'x' });
    box.contents[2].contents[0].text = '選團';
    box.action = { type: 'postback', label: [...row.c].slice(0, 20).join(''), data: `help|c|${row.t}`, displayText: `看各團的「${row.t}」` };
    return box;
}
function adminBubble(title, rows, notes, footer, sub) {
    const b = helpBubble(title, [], notes, footer, sub, 'admin');
    b.body.contents = [...rows.map(adminRowBox), ...b.body.contents];
    if (rows.some(r => r.k === 'fill')) b.body.contents.push(fText(HELP_FILL_NOTE, { size: 'xxs', color: '#8A8A8A', margin: 'md' }));
    return b;
}
function adminBackBubble(title, env) {
    const rows = [R('備份', '下載全部資料'), R('復原', '10 分鐘內改錯的'), R('管名單', '加人、改暱稱、改卡號'), R('開關', 'AI、喊缺人、撞卡、搶場打勾'), R('通知的樣子', '文字、卡片'), R('貼圖', '哪張算 +幾'), R('記點、不成團', '不在群組發訊息'), R('LINE 配對', '配錯了在這裡改')];
    const ok = adminReady(env) === 'ok';
    return adminBubble(title, rows, ok ? ['也能看時間軸、預覽生通知、幫人報名和改時間', '用你設的後台密碼登入'] : ['後台還沒設密碼，私訊打「後台」看怎麼設'], ok ? uriButton('打開後台', `${WORKER_URL}/admin`) : null);
}
function adminAllCard(env) {
    const pages = adminPages();
    const text = '🔑 管理員咒語（只有你私訊我有用）\n\n' + pages.map(p => `【${p.title}】\n` + helpLines(p.rows, p.notes)).join('\n\n') +
        '\n\n【後台能做的事】\n備份、復原、管名單、各種開關、通知的樣子、貼圖、記點和不成團、LINE 配對\n私訊打「後台」拿網址\n\n一般功能打「功能」';
    const flex = { type: 'flex', altText: '管理員咒語，可以左右滑', contents: { type: 'carousel', contents: [
        ...pages.map((p, i) => adminBubble(`🔑 ${p.title}`, p.rows, p.notes, null, i === 0 ? '只有你私訊我有用，往左滑 👉' : '')),
        adminBackBubble('🔑 後台能做的事', env),
    ] } };
    return regHelpCard(text, flex);
}
// === 連結和歡迎：網址放進按鈕（韋伶 12-27「球經加進來的歡迎文字也可以改嗎 感覺原本網址列超長難以閱讀」）===
// text 是卡片送不出去時的文字版（網址照舊寫在裡面）
// 設定頁按鈕上寫「設定 團名」（韋伶 12-27「設定這一團可以變成 設定+這團的名字嗎」）；LINE 按鈕最多 20 個字，太長用 … 收尾
function setupLabel(name) {
    const full = `設定 ${String(name || '').trim() || '這一團'}`;
    if (full.length <= 20) return full;
    // 一個字一個字加（表情符號整個算一個，不切半），加到 19 個長度為止
    const parts = typeof Intl !== 'undefined' && Intl.Segmenter ? [...new Intl.Segmenter('zh', { granularity: 'grapheme' }).segment(full)].map(x => x.segment) : [...full];
    let out = '';
    for (const ch of parts) { if ((out + ch).length > 19) break; out += ch; }
    return out.trimEnd() + '…';
}
function linksCard(text, { club, name = '', title, lines = [], mascot = false, help = true, theme = 'overview', siteOnly = '', setupOnly = false, extraFirst = false }) {
    const [bg, ink] = helpTheme(theme);
    const btns = [];
    if (club) { const l = clubLinks(club.code); btns.push(uriButton(setupLabel(name || club.name), l.setup)); if (!setupOnly) btns.push(uriButton('打開網站', l.site, 'secondary')); }
    else if (/^https:\/\//.test(siteOnly)) btns.push(uriButton('打開網站', siteOnly));
    if (help) btns.push(helpButton('看我會什麼', '功能', 'link'));
    const pic = mascot ? helpMascotBox() : null;
    const head = { type: 'box', layout: 'horizontal', spacing: 'md', contents: [...(pic ? [pic] : []), { type: 'box', layout: 'vertical', flex: 1, contents: [fText(title, { size: 'lg', weight: 'bold', color: ink })] }] };
    const flex = { type: 'flex', altText: title, contents: {
        type: 'bubble', size: 'kilo',
        styles: { header: { backgroundColor: bg }, body: { backgroundColor: '#FFFFFF' }, footer: { backgroundColor: '#FFFFFF' } },
        header: { type: 'box', layout: 'vertical', paddingAll: '12px', contents: [head] },
        body: { type: 'box', layout: 'vertical', paddingAll: '12px', spacing: 'sm', contents: lines.filter(Boolean).map((l, i) => fText(l, { size: i === 0 ? 'sm' : 'xs', color: i === 0 ? '#333333' : '#8A8A8A' })) },
        footer: { type: 'box', layout: 'vertical', paddingAll: '10px', spacing: 'sm', contents: btns },
    } };
    return regHelpCard(text, flex, extraFirst);
}
function clubJoinGreeting() {
    return `大家好，我是${cfg().botName} 🏸 以後報名、排搶場地名單、人頭卡記點都可以交給我！\n\n` +
        '✨ 想知道我會什麼，打「功能」\n\n' +
        '先試試這幾個：\n' +
        '• 先打開下面的設定頁填好球員名單，名單填好後每個人打「我是 自己的名字」（跟名單上一樣）\n' +
        '• 要打球打 +1，不打了打 -1\n' +
        '• 打「生通知」我就排好搶場地名單' + askLine();
}

// 別的球團的【人頭卡】說明：照那團設定頁有沒有勾「每天自動排」
function headsHelp() {
    const c = cfg();
    const per = c.headPerSlot || 2;
    const auto = c.headAuto !== false && c.headCount > 0;
    return '【人頭卡】\n' +
        (auto ? `• 平常每天自動排 ${c.headCount} 張，從 ${c.headCardSlot} 開始，每個時段 ${per} 張\n• 哪天要不一樣就跟我說，例如：` : '• 人頭卡不會自動排，要排的時候跟我說，例如：') +
        '「排8個人頭 從19:00開始 一個時段排3個」「人頭從7點開始，一個時段4張」「今天不用人頭」\n' +
        '• 說法不用很標準，我看不懂的會請 AI 幫忙，回覆會寫我理解成什麼，不對再講一次就好\n' +
        '• 今天幾個人頭？：看今天怎麼排\n' +
        `• 取消人頭：回到${auto ? '平常的排法' : '不排人頭卡'}\n` +
        '• 排到的人頭卡會自動設成禁用；人頭卡本人 +1 就照一般人排、不記點';
}
const HELP_TEXT = '我是可愛球經 🏸 我會這些：\n' +
    '\n【報名】\n' +
    '• +1、+、++、+一、我也+1：報名今天\n' +
    '• +2、+3：自己加帶朋友，我會問要幫誰報名，接著打名字就好\n' +
    '• 晚到+1、+1 會晚點到、算我一個、我要打：也算報名\n' +
    '• 冠勳 宇溢 +1、我跟Roger+1：一次幫好幾個人報名\n' +
    '• -1、我今天不打了：取消自己今天的報名（別人幫你報的也會取消）；幫別人取消打「名字-1」，例如「富翔-1」\n' +
    '• 明天+1、明天-1：先報名／取消明天的（要講「明天」才算明天）\n' +
    '• 週四+1、12/31+1、週四-1：先報名／取消一週內的那天；週四名單：看那天誰報名\n' +
    '• 宇溢也+1：幫別人報名\n' +
    '• 開團問「打球嗎」「今天有人要打嗎」的人也算 +1\n' +
    '• 名單、今天有誰、誰要打、幾個人了：看今天誰報名；「明天名單」看明天的\n' +
    '• 今天全部取消、明天全部取消：清掉一整天的報名（要回「確定」，30 分鐘內打「復原名單」可以放回去）\n' +
    '• 想讓某張貼圖也算 +1：長按那張貼圖按「回覆」，打「算+1」；+2 的貼圖打「算+2」（取消打「取消貼圖」）；表情貼也一樣，要整則只有表情貼才算\n' +
    '\n【排場地】\n' +
    '• 生通知（或排名單）：排好搶場地名單，18:30 自動排兩張可用的人頭卡，並自動設成禁用\n' +
    '• 生過通知之後有人 +1、-1：我會直接排進名單，回覆裡列出每個時段是誰（這一步不記點；要完整通知再打「生通知」）\n' +
    '• 排到的時間不行：說「這時間我不行」「要更晚」或「7:30可以」，我幫你換（14:00 後換的，記得在時段前一小時打給場館改）\n' +
    '• 幫別人排時間：「Roger 改 20:00」「把富翔換到7:30」「20:00 Roger」「7點半 冠勳 友志」，還沒排進去的也可以直接排；只搬說要改的人，同一個時段人數不限（可以約到第三面），單數的時段會先從再約一場補，補不了我會提醒；一次改好幾個人可以用逗號或換行分開，例如「Roger 改 7:00，顯德 改 7:30」\n' +
    '• 還沒生通知也可以改時間：我先記住（不排整份通知、不記點），生通知、生明天通知時照這個時間排；那個人 -1 就不算了\n' +
    '• 直接貼改好的名單（時段＋卡號），我會照那份排\n' +
    '• 名單上沒有的新球員：「加入球員 CK55677 朋佳佳 佳佳 193」（卡號 全名 要叫的名字 身分證末三碼），少了什麼我會問，誰都可以加\n' +
    '• 生明天通知：先排明天的通知，過了半夜就照這份排（人頭卡明天有人打「生通知」才記點）；「明天通知」看明天排好的；今天和明天都排到的人改時間，我會問改哪天，也可以直接打「明天 Roger 改 20:00」\n' +
    '\n【記點】\n' +
    '• 記點 名字（或禁用 名字）：今天起禁用，第 8 天可再用（可加日期，例如「記點 裕生 昨天」「記點 裕生 12/21」）\n' +
    '• 取消記點 名字（或取消禁用 名字）：記錯時刪掉\n' +
    '• 禁用名單：看誰還在禁用、幾號可用\n' +
    '\n【不成團】\n' +
    '• 今天不成團／流團／滅團：取消今天人頭卡的記點\n' +
    '• 恢復成團：記回去\n' +
    '\n名字打中文名、英文名、綽號或卡號都可以，同音字也認得。打「功能」可以再看一次。有問題找韋伶～';

// 搶到場地的回報：「800d」「730 D」「8:30D」「19:30 A」「搶到 20:00 A」「800d 730d」，時間後面接場地字母（大小寫都算）。
// 不是報名、也不是要球經做什麼：不回、不交給 AI（韋伶 12-24：AI 曾把「830D」猜成 +1）
const COURT_ITEM = '(?:(?:搶到|訂到|拿到|約到|搶)了?\\s*)?(?:\\d{1,2}[:：.]?\\d{2}|\\d{1,2}點半?)\\s*-?\\s*[A-Za-z](?![A-Za-z])\\s*場?';
const COURT_REPORT_RE = new RegExp(`^${COURT_ITEM}(?:\\s*[,，、/\\s]\\s*${COURT_ITEM})*\\s*[!！~～。.]*$`);
// 句子裡夾著搶場、借卡的話（韋伶 12-27「韋伶卡片到期 先用誰誰誰的約19:30 A」「我建議如果有這種不要有反應 他會貼一個新的報名表格進來」「但AI會誤認嗎」）：
// 程式規則沒認出來的，不交給 AI 猜（不會變成報名、取消、改時間、名單），也不插話。叫了球經的 AI 只能聊天。
// 「卡片到期怎麼辦？」這種問句不算。
const COURT_IN_TEXT_RE = /(?:\d{1,2}[:：.]?\d{2}|\d{1,2}點半?)\s*-?\s*[A-Za-z](?![A-Za-z])/;
const CARD_BORROW_RE = /(?:卡片?|會員)(?:已經|快要?|剛剛?|也)?(?:到期|過期|不能用|停用|被停|還沒續)|先(?:用|借|拿)\S{1,8}?的(?:卡|會員|名字)?|(?:借|用)\S{1,8}?的(?:卡|會員)|的卡(?:片)?先?借|幫忙(?:約|搶|訂)|卡約/;
const CARD_BORROW_Q_RE = /[?？]|嗎|怎麼辦|怎麼|如何|能不能|可不可以|可以嗎|要不要/;
function isCardBorrowTalk(text) {
    const t = String(text || '').normalize('NFKC').replace(new RegExp('@' + BOT_NAME + '\\s*', 'g'), '').trim();
    if (!t || isCourtReport(t)) return false;
    if (COURT_IN_TEXT_RE.test(t)) return true;
    return CARD_BORROW_RE.test(t) && !CARD_BORROW_Q_RE.test(t);
}
function isCourtReport(text) {
    const t = String(text || '').normalize('NFKC').replace(new RegExp('@' + BOT_NAME + '\\s*', 'g'), '')
        .replace(/[\u{1F000}-\u{1FFFF}\u2600-\u27BF\uFE0F]/gu, '').trim();
    return !!t && !t.includes('\n') && COURT_REPORT_RE.test(t);
}

// === 搶場打勾（韋伶 12-27「如果卡片做成可以搶到就打勾大家都即時看到可以嗎」「有搶到了按鈕的」）===
// 每團一個開關 cfg().grabTick（後台「搶場打勾」，預設關）。開了之後：
// • 通知卡片每個時段有「搶到了」，按了（postback，聊天室不會多一句話）球經回最新的打勾狀況
// • 照平常回報「730c」「830D」（時間對得上今天名單的時段）跟按按鈕一樣；「搶到 20:00 C」也聽得懂；打錯打「取消搶到 20:00」
// • 「搶場狀況」看現在哪些時段搶到了
// 只算今天的名單；別天的卡片、名單上已經沒有的時段按了會說清楚。勾跟著時段走（換人、重新生通知都還在）。
// 存在 Durable Object（ChatLog，名字「grab:<團>」），每團每天一份、一次只改一個，兩個人同時按不會互相蓋掉；3 天前的自己清掉。
// 沒有 Durable Object 時退回 KV「line_grab:<日期>」。不動報名、不記點、不改排人；搶場回報照樣不算 +1。
const GRAB_KEEP_DAYS = 3;
// 一個時段要租幾面：兩位一面（6 位三面），單數的最後一位還沒湊滿不算（跟「📣 T 有 6 位，要租三面」同一個算法）
const grabNeed = n => Math.max(1, Math.floor(n / 2));
// all = { 'HH:MM': [{ by, uid, court, at }] }；op = { add: 紀錄, need } 或 { del: uid }
// 沒約到（韋伶 12-28「約不到還有一層意思是全部時段都滿了沒約到 這個又要硬選一個場地很怪」）：跟勾放同一份，
// 鑰匙是「x:時段」，裡面一筆一筆 { by, uid, at, cards }（哪幾位沒約到）。op = { miss: 紀錄 } 或 { unmiss: true }（整個時段拿掉）
const GRAB_MISS = t => 'x:' + t;
function grabApply(all, t, op) {
    if (op.miss || op.unmiss) {
        const k = GRAB_MISS(t), cur = Array.isArray(all[k]) ? all[k] : [];
        if (op.unmiss) { if (!cur.length) return 'none'; delete all[k]; return 'unmissed'; }
        all[k] = [...cur, op.miss];
        return 'missed';
    }
    const list = Array.isArray(all[t]) ? [...all[t]] : [];
    let res;
    if (op.add) {
        const r = op.add;
        const blank = r.court && list.length >= op.need && list.find(x => !x.court);
        const hit = r.court && list.find((x, i) => grabEntryCourt(x, i, op.court0 || '') === r.court);
        if (hit) res = hit.uid && hit.uid === r.uid ? 'same' : 'dup'; // 同一面：自己再報一次不出聲，別人報了說一句
        else if (blank) { blank.court = r.court; res = 'court'; } // 先按了按鈕、後來打「730a」：補上場地
        // 同一個人又按一次：時段還缺面的話不直接記（免得手滑連按），請他打場地；滿了就不出聲
        else if (!r.court && list.some(x => x.uid && x.uid === r.uid)) res = list.length < op.need ? 'again' : 'same';
        else if (list.length >= op.need) res = 'full';
        else { list.push(r); res = 'added'; }
    } else {
        // 帶場地的取消（「按錯了，取消 20:00 B」）只拿掉那一面
        const byCourt = op.court ? list.findIndex((x, j) => grabEntryCourt(x, j, op.court0 || '') === op.court) : -1;
        const mine = list.map(x => x.uid).lastIndexOf(op.del);
        const i = op.court ? byCourt : mine >= 0 ? mine : list.length - 1;
        if (i < 0) res = 'none';
        else { res = { removed: list[i] }; list.splice(i, 1); }
    }
    if (list.length) all[t] = list; else delete all[t];
    return res;
}
// 哪一份：球團用群組 ID，丹尼斯用 main，別的群組（測試群組）用自己的群組 ID
function grabSpace(env, event) {
    const src = (event && event.source) || {};
    return env.CLUB ? env.CLUB.gid : env.SCOPE === 'group' ? (src.groupId || src.roomId || null) : 'main';
}
async function grabEdit(env, space, day, t, op) {
    const ns = env && env.CHAT_LOG;
    if (ns && space) {
        try { return await ns.get(ns.idFromName('grab:' + space)).grabEdit(day, t, op || null); } catch (e) { console.log('grab DO failed', e && e.message); }
    }
    const k = 'line_grab:' + day;
    const all = (await kvGetJson(env, k, {})) || {};
    const res = op ? grabApply(all, t, op) : null;
    if (op && !['same', 'full', 'none'].includes(res)) await env.BALL_KV.put(k, JSON.stringify(all), { expirationTtl: GRAB_KEEP_DAYS * 86400 });
    return { all, res };
}
const grabRead = async (env, space, day) => (await grabEdit(env, space, day, null, null)).all || {};
// 卡片按鈕帶的「這是哪一團」：球團代碼，丹尼斯 m（按鈕被轉到別的群組不會記到那團）
const grabTag = () => (scope().club ? scope().club.code : 'm');
// 今天的名單：每個時段的人（丹尼斯 18:30 人頭卡也算一個時段）、場地字母、照打電話的順序
async function grabState(env, day) {
    const notice = await kvGetJson(env, noticeKey(day), null);
    if (!notice) return null;
    const c = cfg(), all = {};
    for (const [t, ids] of Object.entries(notice.slots || {})) if (ids && ids.length) all[t] = [...ids];
    if (!notice.manual && (notice.head || []).length) all[c.headCardSlot] = [...notice.head, ...(all[c.headCardSlot] || [])];
    const players = (await loadSiteData()).players;
    const nameOf = id => { const p = players.find(x => cardOf(x.id) === cardOf(id)); return shortName(p ? p.label : String(id).slice(7).replace(/\d+$/, '')); };
    return { day, all, times: orderedSlots(Object.keys(all).sort()), courts: { ...(c.slotCourts || {}), ...pastedCourts(notice.courts) }, nameOf, late: [...(notice.late || [])] };
}
function grabRows(s, ticks) {
    const rows = s.times.map(t => {
        const l = ticks[t] || [], need = grabNeed(s.all[t].length), cs = [...new Set(l.map((x, i) => grabEntryCourt(x, i, s.courts[t])).filter(Boolean))]; // 沒說場地的算名單上寫的（第一面算第一個字母）
        const mlist = ticks[GRAB_MISS(t)] || [], v = grabMissView(s.all[t], l, mlist), done = l.length >= need;
        // 沒約到的不算在「還差」裡；整個時段都沒約到（missAll）另外寫
        return { t, l, need, done, part: l.length > 0 && l.length < need, court: cs.length ? cs.join('、') : (s.courts[t] || ''), names: s.all[t].map(s.nameOf), ids: s.all[t],
            left: Math.max(0, need - l.length - v.missedPairs), court0: s.courts[t] || '', mlist, miss: done ? [] : v.missed, open: done ? [] : v.open, missAll: !done && !v.open.length && v.missed.length > 0 };
    });
    rows.late = s.late || [];
    rows.lateNames = (s.late || []).map(s.nameOf);
    return rows;
}
const grabMissing = rows => rows.filter(r => !r.done && !r.missAll && r.left > 0).map(r => r.t + (r.left < r.need ? ` ${courtWord(r.left)}面` : ''));
function grabFoot(rows) {
    const miss = grabMissing(rows), nos = rows.filter(r => r.missAll).map(r => r.t);
    if (miss.length) return `還差 ${miss.join('、')}，大家加油` + (nos.length ? `（${nos.join('、')} 沒約到）` : '');
    // 全部都沒約到、一個勾都沒有：只提醒，不自動標不成團
    if (nos.length) return `${nos.join('、')} 沒約到` + (rows.some(r => r.l.length) ? '，其他時段都搶到了' : '。要取消今天的話打「今天不成團」');
    return '全部時段都搶到了，辛苦大家 🎉';
}
function grabText(rows, head, hint) {
    const lines = head ? [head] : [];
    // 名單保留卡號、名字、末三碼（韋伶 12-27「下面名單保留卡號名字後三碼這樣繼續搶場的人可以繼續看著搶」）
    for (const r of rows) lines.push(r.missAll ? '❌ ' + r.t + ' 沒約到' : (r.l.length ? grabLine(r.t, r.l, r.need, r.court0) : '⬜ ' + r.t) + ((r.miss || []).length ? `（${r.miss.map(id => r.names[r.ids.indexOf(id)]).join('、')} 沒約到）` : ''), ...(r.ids || []).map(showId));
    if ((rows.late || []).length) lines.push('晚來的：' + (rows.lateNames || []).join('、'));
    lines.push(grabFoot(rows));
    if (hint) lines.push(hint);
    return lines.join('\n');
}
// 平常怎麼回報：19:30、C → 「730c」（跟大家在群組回報的寫法一樣）
const grabShort = (t, court = '') => `${(Number(t.slice(0, 2)) % 12) || 12}${t.slice(3)}${String(court).toLowerCase()}`;
const grabData = (on, day, t, court = '', tag = grabTag(), pk = '') => `grab|${on ? 1 : 0}|${day}|${t}|${tag}${court || pk ? '|' + (court || '-') : ''}${pk ? '|' + pk : ''}`;
// 三人以上的時段兩人一行（韋伶 12-28「如果一個時段有四個 按了改時間 應該不能四個一起搬時間 有可能只有某兩個」）：
// 照名單順序兩人一組；按哪一組的場地＝那兩位搶到了（記在那一面的 cards）。沒說是誰的（打「800a」、舊的勾）照順序算給還沒搶到的組
const pairHash = ids => { let h = 7; for (const ch of ids.map(cardOf).join()) h = (h * 31 + ch.charCodeAt(0)) >>> 0; return h.toString(36).slice(0, 5); };
// mc：沒約到的卡號（Set）。沒說是誰的勾先給還沒標沒約到的那組
function grabPairs(ids, l, mc = null) {
    const ps = [];
    for (let i = 0; i < ids.length; i += 2) ps.push({ k: ps.length, ids: ids.slice(i, i + 2), e: null });
    const key = a => a.map(cardOf).sort().join();
    const free = [];
    l.forEach((x, i) => { const c = Array.isArray(x.cards) ? key(x.cards) : ''; const p = c && ps.find(q => !q.e && key(q.ids) === c); if (p) p.e = { x, i }; else free.push({ x, i }); });
    const missed = q => !!(mc && mc.size && q.ids.every(id => mc.has(cardOf(id))));
    for (const f of free) { const p = ps.find(q => !q.e && !missed(q)) || ps.find(q => !q.e); if (p) p.e = f; }
    for (const p of ps) p.h = 'p' + p.k + pairHash(p.ids);
    return ps;
}
// 哪幾位沒約到（有勾的那組算搶到，蓋過沒約到）、哪幾位還沒搶
function grabMissSet(ids, mlist) {
    const mc = new Set();
    for (const e of mlist || []) for (const id of (Array.isArray(e.cards) ? e.cards : ids)) mc.add(cardOf(id));
    return mc;
}
function grabMissView(ids, l, mlist) {
    const mc = grabMissSet(ids, mlist), pairs = grabPairs(ids, l, mc);
    const ticked = new Set(pairs.filter(p => p.e).flatMap(p => p.ids.map(cardOf)));
    const missed = ids.filter(id => !ticked.has(cardOf(id)) && mc.has(cardOf(id)));
    const open = ids.filter(id => !ticked.has(cardOf(id)) && !mc.has(cardOf(id)));
    return { mc, pairs, missed, open, missedPairs: pairs.filter(p => !p.e && p.ids.every(id => mc.has(cardOf(id)))).length };
}
// 「取消」沒約到：整個時段的沒約到拿掉，改回還沒搶到
function grabMissUndo(t, day, tag = grabTag(), pad = {}) {
    return { type: 'box', layout: 'vertical', flex: 0, paddingTop: '4px', paddingBottom: '4px', ...pad, action: { type: 'postback', label: `取消 ${t} 沒約到`, data: `grab|u|${day}|${t}|${tag}` },
        contents: [{ type: 'text', text: '取消', size: 'xs', color: '#8A8A8A', decoration: 'underline' }] };
}
const GRAB_MISS_FG = '#9B2C2C';
// 「改時間」按鈕（韋伶 12-28「改時間做的太小又跟按鈕太近會誤按 請幫我做一個大家易理解的地方」「我覺得要by時段做按鈕」）：
// 每個還沒搶到場的時段一顆，放在那個時段最上面一行的右邊（左邊是時間），中間隔著名字，A/B/C/D 在最下面，兩邊離最遠。
// 做成真的按鈕：白底深紫框、深紫字，跟桃紅的場地按鈕一眼分得出來。三人以上也只有一顆，按了再問哪幾位要搬。
// 按了只問，選完時間、場地之前名單都不動，每一步都有「不改了」；以前卡片上的小「改時間」（同一個 mv|1）照樣能按
// 字是「約不到」（韋伶 12-28「生通知時還沒14:00但是生通知那邊出現改時間 會不會被以為是重新安排時間」「好，這樣改」）：
// 一看就知道是打電話約不到時才按；還沒到打電話的時間（cfg().bookingTime）按了只提醒，名單、打勾都不動
const MV_LABEL = '約不到';
const mvTypeHint = () => fText('約不到要改時間，打「名字 改 20:30」', { size: 'xs', color: '#6B2D52', margin: 'md' });
function mvBtn(day, t, tag) {
    // 卡片大小有上限（時段多時每個字都算），設定盡量少
    return { type: 'box', layout: 'vertical', flex: 0, borderWidth: '2px', borderColor: '#6B2D52', cornerRadius: '8px', paddingAll: '5px', paddingStart: '12px', paddingEnd: '12px',
        action: { type: 'postback', label: `${t} ${MV_LABEL}`, data: `mv|1|${day}|${t}|${tag}` },
        contents: [{ type: 'text', text: MV_LABEL, size: 'sm', weight: 'bold', color: '#6B2D52' }] };
}
// 最下面「晚來的」（有人才有）：打電話時間過了才 +1 的人；開了搶場打勾、湊滿兩位有「約到了」
function lateBox(late, grab, bt) {
    const ids = late || [];
    const c = [fText('晚來的', { size: 'md', weight: 'bold', color: '#6B2D52' }), ...ids.map(personLine)];
    c.push(fText(ids.length >= 2 ? `湊滿兩位可以再約一場${grab ? '，約到了按「約到了」' : ''}` : `${bt || '打電話'} 後的 +1 不插進排好的時段，再一位就可以再約一場`, { size: 'xs', color: '#6B2D52' }));
    if (grab && ids.length >= 2 && grab.day === realToday()) c.push({ type: 'box', layout: 'vertical', margin: 'sm', contents: [grabPress('約到了', `mv|1|${grab.day}|late|${grab.tag}`, '晚來的 約到了', {}, (grab.level || 0) >= 1)] });
    return { type: 'box', layout: 'vertical', backgroundColor: '#F3EEF1', cornerRadius: '8px', paddingAll: '6px', margin: 'sm', spacing: 'xs', contents: c };
}
// 卡片上的按鈕（韋伶 12-27「按鈕做的像按鈕 不要以為是狀態」）：每個時段都同一個深粉色（跟「打電話」一樣），
// 兩層 box 做出立體感（外層深一點、下緣露 4px），整塊都能按。按了只送 postback，效果跟打「730c」一樣
const GRAB_BTN = '#C22D63', GRAB_BTN_EDGE = '#8E1E47', GRAB_BTN2_EDGE = '#E6A9BE';
// 場地按鈕（韋伶 12-27「有時候某一面被搶走我們會改面 有ABCD」）：照那團的「場地預約順序」一面一顆。
// 拆不出場地字母的團退回一顆「👆 按我回報搶到了」
// 卡片是送出前才畫的（那時不一定在那團的範圍裡），所以場地字母在生通知時先算好，放在 data.grab.courts
const grabCourtBase = (c = cfg()) => [...new Set(String((c && c.courtOrder) || '').toUpperCase().replace(/[^A-Z]/g, '').split('').filter(Boolean))];
function grabCourts(court0 = '', base = grabCourtBase()) {
    const cs = [...base];
    if (cs.length) for (const c of courtList(court0)) if (!cs.includes(c)) cs.push(c);
    return cs;
}
// 第幾面搶到的場地：沒說場地的第一面算名單上寫的那面
// 名單上一個時段可能寫了好幾面（「A B」）：沒說場地的第一面算 A、第二面算 B
const grabEntryCourt = (x, i, court0) => x.court || courtList(court0)[i] || '';
// 表格卡片時段下面的場地：名單寫的面數比人數要的少，補一句還沒定（韋伶 12-29「沒寫場或寫一場也要看得懂」）
function courtNote(v, n) { const cl = courtList(v), miss = grabNeed(n) - cl.length; return '場地 ' + cl.join('、') + (miss > 0 ? `，${miss === 1 ? '另一面' : '還有' + courtWord(miss) + '面'}還沒定` : ''); }
// 時段後面寫的場地字母，拆成一面一個：「A B」→ [A, B]
function courtList(v) { return [...new Set(String(v || '').normalize('NFKC').toUpperCase().match(/[A-Z]/g) || [])]; }
// 時段那一行（韋伶 12-27「用打勾表示搶到 不要再標後面誰搶到 會很亂」）：「19:00」「✅ 19:00 D」「✅ 20:00 A、B」「20:00 ✅ A，還差一面」
function grabLine(t, l, need, court0) {
    if (!l.length) return t;
    const cs = [...new Set(l.map((x, i) => grabEntryCourt(x, i, court0)).filter(Boolean))].join('、');
    if (l.length >= need) return `✅ ${t}${cs ? ' ' + cs : ''}`;
    return `${t} ✅ ${cs || courtWord(l.length) + '面'}，還差${courtWord(need - l.length)}面`;
}
// 按鈕（韋伶 12-27「我感覺卡片太大了」）：跟時段放同一行的小按鈕，深粉底白字、下緣深一點的立體邊，整顆都能按，
// 高約 36px。level 1（卡片太大）省掉立體邊；level 2 每個時段只剩一顆
function grabPress(label, data, aria, o = {}, flat = false) {
    const t = { type: 'text', text: label, size: 'md', weight: 'bold', align: 'center', color: '#FFFFFF' };
    const action = { type: 'postback', label: aria.slice(0, 20), data };
    if (flat) return { type: 'box', layout: 'vertical', backgroundColor: GRAB_BTN, cornerRadius: '8px', paddingAll: '8px', ...o, action, contents: [t] };
    return { type: 'box', layout: 'vertical', backgroundColor: GRAB_BTN_EDGE, cornerRadius: '8px', paddingBottom: '3px', ...o, action,
        contents: [{ type: 'box', layout: 'vertical', backgroundColor: GRAB_BTN, cornerRadius: '8px', paddingAll: '7px', contents: [t] }] };
}
// 這個時段右邊的按鈕：場地字母一面一顆（四顆一排，多的換行；已經有人搶到的面拿掉；每面一樣，不預設哪一面）。
// 拆不出場地字母的團一顆「我搶到了」（只有按鈕用「回報」那句話已經在卡片最上面）
function grabSlotPress(t, day, l, need, court0, tag = grabTag(), level = 0, base = grabCourtBase(), pk = '') {
    if (l.length >= need) return null;
    const courts = level >= 2 ? [] : grabCourts(court0, base);
    const taken = new Set(l.map((x, i) => grabEntryCourt(x, i, court0)).filter(Boolean));
    const left = courts.filter(c => !taken.has(c));
    const one = l.length ? `我搶到第${'一二三四五六七八九十'[l.length] || l.length + 1}面` : '我搶到了';
    if (!left.length) return { type: 'box', layout: 'vertical', margin: 'sm', contents: [grabPress(one, grabData(true, day, t, courtList(court0)[l.length] || '', tag, pk), `${one} ${t}`, {}, level === 1)] };
    const rows = [];
    for (let i = 0; i < left.length; i += 4) {
        const row = left.slice(i, i + 4).map(c => grabPress(c, grabData(true, day, t, c, tag, pk), `${t} ${c}`, { flex: 1 }, level === 1));
        while (row.length < 4) row.push({ type: 'box', layout: 'vertical', flex: 1, contents: [] });
        rows.push({ type: 'box', layout: 'horizontal', spacing: 'xs', contents: row });
    }
    return { type: 'box', layout: 'vertical', margin: 'sm', spacing: 'xs', contents: rows };
}
// 按錯了的取消：淡色小字「取消」（兩面的寫「取消 A」「取消 B」），整個字可以按
// 「取消」：旁邊留白也按得到；搶到兩面以上時上下排，窄手機才不會有一個被切掉
function grabUndoBox(t, day, l, need, court0, tag = grabTag(), pad = {}) {
    return { type: 'box', layout: 'vertical', flex: 0, contents: l.map((x, i) => {
        const c = grabEntryCourt(x, i, court0), w = need > 1 && c ? `取消 ${c}` : '取消';
        return { type: 'box', layout: 'vertical', paddingTop: '4px', paddingBottom: '4px', ...pad, action: { type: 'postback', label: `按錯了，取消 ${t}${c ? ' ' + c : ''}`.slice(0, 20), data: grabData(false, day, t, c, tag) },
            contents: [{ type: 'text', text: w, size: 'xs', color: '#8A8A8A', decoration: 'underline' }] };
    }) };
}
// 名單一人一行「CG88888　王小明　000」（韋伶 12-27「卡號姓名 末三碼超遠也對不到表頭」）：連在一起靠左，像文字通知，
// 名字粗體；太長整行換行，末三碼不會被切掉
function personLine(id) {
    const w = Array.isArray(id) ? null : swapOf(id);
    const [card, name, d3, note] = Array.isArray(id) ? id : w ? [...idParts(w.id), w.by + '打'] : idParts(id);
    const sp = (text, o = {}) => ({ type: 'span', text, ...o });
    // 字大一號（韋伶 12-27「卡號名字後三碼字好像太小可以大一點好閱讀嗎」）；scaling：跟著看的人 LINE 設定的字級放大，一人一行會換行不會切斷
    return { type: 'text', size: 'md', scaling: true, color: '#222222', wrap: true, text: [card, name, d3].filter(Boolean).join(' ') + (note ? `（${note}）` : ''),
        // 中間用半個字寬的空白（字放大後，一般手機一行還放得下卡號、名字、末三碼）
        contents: [sp(card), ...(name ? [sp('\u2002'), sp(name, { weight: 'bold' })] : []), ...(d3 ? [sp('\u2002' + d3)] : []), ...(note ? [sp(`（${note}）`, { size: 'xs', color: '#8A8A8A' })] : [])] };
}
const grabPeople = ids => (ids || []).map(personLine);
// 一個時段的方塊（生通知卡片和狀況卡共用）：
// 搶完了縮成一行「✅ 19:00 D　小明、小華　取消」；還沒搶完的左邊時段、右邊名單（一人一行），最下面一排場地按鈕
function grabSlotBox(o) {
    const { t, l, need, court0, people, names, bg, fg, day, tag, level, base, extra = [], ids = null, move = false, miss = [] } = o;
    const view = grabMissView(ids || [], l, miss), mset = new Set(view.missed.map(cardOf));
    // 有「改時間」按鈕的（今天的卡片、還沒搶完）時段之間多隔一點，上一個時段的 A/B/C/D 不會貼到下一個的「改時間」
    // 時段和人非常多、卡片快到上限（level 2）時不放，卡片最下面改寫一行「要改時間打…」（mvTypeHint）
    const mv = move && l.length < need && level < 2 && (!ids || view.open.length > 0);
    const box = { type: 'box', layout: 'vertical', backgroundColor: bg, cornerRadius: '8px', paddingAll: '6px', margin: mv ? 'lg' : 'sm' };
    // 時段最上面一行：左邊時間（搶到一面的寫在時間下面），右邊「改時間」
    const topRow = left => ({ type: 'box', layout: 'horizontal', alignItems: 'flex-start', contents: [left.length === 1 ? { ...left[0], flex: 1 } : { type: 'box', layout: 'vertical', flex: 1, contents: left }, mvBtn(day, t, tag)] });
    // 三人以上還沒搶完：兩人一行，每行自己的場地按鈕
    // 卡片太大（level 1 起）就照原本一個時段一排按鈕
    if (ids && ids.length >= 3 && l.length < need && level === 0) {
        const tl = fText(t, { size: 'md', weight: 'bold', color: fg });
        const blocks = [mv ? topRow([tl]) : tl];
        for (const p of view.pairs) {
            const nm = p.ids.map(id => names[ids.indexOf(id)] || '');
            if (p.e) {
                const c = grabEntryCourt(p.e.x, p.e.i, court0);
                blocks.push({ type: 'box', layout: 'horizontal', spacing: 'sm', margin: 'sm', contents: [fText(`✅ ${c || '搶到了'}`, { size: 'sm', weight: 'bold', color: '#1F6E3D', flex: 0, wrap: false }),
                    fText(nm.join('、'), { size: 'md', scaling: true, color: '#333333', flex: 1 }), grabUndoBox(t, day, [p.e.x], 1, courtList(court0)[p.e.i] || '', tag, { paddingStart: '8px', paddingEnd: '4px' })] });
                continue;
            }
            const press = grabSlotPress(t, day, l, need, court0, tag, level, base, p.h);
            // 這兩位沒約到：名單留著，寫「❌ 沒約到」和「取消」；之後約到了照樣按場地蓋過去
            const no = p.ids.every(id => mset.has(cardOf(id))) ? [{ type: 'box', layout: 'horizontal', spacing: 'sm', contents: [fText('❌ 沒約到', { size: 'sm', weight: 'bold', color: GRAB_MISS_FG, flex: 1 }), grabMissUndo(t, day, tag, { paddingStart: '8px', paddingEnd: '4px' })] }] : [];
            blocks.push({ type: 'box', layout: 'vertical', margin: 'md', spacing: 'xs', contents: [...p.ids.map(personLine), ...(p.ids.length === 1 && !no.length ? [fText('還差一位', { size: 'xs', color: fg })] : []), ...no, ...(press ? [press] : [])] });
        }
        return { ...box, contents: blocks };
    }
    if (l.length >= need) return { ...box, contents: [{ type: 'box', layout: 'horizontal', spacing: 'sm', contents: [
        fText(grabLine(t, l, need, court0), { size: 'sm', weight: 'bold', color: '#1F6E3D', flex: 0, wrap: false }),
        fText(names.join('、'), { size: 'md', scaling: true, color: '#333333', flex: 1 }), grabUndoBox(t, day, l, need, court0, tag, { paddingStart: '8px', paddingEnd: '4px' })] }] };
    const leftCol = [fText(t, { size: 'md', weight: 'bold', color: fg })];
    if (l.length) {
        const cs = [...new Set(l.map((x, i) => grabEntryCourt(x, i, court0)).filter(Boolean))].join('、');
        leftCol.push(fText(`✅ ${cs || courtWord(l.length) + '面'}，還差${courtWord(need - l.length)}面`, { size: 'xxs', weight: 'bold', color: '#1F6E3D' }),
            grabUndoBox(t, day, l, need, court0, tag, { paddingEnd: '8px' }));
    }
    if (view.missed.length) {
        const all = !view.open.length;
        leftCol.push(fText(all ? '❌ 沒約到' : `❌ ${view.missed.map(id => names[ids.indexOf(id)] || '').join('、')} 沒約到`, { size: 'xxs', weight: 'bold', color: GRAB_MISS_FG }), grabMissUndo(t, day, tag, { paddingEnd: '8px' }));
    }
    const press = grabSlotPress(t, day, l, need, court0, tag, level, base);
    // 今天的卡片：時間和「改時間」一行，名單在下面，場地按鈕最下面
    if (mv) return { ...box, contents: [topRow(leftCol), { type: 'box', layout: 'vertical', margin: 'sm', spacing: 'xs', contents: [...people, ...extra] }, ...(press ? [press] : [])] };
    return { ...box, contents: [
        { type: 'box', layout: 'horizontal', spacing: 'sm', contents: [{ type: 'box', layout: 'vertical', flex: 3, contents: leftCol },
            { type: 'box', layout: 'vertical', flex: 9, spacing: 'xs', contents: [...people, ...extra] }] },
        ...(press ? [press] : [])] };
}
// 卡片最上面一次說怎麼按
const grabHint = row => `👆 搶到哪一面就按哪一面，或直接打「${grabShort(row ? row.t : '19:00', (row && courtList(row.court0)[0]) || 'c')}」`;
// 打勾狀況的小卡片。卡片太大先退按鈕樣式，名單一定留著
function grabFlex(rows, head, day, sub = '', level = 0) {
    const body = [];
    if (head) body.push(fText(head, { size: 'md', weight: 'bold', color: '#4A1C38' }));
    if (sub) body.push(fText(sub, { size: 'xs', color: '#8A8A8A' }));
    if (rows.some(r => !r.done)) body.push(fText(grabHint(rows.find(r => !r.done)), { size: 'xs', weight: 'bold', color: GRAB_BTN }));
    rows.forEach((r, i) => {
        const [bg, fg] = CARD_COLORS[i % CARD_COLORS.length];
        body.push(grabSlotBox({ t: r.t, l: r.l, need: r.need, court0: r.court0 || '', people: grabPeople(r.ids), names: r.names, ids: r.ids, bg, fg, day, tag: grabTag(), level, base: grabCourtBase(), move: day === realToday(), miss: r.mlist || [] }));
    });
    if ((rows.late || []).length) body.push(lateBox(rows.late, { day, tag: grabTag(), level }, cfg().bookingTime));
    body.push(fText(grabFoot(rows), { size: 'sm', weight: 'bold', color: '#6B2D52', margin: 'sm' }));
    if (level >= 2 && day === realToday() && rows.some(r => !r.done)) body.push(mvTypeHint());
    const bubble = { type: 'bubble', size: 'giga', body: { type: 'box', layout: 'vertical', paddingAll: '10px', contents: body } };
    const m = { type: 'flex', altText: (head || '搶場狀況').slice(0, 400), contents: bubble };
    return level < 2 && flexBytes(m) > CARD_MAX_BYTES ? grabFlex(rows, head, day, sub, level + 1) : m;
}
// 回覆：打勾狀況的小卡片（每種樣子的團都一樣），文字留著當 LINE 不收卡片時的備用
function grabReply(rows, head, day) {
    const text = grabText(rows, head, '打錯了打「取消搶到 幾點」');
    const a = auditStore.getStore();
    if (a && a.notices) a.notices.push({ text, style: 'card', flex: grabFlex(rows, head, day) });
    return text;
}
// 按的人或打字的人：配對過的叫網站上的名字，沒配對的用 LINE 名字
async function grabWho(env, event) {
    const src = (event && event.source) || {};
    if (!src.userId) return { uid: null, by: 'LINE 用戶' };
    const m = (await kvGetJson(env, KV_MEMBERS, {}))[src.userId];
    if (m && m.label) return { uid: src.userId, by: shortName(m.label) };
    return { uid: src.userId, by: (await lineDisplayName(env, src.groupId || src.roomId, src.userId)) || 'LINE 用戶' };
}
function grabLog(event, who, act, t) {
    const a = auditStore.getStore();
    if (!a) return;
    (a.grab = a.grab || []).push({ act, uid: who.uid, who: who.by, d: { t } });
}
// 打勾或取消。items = [{ t, court }]；from: 'button' | 'typed' | 'report'（搶場回報對不上就安靜）
// 回覆前面寫誰按的（韋伶 12-27「按了取消按鈕可能也要說明是誰按的這樣群組的人才不會莫名其妙收到」）
const grabName = who => (who && who.by && who.by !== 'LINE 用戶' ? who.by : '有人');
async function grabDo(env, event, on, day, items, from) {
    const today = taipeiToday();
    if (day !== today) {
        if (from !== 'button') return null;
        const w = grabName(await grabWho(env, event));
        return day < today ? `${w}按到 ${fmtMD(day)}的卡片，那天已經過了；今天的請按今天生的通知` : `${w}按到${day === addDays(today, 1) ? '明天' : ''} ${fmtMD(day)}的名單，那天再按 😊`;
    }
    const s = await grabState(env, today);
    if (!s) return from === 'report' ? null : '今天還沒生通知，生了通知再打勾';
    const ok = items.filter(x => s.times.includes(x.t)), off = items.filter(x => !s.times.includes(x.t));
    if (!ok.length) return from === 'report' ? null : `${from === 'button' ? grabName(await grabWho(env, event)) + '按的 ' : ''}${off.map(x => x.t).join('、')} 不在今天的名單上${from === 'button' ? '了（名單後來改過），打「搶場狀況」看最新的' : ''}`;
    // 兩人一行的按鈕：那兩位還在那個時段才算
    for (const x of ok.filter(y => y.pk)) {
        const cur = await grabRead(env, grabSpace(env, event), today);
        const pr = grabPairs(s.all[x.t], cur[x.t] || [], grabMissSet(s.all[x.t], cur[GRAB_MISS(x.t)])).find(q => q.h === x.pk);
        if (!pr) return `${grabName(await grabWho(env, event))}按的 ${x.t} 那一行名單後來改過了，打「搶場狀況」看最新的`;
        if (on && pr.e) { const cs = s.courts[x.t] || ''; return `${grabName(await grabWho(env, event))}，${x.t} ${(await mvNames(pr.ids)).join('、')}已經搶到 ${grabEntryCourt(pr.e.x, pr.e.i, cs) || '一面'} 了 👍`; }
        x.cards = pr.ids;
    }
    const space = grabSpace(env, event), who = await grabWho(env, event), wn = grabName(who);
    let ticks = null;
    const did = [], dup = [], again = [];
    for (const x of ok) {
        const court0 = s.courts[x.t] || '';
        const op = on ? { add: { by: who.by, uid: who.uid, court: x.court || '', at: Date.now(), ...(x.cards ? { cards: x.cards } : {}) }, need: grabNeed(s.all[x.t].length), court0 } : { del: who.uid, court: x.court || '', court0 };
        const r = await grabEdit(env, space, today, x.t, op);
        ticks = r.all || {};
        if (on && (r.res === 'added' || r.res === 'court')) {
            did.push(x);
            grabLog(event, who, 'grab', x.t + (x.court ? ' ' + x.court : ''));
        } else if (on && (r.res === 'full' || r.res === 'dup')) dup.push(x);
        else if (on && r.res === 'again') again.push(x);
        else if (!on && r.res && r.res.removed) { did.push({ ...x, was: r.res.removed.by, wasCourt: r.res.removed.court || '' }); grabLog(event, who, 'ungrab', x.t + (x.court ? ' ' + x.court : '')); }
    }
    if (!ticks) ticks = await grabRead(env, space, today);
    const rows = grabRows(s, ticks);
    if (on && !did.length) {
        // 同一個人再按一次：不出聲；別人按已經搶到的：說一句；還缺面的時段同一個人再按：請他打場地才記
        const ag = again.map(x => `${who.by}已經搶到 ${x.t} 一面了，又搶到一面就打「${grabShort(x.t)}e」（e 換成你搶到的場地）`);
        if (!dup.length) return ag.length ? ag.join('\n') : null;
        return [...ag, ...dup.map(x => {
            const r = rows.find(y => y.t === x.t), l = r ? r.l : [], hit = x.court ? l.find((y, i) => grabEntryCourt(y, i, s.courts[x.t] || '') === x.court) : null;
            if (hit) return `${wn}，${x.t} ${x.court} ${hit.by}已經搶到了 👍`;
            return `${wn}，${x.t} ${l.length ? l.map(y => y.by).join('、') + ' ' : ''}已經搶到了 👍`;
        })].join('\n');
    }
    if (!on && !did.length) return `${wn}，${ok.map(x => x.t + (x.court ? ' ' + x.court : '')).join('、')} 本來就還沒有人按搶到`;
    const one = t => { const cl = courtList(s.courts[t]); return cl.length === 1 ? cl[0] : ''; }; // 名單寫好幾面的，沒說哪一面就不寫
    const label = x => { const c = x.court || one(x.t); return x.t + (c ? ' ' + c : ''); };
    let head = on ? `${who.by}搶到 ${did.map(label).join('、')} 了 🎉` : `${wn}取消了 ${did.map(x => { const c = x.court || x.wasCourt || one(x.t); return x.t + (c ? ' ' + c : ''); }).join('、')}` + (did.some(x => x.was && x.was !== who.by) ? `（原本是${[...new Set(did.filter(x => x.was && x.was !== who.by).map(x => x.was))].join('、')}搶到的）` : '') + '，改回還沒搶到';
    if (off.length && from !== 'report') head += `\n${off.map(x => x.t).join('、')} 不在今天的名單上，沒記`;
    return grabReply(rows, head, today);
}
// 卡片上的按鈕：grab|1|日期|時段|團（1 搶到、0 取消）
async function grabPostback(env, event) {
    const u = String((event.postback && event.postback.data) || '').match(/^grab\|u\|(\d{4}-\d{2}-\d{2})\|(\d{2}:\d{2})\|([\w-]{1,40})$/);
    if (u) return await grabUnmiss(env, event, u[1], u[2], u[3]);
    const m = String((event.postback && event.postback.data) || '').match(/^grab\|([01])\|(\d{4}-\d{2}-\d{2})\|(\d{2}:\d{2})\|([\w-]{1,40})(?:\|([A-Za-z-]))?(?:\|(p\d+[0-9a-z]*))?$/);
    if (!m) return null;
    const src = event.source || {};
    if (!src.groupId && !src.roomId) return '私訊裡不能打勾，請到群組的通知卡片上按';
    if (m[4] !== grabTag()) return `${grabName(await grabWho(env, event))}按的是別的群組的卡片，請按這個群組自己的通知`;
    if (cfg().grabTick !== true) return `${grabName(await grabWho(env, event))}按了，但這個群組沒有開「搶場打勾」，不會記`;
    // 今天的卡片、還沒到打電話約場地的時間（cfg().bookingTime）：按 A/B/C/D（或「我搶到了」）只提醒，不打勾
    //（韋伶 12-28「要，也只提醒」）。打字「730a」照舊直接打勾，真的提早約到的人還能回報；「取消」照舊能按
    if (m[1] === '1' && m[2] === taipeiToday() && !pastBookingTime()) {
        if (await helpTapRepeat(env, event, `grabearly|${(src.userId || '')}`, 60 * 1000)) return null;
        const c = (m[5] || '').replace('-', '').toUpperCase();
        return `${grabName(await grabWho(env, event))}，${cfg().bookingTime} 開始打電話，約到了再按。已經約到的話打「${c ? grabShort(m[3], c) : '搶到 ' + m[3]}」`;
    }
    // 按鈕＝打「730c」：第一面帶名單上的場地
    return await grabDo(env, event, m[1] === '1', m[2], [{ t: m[3], court: (m[5] || '').replace('-', '').toUpperCase(), pk: m[6] || '' }], 'button');
}
// 「❌ 沒約到」旁邊的「取消」：整個時段改回還沒搶到（誰按都可以，回覆寫誰按的）
async function grabUnmiss(env, event, day, t, tag) {
    const src = event.source || {};
    if (!src.groupId && !src.roomId) return '私訊裡不能改，請到群組的卡片上按';
    const w = await grabWho(env, event), wn = grabName(w);
    if (tag !== grabTag()) return `${wn}按的是別的群組的卡片，請按這個群組自己的通知`;
    if (cfg().grabTick !== true) return `${wn}按了，但這個群組沒有開「搶場打勾」，不會記`;
    const today = taipeiToday();
    if (day !== today) return `${wn}按到 ${fmtMD(day)}的卡片，請按今天的通知`;
    const s = await grabState(env, today);
    if (!s) return '今天還沒生通知';
    const r = await grabEdit(env, grabSpace(env, event), today, t, { unmiss: true });
    if (r.res === 'none') return `${wn}，${t} 本來就沒有標沒約到`;
    grabLog(event, w, 'ungrab', t + ' 沒約到');
    return grabReply(grabRows(s, r.all || {}), `${wn}取消了 ${t} 的「沒約到」，改回還沒搶到`, today);
}
// === 卡片上的「改時間」「約到了」（韋伶 12-28「14:00 打電話會發生很多事 可能球場會說19:30滿了 他自己會改約其他時間」「都照建議」）===
// 打電話的人按那一場的「改時間」：選人（三位以上才問）→ 選時間 → 選場地，那幾位一起搬過去並打勾，別場不動。
// 群組裡大家都看得到這些按鈕，只有按「改時間」的那個人點才算；10 分鐘內也可以直接打「830b」
const MV_MS = 10 * 60 * 1000;
const mvKey = uid => `mv:${uid}`;
async function mvState(env, event, uid) { const st = await chatMetaGet(env, event, mvKey(uid)).catch(() => null); return st && st.day === taipeiToday() ? st : null; }
const mvSave = (env, event, uid, st) => chatMetaSet(env, event, mvKey(uid), st, MV_MS).catch(() => {});
async function mvNames(ids) { const ps = (await loadSiteData()).players; return ids.map(id => shortName((ps.find(p => cardOf(p.id) === cardOf(id)) || {}).label || String(id).slice(7).replace(/\d+$/, ''))); }
const mvFrom = st => st.from === 'late' ? '晚來的' : st.from;
// 每一步都有「不改了」：選完場地之前名單都不動
const MV_NO = uid => ['不改了', '不改了', `mv|x|${uid}`];
async function mvAskWho(uid, st, who) {
    const nm = await mvNames(st.cands), q = [];
    for (let i = 0; i < st.cands.length; i += 2) { const n = nm.slice(i, i + 2).join('、'); q.push([n, n, `mv|w|${uid}|p${i / 2}`]); }
    q.push(['全部', '全部', `mv|w|${uid}|all`], ['自己選', '自己選', `mv|w|${uid}|pick`]);
    return regQuick(`${who}，${mvFrom(st)} 有 ${st.cands.length} 位還沒搶到場，哪幾位要搬？（只有${who}點才算）`, [...q.slice(0, 12), MV_NO(uid)]);
}
async function mvAskPick(uid, st, who) {
    const nm = await mvNames(st.cands), sel = st.sel || [];
    const q = st.cands.map((id, i) => [nm[i], nm[i], `mv|n|${uid}|${i}`]).filter((x, i) => !sel.includes(st.cands[i]));
    const chosen = sel.map(id => nm[st.cands.indexOf(id)]);
    return regQuick(chosen.length ? `已選：${chosen.join('、')}。再點別人，或按「好了」` : `${who}，點要搬的人，一次一位，選好按「好了」`, [...q.slice(0, 11), ['好了', '好了', `mv|d|${uid}`], MV_NO(uid)]);
}
// 選時間這一步也可以直接說沒約到（韋伶 12-28「約不到還有一層意思是全部時段都滿了沒約到 這個又要硬選一個場地很怪」）：
// 「這場沒約到」只標這幾位；今天還有別的時段沒搶到時多一顆「全部都沒約到」。兩顆都不問場地。一排最多 13 顆
async function mvAskTime(env, event, uid, st, who) {
    const nm = await mvNames(st.cards), from = mvFrom(st), no = [];
    if (st.from !== 'late') {
        no.push(['這場沒約到', '這場沒約到', `mv|z|${uid}|one`]);
        if (await mvOtherOpen(env, event, st.from)) no.push(['全部都沒約到', '全部都沒約到', `mv|z|${uid}|all`]);
    }
    const times = (await helpPickTimes(env, false)).filter(t => t !== st.from).slice(0, 11 - no.length);
    const ask = no.length ? [`${who}，${from} 的${nm.join('、')}：`, '・約到別的時間 → 點時間', '・這場約不到、也不換時間 → 點「這場沒約到」',
        ...(no.length > 1 ? ['・每個時段都滿了 → 點「全部都沒約到」'] : []), `（只有${who}點才算；按錯點「不改了」）`].join('\n')
        : `${who}要把 ${from} 的${nm.join('、')}改到幾點？點下面的時間（只有${who}點才算；按錯點「不改了」）`;
    return regQuick(ask, [...times.map(t => [t, t, `mv|t|${uid}|${t}`]), ['其他時間', '其他時間', `mv|o|${uid}`], ...no, MV_NO(uid)]);
}
// 今天除了這個時段，還有沒搶到、也還沒標沒約到的時段
async function mvOtherOpen(env, event, from) {
    const today = taipeiToday(), s = await grabState(env, today);
    if (!s) return false;
    return grabRows(s, await grabRead(env, grabSpace(env, event), today)).some(r => r.t !== from && !r.done && !r.missAll && r.open.length);
}
// 標沒約到：名單的人留著，不 -1、不記點；之後按場地或打「730a」就蓋過去
async function mvMiss(env, event, uid, st, all, who) {
    const today = taipeiToday(), s = await grabState(env, today);
    await chatMetaSet(env, event, mvKey(uid), null, 1).catch(() => {});
    if (!s) return '今天還沒生通知';
    const space = grabSpace(env, event), w = await grabWho(env, event);
    let ticks = await grabRead(env, space, today);
    const rows = grabRows(s, ticks), marks = [];
    if (all) { for (const r of rows) if (!r.done && !r.missAll && r.open.length) marks.push({ t: r.t, cards: r.open }); }
    else {
        const r = rows.find(x => x.t === st.from), set = new Set(st.cards.map(cardOf));
        const cards = r ? r.open.filter(id => set.has(cardOf(id))) : [];
        if (!cards.length) return `${st.from} 名單剛剛改過了，打「搶場狀況」看最新的`;
        marks.push({ t: r.t, cards });
    }
    if (!marks.length) return '今天的時段都已經搶到或標沒約到了，打「搶場狀況」看最新的';
    for (const m of marks) {
        const r = await grabEdit(env, space, today, m.t, { miss: { by: w.by, uid: w.uid, at: Date.now(), cards: m.cards } });
        ticks = r.all || ticks;
        grabLog(event, w, 'grab', m.t + ' 沒約到');
    }
    const nm = all ? '' : (await mvNames(marks[0].cards)).join('、');
    const head = all ? `${who || w.by}：${marks.map(m => m.t).join('、')} 都沒約到` : `${who || w.by}：${marks[0].t} ${nm} 沒約到`;
    return grabReply(grabRows(s, ticks), head, today);
}
async function mvAskCourt(env, event, uid, st, who) {
    const base = grabCourtBase();
    if (!base.length) return await mvDo(env, event, uid, st, '', who);
    const ticks = await grabRead(env, grabSpace(env, event), taipeiToday());
    const taken = new Set((ticks[st.to] || []).map(x => x.court).filter(Boolean));
    const left = base.filter(c => !taken.has(c));
    if (!left.length) return `${st.to} 的 ${base.join('、')} 都已經有人打勾了，${who}約到的是哪一面？打「${grabShort(st.to)}e」這樣（e 換成約到的那一面）`;
    return regQuick(`${st.to} 約到哪一面？（只有${who}點才算）`, [...left.slice(0, 12).map(c => [c, c, `mv|c|${uid}|${c}`]), MV_NO(uid)]);
}
async function mvDo(env, event, uid, st, court, who) {
    return await withPlaceLock(env, async () => {
        const today = taipeiToday();
        const notice = await kvGetJson(env, noticeKey(today), null);
        if (!notice) return '今天還沒生通知';
        notice.slots = notice.slots || {};
        const fromIds = st.from === 'late' ? (notice.late || []) : (notice.slots[st.from] || []);
        const set = new Set(st.cards.map(cardOf));
        const moved = fromIds.filter(id => set.has(cardOf(id)));
        if (moved.length !== set.size) { await chatMetaSet(env, event, mvKey(uid), null, 1).catch(() => {}); return `名單剛剛改過了，打「搶場狀況」看最新的，再按一次那個時段的「${MV_LABEL}」`; }
        const space = grabSpace(env, event), ticks = await grabRead(env, space, today);
        const court0 = pastedCourts(notice.courts)[st.to] || (cfg().slotCourts || {})[st.to] || '';
        const hit = court && (ticks[st.to] || []).find((x, i) => grabEntryCourt(x, i, court0) === court);
        if (hit) {
            st.step = 'court'; await mvSave(env, event, uid, st);
            const left = grabCourtBase().filter(c => !(ticks[st.to] || []).some((x, i) => grabEntryCourt(x, i, court0) === c));
            return regQuick(`${st.to} ${court} 已經是${hit.by || '別人'}搶到的，${who}約到的是哪一面？`, left.map(c => [c, c, `mv|c|${uid}|${c}`]));
        }
        if (st.from === 'late') { notice.late = (notice.late || []).filter(id => !set.has(cardOf(id))); }
        else { notice.slots[st.from] = notice.slots[st.from].filter(id => !set.has(cardOf(id))); if (!notice.slots[st.from].length) delete notice.slots[st.from]; }
        if (!(notice.late || []).length) delete notice.late;
        notice.slots[st.to] = [...(notice.slots[st.to] || []), ...moved];
        notice.pinned = [...new Set([...(notice.pinned || []), ...moved])];
        await kvPutJson(env, noticeKey(today), notice);
        const w = await grabWho(env, event);
        const n = notice.slots[st.to].length;
        const r = await grabEdit(env, space, today, st.to, { add: { by: w.by, uid: w.uid, court, at: Date.now(), cards: moved }, need: grabNeed(n), court0 });
        grabLog(event, w, 'grab', st.to + (court ? ' ' + court : ''));
        await chatMetaSet(env, event, mvKey(uid), null, 1).catch(() => {});
        const nm = await mvNames(moved);
        const lines = [`✅ ${nm.join('、')} ${mvFrom(st)} → ${st.to}${court ? ' ' + court : ''}（${who || w.by}約的）`];
        if (n > moved.length) { const l2 = (r.all || {})[st.to] || [], need = grabNeed(n); lines.push(`${st.to} 現在 ${n} 位，${l2.length >= need ? '都搶到了' : `搶到${courtWord(l2.length)}面，還差${courtWord(need - l2.length)}面`}`); }
        if (st.from !== 'late' && (notice.slots[st.from] || []).length) lines.push(`${st.from} 留下 ${(await mvNames(notice.slots[st.from])).join('、')}`);
        if (st.from === 'late' && (notice.late || []).length) lines.push(`晚來的還有 ${(await mvNames(notice.late)).join('、')}`);
        lines.push('最新名單打「搶場狀況」');
        return lines.join('\n');
    });
}
async function mvPostback(env, event) {
    const p = String((event.postback || {}).data || '').split('|');
    const src = event.source || {}, uid = src.userId || '', gid = src.groupId || src.roomId || '';
    if (!gid) return '私訊裡不能改，請到群組的卡片上按';
    const who = (await tapName(env, uid, gid)) || '';
    if (p[0] === 'mvno') return p[1] === uid ? '好，不改' : null;
    if (p[0] === 'mvok') {
        // 走到這裡的是不能算的：別人按的，或前一天的
        const owner = p[1];
        if (owner && owner !== uid) {
            if (await helpTapRepeat(env, event, `mvok|${owner}`, 10 * 60 * 1000)) return null;
            const asked = await tapName(env, owner, gid);
            return `${who ? who + '，' : ''}這是問${asked || '別人'}的，你點了不算`;
        }
        return '這個按鈕過期了，要改就再打一次';
    }
    if (cfg().grabTick !== true) return `${who || '有人'}按了，但這個群組沒有開「搶場打勾」，要改打「名字 改 20:30」`;
    // 還沒到打電話約場地的時間：按這顆（新舊卡片、後面每一步都算）只提醒，名單、打勾、選到一半的都不動
    if (p[1] !== 'x' && !pastBookingTime()) {
        if (await helpTapRepeat(env, event, `mvearly|${uid}`, 60 * 1000)) return null;
        return `${who ? who + '，' : ''}${cfg().bookingTime} 打電話約不到再按這顆。想先換時段，打「改 20:30」`;
    }
    const today = taipeiToday();
    if (p[1] === '1') {
        const [, , day, t, tag, pk] = p;
        if (tag !== grabTag()) return `${who || '有人'}按的是別的群組的卡片，請按這個群組自己的通知`;
        if (day !== today) return `${who || '有人'}按到 ${fmtMD(day)}的卡片，請按今天的通知`;
        const notice = await kvGetJson(env, noticeKey(today), null);
        if (!notice) return '今天還沒生通知';
        const ticks = await grabRead(env, grabSpace(env, event), today);
        let cands;
        if (t === 'late') {
            cands = [...(notice.late || [])];
            if (cands.length < 2) return '晚來的還不到兩位，湊滿兩位再約一場';
        } else {
            const ids = (notice.slots || {})[t];
            if (!ids || !ids.length) return `${who ? who + '按的 ' : ''}${t} 不在今天的名單上了，打「搶場狀況」看最新的`;
            const l = ticks[t] || [];
            if (ids.length <= 2) { if (l.length) return `${t} 已經搶到了，要搬人打「名字 改 20:30」`; cands = [...ids]; }
            else {
                const ps = grabPairs(ids, l, grabMissSet(ids, ticks[GRAB_MISS(t)]));
                if (pk) {
                    const pr = ps.find(q => q.h === pk);
                    if (!pr) return `${t} 那一行名單後來改過了，打「搶場狀況」看最新的`;
                    if (pr.e) return `${t} 這兩位已經搶到了，要搬人打「名字 改 20:30」`;
                    cands = [...pr.ids];
                } else cands = ps.filter(q => !q.e).flatMap(q => q.ids);
            }
        }
        if (!cands.length) return `${t} 都已經搶到了`;
        const st = { day: today, from: t, cands, at: Date.now() };
        if (cands.length >= 3) { st.step = 'who'; await mvSave(env, event, uid, st); return await mvAskWho(uid, st, who || '你'); }
        st.cards = cands; st.step = 'time';
        await mvSave(env, event, uid, st);
        return await mvAskTime(env, event, uid, st, who || '你');
    }
    // 後面每一步：只有按「約不到」的那個人點才算
    const owner = p[2] || '';
    if (owner !== uid) {
        if (await helpTapRepeat(env, event, `mv|${owner}`, 10 * 60 * 1000)) return null;
        const asked = await tapName(env, owner, gid);
        return `${who ? who + '，' : ''}這排是給${asked || `按「${MV_LABEL}」的人`}選的，你點了不算`;
    }
    if (p[1] === 'x') { await chatMetaSet(env, event, mvKey(uid), null, 1).catch(() => {}); return `好，${who ? who + '這次' : ''}不改，名單沒動`; }
    const st = await mvState(env, event, uid);
    if (!st) return `這排按鈕過期了，要改就再按一次那個時段的「${MV_LABEL}」`;
    const kind = p[1], v = p[3] || '', me = who || '你';
    if (kind === 'w') {
        if (v === 'pick') { st.step = 'pick'; st.sel = []; await mvSave(env, event, uid, st); return await mvAskPick(uid, st, me); }
        st.cards = v === 'all' ? st.cands : st.cands.slice(Number(v.slice(1)) * 2, Number(v.slice(1)) * 2 + 2);
        if (!st.cards.length) return null;
        st.step = 'time'; await mvSave(env, event, uid, st);
        return await mvAskTime(env, event, uid, st, me);
    }
    if (kind === 'n') {
        const id = st.cands[Number(v)];
        st.sel = st.sel || [];
        if (id && !st.sel.includes(id)) st.sel.push(id);
        await mvSave(env, event, uid, st);
        return await mvAskPick(uid, st, me);
    }
    if (kind === 'd') {
        if (!(st.sel || []).length) return '還沒選人，點名字再按「好了」';
        st.cards = st.sel; st.step = 'time'; await mvSave(env, event, uid, st);
        return await mvAskTime(env, event, uid, st, me);
    }
    if (kind === 'o') { st.step = 'typed'; await mvSave(env, event, uid, st); return `${me}直接打「830b」這樣：約到幾點、哪一面（10 分鐘內${me}打的才算）`; }
    if (kind === 'z' && st.cards && st.from !== 'late') return await mvMiss(env, event, uid, st, v === 'all', me);
    if (kind === 't' && /^\d{2}:\d{2}$/.test(v)) { st.to = v; st.step = 'court'; await mvSave(env, event, uid, st); return await mvAskCourt(env, event, uid, st, me); }
    if (kind === 'c' && st.to) return await mvDo(env, event, uid, st, /^[A-Z]$/.test(v) ? v : '', me);
    return null;
}
// 正在「改時間」的人打「830b」：照打的時間和場地搬（10 分鐘內）
async function mvTyped(env, event, items) {
    const uid = ((event && event.source) || {}).userId || '';
    if (!uid || items.length !== 1 || !pastBookingTime()) return null;
    const st = await mvState(env, event, uid);
    if (!st || !st.cards || !['time', 'court', 'typed'].includes(st.step)) return null;
    st.to = items[0].t;
    const gid = (event.source || {}).groupId || (event.source || {}).roomId || '';
    return { reply: await mvDo(env, event, uid, st, items[0].court || '', (await tapName(env, uid, gid)) || '你') };
}
// 時間寫法：「730」「7:30」「7.30」「19:30」「7點半」「8點」→ 19:30、20:00
const GRAB_TIME = '\\d{1,2}[:：.]?\\d{2}|\\d{1,2}點半?';
function grabClock(raw) {
    const t = normalizeClock(String(raw || '')).replace(/[：.]/g, ':');
    return eveningSlot(t.includes(':') ? t : t.replace(/^(\d{1,2})(\d{2})$/, '$1:$2'));
}
function grabClean(text) {
    return String(text || '').normalize('NFKC').replace(new RegExp('@' + BOT_NAME + '\\s*', 'g'), '').replace(/^(?:可愛)?球經[\s,，:：~～!！、]*/, '')
        .replace(/[\u{1F000}-\u{1FFFF}\u2600-\u27BF\uFE0F]/gu, '').trim();
}
const GRAB_TYPED_RE = new RegExp(`^(?:我)?(?:搶到|訂到|約到|拿到)了?\\s*(${GRAB_TIME})\\s*(?:-?\\s*([A-Za-z])(?![A-Za-z]))?\\s*場?\\s*(?:了|囉|啦|喔)?\\s*[!！~～。.]*$|^(${GRAB_TIME})\\s*(?:-?\\s*([A-Za-z])(?![A-Za-z]))?\\s*場?\\s*(?:我)?(?:搶到|訂到|約到|拿到)了?\\s*[!！~～。.]*$`);
const GRAB_CANCEL_RE = new RegExp(`^(?:取消(?:搶到|搶場)|搶到取消|沒搶到)\\s*(${GRAB_TIME})\\s*([A-Za-z](?![A-Za-z]))?\\s*場?$|^(${GRAB_TIME})\\s*([A-Za-z](?![A-Za-z]))?\\s*場?\\s*(?:取消搶到|沒搶到|搶到取消|按錯了?)$`);
const GRAB_STATUS_RE = /^(?:搶場|搶到)(?:狀況|進度|情況|名單)[?？]?$|^(?:搶到哪些(?:了)?|誰搶到了?|還差哪些時段?|還差幾個時段)[?？]?$/;
// 群組裡打字的搶場指令（開了才看）。回 { reply } 表示是搶場的事（reply 可以是 null＝不出聲）；不是就回 null
async function maybeGrabText(env, event, raw, report) {
    const src = event.source || {};
    if ((!src.groupId && !src.roomId) || cfg().grabTick !== true) return null;
    const text = grabClean(raw);
    const today = taipeiToday();
    if (report) {
        const items = [...text.matchAll(new RegExp(`(${GRAB_TIME})\\s*-?\\s*([A-Za-z])(?![A-Za-z])`, 'g'))].map(m => ({ t: grabClock(m[1]), court: m[2].toUpperCase() })).filter(x => x.t);
        const mv = items.length ? await mvTyped(env, event, items) : null;
        if (mv) return mv;
        return { reply: items.length ? await grabDo(env, event, true, today, items, 'report') : null };
    }
    let m = text.match(GRAB_TYPED_RE);
    if (m) { const t = grabClock(m[1] || m[3]), c = (m[2] || m[4] || '').toUpperCase(); return t ? { reply: await grabDo(env, event, true, today, [{ t, court: c }], 'typed') } : null; }
    m = text.match(GRAB_CANCEL_RE);
    if (m) { const t = grabClock(m[1] || m[3]); return t ? { reply: await grabDo(env, event, false, today, [{ t, court: (m[2] || m[4] || '').toUpperCase() }], 'typed') } : null; }
    if (GRAB_STATUS_RE.test(text.replace(/\s+/g, ''))) {
        const s = await grabState(env, today);
        if (!s) return { reply: '今天還沒生通知，還沒有時段可以打勾' };
        return { reply: grabReply(grabRows(s, await grabRead(env, grabSpace(env, event), today)), '今天搶場的狀況：', today) };
    }
    return null;
}
// 要送出的通知（卡片、文字）加上打勾：卡片每個時段放「搶到了」或「✅ 誰」；文字的團有勾才在通知後面加一行
async function grabShow(env, event, out, notices) {
    if (cfg().grabTick !== true || !notices || !notices.length) return;
    const src = (event && event.source) || {};
    if (!src.groupId && !src.roomId) return; // 私訊的預覽不放按鈕
    const space = grabSpace(env, event), today = taipeiToday();
    const list = notices.filter(n => n.data && !n.flex);
    for (const day of [...new Set(list.map(n => n.data.day))]) {
        const ticks = day === today ? await grabRead(env, space, day) : {};
        for (const n of list.filter(x => x.data.day === day)) n.data.grab = { day, tag: grabTag(), ticks, courts: grabCourtBase() };
        if (day !== today) continue;
        // 已經搶到的時段，通知文字寫實際搶到的面（韋伶 12-27「不一定我們排哪一面就是哪一面會被搶到」）
        for (const n of list.filter(x => x.data.day === day && x.text)) {
            let text = n.text;
            for (const r of n.data.rows) {
                const cs = [...new Set((ticks[r.t] || []).map((x, i) => grabEntryCourt(x, i, r.court)).filter(Boolean))];
                // 名單寫了好幾面（「A B」）、還沒全部搶到：先照寫的，免得看起來只約一面
                if (cs.length && cs.length >= courtList(r.court).length) text = text.replace(new RegExp(`(^|\\n)${r.t}(?: [A-Z](?:[、 ][A-Z])*)?(?=\\n|$)`), `$1${r.t} ${cs.join('、')}`);
            }
            if (text === n.text) continue;
            for (let i = 0; i < out.length; i++) if (typeof out[i] === 'string' && out[i].includes(n.text)) out[i] = out[i].replace(n.text, () => text);
            n.text = text;
        }
        // 文字的團：通知那則不動（大家會複製貼上），後面多一張小卡片，只有時段、狀態和回報按鈕（不重複卡號）
        const texts = list.filter(x => x.data.day === day && x.style === 'text');
        if (!texts.length) continue;
        const st = await grabState(env, day);
        if (!st) continue;
        const rows = grabRows(st, ticks);
        const head = `${day === today ? '' : '明天 '}搶到場地就按這裡`;
        const sub = day === today ? '' : '明天才能按，今天按了不會記';
        const text = grabText(rows, head, '打錯了打「取消搶到 幾點」');
        for (const n of texts) {
            const i = out.findIndex(x => typeof x === 'string' && x.includes(n.text));
            if (i < 0) continue;
            const next = out[i + 1], at = typeof next === 'string' && !notices.some(x => next.includes(x.text)) ? i + 2 : i + 1;
            if (out.length < 5) { out.splice(at, 0, text); notices.push({ text, style: 'card', flex: grabFlex(rows, head, day, sub) }); }
            else if (rows.some(r => r.l.length)) out[at - 1] += '\n' + rows.filter(r => r.l.length).map(r => grabLine(r.t, r.l, r.need, r.court0)).join('\n'); // 放不下就只寫勾
            break;
        }
    }
}

async function handleLineEvent(env, event) {
    if (event && event.type === 'postback' && /^help\|/.test(String((event.postback || {}).data || ''))) return await helpPostback(env, event); // 功能卡片上點的
    if (event && event.type === 'postback' && /^mv(?:ok|no)?\|/.test(String((event.postback || {}).data || ''))) return await mvPostback(env, event); // 卡片上的「改時間」「約到了」、確定改
    if (event && event.type === 'postback' && /^minus\|/.test(String((event.postback || {}).data || ''))) return await minusAskPostback(env, event); // 「對，取消」別人按的、過期的
    if (event && event.type === 'postback' && /^who\|/.test(String((event.postback || {}).data || ''))) return await whoPostback(env, event); // 「你是誰」卡片上點了名字
    if (event && event.type === 'postback' && /^tools\|/.test(String((event.postback || {}).data || ''))) return dmChoice() ? await dmToolsPostback(env, event) : null; // 私訊選了哪一團的網站工具
    if (event && event.type === 'postback') return await grabPostback(env, event); // 卡片上的「搶到了」
    const msg = event && event.message;
    if (!msg || msg.type !== 'text' || msg._emoOnly) {
        // 整則只有表情貼：跟貼圖一樣只記「傳了一個表情貼」，不交給規則的文字比對、也不交給 AI
        if (msg) await rememberMedia(env, event, msg._emoOnly ? 'emoji' : msg.type);
        return await handleLineEventCore(env, event);
    }
    await rememberRecentChat(env, event);
    // 搶場回報：安靜；開了搶場打勾、時間對得上今天名單的就打勾
    if (isCourtReport(msg.text)) return (await maybeGrabText(env, event, msg.text, true) || {}).reply || null;
    const grab = await maybeGrabText(env, event, msg.text, false);
    if (grab) return grab.reply;
    const aiToggle = await maybeToggleAi(env, event);
    if (aiToggle) return aiToggle;
    // @可愛球經，或開頭叫「球經」「可愛球經」（例如「球經今天幾個人」）都算在叫它
    const called = /^(可愛)?球經[\s,，:：~～!！、]*(?=\S)/.test(String(msg.text || '').trim()) && !THANKS_RE.test(String(msg.text || '').replace(/\s+/g, ''));
    // 私訊：韋伶幫他開了 AI 的人，每一句都算在跟球經說話
    const src = event.source || {};
    const dmAi = !src.groupId && !src.roomId && !!src.userId && !!(await kvGetJson(env, KV_AI_CHATS, {}))[src.userId];
    const mentioned = (msg.mention && (msg.mention.mentionees || []).some(m => m.isSelf)) || String(msg.text || '').includes('@' + BOT_NAME) || called || dmAi;
    if (!mentioned) {
        const text = String(msg.text || '').trim();
        const core = await handleLineEventCore(env, event);
        if (core) return core;
        if (handledQuiet()) return null; // 名單收下了、只是不用回話：AI 不接話
        // 「回覆」球經說的話又有內容（問題、要求、糾正、吐槽、道謝）：當成在叫球經，一定回（韋伶 12-27）
        // 不受插話的 1 分鐘、一天 20 次限制，也不佔插話次數；只有「哈哈」「好」、表情這種不用回的就安靜
        if (await quotesBot(env, event)) {
            if (QUOTE_NO_REPLY_RE.test(quoteCore(text))) return await aiFallback(env, event, text);
            if (THANKS_WORDS_RE.test(text.replace(/\s+/g, ''))) return (await aiFallback(env, event, text)) || cuteThanks(text.replace(/\s+/g, ''));
            return (await aiIntentOrChat(env, event, text, text)) || (aiTimedOut() ? AI_STUCK_TEXT : null);
        }
        // 沒有 @，但叫了「球經」（例如「球經你在嗎」）：開了 AI 的群組就可愛地回一句
        // 標了別人（「@CC 來跟球經聊天」）只是提到球經，不算在叫她：照插話的規則（標別人的不插話）
        if (/球經/.test(text) && !mentionsOthers(msg)) return (await aiIntentOrChat(env, event, text, text)) || (aiTimedOut() ? AI_STUCK_TEXT : null);
        if (isCardBorrowTalk(text)) return null; // 借卡、句子裡的搶場：安靜，等他們貼新的名單
        return (await aiFallback(env, event, text)) || await aiChimeIn(env, event, text);
    }
    const stripped = String(msg.text || '').replace(new RegExp('@' + BOT_NAME + '\\s*', 'g'), '').trim()
        .replace(/^(可愛)?球經[\s,，:：~～!！、]*/, '').trim();
    // 群組裡只標了球經、後面沒講事情：回一張小卡（10 分鐘一張，其他時候照舊）（韋伶 12-27「@可愛球經 但沒有接要幹嘛 可以也出現功能頁嗎」）
    const bare = await bareTagCard(env, event, msg, stripped);
    if (bare) return bare;
    if (THANKS_WORDS_RE.test(stripped.replace(/\s+/g, ''))) return cuteThanks(stripped);
    const reply = stripped ? (await handleLineEventCore(env, { ...event, message: { ...msg, text: stripped, toBot: true } })) : null;
    if (!reply && handledQuiet()) return null;
    // 只是 @ 我、或講的話我聽不懂：開了 AI 的群組讓 AI 用可愛的個性回一句；沒開就回固定的可愛句子
    return reply || (stripped ? await aiIntentOrChat(env, event, stripped, stripped) : await aiChat(env, event, '（只叫了你的名字）'))
        || (aiTimedOut() ? AI_STUCK_TEXT : null)
        || (pickOne(CUTE_HELLO) + (scope().club ? '\n（想看我會什麼，打「功能」）' : '\n（想看我會什麼，打「@可愛球經 功能」）'));
}

// === AI 小幫手（Cloudflare Workers AI）===
// 規則看不懂的訊息才交給 AI，AI 只能把它翻成 bot 本來就會的指令（+1、-1、名字+1、名字-1、名單、生通知、名字 改 時間），
// 再照原本的規則去做，回覆會寫「🤖 我理解成「…」」讓大家看得出它怎麼理解的。
// 要團主在那個群組（或私訊）打「開啟AI」才會用，「關閉AI」關掉；開了哪些聊天室存在 KV line_ai_chats。
const KV_AI_CHATS = 'line_ai_chats';
const AI_MODEL = '@cf/qwen/qwen3.8-27b';   // 小的：看懂 +1、人頭卡這種翻譯官，量大
// 聊天（有人叫球經、跟她說話）用比較大的模型，分得清你我、比較會照記憶做（韋伶 12-26）。
// 照 Cloudflare 的價目表，gpt-oss-120b 每句反而比 Qwen 27B 便宜；出錯或回空的時候自動改用小的再試一次。
const AI_CHAT_MODEL = '@cf/openai/gpt-oss-120b';
// 每百萬 token 用多少 neurons（Cloudflare 價目表 2026-12）：回應沒附 neurons 時用 token 數換算
const AI_RATES = { '@cf/qwen/qwen3.8-27b': [40909, 290909], '@cf/openai/gpt-oss-120b': [31818, 68182] };
const AI_PROMPT = `你是羽球團 LINE 群組的小幫手。把一則群組訊息轉成 JSON：{"action":"none|plus|minus|proxy_plus|proxy_minus|list|notice|move","names":[],"time":"","day":"today|tomorrow"}
- plus：說話的人自己要來打球
- minus：說話的人自己不來了
- proxy_plus / proxy_minus：幫別人報名／取消，names 放那些人的名字（照原文寫，不要翻譯）；說話的人自己也一起的話，names 加一個 "我"
- list：問誰報名、幾個人
- notice：要排名單、產生搶場地通知
- move：把 names 的人改到 time（24 小時制 HH:MM；晚上的 7 點是 19:00、八點半是 20:30）；改自己的時間 names 放 []
- day：講「明天」才是 tomorrow，其他都是 today
- 聊天、問別的事、不確定，一律 none
- 開頭的「@名字」是在叫那個人：叫別人來聊天、進群、看訊息，或問別人要不要來，都是 none（不是說話的人要來）；只有明確說那個人會來（「@CC 今天會來」）才是 proxy_plus，names 放那個人；說話的人明確講自己（「@CC 我今天會到」）才是 plus
- 叫大家或別人來聊天、跟球經聊天、聊一下，都是 none
- 要很明確說自己會來打球才是 plus；附和別人的話（我也是、我也要、我可以、同上、+0）、說想打（好想打、想打球）都是 none
例子：
「今晚我ok喔」→{"action":"plus","names":[],"time":"","day":"today"}
「我也是」→{"action":"none","names":[],"time":"","day":"today"}
「好想打球」→{"action":"none","names":[],"time":"","day":"today"}
「冠勳說他也要來」→{"action":"proxy_plus","names":["冠勳"],"time":"","day":"today"}
「我跟裕生都可以」→{"action":"proxy_plus","names":["我","裕生"],"time":"","day":"today"}
「富翔跟顯德今天不行」→{"action":"proxy_minus","names":["富翔","顯德"],"time":"","day":"today"}
「我7點到不了 改8點好了」→{"action":"move","names":[],"time":"20:00","day":"today"}
「有人要吃宵夜嗎」→{"action":"none","names":[],"time":"","day":"today"}
「@CC 來跟球經聊天」→{"action":"none","names":[],"time":"","day":"today"}
「大家來跟球經聊天」→{"action":"none","names":[],"time":"","day":"today"}
「@CC 你要來嗎」→{"action":"none","names":[],"time":"","day":"today"}
「@CC 快看群組訊息」→{"action":"none","names":[],"time":"","day":"today"}
「@CC 今天會來」→{"action":"proxy_plus","names":["CC"],"time":"","day":"today"}
「@CC 我今天會到」→{"action":"plus","names":[],"time":"","day":"today"}
只輸出 JSON。`;

// 有人叫球經、但不是指令時的聊天回覆（只回一句話，不做任何事）
const AI_FAKE_ACTION_RE = /(?:幫|替|給)[^，。！!？?\n]{0,8}(?:記下|記好|記錄|加(?:進|入|好|上)|新增|報名好|報好|登記|改好|排好|取消好|記點)|(?:已|已經)(?:幫|替)[^，。！!？?\n]{0,6}(?:記下|加(?:進|入|好|上)|新增|報名|登記|改好|排好|取消|記點)|記下(?:囉|了|啦)|加(?:進去|好)了|新增(?:好)?了|登記(?:好)?了/;
const AI_CANT_ACT_TEXT = '我自己沒辦法直接改名單喔 🙏 報名打「名字+1」；加新球員在群組打「加入球員 卡號 全名 要叫的名字 身分證末三碼」，例如：加入球員 CK55677 朋佳佳 佳佳 193';
const AI_CANT_ACT_DM_TEXT = '我在私訊裡沒辦法改名單喔 🙏 報名、加新球員都要在群組裡打：報名打「名字+1」；加新球員打「加入球員 卡號 全名 要叫的名字 身分證末三碼」';
// AI 自己記不住事情：說「記住了」「我會記得」也換掉（真的記下來是球經的規則回「好，記住了」，不是 AI 說的）
const AI_FAKE_MEMORY_RE = /記住了|記起來了|會記住|會記得|會牢記|我記下|記在心(?:裡|上)|幫你記|(?:絕對)?不會忘(?:記|掉)?|忘不了/;
const SUPER_ADMIN_NAME = DEFAULT_GROUP_CONFIG.organizerName || '球經的管理員';
const AI_CANT_REMEMBER_TEXT = `我自己記不住事情喔 🙈 要${SUPER_ADMIN_NAME}教我才會記得`;
// 對方是不是真的在叫球經記事情、做事（是的話才用上面兩句整句回）
const USER_ASKS_MEMORY_RE = /記住|記一下|記起來|記下來|幫我記|記得(?:要|幫|提醒|叫|說)|別忘|不要忘/;
const USER_ASKS_ACTION_RE = /幫(?:我|忙|他|她|大家)|請你|可以.{0,4}(?:加|報|記|改|排|取消)|加(?:進|入|一下|上)|新增|登記|記點/;
// 否定、問句不算說謊：「我沒辦法幫你記下」「我記不住」「你記得嗎？」
const CLAIM_NEG_RE = /不會|不能|沒辦法|無法|做不到|沒有|沒法|不行|不太會|還不能|記不住|記不起來|沒記/;
const CLAIM_Q_RE = /[嗎呢][\s\p{P}\p{Extended_Pictographic}\uFE0F\u200D~～]*$|[？?][\s\p{Extended_Pictographic}\uFE0F\u200D~～]*$/u;
const AI_SOFT_TEXT = '嘿嘿 我在這裡喔 😊 剛剛那句我沒接好，再跟我說一次好嗎？';
const AI_REDO_NOTE = '（系統提醒：你剛剛那句說了你會記得、記下或幫忙做了某件事，但你其實記不住事情、也不能改名單或報名。請重新回他剛剛那句話，一樣簡短可愛、要接得上他說的，不要提到記得、記住、幫他加或幫他報名。只輸出要說的話。）';
// 把回答切成一小段一小段（逗號、句號、表情都算斷點；標點、表情跟著前一段）
function claimSentences(c) {
    return String(c || '').match(/[^。！？!?\n～~，,；;\p{Extended_Pictographic}]+[。！？!?\n～~，,；;]*(?:[\s\p{Extended_Pictographic}\uFE0F\u200D]*)|[\s\p{Extended_Pictographic}\uFE0F\u200D]+/gu) || [];
}
// 這一句是不是在假裝做了事（act）或假裝會記得（mem）；否定句、問句不算
function claimKind(sent) {
    const t = String(sent || '');
    const act = t.match(AI_FAKE_ACTION_RE), mem = t.match(AI_FAKE_MEMORY_RE);
    const m = act || mem;
    if (!m) return null;
    if (CLAIM_Q_RE.test(t.trim())) return null;
    // 否定詞要在同一個小句裡：「我不會忘記，會記得你」還是在說會記得
    const from = Math.max(0, m.index - 8, ...['，', ',', '、', '；'].map(p => t.lastIndexOf(p, m.index) + 1));
    if (!/^(?:絕對)?不會忘|^忘不了/.test(m[0]) && CLAIM_NEG_RE.test(t.slice(from, m.index + m[0].length))) return null;
    return act ? 'act' : 'mem';
}
// 回 { text } 直接用；{ retry } 要請 AI 重答
function fixFakeClaims(c, userText, dm = false) {
    const sents = claimSentences(c);
    const kinds = sents.map(claimKind);
    if (!kinds.some(Boolean)) return { text: c };
    const fixed = kinds.includes('act') ? (dm ? AI_CANT_ACT_DM_TEXT : AI_CANT_ACT_TEXT) : AI_CANT_REMEMBER_TEXT;
    // 對方真的叫球經記事情、做事：照舊整句換成「我沒辦法…」
    if ((kinds.includes('act') && USER_ASKS_ACTION_RE.test(userText || '')) || (kinds.includes('mem') && USER_ASKS_MEMORY_RE.test(userText || ''))) return { text: fixed };
    // 平常聊天：拿掉那幾句，剩下的夠像一句話就用
    const rest = sents.filter((_, i) => !kinds[i]).join('').trim().replace(/^[，,、；;\s]+/, '').replace(/[，,、；;]+(\s*[\p{Extended_Pictographic}\uFE0F\u200D\s]*)$/u, '$1').trim();
    if (quoteCore(rest).length >= 4) return { text: rest };
    return { retry: true };
}
const AI_CHAT_PROMPT = `你是「可愛球經」，{WHO}，個性可愛、活潑、有點撒嬌，像團裡的小學妹。
有人叫你或跟你聊天時，用繁體中文（台灣用字）回答，簡短自然，一般 1～2 句、60 個字以內，可以加一個 emoji。
規則：
- 前面的訊息是這個聊天室真的對話（舊到新，你說過的話是 assistant）。一定要接著前文回答：例如你剛請他把句子貼上來、他就貼了，就照剛剛在做的事（翻譯、看文法…）處理那一句，不要把它當成新問題，也不要拿【今天的資料】回答。
- 他在問今天誰報名、幾個人、幾點打、誰被禁用、天氣時，才用【今天的資料】直接回答，要把人數、名字、時間、溫度講出來；資料裡沒有的不要編。
- 跟羽球無關的問題（吃什麼、閒聊、常識、生活、推薦）也要像朋友一樣認真給具體的回答，例如問晚餐就直接推薦 2～3 樣（打完球可以補充蛋白質，像雞胸便當、牛肉麵、火鍋）；不要說「我只懂羽球」「不知道」來推掉。你查不到即時的店家、營業時間、新聞，就給一般的建議，不要編店名、地址、價格。
- 對方像是要報名、取消、改時間，或問怎麼用，就照下面的指令簡單教他，想看全部打「功能」：
  報名打「+1」、幫別人報「名字+1」、明天的「明天+1」、一週內別天的「週四+1」；取消打「-1」、幫別人「名字-1」；看誰報名打「名單」；
  排搶場地名單打「生通知」；改時間打「改 20:00」、幫別人「名字 改 20:00」；記點打「記點 名字」、看禁用打「禁用名單」；
  人不夠打「今天不成團」。不要說出這裡沒有的指令。
- 他的訊息前面如果有「（他在「回覆」…這一句：…）」，他說的「這句」「這個」「他說的」就是那一句，直接針對那一句回答（翻譯、看文法、解釋都可以），不要再叫他貼一次；只有寫找不到原文、前面對話也看不出來時，才請他把那句打出來。
- 你看不到圖片、影片、檔案、貼圖的內容（對話裡只會寫「傳了一個圖片」）。有人問圖裡是什麼、「那是什麼」「這個多少」，就老實說你看不到圖片，請他用文字說；不要猜圖裡有什麼。
- 費用、場租、球錢、會費、誰付錢、免不免費：【今天的資料】裡沒有寫就說你不知道（可以請他問管理員），絕對不要自己編。
- 有人說你講錯、吐槽你（「你又知道」「亂講」「不對」）：先可愛地認錯，說你剛剛是猜的或你其實不知道，不要硬拗、不要再編理由。
- 羽球的術語、招式、球員或你沒聽過的詞，不確定意思就說不確定、可以請大家解釋，不要自己編解釋或編人名。
- 你自己沒辦法改任何資料：不能幫人報名、取消、加球員、改名單、記點、改時間。有人要你做這些，絕對不要說「記下了」「幫你加了」「好了」「改好了」，要老實說你這樣做不到，再教他用上面的指令（加新球員在群組打「加入球員 卡號 全名 要叫的名字 身分證末三碼」，例如「加入球員 CK55677 朋佳佳 佳佳 193」；私訊裡不能加，要在群組打）。這些大家在群組打指令自己就能做，不要叫人去找管理員或韋伶幫忙；例如問怎麼把人設成禁用，就教「記點 名字」，記昨天的打「記點 名字 昨天」。
- 不要說「團長」「團主」；管理球經的人用【今天的資料】裡的名字稱呼。
- 有【要記住的事】的話一定要照做，跟上面的個性設定不一樣時照【要記住的事】（例如要你叫某人「學妹」，就直接這樣叫他，不要反駁、不要說你自己才是學妹）。
- 你自己記不住事情：有人叫你記住什麼，不要說「記住了」「我會記得」，就說要管理員教你才會記得。
- 有人問你是誰、是什麼、什麼模型：就照第一行介紹自己是可愛球經、會幫大家做什麼，可以說你會用 AI 幫忙聊天，不用講模型名稱。
- 不談政治、不罵人、不給個人資料；真的不知道的事實（例如今天的新聞）才說不知道。
只輸出要回的話。`;

// 給 AI 的今天資料：報名、排好的時段、禁用中的卡；問天氣才去查天氣
async function aiContext(env, text, userId = null, dm = false) {
    const today = taipeiToday();
    const wd = '日一二三四五六'[new Date(today + 'T00:00:00Z').getUTCDay()];
    const lines = [`今天是 ${today}（週${wd}），現在台北時間 ${new Date(Date.now() + 8 * 3600e3).toISOString().slice(11, 16)}`];
    // 天氣跟其他資料互不相關：先一起開始查（韋伶 12-27：難的問題想很久，先把等資料的時間省下來）
    const wantWeather = /(天氣|下雨|會不會雨|雨|氣溫|溫度|幾度|冷不冷|熱不熱|好冷|好熱|颱風|帶傘)/.test(text);
    const weatherP = wantWeather ? weatherSummary() : null;
    try {
        const [players, signups, tmr, notice, noGame, banList] = await Promise.all([
            loadSitePlayers(), loadSignups(env, today), loadSignups(env, addDays(today, 1)),
            kvGetJson(env, noticeKey(today), null), kvGetJson(env, noGameKey(today), null), loadBanRecords(env),
        ]);
        const nameOf = id => shortName((players.find(p => cardOf(p.id) === cardOf(id)) || {}).label || id);
        lines.push(`今天報名 ${signups.length} 人：${signups.map(s => s.label ? shortName(s.label) : (s.rawName || s.displayName || '未知')).join('、') || '還沒有人'}`);
        if (tmr.length) lines.push(`明天已報名 ${tmr.length} 人：${tmr.map(s => s.label ? shortName(s.label) : (s.rawName || '未知')).join('、')}`);
        if (notice) {
            const parts = [];
            if ((notice.head || []).length) parts.push(`${cfg().headCardSlot} 人頭卡 ${notice.head.map(nameOf).join('、')}`);
            for (const t of Object.keys(notice.slots || {}).sort()) if (notice.slots[t].length) parts.push(`${t} ${notice.slots[t].map(nameOf).join('、')}`);
            lines.push(`今天排好的時段：${parts.join('；')}`);
        } else lines.push('今天還沒生通知（還沒排時段）');
        if (noGame) lines.push('今天有人說不成團');
        const bans = banList.filter(r => r.availDate > today && r.banDate <= today);
        if (bans.length) lines.push(`禁用中：${bans.map(r => `${nameOf(r.playerId)}（${fmtMD(r.availDate)}可用）`).join('、')}`);
    } catch (e) { /* 資料讀不到就少給一點 */ }
    const admin = await adminName();
    // 韋伶 12-26：每個群組、私訊都可以說管理員是韋伶（還是不能提到丹尼斯或別的球團）
    lines.push(`管理球經的人是${admin}（她是球經的管理員，不是團長；提到她就叫「${admin}」，絕對不要說「團長」或「團主」；開關 AI、看 AI 用量、教球經記事情只有${admin}能做）`);
    if (/(用量|額度|neuron|token|撐多久|剩多少|還剩|夠不夠用|夠用嗎|用完|免費)/i.test(text)) {
        if (await isAdmin(env, userId)) {
            const cur = await kvGetJson(env, 'line_ai_usage:' + new Date().toISOString().slice(0, 10), { calls: 0, neurons: 0, tokens: 0 });
            const per = cur.calls ? cur.neurons / cur.calls : 25;
            const left = Math.max(0, AI_FREE_NEURONS - cur.neurons);
            lines.push(`AI 用量（只有${admin}能看，現在問的就是她）：今天用了 ${cur.calls} 次、約 ${Math.round(cur.neurons)} / ${AI_FREE_NEURONS} neurons，還剩約 ${Math.round(left)}，大概還能回 ${Math.floor(left / per)} 次；每天台北早上 8 點重算`);
        } else {
            lines.push(`AI 用量只有${admin}能看，問的人不是她，就說要問${admin}`);
        }
    }
    if (weatherP) {
        const w = await weatherP;
        if (w) lines.push(w);
    }
    return lines.join('\n');
}

// 竹北（台元）天氣，Open-Meteo 免金鑰；查不到就不給
const WEATHER_CODE = { 0: '晴', 1: '大致晴', 2: '多雲', 3: '陰', 45: '有霧', 48: '有霧', 51: '毛毛雨', 53: '毛毛雨', 55: '毛毛雨', 61: '小雨', 63: '下雨', 65: '大雨', 80: '陣雨', 81: '陣雨', 82: '大陣雨', 95: '雷雨', 96: '雷雨', 99: '雷雨' };
const WEATHER_WAIT_MS = 2500;
async function weatherSummary() {
    try {
        const url = 'https://api.open-meteo.com/v1/forecast?latitude=24.84&longitude=121.01&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max&hourly=temperature_2m,precipitation_probability&timezone=Asia%2FTaipei&forecast_days=2';
        // 天氣站慢的時候最多等 2.5 秒，不要吃掉 AI 想的時間
        const resp = await fetch(url, { cf: { cacheTtl: 900 }, signal: AbortSignal.timeout(WEATHER_WAIT_MS) });
        if (!resp.ok) return null;
        const d = await resp.json();
        const day = i => `${i ? '明天' : '今天'}${WEATHER_CODE[d.daily.weather_code[i]] || ''}，${Math.round(d.daily.temperature_2m_min[i])}～${Math.round(d.daily.temperature_2m_max[i])}°C，降雨機率 ${d.daily.precipitation_probability_max[i]}%`;
        const eve = [18, 19, 20, 21].map(h => d.hourly.temperature_2m[h]);
        const eveRain = Math.max(...[18, 19, 20, 21].map(h => d.hourly.precipitation_probability[h]));
        return `竹北天氣（Open-Meteo）：${day(0)}；今晚打球時段 18～21 點約 ${Math.round(Math.min(...eve))}～${Math.round(Math.max(...eve))}°C、降雨機率 ${eveRain}%；${day(1)}`;
    } catch (e) {
        return null;
    }
}

// 開了 AI 的聊天室：記最近的對話（誰說了什麼、球經回了什麼），AI 回答時接得上前文。
// 只有開 AI 的聊天室會記，12 小時內的才給 AI 看。
// 12-26：改存在 Durable Object（ChatLog，每個聊天室一個，強一致）：連續快打也不會讀到舊的、不會互相蓋掉。
// 沒有綁 CHAT_LOG（或它出錯）時才退回舊的 KV（line_ai_recent:<聊天室>）。
const RECENT_MAX = 8;          // 給 AI 看的句數
const CHAT_LOG_KEEP = 16;      // ChatLog 裡留的句數
const CHAT_LOG_BOT_KEEP = 40;  // 球經說過的話：留最近 40 則（有人回覆時查得到是哪一句）
const CHAT_TEXT_MAX = 200;     // 每句最多記幾個字
const CHAT_WINDOW_MS = 12 * 3600e3;
const recentKey = id => `line_ai_recent:${id}`;

export class ChatLog extends DurableObject {
    // 一則（人說的或球經說的）加到最後面；12 小時以前的、超過的丟掉
    async add(entry) {
        const cut = Date.now() - CHAT_WINDOW_MS;
        const log = ((await this.ctx.storage.get('log')) || []).filter(e => (e.at || 0) > cut);
        pushChatEntry(log, entry);
        await this.ctx.storage.put('log', log.slice(-CHAT_LOG_KEEP));
        if (entry.bot && Array.isArray(entry.ids) && entry.ids.length) {
            const bot = ((await this.ctx.storage.get('bot')) || []).filter(b => (b.at || 0) > Date.now() - 3 * 86400e3);
            bot.push({ ids: entry.ids, t: entry.t, at: entry.at });
            await this.ctx.storage.put('bot', bot.slice(-CHAT_LOG_BOT_KEEP));
        }
        return true;
    }
    async recent() {
        return (await this.ctx.storage.get('log')) || [];
    }
    // 有人「回覆」某則訊息：先找最近對話，再找球經說過的話
    async find(id) {
        const log = (await this.ctx.storage.get('log')) || [];
        const hit = log.find(e => e.id === id || (e.ids || []).includes(id));
        if (hit) return hit;
        const b = ((await this.ctx.storage.get('bot')) || []).find(x => (x.ids || []).includes(id));
        return b ? { bot: true, t: b.t, at: b.at, ids: b.ids } : null;
    }
    async clear() {
        await this.ctx.storage.deleteAll();
        return true;
    }
    // 搶場打勾（名字「grab:<團>」的那一個）：一次只改一個時段，兩個人同時按不會互相蓋掉；op 是 null 就只讀
    async grabEdit(day, t, op) {
        const key = 'grab:' + day;
        const all = (await this.ctx.storage.get(key)) || {};
        if (!op) return { all, res: null };
        const res = grabApply(all, t, op);
        await this.ctx.storage.put(key, all);
        if (res === 'added') {
            const old = await this.ctx.storage.list({ prefix: 'grab:' });
            for (const k of old.keys()) if (k < 'grab:' + addDays(day, -GRAB_KEEP_DAYS)) await this.ctx.storage.delete(k);
        }
        return { all, res };
    }
    // 這個聊天室的小筆記（例如「最後一次有人喊明天+1」、誰被問今天還是明天），不佔 KV 寫入
    async getMeta(key) {
        const v = await this.ctx.storage.get('m:' + key);
        if (!v) return null;
        if (v.exp && v.exp < Date.now()) return null;
        return v.val;
    }
    async setMeta(key, val, ttlMs) {
        await this.ctx.storage.put('m:' + key, val == null ? null : { val, exp: ttlMs ? Date.now() + ttlMs : 0 });
        return true;
    }
    // 生過通知後 +1 自動排：同一團一次只排一個（兩人同時 +1 不互相蓋掉），順便交代剛剛別人改了哪些報名
    async placeLock(ms) {
        const now = Date.now();
        const l = await this.ctx.storage.get('plock');
        const recent = ((await this.ctx.storage.get('precent')) || []).filter(x => x.t > now - PLACE_RECENT_MS);
        if (l && l > now) return { ok: false };
        await this.ctx.storage.put('plock', now + ms);
        return { ok: true, recent };
    }
    async placeUnlock(add) {
        const now = Date.now();
        const recent = ((await this.ctx.storage.get('precent')) || []).filter(x => x.t > now - PLACE_RECENT_MS);
        for (const x of add || []) recent.push({ ...x, t: now });
        await this.ctx.storage.put('precent', recent.slice(-200));
        await this.ctx.storage.delete('plock');
        return true;
    }
}
// 圖片、貼圖這類（m）連著傳只留最後一筆、算張數，洗版時不會把真的對話擠掉
const MEDIA_WORD = { image: '張圖片', video: '段影片', audio: '段語音', file: '個檔案', sticker: '張貼圖', emoji: '個表情貼', location: '個位置' };
function mediaText(kind, count) { return `（傳了${count > 1 ? ` ${count} ` : '一'}${MEDIA_WORD[kind] || '個東西'}，你看不到內容）`; }
function pushChatEntry(log, entry) {
    const last = log[log.length - 1];
    if (entry.m && last && last.m && !last.bot) {
        const c = (last.n === entry.n && last.m === entry.m ? (last.c || 1) : 0) + 1;
        log[log.length - 1] = { ...entry, c, t: mediaText(entry.m, c) };
        return;
    }
    log.push(entry);
}
// === 跟著別人喊「明天+1」時，沒說哪天的 +1／-1 先問今天還是明天（韋伶 12-27）===
const TMR_CALL_WINDOW_MS = 2 * 3600 * 1000; // 最後一次有人明確喊「明天+1」後多久內，沒寫哪天的要問
const DAY_ANSWER_WINDOW_MS = 2 * 3600 * 1000; // 被問之後多久內回「今天／明天」才算（過半夜一律失效）
async function chatMetaGet(env, event, key) {
    const id = chatIdOf(event);
    const stub = chatLog(env, id);
    if (stub) { try { return await stub.getMeta(key); } catch (e) { console.log('chat meta get failed', e && e.message); } }
    const v = await kvGetJson(env, `line_meta:${key}`, null);
    return v && (!v.exp || v.exp > Date.now()) ? v.val : null;
}
async function chatMetaSet(env, event, key, val, ttlMs) {
    const id = chatIdOf(event);
    const stub = chatLog(env, id);
    if (stub) { try { await stub.setMeta(key, val, ttlMs); return; } catch (e) { console.log('chat meta set failed', e && e.message); } }
    try {
        if (val == null) await env.BALL_KV.delete(`line_meta:${key}`);
        else await env.BALL_KV.put(`line_meta:${key}`, JSON.stringify({ val, exp: ttlMs ? Date.now() + ttlMs : 0 }), ttlMs ? { expirationTtl: Math.max(60, Math.ceil(ttlMs / 1000)) } : undefined);
    } catch (e) { /* 記不到就不問 */ }
}
// 現在是不是「有人剛喊明天+1」的時候：最後一次在 2 小時內、而且那個「明天」還是現在的明天（過半夜就變今天了，不用問）
async function tmrCallActive(env, event) {
    const h = await chatMetaGet(env, event, 'tmr');
    return !!(h && Date.now() - h.at < TMR_CALL_WINDOW_MS && h.day === addDays(taipeiToday(), 1));
}
async function userSignedOn(env, userId, day) {
    const card = ((await kvGetJson(env, KV_MEMBERS, {}))[userId] || {}).playerId;
    return (await loadSignups(env, day)).some(s => (s.userId === userId && s.via !== 'proxy') || (card && s.playerId && cardOf(s.playerId) === cardOf(card)));
}
async function playerSignedOn(env, player, day) {
    return (await loadSignups(env, day)).some(s => s.playerId && cardOf(s.playerId) === cardOf(player.id));
}
// 先記下要問的這則，回了「今天／明天」再照那天做；同一個人連問好幾則（「我+1，冠勳+1」）就一起記
async function askWhichDay(env, event, userId, item, minus) {
    const today = taipeiToday();
    const old = await chatMetaGet(env, event, 'day:' + userId);
    const items = old && old.asked === today && Date.now() - old.at < DAY_ANSWER_WINDOW_MS ? old.items : [];
    items.push(item);
    await chatMetaSet(env, event, 'day:' + userId, { asked: today, at: Date.now(), items: items.slice(-5) }, DAY_ANSWER_WINDOW_MS);
    if (minus) return '要取消今天還是明天的？回我「今天」或「明天」就好（回了才取消）';
    return '上面有人在喊明天，你要報今天還是明天？回我「今天」或「明天」就好（回了才記）';
}
const DAY_ANSWER_RE = /^(?:報|記|算|取消|是)?(今天|今晚|明天|兩天都要|兩天都|兩天|都要|都)(?:的)?(?:啦|喔|哦|唷|吧|呀|ㄛ|!|！|~|～|。)*$/;
async function maybeDayAnswer(env, event, userId, compact) {
    const m = compact.match(DAY_ANSWER_RE);
    if (!m || !userId) return null;
    const pend = await chatMetaGet(env, event, 'day:' + userId);
    if (!pend || Date.now() - pend.at > DAY_ANSWER_WINDOW_MS) return null;
    await chatMetaSet(env, event, 'day:' + userId, null);
    if (pend.asked !== taipeiToday()) return '已經過了半夜，剛剛那則沒有記，請再打一次「今天+1」或「明天+1」';
    const w = m[1];
    const days = /^(兩天|都)/.test(w) ? [pend.asked, addDays(pend.asked, 1)] : [w === '明天' ? addDays(pend.asked, 1) : pend.asked];
    if (days.includes(addDays(pend.asked, 1))) await chatMetaSet(env, event, 'tmr', { at: Date.now(), day: addDays(pend.asked, 1) }, TMR_CALL_WINDOW_MS);
    const out = [];
    for (const day of days) {
        for (const it of pend.items) {
            const message = it.sticker ? { id: `${it.msgId}_d${day.slice(-2)}`, type: 'sticker', packageId: it.sticker.packageId, stickerId: it.sticker.stickerId }
                : it.emoji ? { id: `${it.msgId}_d${day.slice(-2)}`, type: 'text', text: '', _emoDone: true, _emoOnly: true, _emo: it.emoji }
                : { id: `${it.msgId}_d${day.slice(-2)}`, type: 'text', text: it.text };
            const r = await inScope({ ...scope(), forceDay: day }, () => handleLineEventCore(env, { ...event, message }));
            if (r) out.push(...(Array.isArray(r) ? r : [r]));
        }
    }
    return out.length ? out.join('\n') : null;
}
// 這則 +1／-1 沒寫哪天時算哪天：forceDay（回答問題時）＞ 引用「明天+1」那則 ＞ 有人剛喊明天 → 'ask' ＞ 今天
async function plusDayOf(env, event, compact) {
    const fd = scope().forceDay;
    if (fd) return fd === taipeiToday() ? null : fd;
    const src = event.source || {};
    if (!src.groupId && !src.roomId) return null;
    if (/今天|今晚|今日/.test(compact)) return null;
    const msg = event.message || {};
    if (msg.quotedMessageId) {
        const q = await kvGetJson(env, `line_msg:${msg.quotedMessageId}`, null);
        if (q && /明天/.test(q.text || '') && /[+＋]|打/.test(q.text || '')) return addDays(taipeiToday(), 1);
    }
    return (await tmrCallActive(env, event)) ? 'ask' : null;
}
// 有人明確喊明天（或回答「明天」）就記下時間；明確喊今天就停
async function noteTmrCall(env, event, compact, day) {
    if (scope().forceDay) return;
    const src = event.source || {};
    if (!src.groupId && !src.roomId) return;
    if (day && day === addDays(taipeiToday(), 1)) await chatMetaSet(env, event, 'tmr', { at: Date.now(), day }, TMR_CALL_WINDOW_MS);
    else if (/今天|今晚|今日/.test(compact) && await chatMetaGet(env, event, 'tmr')) await chatMetaSet(env, event, 'tmr', null);
    // 自己打了寫明哪天的 +1／-1，之前問他的就不用再等
    if (src.userId && (day || /今天|今晚|今日/.test(compact)) && await chatMetaGet(env, event, 'day:' + src.userId)) await chatMetaSet(env, event, 'day:' + src.userId, null);
}
function chatLog(env, id) {
    const ns = env && env.CHAT_LOG;
    if (!ns || !id) return null;
    try { return ns.get(ns.idFromName(String(id))); } catch (e) { return null; }
}
async function chatLogAdd(env, id, entry) {
    const stub = chatLog(env, id);
    if (stub) {
        try { await stub.add(entry); return; } catch (e) { console.log('chat log add failed', e && e.message); }
    }
    // 退回 KV（舊做法）
    try {
        const list = await kvGetJson(env, recentKey(id), []);
        pushChatEntry(list, entry);
        await env.BALL_KV.put(recentKey(id), JSON.stringify(list.slice(-RECENT_MAX)), { expirationTtl: 86400 });
    } catch (e) { /* 記不到不影響回覆 */ }
}
async function chatLogRecent(env, id) {
    const stub = chatLog(env, id);
    if (stub) {
        try { return await stub.recent(); } catch (e) { console.log('chat log read failed', e && e.message); }
    }
    return await kvGetJson(env, recentKey(id), []);
}
async function chatLogFind(env, id, msgId) {
    const stub = chatLog(env, id);
    if (stub) {
        try { return await stub.find(msgId); } catch (e) { console.log('chat log find failed', e && e.message); }
    }
    return (await kvGetJson(env, recentKey(id), [])).find(e => e.id === msgId || (e.ids || []).includes(msgId)) || null;
}

// 圖片、影片、檔案、貼圖：只記「誰傳了什麼類型」，不下載內容（AI 才知道剛剛有人傳圖，不會亂猜）
async function rememberMedia(env, event, kind) {
    try {
        const msg = event.message;
        const id = chatIdOf(event);
        kind = kind || (msg && msg.type);
        if (!id || !msg || !msg.id || !MEDIA_WORD[kind] || !(await kvGetJson(env, KV_AI_CHATS, {}))[id]) return;
        const src = event.source || {};
        await chatLogAdd(env, id, { id: msg.id, n: await nameOfUser(env, src.userId, src.groupId || src.roomId), t: mediaText(kind, 1), m: kind, at: Date.now() });
    } catch (e) { /* 記不到不影響回覆 */ }
}
async function rememberRecentChat(env, event) {
    try {
        const msg = event.message;
        const id = chatIdOf(event);
        if (!id || !msg || !msg.id || /_/.test(String(msg.id)) || !(await kvGetJson(env, KV_AI_CHATS, {}))[id]) return;
        const src = event.source || {};
        await chatLogAdd(env, id, { id: msg.id, n: await nameOfUser(env, src.userId, src.groupId || src.roomId), t: String(msg.text || '').replace(new RegExp('@' + BOT_NAME + '\\s*', 'g'), '').trim().slice(0, CHAT_TEXT_MAX), q: msg.quotedMessageId || undefined, at: Date.now() });
    } catch (e) { /* 記不到不影響回覆 */ }
}

// 球經回出去的話（規則的回覆、AI 的回覆都算）也記進最近對話，連 LINE 給的訊息 id（sentMessages）一起記：
// 下一句才知道自己剛剛說過什麼；有人「回覆」球經的某一句時，也查得到是哪一句。只有開 AI 的聊天室才記。
async function rememberBotSent(env, event, list, sent) {
    try {
        const id = chatIdOf(event);
        if (!id || !(await kvGetJson(env, KV_AI_CHATS, {}))[id]) return;
        const texts = list.map(x => (typeof x === 'string' ? x : (x && x.text) || '')).filter(Boolean);
        if (!texts.length) return;
        const ids = (sent || []).map(m => m && m.id).filter(Boolean).map(String);
        await chatLogAdd(env, id, { bot: true, n: '你（球經）', t: texts.join('\n').slice(0, CHAT_TEXT_MAX), ids, at: Date.now() });
    } catch (e) { /* 記不到不影響回覆 */ }
}

// 給 AI 的對話：最近幾句（12 小時內，舊到新）和被「回覆」的那一句
async function aiChatContext(env, event) {
    const src = event.source || {};
    const gid = src.groupId || src.roomId;
    const id = chatIdOf(event);
    const curId = event.message && event.message.id;
    const recent = (await chatLogRecent(env, id)).filter(r => r.id !== curId && Date.now() - (r.at || 0) < CHAT_WINDOW_MS).slice(-RECENT_MAX);
    let quote = null;
    const q = event.message && event.message.quotedMessageId;
    if (q) {
        const hit = await chatLogFind(env, id, q);
        if (hit && hit.bot) quote = `（他在「回覆」你之前說的這一句：「${hit.t}」。他問「這句」就是指這一句）`;
        else if (hit && hit.t) quote = `（他在「回覆」${hit.n || '別人'} 說的：「${hit.t}」。他問「這句」「他說的」就是指這一句）`;
        else {
            const rec = await kvGetJson(env, `line_msg:${q}`, null);
            if (rec && rec.text) quote = `（他在「回覆」${await nameOfUser(env, rec.userId, gid)} 說的：「${rec.text}」。他問「這句」「他說的」就是指這一句）`;
            else if (rec && rec.type === 'sticker') quote = `（他在「回覆」${await nameOfUser(env, rec.userId, gid)} 傳的一張貼圖）`;
            else quote = '（他在「回覆」一則比較早的訊息，多半是你說過的話，但找不到原文；前面對話裡看不出是哪一句的話，就請他把那句打出來）';
        }
    }
    return { recent, quote, group: !!gid };
}
// 把最近對話排成一來一往的訊息：人說的是 user（群組前面加名字），球經說的是 assistant
function chatTurns(ctx) {
    const turns = [];
    for (const r of ctx.recent) {
        if (!r.t) continue;
        if (r.bot) turns.push({ role: 'assistant', content: r.t });
        else turns.push({ role: 'user', content: ctx.group ? `${r.n || '某人'}：${r.t}` : r.t });
    }
    return turns;
}
// AI 回話開頭結尾成對的引號拿掉（「"Are we…?" 😊」→「Are we…? 😊」）；只有一邊的不動
function stripWrapQuotes(c) {
    const m = String(c || '').match(/^\s*["“「『]([\s\S]+?)["”」』]\s*((?:[\p{Extended_Pictographic}\u200d\ufe0f]|\s)*)$/u);
    return m ? (m[1].trim() + (m[2].trim() ? ' ' + m[2].trim() : '')) : String(c || '').trim();
}

// 沒叫球經的訊息，開了 AI 的群組也可以自己判斷要不要插話，但不能吵：
// 1. 先用規則篩：要像是在問問題（？、嗎、怎麼、幾點、有人知道…），4～80 字，不是在回覆別人、不是 @ 別人
// 2. 冷卻：同一個群組 10 分鐘內最多插話一次；有人回覆球經說的話（不用像問題）1 分鐘內最多回一次；一天合計最多 20 次
// 3. 再問 AI：它覺得是大家在問、而且自己幫得上忙才回，不然輸出 SKIP（不說話）
const CHIME_Q_RE = /[?？]|嗎|呢$|怎麼|怎樣|什麼|甚麼|哪裡|哪家|哪個|幾點|幾個|幾位|多少|有沒有|有人知道|誰知道|會不會|要不要|可不可以|能不能|是不是/;
const CHIME_GAP_MS = 10 * 60 * 1000;
const CHIME_VAGUE_RE = /^(那|這|它|他|她|牠|此)|那(是|個|張|些|樣|邊)|這(是|個|張|些|樣|邊)|它|圖|照片|截圖|上面/;
// 最近 3 句裡、5 分鐘內有人傳圖片、影片、檔案、貼圖
async function recentMedia(env, id) {
    try {
        const log = await chatLogRecent(env, id);
        return log.slice(-3).some(e => e.m && !e.bot && Date.now() - (e.at || 0) < 5 * 60 * 1000);
    } catch (e) { return false; }
}
const CHIME_MAX_PER_DAY = 20;
const CHIME_TO_BOT_GAP_MS = 60 * 1000; // 有人回覆球經說的話：1 分鐘內最多回一次
const chimeKey = id => `line_ai_chime:${id}`;
// 叫球經、回覆球經的話：要先看是不是報名（小模型）再聊天（大模型），兩次排隊很慢（韋伶 12-27）。
// 沒有任何跟報名、取消、改時間、名單沾邊的字 → 一定是聊天，跳過報名判斷；
// 分不出來 → 兩個一起跑：報名判斷有結果就用它（聊天那份丟掉），沒有就用聊天的
const INTENT_HINT_RE = /[+＋\-－]|\d|[一二兩三四五六七八九十]|加|報|打|來|去|到|要|行|能|可以|ok|okay|取消|請假|休息|不了|名單|幾個|幾位|誰|通知|排|改|換|點|時|半|明天|今天|今晚|晚上|算|也|退|缺|成團|場|參|出席|衝|跟/i;
async function aiIntentOrChat(env, event, intentText, chatText) {
    if (!INTENT_HINT_RE.test(intentText)) return await aiChat(env, event, chatText);
    const chatP = aiChat(env, event, chatText);
    chatP.catch(() => {});
    const r = await aiFallback(env, event, intentText);
    if (r) return r;
    return await chatP;
}
function aiTimedOut() { const a = auditStore.getStore(); return !!(a && a.aiTimedOut); }
// 這則是在「回覆」球經自己說的話嗎（開了 AI 的群組才看；標了別人的不算）
async function quotesBot(env, event) {
    const msg = (event && event.message) || {};
    if (!msg.quotedMessageId || mentionsOthers(msg) || /@\S/.test(String(msg.text || ''))) return false;
    const id = chatIdOf(event);
    if (!id || !(await kvGetJson(env, KV_AI_CHATS, {}))[id]) return false;
    const hit = await chatLogFind(env, id, msg.quotedMessageId);
    if (hit) return !!hit.bot;
    // 大家的訊息都有存（line_msg），查不到的多半是球經自己說的話
    return !(await kvGetJson(env, `line_msg:${msg.quotedMessageId}`, null));
}
// 拿掉表情、標點後剩下的字；剩下的是「哈哈」「好」「嗯嗯」這種，就不用回
function quoteCore(text) {
    return String(text || '').normalize('NFKC').replace(/[\p{Extended_Pictographic}\uFE0F\u200D]/gu, '').replace(/[\s\p{P}\p{S}～~]+/gu, '').toLowerCase();
}
const QUOTE_NO_REPLY_RE = /^(?:|(?:哈|呵|嘿|嘻|ㄏ|ㄎ|笑|lol|xd|h)+|好+|好的|好喔|好哦|好啊|好唷|好der|嗯+|恩+|喔+|哦+|噢+|ok|okay|okok|kk|了解|瞭解|收到|知道了|懂了|讚+|是|是的|對|對啊|對阿|沒事|沒關係|酷|哇+|欸+|耶+|嗚+)$/i;
async function aiChimeIn(env, event, text) {
    try {
        const msg = event.message || {};
        const t = String(text || '').trim();
        if (!env.AI || !t || t.length > 80 || /https?:\/\//.test(t)) return null;
        if ((msg.mention && (msg.mention.mentionees || []).some(m => !m.isSelf)) || /@\S/.test(t)) return null; // 在叫別人
        const id = chatIdOf(event);
        if (!id || !(await kvGetJson(env, KV_AI_CHATS, {}))[id]) return null;
        // 回覆（引用）某則訊息：大家的訊息都有存，查不到的多半是球經自己說的話 → 當成在跟球經說話
        let toBot = false;
        if (msg.quotedMessageId) {
            const hit = await chatLogFind(env, id, msg.quotedMessageId);
            if (!(hit && hit.bot) && await kvGetJson(env, `line_msg:${msg.quotedMessageId}`, null)) return null; // 在回覆別人說的話
            toBot = true;
        }
        if (!toBot && (t.length < 4 || !CHIME_Q_RE.test(t))) return null;
        // 剛有人傳圖片／貼圖，又問「那是…」「這個…」：說的多半是圖裡的東西，球經看不到，不插話（韋伶 12-27）
        if (!toBot && CHIME_VAGUE_RE.test(t) && await recentMedia(env, id)) return null;
        const today = taipeiToday();
        const st = await kvGetJson(env, chimeKey(id), { day: today, count: 0, last: 0 });
        if (st.day !== today) { st.day = today; st.count = 0; }
        if (Date.now() - (st.last || 0) < (toBot ? CHIME_TO_BOT_GAP_MS : CHIME_GAP_MS) || st.count >= CHIME_MAX_PER_DAY) return null;
        const reply = await aiChat(env, event, t, { uninvited: true, toBot });
        if (!reply) return null;
        st.count += 1; st.last = Date.now();
        await env.BALL_KV.put(chimeKey(id), JSON.stringify(st), { expirationTtl: 2 * 86400 });
        return reply;
    } catch (e) {
        return null;
    }
}

const CHIME_RULE = `\n\n【這則訊息沒有叫你】先判斷要不要插話。只有在他是在問大家、問題跟打球／今天報名／時段／場地／禁用／天氣有關，或是一般常識問題，而且你用【今天的資料】或常識真的答得出來時，才回答。
朋友之間的聊天、開玩笑、在問特定某個人、私事、感嘆句、已經有人在回答的，都不要插話。不確定他問的「那、這、它」是指什麼（例如前面有人傳圖片），或是費用、價錢這種你資料裡沒有的，都不要插話。不確定就不要插話。
不插話的話只輸出 SKIP 四個字母，其他什麼都不要寫。`;
const CHIME_TO_BOT_RULE = `\n\n【他在回覆你（球經）說的話，但沒有叫你名字】由你判斷要不要回：他在問你、糾正你、吐槽你、誇你或謝謝你，就簡短可愛地回一句（被說笨就可愛地認錯或撒嬌）；只是貼個表情、跟別人講話、或不需要回的，就不要回。
不回的話只輸出 SKIP 四個字母，其他什麼都不要寫。`;

// AI 的自我介紹：丹尼斯群組說丹尼斯；別的球團說自己那團；私訊不提任何球團（球經是好幾團共用的）
function aiWho(event) {
    const src = (event && event.source) || {};
    if (!src.groupId && !src.roomId) return '好幾個羽球團一起用的 LINE 小幫手（幫大家報名、排搶場地名單、記人頭卡的點），現在是在私訊裡跟一個人聊天；不要提到任何羽球團或群組的名字';
    if (scope().club) return `${cfg().groupName || '這個羽球團'} LINE 群組裡的小幫手`;
    return `${cfg().groupName || '丹尼斯羽球團'} LINE 群組裡的小幫手`;
}
async function aiChat(env, event, text, opts = {}) {
    // 叫球經、私訊開了 AI：可以貼長一點的句子（請它翻譯、看文法）；沒叫它的插話維持 80 字
    if (!env.AI || !text || text.length > (opts.uninvited ? 80 : 300)) return null;
    const id = chatIdOf(event);
    if (!id || !(await kvGetJson(env, KV_AI_CHATS, {}))[id]) return null;
    try {
        const src = event.source || {};
        const gid = src.groupId || src.roomId;
        // 私訊：先讓 LINE 顯示「正在輸入…」的動畫，等 AI 想的時候知道球經在忙（群組 LINE 不支援）
        if (!gid && src.userId) showTyping(env, src.userId);
        // 對話、記憶、名字、今天的資料互不相關：一起查，不要一個等一個
        const [ctx, mem, who, today] = await Promise.all([
            aiChatContext(env, event).catch(() => ({ recent: [], quote: null, group: false })),
            aiMemoryPrompt(env, event).catch(() => ''),
            nameOfUser(env, src.userId, gid),
            aiContext(env, text, src.userId, !gid),
        ]);
        const system = AI_CHAT_PROMPT.replace('{WHO}', aiWho(event)) + '\n\n【今天的資料】（只有問到報名、時段、禁用、天氣、日期時才用）\n' + today + `\n現在跟你說話的人：${who}` + mem + (opts.toBot ? CHIME_TO_BOT_RULE : opts.uninvited ? CHIME_RULE : '');
        // 12-26：對話改成真正的一來一往（以前是塞在 system 裡的一段文字，AI 常常接不上）
        const cur = (ctx.quote ? ctx.quote + '\n' : '') + (ctx.group ? `${who}：${text}` : text);
        const messages = [{ role: 'system', content: system }, ...chatTurns(ctx), { role: 'user', content: cur }];
        // 先叫大的；大的 AI_HEDGE_MS 秒還沒回（或出錯、回空），同時叫小的，誰先回好就用誰
        const purpose = opts.uninvited ? 'chime' : 'chat';
        const big = async () => aiText(await aiRun(env, gptOssInput(messages, 700), AI_CHAT_MODEL, purpose));
        const small = async () => aiText(await aiRun(env, { messages, max_tokens: 200, chat_template_kwargs: { enable_thinking: false } }, AI_MODEL, purpose));
        let c = await raceFirstText(big, small, AI_HEDGE_MS);
        if (typeof c !== 'string') return null;
        c = stripWrapQuotes(c.replace(/<think>[\s\S]*?<\/think>/g, '').trim());
        if (opts.uninvited && (!c || /^skip\b/i.test(c) || /\bSKIP\b/.test(c))) return null;
        if (/^skip[.。!！]?$/i.test(c)) return null;
        // AI 不能真的改資料、也記不住事情：回覆裡說「記下了」「幫你加了」「我會記得」就處理掉，免得大家以為真的做了。
        // 韋伶 12-27（晶宏的 Carol 問「AI也會生氣嗎」被回「我自己記不住事情喔」）：只有對方真的叫球經記事情、做事時才整句換掉；
        // 平常聊天只拿掉那一句，剩太少就請小模型不要那樣講、重答一次（一樣算在 20 秒裡）
        if (c) {
            let f = fixFakeClaims(c, text, !gid);
            if (f.retry) {
                const again = [...messages, { role: 'assistant', content: c }, { role: 'user', content: AI_REDO_NOTE }];
                let c2 = null;
                try { c2 = aiText(await aiRun(env, { messages: again, max_tokens: 200, chat_template_kwargs: { enable_thinking: false } }, AI_MODEL, purpose)); } catch (e) { /* 重答不了就用下面的 */ }
                c2 = c2 && stripWrapQuotes(c2.replace(/<think>[\s\S]*?<\/think>/g, '').trim());
                if (c2 && opts.uninvited && /\bSKIP\b/i.test(c2)) return null;
                const f2 = c2 ? fixFakeClaims(c2, text, !gid) : null;
                // 重答也不行：對方叫的就回一句不會亂講的話；沒叫球經的插話就不說了
                f = f2 && !f2.retry ? f2 : { text: opts.uninvited ? null : AI_SOFT_TEXT };
            }
            c = f.text;
        }
        if (!c) return null;
        // 群組裡 AI 有時會學對話的格式在前面加「你（球經）：」，拿掉
        c = cutAtSentence(c.replace(/^(?:你（球經）|球經|可愛球經)\s*[:：]\s*/, ''), 300);
        return c;
    } catch (e) {
        console.log('ai chat failed', e && e.message);
        return null;
    }
}

// === AI 長期記憶（韋伶 12-25）===
// 只收韋伶自己（超級管理員）叫球經時說的「記住：…」「以後叫我…」，別人說的不記，免得有人教她亂講。
// 存在 KV（不會進 GitHub）：line_ai_mem:c:<聊天室> 這個群組／私訊的事；line_ai_mem:u:<userId> 關於這個人的事（叫他什麼），他在哪裡說話都適用。
// 每次 AI 聊天都把這兩份帶進去（很短）；韋伶私訊「AI記憶」看、「忘記 3」刪。
const AI_MEM_MAX = 10;
const memChatKey = id => `line_ai_mem:c:${id}`;
const memUserKey = id => `line_ai_mem:u:${id}`;
const MEM_CALL_RE = /^(?:你)?(?:以後|之後|從現在開始|從今天開始)?(?:都)?(?:要)?(?:叫我|稱呼我|喊我)(?:做|為|成)?\s*[「『"“]?([^「」『』"“”\s]{1,10}?)[」』"”]?(?:就好|就可以|喔|哦|啦|吧|好嗎|好不好|唷)?[!！~～。.]*$/;
const MEM_NOCALL_RE = /^(?:你)?(?:以後|之後)?(?:都)?(?:不要|別|不准)(?:再)?(?:叫我|稱呼我|喊我)\s*[「『"“]?([^「」『』"“”\s]{1,10})[」』"”]?(?:了|喔|啦)?[!！~～。.]*$/;
// 韋伶 12-26：「記住：…」「以後叫我…」直接記；「記得…」先問「要我記下來嗎？」，她回「要」才記（5 分鐘內）
const MEM_SAVE_RE = /^(?:請|幫我)?(?:你)?(?:要)?(記住|記得|記一下|記起來|記下來)\s*[:：,，]?\s*(.{2,60})$/;
const MEM_ASK_MS = 5 * 60 * 1000;
const memPendingKey = id => `line_ai_mem_pending:${id}`;
const MEM_YES_RE = /^(?:要|好|對|嗯|是|ok|okay|可以|記|記下來|記起來|要啊|好啊|好喔|好呀|對啊|要喔|要記|拜託|麻煩了?)[!！~～。.]*$/i;
const MEM_NO_RE = /^(?:不要|不用|不必|算了|不|免了|沒事|先不要|不用了|不要了)[!！~～。.]*$/;
// 「記得幫我生通知」「記得提醒大家」：是要她去做事，記憶做不到
const MEM_ACTION_RE = /^(?:幫我|幫忙|幫|去|提醒|叫大家|通知|跟大家|告訴大家)|生通知|排名單|記點|禁用|報名|[+＋]\s*\d|[-－]\s*1/;
const AI_MEM_LIST_RE = /^(?:看)?(?:ai|AI|Ai)?(?:的)?記憶(?:清單|列表)?$|^(?:你)?記得(?:哪些|什麼)(?:事)?[?？]?$/;
const AI_MEM_FORGET_RE = /^忘記\s*[:：]?\s*(.{1,30})$/;

async function saveAiMemory(rawEnv, event, item) {
    const src = event.source || {};
    const aiOn = !!(await kvGetJson(rawEnv, KV_AI_CHATS, {}))[chatIdOf(event)];
    const offNote = aiOn ? '' : '\n（這裡還沒開 AI，開了聊天時才會用到）';
    if (item.kind === 'call' || item.kind === 'nocall') {
        const key = memUserKey(src.userId);
        const list = (await kvGetJson(rawEnv, key, [])).filter(m => m.kind !== 'call' && m.kind !== 'nocall');
        list.push({ kind: item.kind, v: item.v, at: new Date().toISOString() });
        await kvPutJson(rawEnv, key, list.slice(-AI_MEM_MAX));
        return (item.kind === 'call' ? `好，記住了 ✍️ 以後叫你「${item.v}」` : `好，記住了 ✍️ 以後不叫你「${item.v}」`) + '（在哪個群組都一樣）' + offNote;
    }
    const key = memChatKey(chatIdOf(event));
    const list = (await kvGetJson(rawEnv, key, [])).filter(m => m.t !== item.t);
    list.push({ kind: 'note', t: item.t, w: src.userId, at: new Date().toISOString() });
    await kvPutJson(rawEnv, key, list.slice(-AI_MEM_MAX));
    return `好，記住了 ✍️「${item.t}」` + ((src.groupId || src.roomId) ? '（這個群組聊天時會記得）' : '（在這個私訊裡會記得）') + (list.length > AI_MEM_MAX ? `\n（每個地方最多記 ${AI_MEM_MAX} 條，最舊的一條忘掉了）` : '') + offNote;
}

async function maybeAiMemory(rawEnv, event) {
    if (!event || event.type !== 'message' || !event.message || event.message.type !== 'text') return null;
    const src = event.source || {};
    const raw = String(event.message.text || '');
    const called = raw.includes('@' + BOT_NAME) || /^\s*(?:可愛)?球經/.test(raw);
    const text = raw.replace(new RegExp('@' + BOT_NAME + '\\s*', 'g'), '').trim().replace(/^(?:可愛)?球經[\s,，:：~～!！、]*/, '').trim();
    // 剛剛問過「要我記下來嗎？」：她回「要」「不要」（群組裡不用再叫球經）
    if (src.userId && (MEM_YES_RE.test(text) || MEM_NO_RE.test(text))) {
        const p = await kvGetJson(rawEnv, memPendingKey(src.userId), null);
        if (p && p.chat === chatIdOf(event) && Date.now() - p.at < MEM_ASK_MS) {
            await rawEnv.BALL_KV.delete(memPendingKey(src.userId));
            if (MEM_NO_RE.test(text)) return '好，不記 👌';
            return await saveAiMemory(rawEnv, event, p.item);
        }
    }
    if ((src.groupId || src.roomId) && !called) return null; // 群組裡要叫球經才算在教她
    let body = text;
    const save = text.match(MEM_SAVE_RE);
    if (save) body = save[2].trim();
    const casual = !!(save && save[1] === '記得'); // 「記得…」先問
    // 「記得我是學妹」「記住我是學妹」也算叫法（單打「我是 名字」是認人用的，不算）
    const iam = save && body.match(/^我(?:就)?是\s*[「『"“]?([^「」『』"“”\s，,。]{1,10})[」』"”]?(?:喔|哦|啦|唷)?[!！~～。.]*$/);
    const call = body.match(MEM_CALL_RE) || iam;
    const nocall = !call && body.match(MEM_NOCALL_RE);
    if (!save && !call && !nocall) return null;
    if (/[?？]|嗎|呢$|哪些|什麼|甚麼|幾個|幾條/.test(text)) return null; // 問句（「你記得我嗎」）不是在教她
    if (!(await isSuperAdmin(rawEnv, src.userId))) return `只有${await adminName()}可以教我記事情喔 🙏`;
    let item;
    if (call || nocall) item = { kind: call ? 'call' : 'nocall', v: (call || nocall)[1] };
    else {
        if (casual && MEM_ACTION_RE.test(body)) {
            const cmd = (body.match(/生通知|排名單|名單|記點|禁用|報名/) || [])[0];
            return '我沒辦法記著之後再去做事喔 🙏 要的時候直接跟我說' + (cmd ? `，例如打「${cmd === '排名單' ? '生通知' : cmd === '報名' ? '+1' : cmd}」` : '') + '\n（想讓我聊天時記得一件事，打「記住：…」）';
        }
        // 「我」換成說話的人的名字，AI 才不會以為「我」是它自己
        const who = await nameOfUser(rawEnv, src.userId, src.groupId || src.roomId);
        item = { kind: 'note', t: firstPersonToName(body.replace(/[。.!！]+$/, ''), who).slice(0, 60) };
    }
    if (!casual) return await saveAiMemory(rawEnv, event, item);
    await rawEnv.BALL_KV.put(memPendingKey(src.userId), JSON.stringify({ chat: chatIdOf(event), item, at: Date.now() }), { expirationTtl: 600 });
    const what = item.kind === 'call' ? `以後叫你「${item.v}」` : item.kind === 'nocall' ? `以後不叫你「${item.v}」` : `記下來：「${item.t}」`;
    return `要我${what}嗎？\n回「要」我就記，回「不要」就不記（5 分鐘內）\n（直接打「記住：…」或「以後叫我…」就不用問）`;
}

function firstPersonToName(text, name) {
    return String(text || '').replace(/我們/g, '\u0001').replace(/我/g, name).replace(/\u0001/g, '我們');
}
// 12-26 之前存的筆記照原文存（例如「我是學妹」），讀的時候把「我」換成教的人（只有韋伶能教）
async function superAdminName(rawEnv) {
    const m = Object.values(await kvGetJson(rawEnv, KV_MEMBERS, {})).find(x => x && DEFAULT_GROUP_CONFIG.adminCards.includes(cardOf(x.playerId)));
    return m ? shortName(m.label) : '管理員';
}
function noteText(m, owner) {
    if (m.w) return m.t;
    const iam = String(m.t || '').match(/^我(?:就)?是\s*(.{1,10})$/);
    if (iam) return `${owner}是「${iam[1]}」，要叫${owner}「${iam[1]}」（這是在說${owner}，不是在說你）`;
    return firstPersonToName(m.t, owner);
}

// 帶進 AI 的記憶：這個聊天室的事 + 現在跟它說話的人要怎麼叫
async function aiMemoryPrompt(env, event) {
    const raw = scope().raw || env;
    const src = event.source || {};
    const lines = [];
    const owner = await superAdminName(raw);
    for (const m of await kvGetJson(raw, memChatKey(chatIdOf(event)), [])) if (m.t) lines.push(noteText(m, owner));
    if (src.userId) {
        const name = await nameOfUser(env, src.userId, src.groupId || src.roomId);
        for (const m of await kvGetJson(raw, memUserKey(src.userId), [])) {
            if (m.kind === 'call') lines.push(`跟你說話的人是${name}。${name}要你叫${name}「${m.v}」：回話時就叫${name}「${m.v}」。「${m.v}」說的是${name}，不是你；你是可愛球經。不要反駁、不要說你自己才是${m.v}`);
            else if (m.kind === 'nocall') lines.push(`不要叫${name}「${m.v}」`);
            else if (m.t) lines.push(`關於${name}：${m.t}`);
        }
    }
    return lines.length ? `\n\n【要記住的事（${owner}教的，一定要照做，比上面的個性設定優先。你是可愛球經；下面寫到的人名都是別人，不是你）】\n` + lines.map(x => '- ' + x).join('\n') : '';
}

// 韋伶私訊「AI記憶」：全部列出來（有編號，「忘記 3」刪）
async function aiMemoryEntries(rawEnv) {
    const keys = [];
    let cursor;
    do {
        const r = await rawEnv.BALL_KV.list({ prefix: 'line_ai_mem:', cursor });
        keys.push(...r.keys.map(k => k.name));
        cursor = r.list_complete ? null : r.cursor;
    } while (cursor);
    keys.sort();
    const mainGid = await rawEnv.BALL_KV.get(KV_MAIN_GROUP);
    const members = await kvGetJson(rawEnv, KV_MEMBERS, {});
    const names = await kvGetJson(rawEnv, KV_NAMES, {});
    const person = id => (members[id] && shortName(members[id].label)) || names[id] || '某個人';
    const owner = await superAdminName(rawEnv);
    const out = [];
    for (const key of keys) {
        const [, kind, id] = key.match(/^line_ai_mem:(c|u):(.+)$/) || [];
        if (!kind) continue;
        let where;
        if (kind === 'u') where = `${person(id)}（哪裡都適用）`;
        else if (id === mainGid) where = '丹尼斯羽球團';
        else if (/^U/.test(id)) where = `${person(id)} 的私訊`;
        else {
            const code = await rawEnv.BALL_KV.get('club_gid:' + id);
            const club = code && await kvGetJson(rawEnv, 'club:' + code, null);
            where = (club && club.name) || '別的群組';
        }
        const list = await kvGetJson(rawEnv, key, []);
        list.forEach((m, i) => out.push({ key, i, where, text: m.kind === 'call' ? `要叫「${m.v}」` : m.kind === 'nocall' ? `不要叫「${m.v}」` : noteText(m, owner),
            kind: m.kind || 'note', raw: m.v || (m.w ? m.t : firstPersonToName(m.t, owner)), at: m.at, id: uidKey([key, i, m.at, m.v || m.t].join('#')) })); // id 給後台用：內容一變就對不上，不會改錯條
    }
    return out;
}
async function aiMemoryListText(rawEnv) {
    const all = await aiMemoryEntries(rawEnv);
    if (!all.length) return '🧠 我現在沒有記住任何事\n（在群組叫我或私訊我說「記住：…」「以後叫我…」，只有你教的我才記）';
    const lines = [];
    let last = '';
    all.forEach((e, n) => {
        if (e.where !== last) { lines.push(`【${e.where}】`); last = e.where; }
        lines.push(`${n + 1}. ${e.text}`);
    });
    return `🧠 我記住的事（${all.length} 條）\n${lines.join('\n')}\n\n改內容打「改 編號：新的內容」，例如「改 1：…」\n刪掉打「忘記 編號」，例如「忘記 1」；「忘記 全部」全刪`;
}
async function aiMemoryForget(rawEnv, what, all = null) {
    all = all || await aiMemoryEntries(rawEnv);
    if (!all.length) return '我現在沒有記住任何事';
    let pick;
    if (/^(全部|所有|全都|all)$/i.test(what)) pick = all;
    else if (/^\d{1,3}$/.test(what)) pick = all.filter((e, n) => n + 1 === Number(what));
    else pick = all.filter(e => e.text.includes(what) || e.where.includes(what));
    if (!pick.length) return `找不到「${what}」，打「AI記憶」看編號`;
    const byKey = new Map();
    for (const e of pick) (byKey.get(e.key) || byKey.set(e.key, []).get(e.key)).push(e.i);
    for (const [key, idx] of byKey) {
        const left = (await kvGetJson(rawEnv, key, [])).filter((m, i) => !idx.includes(i));
        if (left.length) await kvPutJson(rawEnv, key, left); else await rawEnv.BALL_KV.delete(key);
    }
    return `好，忘記了 ${pick.length} 條：\n${pick.map(e => `• ${e.where}：${e.text}`).join('\n')}`;
}

// 韋伶私訊「改 3：新的內容」（也可以「改第3條 新的內容」）：換掉第 3 條，位置和適用的地方不變
// 要有「：」「條」或空一格；「改 7:30」「改 20:00」「改 7 點」是改時間，不算
function aiMemoryEditMatch(t) {
    const s0 = String(t || '').trim().replace(/^(?:可愛)?(?:球經)?\s*/, '');
    const m = s0.match(/^(?:改|修改|更改|換)\s*(?:第)?\s*(\d{1,2})\s*(條)?\s*([:：,，]?)\s*([\s\S]*)$/);
    if (!m) return null;
    const text = m[4].trim();
    if (!m[2] && !m[3] && (!/^(?:改|修改|更改|換)\s*(?:第)?\s*\d{1,2}\s+\S/.test(s0) || !text || /^[\d點半:：]/.test(text))) return null; // 「改 3 新的內容」要空一格；「改 7 點」不算
    if (!m[2] && /^\d{2}(?!\d)/.test(text)) return null; // 7:30、20:00
    return { n: Number(m[1]), text };
}
async function aiMemoryEdit(rawEnv, userId, n, text, all = null) {
    all = all || await aiMemoryEntries(rawEnv);
    if (!all.length) return '我現在沒有記住任何事，沒有可以改的';
    const e = all[n - 1];
    if (!e) return `沒有第 ${n} 條喔，現在有 ${all.length > 1 ? `1 到 ${all.length}` : '1'} 條，打「AI記憶」看編號`;
    if (!text) return `要把第 ${n} 條改成什麼？打「改 ${n}：新的內容」`;
    const list = await kvGetJson(rawEnv, e.key, []);
    const m = list[e.i];
    if (!m) return '這條剛剛被改過了，打「AI記憶」再看一次編號';
    let next;
    if (m.kind === 'call' || m.kind === 'nocall') {
        // 叫法：打「學姊」「叫我學姊」「以後叫我學姊」都可以
        const body = text.replace(/[。.!！]+$/, '');
        const c = body.match(MEM_CALL_RE) || body.match(MEM_NOCALL_RE);
        const v = (c ? c[1] : body).replace(/^[「『"“]|[」』"”]$/g, '').trim();
        if (!v || v.length > 10) return '叫法最多 10 個字，例如「改 ' + n + '：學姊」';
        next = { ...m, v, at: new Date().toISOString() };
    } else {
        // 筆記：「我」換成韋伶，跟用「記住：…」教的一樣
        const note = firstPersonToName(text.replace(/^(?:記住|記得)\s*[:：,，]?\s*/, '').replace(/[。.!！]+$/, ''), await superAdminName(rawEnv)).slice(0, 60);
        if (note.length < 2) return '內容太短了，再多寫一點';
        next = { ...m, t: note, w: userId, at: new Date().toISOString() };
    }
    list[e.i] = next;
    await kvPutJson(rawEnv, e.key, list);
    const after = next.kind === 'call' ? `要叫「${next.v}」` : next.kind === 'nocall' ? `不要叫「${next.v}」` : next.t;
    return `好，第 ${n} 條改好了 ✍️（${e.where}）\n原本：${e.text}\n現在：${after}`;
}

// LINE 私訊的「正在輸入…」動畫：球經回話（或過了 loadingSeconds）就自己消失；不算訊息額度。
// 不等它（送不出去也不影響回覆）；群組、多人聊天 LINE 不支援
function showTyping(env, userId, seconds = 20) {
    if (!env.LINE_CHANNEL_ACCESS_TOKEN || !userId) return;
    fetch('https://api.line.me/v2/bot/chat/loading/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}` },
        body: JSON.stringify({ chatId: userId, loadingSeconds: seconds }),
    }).catch(() => {});
}

// 難的問題回得長，超過字數（或模型寫到一半被字數上限切斷）時，切在最後一個句子結束的地方，不要斷在半句
const SENTENCE_END_RE = /[。！？!?～~…\n]|[\p{Extended_Pictographic}]/u;
function cutAtSentence(c, max) {
    c = String(c || '').trim();
    const ends = t => SENTENCE_END_RE.test(t.slice(-1)) || /[)）」』"”.]$/.test(t);
    if (c.length <= max && (c.length < 120 || ends(c))) return c;
    const t = [...c].slice(0, max).join('');
    for (let i = t.length - 1; i >= Math.floor(t.length / 3); i--) {
        if (SENTENCE_END_RE.test(t[i]) || (t[i] === '.' && /\s/.test(t[i + 1] || ''))) return t.slice(0, i + 1).trim();
    }
    return t.trim() + '…';
}

// 各家模型回來的格式不一樣：Workers AI 的 response、OpenAI 的 choices、Responses API 的 output
function aiText(out) {
    if (!out) return null;
    if (typeof out.response === 'string') return out.response.trim() || null;
    const ch = out.choices && out.choices[0] && out.choices[0].message;
    if (ch && typeof ch.content === 'string') return ch.content.trim() || null;
    if (typeof out.output_text === 'string') return out.output_text.trim() || null;
    if (Array.isArray(out.output)) {
        const txt = out.output.filter(o => o && o.type === 'message').flatMap(o => o.content || []).filter(x => x && (x.type === 'output_text' || x.type === 'text')).map(x => x.text).join('').trim();
        return txt || null;
    }
    return null;
}

function chatIdOf(event) {
    const src = (event && event.source) || {};
    return src.groupId || src.roomId || src.userId || null;
}

// 團主打「開啟AI」「關閉AI」（前面可以加「球經」）
// 每次叫 AI 都記下用量（Cloudflare 免費額度每天 10,000 neurons，UTC 00:00 = 台北早上 8 點重算）
const AI_FREE_NEURONS = 10000;
// 免費額度快用完就整天停 AI（群組、私訊都停），不會用到要付錢的部分。
// 停在 9,000：留一點空間給同時進來的訊息和記錯的部分。Cloudflare 的額度是 UTC 0 點（台北早上 8 點）重算，這裡用同一天。
const AI_STOP_NEURONS = 9000;
const AI_EST_NEURONS = 30; // 回應沒附用量時，一次先當 30 算（寧可算多）
const aiUsageKey = () => 'line_ai_usage:' + new Date().toISOString().slice(0, 10);
async function aiCapped(env) {
    const cur = await kvGetJson(env, aiUsageKey(), { neurons: 0 });
    return (Number(cur.neurons) || 0) >= AI_STOP_NEURONS;
}
// purpose：給後台分用途（intent 看懂 +1、chat 聊天、chime 插話、heads 人頭卡）
// 每次叫 AI 最多等多久；一則訊息裡所有 AI 加起來最多到 aiUntil（webhook 開始後 AI_BUDGET_MS）
const AI_CALL_MS = { '@cf/openai/gpt-oss-120b': 15000 };
const AI_CALL_DEFAULT_MS = 9000;
const AI_BUDGET_MS = 20000;
const AI_STUCK_TEXT = '我剛剛腦袋卡住了 😵 再問我一次好嗎？';
const AI_HEDGE_MS = 6000;
// gpt-oss：Cloudflare 說 binding 收 Responses API 的格式（input、reasoning.effort），用 low 想得比較少、比較快。
// 萬一這個格式被拒，這個 worker 之後就改回原本的 messages 格式（以前一直能用的那種）
let gptOssLegacy = false;
function gptOssInput(messages, max) {
    return gptOssLegacy ? { messages, max_tokens: max, reasoning: { effort: 'low' } }
        : { input: messages, reasoning: { effort: 'low' }, max_output_tokens: max, __fmt: 'responses' };
}
// 大的先跑；hedgeMs 後還沒好、或大的出錯／回空，就叫小的；誰先回到有字的就用誰，都失敗回 null
function raceFirstText(bigFn, smallFn, hedgeMs) {
    return new Promise(resolve => {
        let done = false, live = 0, smallOn = false, timer;
        const end = v => { if (!done && v) { done = true; clearTimeout(timer); resolve(v); } };
        const fin = () => { live--; if (!done && live === 0 && smallOn) { done = true; resolve(null); } };
        const run = (fn, isBig) => {
            live++;
            Promise.resolve().then(fn).then(end, e => { console.log('ai chat model failed', e && e.message); })
                .finally(() => { if (isBig) startSmall(); fin(); });
        };
        const startSmall = () => { if (smallOn || done) return; smallOn = true; clearTimeout(timer); run(smallFn, false); };
        run(bigFn, true);
        timer = setTimeout(startSmall, hedgeMs);
    });
}
async function aiRun(env, input, model = AI_MODEL, purpose = 'other') {
    if (await aiCapped(env)) throw new Error('AI daily cap reached');
    const a = auditStore.getStore();
    const left = a && a.aiUntil ? a.aiUntil - Date.now() : Infinity;
    const ms = Math.min(AI_CALL_MS[model] || AI_CALL_DEFAULT_MS, left);
    if (ms < 1500) { if (a) a.aiTimedOut = true; const e = new Error('AI time budget used up'); auditAi(model, purpose, null, 0, e); throw e; }
    let out, timer;
    const fmt = input && input.__fmt;
    if (fmt) { input = { ...input }; delete input.__fmt; }
    const t1 = Date.now();
    if (a && !a.aiFirst) a.aiFirst = t1;
    try {
        const run = Promise.resolve(env.AI.run(model, input));
        run.catch(() => {}); // 逾時後才回來的錯不要變成沒人接的錯
        out = await Promise.race([run, new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`AI timeout ${ms}ms`)), ms); })]);
    } catch (e) {
        if (/AI timeout/.test(e && e.message) && a) a.aiTimedOut = true;
        // Responses 格式很快就被拒（不是逾時、不是額度）：之後改用舊格式
        else if (fmt === 'responses' && !/cap reached/.test(e && e.message) && Date.now() - t1 < 5000) gptOssLegacy = true;
        auditAi(model, purpose, null, 0, e, Date.now() - t1); throw e;
    } finally { clearTimeout(timer); }
    const took = Date.now() - t1;
    try {
        const u = (out && out.usage) || {};
        const key = aiUsageKey();
        const cur = await kvGetJson(env, key, { calls: 0, neurons: 0, tokens: 0 });
        cur.calls += 1;
        const rate = AI_RATES[model];
        const byTokens = rate && (Number(u.prompt_tokens) || Number(u.input_tokens) || Number(u.completion_tokens) || Number(u.output_tokens))
            ? ((Number(u.prompt_tokens) || Number(u.input_tokens) || 0) * rate[0] + (Number(u.completion_tokens) || Number(u.output_tokens) || 0) * rate[1]) / 1e6 : 0;
        const used = Number(u.neurons) || byTokens || AI_EST_NEURONS;
        auditAi(model, purpose, u, used, null, took);
        cur.neurons += used;
        cur.tokens += Number(u.total_tokens) || 0;
        if (model !== AI_MODEL) cur.chatBig = (cur.chatBig || 0) + 1;
        const tripped = cur.neurons >= AI_STOP_NEURONS && !cur.stopped;
        if (tripped) cur.stopped = new Date().toISOString();
        await env.BALL_KV.put(key, JSON.stringify(cur), { expirationTtl: 86400 * 3 });
        if (tripped) await pushToAdmin((scope() && scope().raw) || env, `🤖 今天的 AI 免費額度快用完了（約 ${Math.round(cur.neurons)} / ${AI_FREE_NEURONS.toLocaleString('en-US')}），我先把群組和私訊的 AI 都停了，明天早上 8 點自動恢復。固定的咒語照常可以用。`);
    } catch (e) { /* 記不到不影響回覆 */ }
    return out;
}

async function aiUsageText(env) {
    const cur = await kvGetJson(env, 'line_ai_usage:' + new Date().toISOString().slice(0, 10), { calls: 0, neurons: 0, tokens: 0 });
    const per = cur.calls ? cur.neurons / cur.calls : 25;
    const left = Math.max(0, AI_STOP_NEURONS - cur.neurons);
    if (cur.neurons >= AI_STOP_NEURONS) return `🤖 球經今天用 AI ${cur.calls} 次，約 ${Math.round(cur.neurons)} / ${AI_FREE_NEURONS.toLocaleString('en-US')} neurons，已經到我設的 ${AI_STOP_NEURONS.toLocaleString('en-US')} 上限\n群組和私訊的 AI 都先停了，明天早上 8 點自動恢復；固定的咒語照常可以用`;
    const bigNote = cur.chatBig ? `\n聊天用大的模型 ${cur.chatBig} 次，其他是看懂 +1 的小模型` : '';
    return `🤖 球經今天用 AI ${cur.calls} 次，約 ${Math.round(cur.neurons)} / ${AI_FREE_NEURONS.toLocaleString('en-US')} neurons（${cur.tokens} tokens）\n到 ${AI_STOP_NEURONS.toLocaleString('en-US')} 我會自己先停 AI（不會用到要付錢的），還剩約 ${Math.round(left)}，大概還能回 ${Math.floor(left / per)} 次\n每天早上 8 點重算；這裡只算球經自己的用量${bigNote}`;
}

async function maybeToggleAi(env, event) {
    const t = String((event.message && event.message.text) || '').replace(/@可愛球經|\s+/g, '');
    if (/^(?:可愛)?(?:球經)?ai(?:用量|額度|token|tokens|剩多少|還剩多少)[?？]?$/i.test(t)) {
        if (!(await isAdmin(env, event.source && event.source.userId))) return `只有${await adminName()}可以看 AI 用量`;
        return aiUsageText(env);
    }
    const m = t.match(/^(?:可愛)?(?:球經)?(開啟|打開|關閉|關掉)ai(?:小幫手)?$/i);
    if (!m) return null;
    const userId = event.source && event.source.userId;
    if (!(await isAdmin(env, userId))) return `只有${await adminName()}可以開關 AI 小幫手`;
    const id = chatIdOf(event);
    const chats = await kvGetJson(env, KV_AI_CHATS, {});
    if (/開啟|打開/.test(m[1])) {
        if (!env.AI) return 'AI 還沒接上（Cloudflare 的 AI 設定還沒部署），先不能開';
        chats[id] = true;
        await kvPutJson(env, KV_AI_CHATS, chats);
        return '🤖 AI 小幫手開了：規則看不懂的訊息，我會試著理解，回覆前面會寫「我理解成…」，不對就照原本的指令再打一次';
    }
    delete chats[id];
    await kvPutJson(env, KV_AI_CHATS, chats);
    return 'AI 小幫手關掉了，回到只認固定說法';
}

const VAGUE_AGREE_RE = /^(我也是|我也要|我也|我可以|我也可以|同上|一樣|\+0|好想打.*|想打球?|好啊|好喔|好呀|可以啊?|真的|對啊)[!！~～。.]*$/;
// 標到別人（@CC）的話是在跟那個人說話：不算說話的人自己 +1／-1，除非明確講到自己（「@CC 我今天會到」）。
// 叫人來聊天、進群、看訊息的話，不管有沒有標人，都不算報名或取消。標了別人又是在問（「@CC 你要來嗎」）也不算。
function mentionsOthers(msg) {
    const ms = (msg && msg.mention && msg.mention.mentionees) || [];
    return ms.some(m => !m.isSelf);
}
const AI_NOT_SIGNUP_RE = /聊天|聊聊|聊一下|聊個|進群|加群|入群|加入群組|看(一下)?(訊息|群|上面|這)|回(一下)?訊息|已讀/;
const AI_SIGNUP_WORD_RE = /打球|來打|要打|\+\s*\d|報名|取消|不打|不去|不來/;
const AI_ASK_OTHER_RE = /[?？]|嗎|呢$|要不要|來不來|去不去|打不打|會不會|能不能|可不可以/;
function aiIntentBlocked(msg, text, intent) {
    const act = intent && intent.action;
    // 改時間：原句要講明幾點，AI 不能從「晚一點簽」「晚一點打電話」自己猜一個時間（韋伶 12-28）
    if (act === 'move') return !/\d/.test(normalizeClock(String(text || ''))) && !/[一二三四五六七八九十兩]+\s*點/.test(String(text || ''));
    if (!['plus', 'minus', 'proxy_plus', 'proxy_minus'].includes(act)) return false;
    const t = String(text || '');
    // 寫了星期幾、日期（「本週打球改週三或週四」）：規則看得懂的已經記了，AI 不能自己猜是今天（韋伶 12-29）
    if (dayExprsIn(t.normalize('NFKC')).length) return true;
    // 「我不行」「我不行了」：規則已經問過或當聊天，AI 不能自己當成 -1
    { const c = t.normalize('NFKC').replace(/@\S+/g, '').replace(/\s+/g, ''); if (NOT_OK_ONLY_RE.test(c) || NOT_OK_CHAT_RE.test(c) || LEAVE_ONLY_RE.test(c)) return true; if (/請假/.test(c) && !/不打|不去|不來|-1|取消/.test(c)) return true; }
    const others = mentionsOthers(msg) || /@(?!可愛球經)\S/.test(t);
    const rest = t.replace(/@\S+/g, ' ');
    if (AI_NOT_SIGNUP_RE.test(t) && !AI_SIGNUP_WORD_RE.test(rest)) return true; // 叫人來聊天、看訊息
    // 「幫我加時段」「幫我加場地」「幫我加一下」：AI 把「時段」當人名幫他報名（韋伶 12-27）
    if ((act === 'proxy_plus' || act === 'proxy_minus') && (intent.names || []).length && intent.names.every(x => CASUAL_NOT_NAME_RE.test(String(x).trim()))) return true;
    if (!others) return false;
    if (AI_ASK_OTHER_RE.test(rest)) return true;                                  // 問別人要不要來
    if ((act === 'plus' || act === 'minus') && !/我|本人|自己/.test(rest)) return true; // 在跟別人說話，不是自己要來
    return false;
}
async function aiFallback(env, event, text) {
    if (!env.AI || !text || text.length < 2 || text.length > 60 || /https?:\/\//.test(text)) return null;
    if (!/[A-Za-z\u4e00-\u9fff]/.test(text)) return null;
    if (VAGUE_AGREE_RE.test(text.replace(/\s+/g, ''))) return null; // 附和、說想打，不算報名（之前就決定「我也要」「我可以」不算 +1）
    if (isCardBorrowTalk(text)) return null; // 借卡、句子裡的搶場：不讓 AI 變成報名、取消、改時間
    const id = chatIdOf(event);
    if (!id || !(await kvGetJson(env, KV_AI_CHATS, {}))[id]) return null;
    let intent;
    try {
        const out = await aiRun(env, {
            messages: [{ role: 'system', content: AI_PROMPT }, { role: 'user', content: text }],
            max_tokens: 200, chat_template_kwargs: { enable_thinking: false },
        }, AI_MODEL, 'intent');
        let c = out && (out.response ?? (out.choices && out.choices[0] && out.choices[0].message && out.choices[0].message.content));
        if (typeof c !== 'string') c = JSON.stringify(c || {});
        const j = c.match(/\{[\s\S]*\}/);
        intent = j ? JSON.parse(j[0]) : null;
    } catch (e) {
        console.log('ai failed', e && e.message);
        return null;
    }
    // 程式再擋一次（韋伶 12-27：「@CC 來跟球經聊天」被小模型當成 +1）
    if (aiIntentBlocked(event.message, text, intent)) return null;
    // 打電話約場地的時間過了（今天的名單鎖住）：AI 不碰名單，只有按鈕和固定寫法才算（韋伶 12-28）
    if (intent && ['plus', 'minus', 'proxy_plus', 'proxy_minus', 'move', 'notice'].includes(intent.action) && await lockedToday(env)) return null;
    const canon = intentToCommand(intent);
    if (!canon) return null;
    const isDm = !(event.source && (event.source.groupId || event.source.roomId));
    // 私訊裡 AI 不幫忙生通知（私訊的通知會排到丹尼斯，容易排錯團）
    if (isDm && canon === '生通知') return '通知要在那團的群組裡打「生通知」，私訊裡不幫忙排';
    const msg = event.message;
    const reply = await handleLineEventCore(env, { ...event, message: { ...msg, id: msg.id ? `${msg.id}_ai` : msg.id, text: canon } });
    const lead = `🤖 我理解成「${canon.replace(/\n/g, '，')}」`;
    if (!reply) {
        // 有名字卻沒辦到：直接說哪個名字名單上找不到（韋伶 12-27：她打的就是指令，「請用指令再打一次」會讓人困惑）
        const names = (Array.isArray(intent && intent.names) ? intent.names : []).map(n => String(n).trim()).filter(n => n && n !== '我');
        let miss = [];
        if (names.length) { const players = await loadSitePlayers().catch(() => []); miss = names.filter(n => !findPlayersByName(n, players || [], null).matches.length); }
        return miss.length ? `${lead}，但名單上找不到「${miss.join('」「')}」` : `${lead}，但沒辦到`;
    }
    return Array.isArray(reply) ? [`${lead}\n${reply[0]}`, ...reply.slice(1)] : `${lead}\n${reply}`;
}

// AI 的結果只能變成這幾種固定指令，名字和時間都要過一次檢查
function intentToCommand(it) {
    if (!it || typeof it !== 'object') return null;
    const names = (Array.isArray(it.names) ? it.names : []).map(n => String(n).replace(/[+\-＋－,，、\n\r]/g, '').trim())
        .filter(n => n && n.length <= 12).slice(0, 8);
    const tmr = it.day === 'tomorrow' ? '明天' : '';
    const time = /^\d{1,2}:\d{2}$/.test(String(it.time || '')) ? it.time : null;
    switch (it.action) {
        case 'plus': return `${tmr}+1`;
        case 'minus': return `${tmr}-1`;
        case 'proxy_plus': return names.length ? (names.length === 1 && names[0] === '我' ? `${tmr}+1` : `${names.join(' ')} ${tmr}+1`) : null;
        case 'proxy_minus': return names.length ? names.map(n => n === '我' ? `${tmr}-1` : `${n}${tmr}-1`).join('，') : null;
        case 'list': return '名單';
        case 'notice': return '生通知';
        case 'move': return time ? (names.length && !(names.length === 1 && names[0] === '我') ? `${names.join(' ')} 改 ${time}` : `改${time}`) : null;
        default: return null;
    }
}

async function handleLineEventCore(env, event) {
    // bot 被加進群組：簡單打招呼（回覆不算額度）
    if (event.type === 'join') {
        return joinGreeting();
    }
    if (event.type !== 'message' || !event.message) return null;
    const msg = event.message;
    const userId = event.source && event.source.userId;
    const groupId = event.source && (event.source.groupId || event.source.roomId);

    // 先把這則訊息記下來，之後有人回覆它時才查得到
    if (msg.id && userId) {
        // 文字也記一點（200 字內），AI 才看得懂別人「回覆」的是哪一句；同一筆寫入，不多花額度
        const text = msg.type === 'text' ? String(msg.text || '').slice(0, 200) : undefined;
        // 表情貼也記下（em），之後有人回覆它打「算+1」才知道是哪一個；ev 表示這則是看得懂表情貼之後記的
        const emo = msg.type === 'text' && msg._emoDone ? { ev: 1, ...(msg._emo ? { em: msg._emo.slice(0, 8) } : {}), ...(msg._emoOnly ? { eo: 1 } : {}) } : {};
        await env.BALL_KV.put(`line_msg:${msg.id}`, JSON.stringify({ id: msg.id, userId, type: msg.type, packageId: msg.packageId, stickerId: msg.stickerId, text, ...emo }), { expirationTtl: MSG_TTL });
    }

    // 整則只有表情貼：登記過的算報名（跟貼圖一樣），沒登記的不出聲
    if (msg.type === 'text' && msg._emoOnly) {
        const stickers = await kvGetJson(env, KV_STICKERS, []);
        const n = userId ? emojiCount(stickers, msg._emo) : 0;
        if (!n) {
            // 後台「貼圖」頁列得出最近傳過、還沒設定的表情貼（只有一種、有編號的才列）
            const a = auditStore.getStore(), one = emojiPicked(msg._emo);
            if (a && groupId && env.SCOPE !== 'group' && one.length === 1 && one[0].p) a.stk = { p: EMOJI_PKG + one[0].p, s: one[0].e };
            return null;
        }
        let sday = await plusDayOf(env, event, '');
        if (sday === 'ask') {
            const tmr = addDays(taipeiToday(), 1);
            if (n > 1 || !(await userSignedOn(env, userId, tmr))) return await askWhichDay(env, event, userId, { emoji: msg._emo, msgId: msg.id }, false);
            sday = null;
        }
        if (sday && !scope().forceDay) await noteTmrCall(env, event, '', sday);
        if (n > 1) return await startPlusN(env, userId, groupId, msg.id, n, sday, 'emoji');
        const res = await addSignup(env, { userId, groupId, msgId: msg.id, via: 'emoji', date: sday });
        return joinLines(signupConfirm(res), sday ? null : await unbanSelfHead(env, userId), await whoAskLine(env, userId, res));
    }

    if (msg.type === 'sticker') {
        const stickers = await kvGetJson(env, KV_STICKERS, []);
        const st = userId && stickers.find(s => s.packageId === msg.packageId && s.stickerId === msg.stickerId);
        if (st) {
            // 登記成 +2、+3 的貼圖：跟打「+2」一樣，再問要幫誰報名
            // 剛有人喊明天+1：貼圖也先問今天還是明天（已經報了明天的人就是今天）
            let sday = await plusDayOf(env, event, '');
            if (sday === 'ask') {
                const tmr = addDays(taipeiToday(), 1);
                if ((st.count || 1) > 1 || !(await userSignedOn(env, userId, tmr))) return await askWhichDay(env, event, userId, { sticker: { packageId: msg.packageId, stickerId: msg.stickerId }, msgId: msg.id }, false);
                sday = null;
            }
            if (sday && !scope().forceDay) await noteTmrCall(env, event, '', sday);
            if ((st.count || 1) > 1) return await startPlusN(env, userId, groupId, msg.id, st.count, sday, 'sticker');
            const res = await addSignup(env, { userId, groupId, msgId: msg.id, via: 'sticker', date: sday });
            return joinLines(signupConfirm(res), sday ? null : await unbanSelfHead(env, userId), await whoAskLine(env, userId, res));
        }
        // 後台「貼圖」頁列得出最近傳過、還沒設定的：只記哪一張、哪一團，不記誰傳的（存在 Monitor，不用 KV）
        const a = auditStore.getStore();
        if (a && groupId && env.SCOPE !== 'group' && msg.stickerId) a.stk = { p: String(msg.packageId || ''), s: String(msg.stickerId) };
        return null;
    }
    if (msg.type !== 'text') return null;

    let text = String(msg.text || '').trim();
    // 「我+1，冠勳也+1」：一則裡好幾段報名，一段一段處理再一起回
    // 「週三+1，週四+1」「週三週四+1」：一天一段（韋伶 12-29「一週內都記」）
    const daySegs = daySplitSegs(text);
    const segs = daySegs || text.split(/[，,；;。\n]+/).map(t => t.trim()).filter(Boolean);
    if (daySegs || (segs.length >= 2 && segs.length <= 6 && !/\d{1,2}[:：]\d{2}/.test(text) && segs.every(t => /(\+1|＋1|\+\+|-1|－1)\s*$/.test(t)))) {
        const out = [];
        for (let i = 0; i < segs.length; i++) {
            const r = await handleLineEventCore(env, { ...event, message: { ...msg, id: msg.id ? `${msg.id}_${i}` : msg.id, text: segs[i] } });
            if (r) out.push(r);
        }
        return out.length ? out.join('\n') : null;
    }
    // 網站「貼到群組，大家一起換」貼來的：一行一個人，有的「名字 改 19:00」、有的「名字-1」（韋伶 12-29）
    // 改時間那幾行本來就能一起看懂；混了 -1 的，先把 -1 那幾行當一則跑、再把改時間那幾行當一則跑
    const lines = text.split(/\n+/).map(t => t.trim()).filter(Boolean);
    if (lines.length >= 2 && lines.length <= 12) {
        const isMinus = t => /^[^:：+\-\s][^:：+]{0,29}?(?:-1|－1)$/.test(t);
        const isMove = t => !isMinus(t) && /^[^:：+\-\s][^:：+]{0,29}?改\s*\d{1,2}[:：]\d{2}$/.test(t);
        const minus = lines.filter(isMinus), moves = lines.filter(isMove);
        if (minus.length && moves.length && minus.length + moves.length === lines.length) {
            const r1 = await handleLineEventCore(env, { ...event, message: { ...msg, id: msg.id ? `${msg.id}_m0` : msg.id, text: minus.join('\n') } });
            // -1 的人先從存好的通知拿掉（改時間那則會重寫通知，之後就不會再自動排一次）
            const sc = scopeStore.getStore();
            if (sc && sc.signupTouched && sc.signupTouched.size) {
                if (!sc.signupChanges) sc.signupChanges = [];
                await autoPlaceRun(env, [...sc.signupTouched], () => false).catch(e => auditErr('autoplace', e));
                sc.signupTouched.clear();
            }
            const r2 = await handleLineEventCore(env, { ...event, message: { ...msg, id: msg.id ? `${msg.id}_m1` : msg.id, text: moves.join('\n') } });
            const a1 = [].concat(r1 || []), a2 = [].concat(r2 || []);
            if (!a1.length) return r2;
            if (!a2.length) return r1;
            // -1 的那句接在改時間那則的第一段前面（整份通知那則不動）
            return typeof a2[0] === 'string' && typeof a1[a1.length - 1] === 'string'
                ? [...a1.slice(0, -1), a1[a1.length - 1] + '\n' + a2[0], ...a2.slice(1)] : [...a1, ...a2];
        }
    }
    let compact = text.replace(/\s+/g, '').replace(/＋/g, '+').replace(/[１1]/g, '1').replace(/－/g, '-')
        // 「+一」「加一」「加1」「減一」也算：結尾的中文數字換成阿拉伯數字
        .replace(/(?:\+|加)([一二三四五])$/, (m, c) => '+' + ('一二三四五'.indexOf(c) + 1)).replace(/加([1-9])$/, '+$1')
        .replace(/(?:-|減)一$/, '-1').replace(/減1$/, '-1')
        // 只打一個「+」（或「奧斯卡+」）也算 +1；「++」照舊
        .replace(/(^|[^+])\+$/, '$1+1');
    // 「十1」：注音／手寫把「+」打成國字「十」（UC 12-30「以倫 今天 十1」）。前面是自己（空的、我、今天…）
    // 或全部是名單上的名字才算 +1；其他（「這題選十1」「加十1分」）照舊當聊天
    if (/(^|[^一二三四五六七八九十零兩百千0-9])十[1-9]$/.test(compact) && await tenPlusOk(text)) {
        compact = compact.replace(/十([1-9])$/, '+$1');
        text = text.replace(/十\s*([1１-９1-9])\s*$/, '+$1');
    }
    // 「+1 會晚到」「+1!!」「+1+1」「-1 抱歉」：+1／-1 後面的附註不影響報名（問句不算）
    let remark = '';
    const tailM = compact.match(/^(.*?(?:\+1|\+\+|-1))((?:\+1)+|[^0-9+\-][^+\-]{0,14})$/);
    if (tailM && !/[嗎?？誰幾]/.test(tailM[2])) { remark = tailM[2]; compact = tailM[1]; }
    // 「+1 週四」：日子寫在後面也算那天
    if (remark && dayExprsIn(remark).length === 1 && !dayExprsIn(compact).length) { const e = dayExprsIn(remark)[0][0]; compact = e + compact; remark = remark.replace(e, ''); }

    // 14:00 後「重新生通知」先問過，2 分鐘內回「確定」才整份重排（韋伶 12-27「好」）
    if (groupId && CLEAR_YES_RE.test(compact)) {
        const rp = await kvGetJson(env, RENOTICE_PENDING_KEY, null);
        if (rp && Date.now() - Date.parse(rp.at) < 2 * 60 * 1000 && rp.day === taipeiToday()) {
            await env.BALL_KV.delete(RENOTICE_PENDING_KEY);
            if (!scope().club && !(await isAdmin(env, userId))) return `只有${await adminName()}可以重新生通知`;
            return await buildNotice(env, true);
        }
    }
    // 私訊打生通知、生明天通知、重新生通知：只給預覽，不存、不排人頭卡、不記點（韋伶 12-28「要，改成預覽」）
    if (!groupId) {
        const dn = dmNoticeKind(compact);
        if (dn) return await dmNoticePreview(env, dn.tmr, dn.fresh);
    }
    // 「今天全部取消」「明天全部取消」：先問確定、清掉後 30 分鐘內可以「復原名單」
    const clearReply = await maybeClearList(env, groupId, compact);
    if (clearReply) return clearReply;
    // 「生明天通知」：真的排明天的通知（過了半夜就是當天的通知）；人頭卡先排不記點，當天打「生通知」才記點
    const tmrAsk = tomorrowNoticeAsk(compact);
    if (tmrAsk) {
        if (tmrAsk === 'show') {
            const n = await kvGetJson(env, noticeKey(addDays(taipeiToday(), 1)), null);
            return n ? `📅 明天（${fmtMD(addDays(taipeiToday(), 1))}）的通知：\n` + await inScope({ ...scope(), today: addDays(taipeiToday(), 1) }, () => renderNotice(n.head || [], n.slots || {}, n.courts || {})) : '明天的通知還沒排，打「生明天通知」就會照報名明天的人排';
        }
        if (tmrAsk === 'fresh' && !scope().club && !(await isAdmin(env, userId))) return `只有${await adminName()}可以重新生通知`;
        return await buildTomorrowNotice(env, tmrAsk === 'fresh');
    }
    // 隨口說「幫我加小明」：先問報名還是加名單（韋伶 12-27）；回答也在這裡接
    const casual = await maybeCasualAdd(env, event, groupId, userId, text, compact);
    if (casual) return casual;
    // 「加入球員 CK55677 朋佳佳 佳佳 193」：加進名單；少了什麼就問，回了再加
    const addReply = await maybeAddPlayer(env, groupId, userId, text);
    if (addReply) return addReply;
    // 回答「改今天還是明天？」
    const whichDay = userId && compact.match(/^(?:改)?(今天|明天)(?:的)?(?:啦|喔|哦|!|！)?$/);
    if (whichDay) {
        const pend = await kvGetJson(env, `line_resched_pending:${userId}`, null);
        if (pend && Date.now() - Date.parse(pend.at) < 3 * 60 * 1000) {
            await env.BALL_KV.delete(`line_resched_pending:${userId}`);
            const r = await reschedOnDay(env, userId, pend.text, whichDay[1] === '明天' ? 'tmr' : 'today', false);
            return r || `${whichDay[1]}的通知裡沒辦法這樣改，請再打一次`;
        }
    }

    // 回答「要報今天還是明天？」（跟著別人喊明天時問的）
    if (userId) {
        const dayAns = await maybeDayAnswer(env, event, userId, compact);
        if (dayAns) return dayAns;
    }
    // 團主回新球員的英文名
    const engReply = userId ? await maybeSetEnglishName(env, userId, text) : null;
    if (engReply) return engReply;

    // 記點類指令（原本的功能）
    // 丹尼斯球友私訊記點、取消記點：照算一次但不存，真的會改的話請他到群組打
    if (!groupId && dmBanWord(text) && await memberDmOf(env, event)) {
        const r = await handleLineCommand({ ...env, BALL_KV: dryKV(env.BALL_KV) }, text);
        if (r !== null) return DM_NO_CHANGE_TEXT(dmBanWord(text));
    }
    const banReply = await handleLineCommand(env, text);
    if (banReply !== null) return banReply;

    // 有人在群組貼自己改好的名單（時段 + 卡號）：照那份更新今天的安排和人頭卡記點
    if (/\n/.test(text) && /\d{1,2}[:：]\d{2}/.test(text)) {
        const site = await loadSiteData();
        const parsed = site.players.length ? parseScheduleText(text, site.times.length ? site.times : cfg().times, site.players) : null;
        // 丹尼斯球友私訊貼名單：不換掉丹尼斯的名單、不加新球員，請他貼到群組（韋伶 12-28「要，也改」）
        if (parsed && !groupId && await memberDmOf(env, event)) return DM_NO_PASTE_TEXT;
        if (parsed && pastedListDay(text) === 'tmr') {
            // 名單最上面寫明天（網站「明天」那份複製來的）：算明天的名單，人頭卡明天打「生通知」才記點
            const e = { ...env, BALL_KV: noBanKV(env.BALL_KV) };
            listHandled();
            const r = await inTomorrow(() => adoptSchedule(e, parsed, site.players, userId, { banLater: true, say: listSay(msg, groupId), tmr: true }));
            if (!r) return null;
            const s = String(r).replace(/今天/g, '明天');
            return /^明天的名單換好了/.test(s) ? '📅 ' + s : '📅 收到明天的名單。' + s.replace(/^收到新名單。/, '');
        }
        if (parsed) { listHandled(); return await adoptSchedule(env, parsed, site.players, userId, { say: listSay(msg, groupId) }); }
        // 明明是名單（兩個以上時段、兩行以上卡號）卻有一行看不懂：說是哪一行、名單沒換，免得大家以為收了
        if (!parsed && groupId && site.players.length && looksLikeList(text)) {
            const why = {};
            parseScheduleText(text, site.times.length ? site.times : cfg().times, site.players, why);
            // 時段那行本身讀不懂（例如場地寫了五面）：整行被當成說明略過，也要說
            if (!why.line) why.line = String(text).split(/\r?\n/).map(l => l.trim()).find(l => /^\d{1,2}[:：]\d{2}(?!\d)/.test(l) && !SLOT_HEADER_RE.test(l));
            if (why.line) return `這份名單有一行我看不懂：「${why.line.slice(0, 30)}」，所以名單沒有換。改好再貼一次就好`;
        }
    }

    if (GAME_ON_Q_RE.test(compact)) return await gameOnAnswer(env);
    if (TOMORROW_LIST_RE.test(compact)) return await lineListSignups(env, addDays(taipeiToday(), 1));
    if (LIST_SIGNUPS_RE.test(compact)) return await lineListSignups(env);
    // 「週四名單」「12/31 幾個人」：那天報了誰（一週內）
    if (dayExprsIn(compact).length === 1) { const dl = await dayListAsk(env, compact); if (dl) return dl; }
    // 別的球團：「功能」是短選單，細項打「人頭卡說明」這類；全部指令打「全部功能」
    { const ch = clubHelpReply(compact); if (ch) return ch; }
    if (HELP_RE.test(compact)) return helpAllCard();
    const howto = howToAnswer(compact);
    if (howto) return howto;
    if (THANKS_RE.test(compact) && !/^(可愛)?球經$/.test(compact)) return cuteThanks(compact);
    // 今天不成團：當天人頭卡不記點（已經記的取消）；「恢復成團」再記回去
    if (!groupId && (RESTORE_GAME_RE.test(compact) || isNoGameMessage(compact)) && await memberDmOf(env, event)) return DM_NO_CHANGE_TEXT(RESTORE_GAME_RE.test(compact) ? '恢復成團' : '今天不成團');
    if (RESTORE_GAME_RE.test(compact)) return (await setNoGame(env, false)).reply;
    if (isNoGameMessage(compact)) return (await setNoGame(env, true)).reply;
    // 生通知：大家都可以；重新生通知（全部重排）只有團主可以
    if (/^(生通知|產生通知|排名單|排通知|生名單)$/.test(compact)) return await buildNotice(env, false);
    if (/^重新生通知$/.test(compact)) {
        // 別的球團沒有團主，大家都可以重新生通知
        if (!scope().club && !(await isAdmin(env, userId))) return `只有${await adminName()}可以重新生通知`;
        // 14:00（打電話訂場地）之後、今天已經排過人：先問，回「確定」才重排；14:00 前照舊直接排
        const saved = await kvGetJson(env, noticeKey(taipeiToday()), null);
        const hasPeople = saved && ([...Object.values(saved.slots || {}).flat(), ...(saved.head || [])].length > 0);
        if (groupId && hasPeople && pastBookingTime() && !(scope().flags || {}).tap) {
            await env.BALL_KV.delete(CLEAR_PENDING_KEY); // 一次只等一件事的「確定」
            await env.BALL_KV.put(RENOTICE_PENDING_KEY, JSON.stringify({ day: taipeiToday(), at: new Date().toISOString() }), { expirationTtl: 300 });
            return `${cfg().bookingTime} 場地應該已經訂好了，真的要全部重排嗎？2 分鐘內回「確定」才會排（只想加人或改時間，打「生通知」或「名字 改 幾點」就好）`;
        }
        return await buildNotice(env, true);
    }
    // 別的球團：「配8個人頭 從19:00」今天用幾張人頭卡、從幾點開始；「取消人頭」回到預設
    if (scope().club) {
        const hr = await maybeHeadsCommand(env, compact);
        if (hr) return hr;
    }

    // 借卡約場「韋伶 換卡 裕生」「韋伶 換回」
    const swapReply = await maybeSwapCard(env, groupId, userId, text);
    if (swapReply) return swapReply;

    // 已經排進通知的人說時間不行／要晚一點／改幾點 → 幫他重排（今天和明天都有通知時，看要改哪一天）
    const isLynnDm = !groupId && await isSuperAdmin(scope().raw || env, userId);
    let resched = null;
    if (!isLynnDm && !groupId && await memberDmOf(env, event)) {
        // 丹尼斯球友私訊改時間：照算一次但不存，會改到的話請他到群組打
        const dry = { ...env, BALL_KV: dryKV(env.BALL_KV) };
        const r = await inScope({ ...scope(), preview: true }, () => maybeRescheduleAnyDay(dry, userId, text, event));
        if (r) resched = DM_NO_CHANGE_TEXT('改時間');
    } else if (!isLynnDm) resched = await maybeRescheduleAnyDay(env, userId, text, event);
    if (resched) return resched;

    // 團主配對：私訊 bot 打「Anders€n=冠勳」，可以一次很多行（左邊 LINE 名字，右邊網站上的名字）
    if (/[=＝]/.test(text) && await isAdmin(env, userId)) {
        const out = await adminPairLines(env, text);
        if (out) return out;
    }
    if (/^(誰還沒對應|還沒對應|沒對應)$/.test(compact)) {
        if (!(await isAdmin(env, userId))) return null;
        return (await unknownList(env, !!(event.source && (event.source.groupId || event.source.roomId)))) || '大家都對應好了👍';
    }

    // 球團：剛被問「你是誰」的人回名字
    const whoReply = await maybeWhoAnswer(env, userId, text);
    if (whoReply) return whoReply;

    // 我是 韋伶／我是 CK17671：只有對得到一位球員時才處理，「我是說…」這種聊天不理
    const bindMe = text.match(/^我是\s*(\S{1,10})$/);
    // 私訊不能認領球員：任何人都能加球經好友，只有在球團的群組裡說才算（避免陌生人冒認後私訊改到真的資料）
    if (bindMe && userId && !groupId) return '要在球團的 LINE 群組裡打「我是 名字」，我才能確認你是團員喔';
    if (bindMe && userId) {
        const { cards, lines, sound } = resolveTargets(bindMe[1], await loadSitePlayers(), await loadPinyin());
        if (cards.length === 1) return await bindLineUser(env, userId, cards[0], false, sound[cards[0]]);
        if (lines.length && /有 \d+ 位/.test(lines[0])) return lines[0];
    }
    // 別團：明明白白的「我是 小明」（我是後面空一格、一個名字）對不到人：說要先去設定頁（韋伶 12-27「第一次報名打我是xxx 要提醒要先去設定頁設定才對的上」）
    // 「我是說…」「我是學妹」（沒空格）這種聊天照舊不出聲
    if (bindMe && userId && groupId && scope().club && /^我是\s+\S/.test(text) && !IAM_CHAT_RE.test(bindMe[1])) {
        const name = bindMe[1];
        const empty = !(await loadSitePlayers().catch(() => [])).length;
        const msgText = empty ? `這團還沒有球員名單，先到設定頁填好，再打一次「我是 ${name}」` : `名單上找不到「${name}」，先到設定頁加進去，或打名單上的名字`;
        return setupCard(msgText, empty ? '要先設定名單' : '名單上找不到');
    }

    // 用「回覆」登記貼圖：大家都可以（登記錯了，任何人回覆那張貼圖打「取消貼圖」就好）
    if (msg.quotedMessageId && /^(算\+[1-5]|算開團|取消貼圖|取消表情貼)$/.test(compact)) {
        const quoted = await kvGetJson(env, `line_msg:${msg.quotedMessageId}`, null);
        if (!quoted) return '找不到你回覆的那則訊息（bot 只記得加入後的最近訊息），請回覆比較新的訊息';
        if (quoted.type === 'text' && (quoted.em || (!quoted.ev && /\([^()\n]{1,24}\)/.test(quoted.text || '')))) return await registerEmoji(env, quoted, compact, groupId);
        if (quoted.type !== 'sticker') return '要長按「貼圖」或「表情貼」回覆才能登記喔';
        const stickers = await kvGetJson(env, KV_STICKERS, []);
        const same = s => s.packageId === quoted.packageId && s.stickerId === quoted.stickerId;
        if (/^取消/.test(compact)) {
            if (!stickers.some(same)) return '這張貼圖本來就沒有登記';
            await kvPutJson(env, KV_STICKERS, stickers.filter(s => !same(s)));
            return '已取消，這張貼圖不再算 +1';
        }
        const count = compact === '算開團' ? 1 : Number(compact.slice(-1));
        const old = stickers.find(same);
        if (old && (old.count || 1) === count) return `這張貼圖已經登記過了（算 +${count}）`;
        if (old) {
            if (count > 1) old.count = count; else delete old.count;
            await kvPutJson(env, KV_STICKERS, stickers);
            return `改好了，以後這張貼圖算 +${count} ✨`;
        }
        stickers.push(count > 1 ? { packageId: quoted.packageId, stickerId: quoted.stickerId, count } : { packageId: quoted.packageId, stickerId: quoted.stickerId });
        await kvPutJson(env, KV_STICKERS, stickers);
        const undo = '（登記錯了就回覆它打「取消貼圖」）';
        if (count > 1) return `已登記，以後傳這張貼圖算 +${count}，我會問另外 ${count - 1} 位是誰 ✨${undo}`;
        // 被回覆的那張貼圖本身也算報名
        await addSignup(env, { userId: quoted.userId, groupId, msgId: quoted.id, via: 'sticker' });
        return (compact === '算開團' ? '已登記，以後傳這張貼圖開團的人算 +1' : '已登記，以後這張貼圖算 +1') + undo;
    }

    if (!userId) return null;
    // 剛問過「是要取消今天的報名嗎？」：本人下一句打「對」就取消；打了別的就不算了（之後的「對」不會誤取消）
    {
        const k = `minusask:${userId}`, pend = await chatMetaGet(env, event, k).catch(() => null);
        if (pend) {
            await chatMetaSet(env, event, k, null, 1).catch(() => {});
            if (MINUS_YES_RE.test(compact) && pend.asked === taipeiToday()) {
                const d = pend.day === taipeiToday() ? null : pend.day;
                if (d && d !== addDays(taipeiToday(), 1)) return null;
                const n = await removeSignup(env, userId, d);
                return n ? await minusConfirm(env, n, await nameOfUser(env, userId, groupId), d) : null;
            }
        }
    }
    // 剛剛喊 +2、+3 的人，下一則打的名字就是要幫報名的人
    if (!/[+-]/.test(compact)) {
        const plusReply = await handlePlusNames(env, userId, groupId, msg.id, text, compact);
        if (plusReply) return plusReply;
    }
    // 明確說「明天」才算明天的報名：明天+1、我明天也+1、宇溢明天+1、明天打球嗎、明天-1（0 點換日不變）
    let day = null;
    let sc = compact;
    let dayExpr = null, saidToday = false;
    if ((compact.match(/明天/g) || []).length === 1 && /(\+[1-9２-９]|\+\+|-1|打)/.test(compact)) {
        day = addDays(taipeiToday(), 1);
        sc = compact.replace('明天', '');
    }
    // 「以倫今天+1」「以倫 今天 +1」「今天 小明 小華 +1」「以倫今天-1」：今天／今晚寫在名字旁邊也算今天，
    // 拿掉再找名字（UC 12-30，本來把「以倫今天」當成一個名字）。自己的（「今天+1」「我今天也+1」）照舊；
    // 名單上有人的名字就含這兩個字的不拆
    let todayWord = null;
    if (day === null && !dayExprsIn(compact).length && !/明天|明日/.test(compact)) {
        const tw = compact.match(/今天|今晚|今日/g) || [];
        if (tw.length === 1) {
            const rest = compact.replace(tw[0], '').replace(/^的/, '');
            const sm = rest.match(/^(.*?)(\+[1-9２-９]|\+\+|-1)$/);
            if (sm && !SELF_FILLER_RE.test(sm[1]) && !SELF_MINUS_FILLER_RE.test(sm[1])) {
                const players = await loadSitePlayers().catch(() => []);
                const low = compact.toLowerCase();
                if (!players.some(p => playerNameTokens(p).some(t => t.includes(tw[0]) && low.includes(t)))) {
                    todayWord = tw[0]; sc = rest; saidToday = true;
                }
            }
        }
    }
    // 「週四+1」「12/31+1」「小明 週四+1」「週四打球嗎」：一週內的那天（韋伶 12-29「一週內都記」）；只有一個日子、而且去掉日子是報名的樣子才算
    if (day === null && !todayWord && dayExprsIn(compact).length === 1) {
        const dd = await dayExprOf(compact);
        const rest = dd ? compact.replace(dd.expr, '').replace(/^的/, '') : '';
        if (dd && rest && (/(\+[1-9２-９]|\+\+|-1)$/.test(rest) || NATURAL_PLUS_RE.test(rest) || OPENER_RE.test(rest))) {
            if (dd.bad) return dayBadText(dd);
            dayExpr = dd.expr; sc = rest;
            if (dd.diff === 0) saidToday = true; else day = dd.date;
            const st = scopeStore.getStore(); if (st) st.daySaid = true;
        }
    }
    // 沒寫哪天的 +1／-1：剛有人喊「明天+1」就先問（回答時 forceDay 指定那天）
    let askDay = false;
    const plusMinusLike = /(\+[1-9２-９]|\+\+|-1)$/.test(sc) || NATURAL_PLUS_RE.test(sc) || NATURAL_MINUS_RE.test(sc);
    if (plusMinusLike) {
        if (day === null && !saidToday) { const d = await plusDayOf(env, event, compact); if (d === 'ask') askDay = true; else day = d; }
        await noteTmrCall(env, event, saidToday ? '今天' : compact, day);
    }
    const tmrDay = addDays(taipeiToday(), 1);
    const askItem = { text, msgId: msg.id };
    const dayWord = day ? '明天' : '';
    // -1：取消自己今天（或明天）的報名
    if (/^(.*?)-1$/.test(sc) && SELF_MINUS_FILLER_RE.test(sc.replace(/-1$/, ''))) {
        if (askDay) {
            const [t, m] = [await userSignedOn(env, userId, taipeiToday()), await userSignedOn(env, userId, tmrDay)];
            if (t && m) return await askWhichDay(env, event, userId, askItem, true);
            if (m) day = tmrDay;
        }
        const n = await removeSignup(env, userId, day);
        return await minusConfirm(env, n, await nameOfUser(env, userId, groupId), day);
    }
    // 「我今天不打了」「我不去了」「今天請假」：有報名才幫他取消，沒報名就當聊天不回
    // 只打「我不行」：問一句要不要取消；「我不行了」「我不行啦」不出聲
    { const lv = compact.match(LEAVE_ONLY_RE); if (lv) return await askMinus(env, event, userId, groupId, lv[2] === '明天' ? tmrDay : day); }
    if (NOT_OK_CHAT_RE.test(sc)) return null;
    // 只回一句「不行」多半是在回別人的話：不出聲
    if (NOT_OK_ONLY_RE.test(sc)) return /^(我|今天|今晚|晚上)/.test(sc) ? await askMinus(env, event, userId, groupId, day) : null;
    if (NATURAL_MINUS_RE.test(sc)) {
        if (askDay) {
            const [t, m] = [await userSignedOn(env, userId, taipeiToday()), await userSignedOn(env, userId, tmrDay)];
            if (t && m) return await askWhichDay(env, event, userId, askItem, true);
            if (m) day = tmrDay;
        }
        const n = await removeSignup(env, userId, day);
        return n ? await minusConfirm(env, n, await nameOfUser(env, userId, groupId), day) : null;
    }
    // 富翔-1、富翔也-1：幫別人取消（誰報的都取消，跟幫人 +1 一樣大家都可以）
    const proxyOut = sc.match(/^(.+?)也?-1$/);
    if (proxyOut) {
        const rawName = proxyOut[1];
        if (rawName.length > 12 || !/[A-Za-z\u4e00-\u9fff]/.test(rawName)) return null;
        const players = await loadSitePlayers();
        const { matches, bySound } = findPlayersByName(rawName, players, await loadPinyin());
        if (matches.length > 1) {
            return `「${rawName}」有 ${matches.length} 位：${matches.map(p => `${p.label}（${fullNameOf(p)}）`).join('、')}，請改打中文名，例如「${String(matches[0].label).split(/\s+/)[0]}-1」`;
        }
        if (matches.length === 0) {
            return rawName.length + (todayWord ? todayWord.length : 0) <= 6 ? `名單裡找不到「${rawName}」，要幫誰 -1？請打網站上的名字` : null;
        }
        if (askDay) {
            const [t, m] = [await playerSignedOn(env, matches[0], taipeiToday()), await playerSignedOn(env, matches[0], tmrDay)];
            if (t && m) return await askWhichDay(env, event, userId, askItem, true);
            if (m) day = tmrDay;
        }
        const n = await removePlayerSignups(env, matches[0], day);
        return joinLines(await minusConfirm(env, n, shortName(matches[0].label), day), bySound ? `（「${rawName}」照讀音對到${fullNameOf(matches[0])}）` : null);
    }
    // +1 / ++ / 我也+1；開團問「打球嗎」「打球不？」的人也算 +1
    // 「晚到+1」「7點後+1」也是自己報名，不是幫一個叫「晚到」的人報
    const selfPrefix = /(\+1|\+\+)$/.test(sc) ? sc.replace(/(\+1|\+\+)$/, '') : null;
    const selfPlus = selfPrefix !== null && (SELF_FILLER_RE.test(selfPrefix) || LATE_PREFIX_RE.test(selfPrefix));
    if (selfPlus || OPENER_RE.test(sc) || NATURAL_PLUS_RE.test(sc)) {
        // 剛有人喊明天：已經報了明天的人打 +1 就是今天；兩天都報了就照舊回「已經報過」；其他人先問
        if (askDay && (selfPlus || NATURAL_PLUS_RE.test(sc))) {
            const [t, m] = [await userSignedOn(env, userId, taipeiToday()), await userSignedOn(env, userId, tmrDay)];
            if (!m) return await askWhichDay(env, event, userId, askItem, false);
        }
        const res = await addSignup(env, { userId, groupId, msgId: msg.id, via: 'text', date: day });
        // 已經報過名的人再問「打球嗎」只是在問大家，不用回「已經報名過了」
        const opener = OPENER_RE.test(sc);
        const late = /晚|遲|慢|\d點/.test(remark + (selfPrefix || '')) ? pickOne(CUTE_LATE) : null;
        return joinLines(opener && res && res.status === 'already' ? null : signupConfirm(res, late), day ? null : await unbanSelfHead(env, userId), await whoAskLine(env, userId, res));
    }
    // +2、+3、我+2：自己算一位，再問要幫誰報名（他下一則打名字）
    let plusN = sc.match(/^(.*?)[+]([2-9２-９])$/);
    if (plusN && !SELF_FILLER_RE.test(plusN[1])) plusN = null;
    if (plusN) {
        if (askDay) return await askWhichDay(env, event, userId, askItem, false);
        const n = Number(String(plusN[2]).replace(/[２-９]/, c => String(c.charCodeAt(0) - 0xFF10)));
        return await startPlusN(env, userId, groupId, msg.id, n, day, 'text');
    }
    // Will 也+1、德謙+1：幫別人報名
    const proxy = sc.match(/^(.+?)也?(\+1|\+\+)$/);
    if (proxy && askDay && /[A-Za-z\u4e00-\u9fff]/.test(proxy[1])) {
        // 幫別人報（一位或好幾位）：名字對得到才問，對不到照原本的回法
        const players = await loadSitePlayers();
        const one = findPlayersByName(proxy[1], players, await loadPinyin()).matches;
        if (one.length === 1) {
            const [t, m] = [await playerSignedOn(env, one[0], taipeiToday()), await playerSignedOn(env, one[0], tmrDay)];
            if (!m) return await askWhichDay(env, event, userId, askItem, false);
        } else if (one.length === 0) {
            const tokens = proxy[1].split(/[\s、,，/／&]+|和|跟|還有/).map(x => x.replace(/也$/, '').trim()).filter(Boolean);
            const py = await loadPinyin();
            if (tokens.length >= 2 && tokens.some(tk => tk === '我' || findPlayersByName(tk, players, py).matches.length === 1)) return await askWhichDay(env, event, userId, askItem, false);
        }
    }
    if (proxy) {
        const rawName = proxy[1];
        // 「今天打球的+1+1」這種長句或沒有字的就不當成幫人報名
        if (!/[A-Za-z\u4e00-\u9fff]/.test(rawName)) return null;
        const players = await loadSitePlayers();
        // 很長的就看是不是一串名字（「冠勳 友志 Roger 富翔 顯德 +1」），不是就當聊天
        if (rawName.length > 12) return await proxyMany(env, { userId, groupId, msgId: msg.id, text, day, players, dayExpr, todayWord });
        const { matches, bySound } = findPlayersByName(rawName, players, await loadPinyin());
        if (matches.length > 1) {
            return `「${rawName}」有 ${matches.length} 位：${matches.map(p => `${p.label}（${fullNameOf(p)}）`).join('、')}，請改打中文名，例如「${String(matches[0].label).split(/\s+/)[0]}也+1」`;
        }
        if (matches.length === 0) {
            // 「冠勳 宇溢 +1」「冠勳、宇溢+1」：一次幫好幾個人報名
            const multi = await proxyMany(env, { userId, groupId, msgId: msg.id, text, day, players, dayExpr, todayWord });
            if (multi) return multi;
            // 中文長句（「要不要吃宵夜+1」）多半是聊天，不回；名字通常 2～4 個字，英文名可以長一點
            // 拿掉「今天」的照原本整串的長度算（「今天天氣好+1」跟以前一樣不回）
            const len = rawName.length + (todayWord ? todayWord.length : 0);
            const looksLikeName = /[A-Za-z]/.test(rawName) ? len <= 12 : len <= 4;
            return looksLikeName ? `名單裡找不到「${rawName}」，要幫誰 +1？請打網站上的名字` : null;
        }
        const res = await addSignup(env, { userId, groupId, msgId: msg.id, via: 'proxy', player: matches[0], date: day });
        return joinLines(signupConfirm(res, null, true), bySound ? `（「${rawName}」照讀音對到${fullNameOf(matches[0])}）` : null);
    }
    return null;
}

// 名字比對：先比字（中文名、英文名、全名），都對不到再比讀音（不分聲調，「玉生」可以對到「裕生」）
function findPlayersByName(raw, players, py) {
    const name = String(raw).toLowerCase();
    const exact = players.filter(p => playerNameTokens(p).includes(name));
    if (exact.length || !py || !/[\u4e00-\u9fff]/.test(name)) return { matches: exact, bySound: false };
    const want = soundKeys(name, py);
    if (want.size === 0) return { matches: [], bySound: false };
    const matches = players.filter(p => playerNameTokens(p).some(t => {
        if (t.length !== name.length) return false;
        for (const k of soundKeys(t, py)) if (want.has(k)) return true;
        return false;
    }));
    return { matches, bySound: matches.length > 0 };
}

// 卡號後面的全名：跟 idParts() 同一套切法（末三碼從後面去掉），名字裡的數字留著（韋伶 12-27「Test2改2000」對不到 Test2）
function idName(id) {
    const n = idParts(id)[1].replace(/\s+/g, '');
    return /[^0-9]/.test(n) ? n : '';
}
function fullNameOf(p) {
    return p ? (idName(p.id) || String(p.id).slice(7).replace(/[0-9\s]+/g, '') || p.label) : '';
}

// 一串字所有可能的讀音組合（多音字會展開，最多 32 種），例如「曾宇」→ {"ceng yu", "zeng yu"}
function soundKeys(str, py) {
    let keys = [''];
    for (const ch of str) {
        const opts = py.get(ch) || [ch];
        const next = [];
        for (const k of keys) for (const o of opts) next.push(k ? k + ' ' + o : o);
        keys = next.slice(0, 32);
    }
    return new Set(keys);
}

// 讀音表放在網站上（pinyin.txt，每行「拼音 同音字們」），讀不到就只比字
let pinyinCache = null;
async function loadPinyin() {
    if (pinyinCache) return pinyinCache;
    try {
        const resp = await fetch(DEFAULT_GROUP_CONFIG.siteUrl + 'pinyin.txt', { cf: { cacheTtl: 86400 } });
        if (!resp.ok) return null;
        const map = new Map();
        for (const line of (await resp.text()).split('\n')) {
            if (!line || line.startsWith('#')) continue;
            const [syl, chars] = line.split(' ');
            if (!chars) continue;
            for (const ch of chars) { if (!map.has(ch)) map.set(ch, []); map.get(ch).push(syl); }
        }
        pinyinCache = map;
        return map;
    } catch (e) {
        return null;
    }
}

// 球員可以被叫的名字：label 的每個字詞 + 卡號後面的中文全名（小寫比對）
function playerNameTokens(p) {
    const tokens = String(p.label || '').split(/\s+/).filter(Boolean);
    const full = String(p.id || '').slice(7).replace(/[0-9\s]+/g, '');
    if (full) tokens.push(full);
    const named = idName(p.id); // 名字裡有數字的（Test2、林5倫）：照卡片上看到的名字也對得到
    if (named && named !== full) tokens.push(named);
    for (const n of p.nicks || []) tokens.push(n);
    return tokens.map(t => t.toLowerCase());
}

async function isAdmin(env, userId) {
    if (!userId) return false;
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const m = members[userId];
    // 別的球團沒有團主：團主才能做的事（開關 AI、看 AI 用量、回新球員的英文名…）只有韋伶能做
    const s = scope();
    if (s.club) return !!(s.raw && await isSuperAdmin(s.raw, userId));
    return !!(m && cfg().adminCards.includes(cardOf(m.playerId)));
}

// 韋伶：用共用的配對和丹尼斯的團主卡號判斷（不管現在在哪個球團）
async function isSuperAdmin(rawEnv, userId) {
    if (!userId) return false;
    const m = (await kvGetJson(rawEnv, KV_MEMBERS, {}))[userId];
    return !!(m && DEFAULT_GROUP_CONFIG.adminCards.includes(cardOf(m.playerId)));
}

// force：團主幫人綁定時可以蓋掉別人的綁定；soundRaw：照讀音對到時使用者打的字；lineName：團主幫綁時對方的 LINE 名字
async function bindLineUser(env, userId, card, force = false, soundRaw = null, lineName = null) {
    // 配好之後，這個人之前的 +1 就能排進存好的通知了
    markSignupTouched(taipeiToday()); markSignupTouched(addDays(taipeiToday(), 1));
    const players = await loadSitePlayers();
    const player = players.find(p => cardOf(p.id) === card);
    if (!player) return `網站名單裡找不到 ${card}，請確認`;
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const owner = Object.keys(members).find(uid => cardOf(members[uid].playerId) === card);
    if (owner && owner !== userId && !force) return `${player.label} 已經綁定別的 LINE 了，要改請找${await helperName()}`;
    if (owner && owner !== userId) delete members[owner];
    members[userId] = { playerId: player.id, label: player.label };
    await kvPutJson(env, KV_MEMBERS, members);
    // 這張卡之前用 LINE 名字預先配好、等人說話的（line_pending_names）：已經綁好了就清掉，免得別人之後用那個舊名字被綁成同一個人
    const pend = await kvGetJson(env, KV_PENDING, {});
    const stale = Object.keys(pend).filter(k => pend[k] && pend[k].card && cardOf(pend[k].card) === card);
    if (stale.length) { for (const k of stale) delete pend[k]; await kvPutJson(env, KV_PENDING, pend); }
    await relinkTodaySignups(env, userId, player);
    const note = soundRaw ? `（「${soundRaw}」照讀音對到${fullNameOf(player)}）` : '';
    return lineName ? `已綁定：${lineName} → ${player.label}${note}` : `已綁定：${player.label}，之後你 +1 我就認得你了${note}`;
}

// === 認人 ===
// LINE 要等一個人在群組說過話，bot 才拿得到他的 ID 和 LINE 名字。
// 所以團主先用 LINE 名字配好（line_pending_names），那個人第一次說話時就自動綁定，之後改 LINE 名字也沒關係（綁的是 ID）。
// 配不到的人記在 line_unknown，團主下指令或私訊 bot 時會順便列出來。
const KV_PENDING = 'line_pending_names'; // { LINE名字小寫: { card, lineName } }
const KV_UNKNOWN = 'line_unknown';       // { userId: LINE 名字 }
const KV_IGNORED = 'line_ignored';       // { userId: true } 團主說「不是球員」的人：不列為不認得、+1 也不算

// 有人在群組說話：已配對就略過；LINE 名字有人預先配好（配對頁或「LINE名字=名字」）就自動綁定；
// 都沒有就記成「還不認得」（不在群組裡提醒，配對頁和「誰還沒對應」看得到）
// other = 沒登記成球團、也不是丹尼斯的群組
async function autoBindOrRemember(env, event, other = false) {
    if (event.type !== 'message' || !event.source || !event.source.userId) return;
    const userId = event.source.userId;
    const groupId = event.source.groupId || event.source.roomId;
    const name = await lineDisplayName(env, groupId, userId); // 順便更新名字和大頭照
    const members = await kvGetJson(env, KV_MEMBERS, {});
    if (members[userId]) return;
    const ignored = await kvGetJson(env, KV_IGNORED, {});
    if (ignored[userId]) return;
    if (!name) return;
    const pending = await kvGetJson(env, KV_PENDING, {});
    const hit = pending[name.toLowerCase()];
    if (hit) {
        if (hit.ignore) { ignored[userId] = true; await kvPutJson(env, KV_IGNORED, ignored); }
        else await bindLineUser(env, userId, hit.card, true);
        const left = await kvGetJson(env, KV_PENDING, {}); // 綁好時 bindLineUser 已經清掉這張卡的預先配對，重讀一次再刪這一筆
        if (left[name.toLowerCase()]) { delete left[name.toLowerCase()]; await kvPutJson(env, KV_PENDING, left); }
        const unknown = await kvGetJson(env, KV_UNKNOWN, {});
        if (unknown[userId]) { delete unknown[userId]; await kvPutJson(env, KV_UNKNOWN, unknown); }
        return;
    }
    if (!groupId || other) return; // 私訊 bot 的陌生人、別的群組的人不列（不然會記進丹尼斯）
    // 球團和丹尼斯：LINE 名字對得到名單上剛好一個人就直接配（網站上手動改過的人不再自動配）
    if (pairScope() && !(await kvGetJson(env, KV_PAIR_MANUAL, {}))[userId]) {
        const card = autoMatchName(name, await loadSitePlayers(), !scope().club);
        if (card && !adminCardSet().has(card) && await bindAuto(env, userId, card, 'name')) return;
    }
    if (!scope().club) { // 丹尼斯：之前查到不在、現在在群組說話了
        const gone = await kvGetJson(env, KV_ELSEWHERE, {});
        if (gone[userId]) { delete gone[userId]; await kvPutJson(env, KV_ELSEWHERE, gone); }
    }
    const unknown = await kvGetJson(env, KV_UNKNOWN, {});
    if (unknown[userId] !== name) { unknown[userId] = name; await kvPutJson(env, KV_UNKNOWN, unknown); }
}

// === 球團自動配對 ===
// 1. LINE 名字剛好對到名單上「一位」的名字、全名、名（全名去掉姓）或綽號 → 自動配
// 2. 對不到的人第一次 +1：確認那句後面問一次「回我你在名單上的名字」（每人只問一次）
// 3. 他本人接著回名字（「小明」「我是小明啦」）→ 對到一位就存；對不到就說一聲，不再追問
// 自動配的在網站「LINE 配對」看得到（標「球經自動配」），可以改；網站上改過的人之後不再自動配
const KV_PAIR_MANUAL = 'line_pair_manual'; // { userId: true } 網站上手動配過、改過或取消過
const KV_WHO_ASKED = 'line_who_asked';     // { userId: 日期 } 問過「你是誰」的人
const WHO_TTL = 24 * 3600;                 // 問完一天內回的才算
const whoPendingKey = uid => `line_who_pending:${uid}`;
const WHO_ASK_LINE = '我還不認得你，回我你在名單上的名字就好 🙏';

function nameKey(s) {
    return String(s || '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
}
// LINE 名字拆開比（韋伶 12-28「為什麼球員有老闆這個 他不會自動對」）：「鍾老闆(Jack Chung)」→ 整個、「鍾老闆」、「Jack Chung」各比各的
const NAME_SPLIT_RE = /[()（）[\]【】《》〈〉「」『』{}<>｜|]+/;
// 名字裡有這些多半是家人（「小明(小明媽媽)」「湘晴&晨瑋爸爸」）：拆開對到也不直接配，只排在選項前面
const NAME_FAMILY_RE = /(爸|媽|爹|娘|老公|老婆|太太|先生|兒子|女兒|姊|姐|哥|弟|妹|阿姨|叔|伯|家長|爺|奶|阿嬤|阿公)/;
function lineNameParts(name) {
    const s = String(name || '');
    return [...new Set([s, ...s.split(NAME_SPLIT_RE)].map(x => x.trim()).filter(Boolean))];
}
function playerNameKeys(p) {
    const full = fullNameOf(p);
    return [...String(p.label || '').split(/\s+/), full, full.length >= 3 ? full.slice(1) : '', ...(p.nicks || [])].map(nameKey).filter(k => k.length >= 2);
}
// strong＝可以直接配：整個名字跟名單上的名字一模一樣（以前就這樣），或拆開後某一段一模一樣，
//   或那一段是「姓＋綽號／名」而且姓跟那位的全名一樣（「鍾老闆」＝姓鍾的「老闆」）
// weak＝只是包含（「老闆娘」包含老闆、「湘晴&晨瑋爸爸」包含晨瑋）或有點像：不直接配，選項排前面，數字越大越前面
// strict（丹尼斯自動配）：只有 LINE 名字就是全名、或裡面有三個字以上的中文全名才算 strong，其他只排前面
function nameMatches(name, players, strict = false) {
    const strong = new Set(), weak = new Map();
    const whole = nameKey(name);
    if (whole.length < 2 || !players || !players.length) return { strong, weak };
    const parts = lineNameParts(name).map(nameKey).filter(k => k.length >= 2);
    const family = NAME_FAMILY_RE.test(String(name || ''));
    const words = String(name || '').toLowerCase().split(/[^a-z]+/).filter(w => w.length >= 3);
    for (const p of players) {
        const card = cardOf(p.id), keys = playerNameKeys(p);
        const full = nameKey(fullNameOf(p));
        if (strict ? whole === full : keys.includes(whole)) { strong.add(card); continue; }
        const sur = /^\p{Script=Han}/u.test(full) && full.length >= 2 ? full[0] : '';
        // 「劉德謙 will」這種：LINE 名字裡有名單上的中文全名（三個字以上）也算
        const hasFull = full.length >= 3 && /^\p{Script=Han}+$/u.test(full) && whole.includes(full);
        if (strict) { if (hasFull && !family) strong.add(card); else { const w = keys.includes(whole) || parts.some(pk => keys.includes(pk)) ? 3 : keys.some(k => whole.includes(k)) ? 2 : 0; if (w) weak.set(card, w); } continue; }
        const hit = hasFull || parts.some(pk => keys.includes(pk) || (sur && pk.length >= 3 && pk[0] === sur && keys.includes(pk.slice(1))));
        if (hit && !family) { strong.add(card); continue; }
        let score = hit ? 3 : 0;
        if (!score && keys.some(k => whole.includes(k))) score = 2;
        if (!score && words.length && keys.some(k => words.includes(k))) score = 2;
        if (!score && sur && parts.some(pk => pk[0] === sur && /^\p{Script=Han}/u.test(pk))) score = 1;
        if (score) weak.set(card, score);
    }
    return { strong, weak };
}
function autoMatchName(name, players, strict = false) {
    const { strong } = nameMatches(name, players, strict);
    return strong.size === 1 ? [...strong][0] : null;
}

// 自動配：那張卡已經配給別的 LINE 就不動
async function bindAuto(env, userId, card, how) {
    const members = await kvGetJson(env, KV_MEMBERS, {});
    if (Object.keys(members).some(u => u !== userId && cardOf(members[u].playerId) === card)) return false;
    const msg = await bindLineUser(env, userId, card, false);
    const after = await kvGetJson(env, KV_MEMBERS, {});
    if (!after[userId] || cardOf(after[userId].playerId) !== card) return false;
    after[userId].auto = how;
    if (how === 'tap') after[userId].at = Date.now(); // 點卡片配的：10 分鐘內點錯可以自己改
    await kvPutJson(env, KV_MEMBERS, after);
    const unknown = await kvGetJson(env, KV_UNKNOWN, {});
    if (unknown[userId]) { delete unknown[userId]; await kvPutJson(env, KV_UNKNOWN, unknown); }
    await env.BALL_KV.delete(whoPendingKey(userId));
    return msg;
}

// 第一次 +1 還不認得：問一次
async function whoAskLine(env, userId, res, bare = false) {
    // 第一次報名時名單還空著、沒問到的人，之後再 +1（已經報過）也問一次
    if (!pairScope() || !userId || !res || (res.status !== 'added' && res.status !== 'already')) return null;
    if ((await kvGetJson(env, KV_MEMBERS, {}))[userId] || (await kvGetJson(env, KV_IGNORED, {}))[userId]) return null;
    if ((await kvGetJson(env, KV_PAIR_MANUAL, {}))[userId]) return null;
    const asked = await kvGetJson(env, KV_WHO_ASKED, {});
    // 還沒填名單：問了也對不到，改成說要先去設定頁（每天說一次）
    if (!(await loadSitePlayers()).length) {
        if (asked._empty === taipeiToday()) return null;
        asked._empty = taipeiToday();
        await kvPutJson(env, KV_WHO_ASKED, asked);
        return setupCard('這團還沒有球員名單，先到設定頁填好，大家再打「我是 自己的名字」，我才認得出誰是誰');
    }
    // 一天最多問一次、總共問 WHO_ASK_MAX 次；點過「我不在名單上」就不再問。
    // 卡片上線前問過的（存的是日期，只看過一行字）再給一次卡片（韋伶 12-28：鍾老闆那時只看到一句話）
    const prev = asked[userId];
    if (prev === 'skip') return null;
    const n = prev && typeof prev === 'object' ? prev.n || 1 : 0;
    if (n && (prev.d === taipeiToday() || n >= WHO_ASK_MAX)) return null;
    if (prev && !(await whoFreePlayers(env)).length) return null; // 名單上的人都配好了：問過一次就好
    asked[userId] = { d: taipeiToday(), n: n + 1 };
    await kvPutJson(env, KV_WHO_ASKED, asked);
    await env.BALL_KV.put(whoPendingKey(userId), '1', { expirationTtl: WHO_TTL });
    return bare ? true : await whoCard(env, userId, res.name);
}
const WHO_ASK_MAX = 3;

// 「你是誰」的卡片（韋伶 12-28「應該要給還沒配到的球員選項選」）：按鈕是這團還沒配到 LINE 的球員，最像的排前面，
// 只放名字（不放卡號、末三碼）；只有被問的本人點才算。打字回名字照樣可以
const WHO_CARD_MAX = 24;
const whoTag = card => { let h = 5381; for (const c of String(card)) h = ((h * 33) ^ c.charCodeAt(0)) >>> 0; return h.toString(36); };
// 管理員的卡（韋伶）不給別人點、不自動配：配到誰誰就變管理員
// （球團裡配到韋伶的卡不會變管理員，所以只有丹尼斯擋）
const adminCardSet = () => new Set([...(cfg().adminCards || []), ...(scope().club ? [] : DEFAULT_GROUP_CONFIG.adminCards)].map(c => cardOf(c)));
async function whoFreePlayers(env) {
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const bound = new Set(Object.values(members).map(m => cardOf(m.playerId)));
    const admins = adminCardSet();
    return (await loadSitePlayers()).filter(p => !p.headCard && !bound.has(cardOf(p.id)) && !admins.has(cardOf(p.id)));
}
async function whoCard(env, userId, lineName, intro = WHO_ASK_LINE, sub = '點自己的名字，我就認得你，之後 +1 會直接排進名單') {
    if (!(await loadSitePlayers()).length) return intro; // 名單還空著（+2 那邊）：照舊一句話
    const free = await whoFreePlayers(env);
    const who = lineName && lineName !== '你' ? lineName : '';
    if (!free.length) return `${intro}\n（名單上已經沒有還沒配的人；你也來打球的話，請${await helperName()}到設定頁把你加進名單）`;
    const { strong, weak } = nameMatches(lineName || '', free);
    const score = p => strong.has(cardOf(p.id)) ? 9 : weak.get(cardOf(p.id)) || 0;
    const ranked = free.map((p, i) => ({ p, i, s: score(p) })).sort((a, b) => b.s - a.s || a.i - b.i);
    const shown = ranked.slice(0, WHO_CARD_MAX);
    const shorts = shown.map(x => shortName(x.p.label));
    const label = (x, i) => shorts.filter(s => s === shorts[i]).length > 1 ? fullNameOf(x.p) || shorts[i] : shorts[i];
    const names = shown.map(label);
    const more = ranked.length > shown.length;
    const text = `${intro}\n還沒配到 LINE 的：${names.join('、')}${more ? '…' : ''}`;
    const top = shown.filter(x => x.s > 0).slice(0, 3);
    const rest = shown.filter(x => !top.includes(x));
    const chip = (x, hi) => ({ type: 'box', layout: 'vertical', flex: 1, cornerRadius: '8px', paddingAll: '6px', backgroundColor: hi ? HELP_PINK : '#FFFFFF', borderWidth: '1px', borderColor: HELP_PINK,
        action: { type: 'postback', label: [...names[shown.indexOf(x)]].slice(0, 20).join(''), data: `who|p|${userId}|${whoTag(cardOf(x.p.id))}` },
        contents: [fText(names[shown.indexOf(x)], { size: 'sm', weight: 'bold', align: 'center', color: hi ? '#FFFFFF' : HELP_PINK, wrap: false, adjustMode: 'shrink-to-fit' })] });
    const rows = (list, hi) => { const out = []; for (let i = 0; i < list.length; i += 3) { const r = list.slice(i, i + 3).map(x => chip(x, hi)); while (r.length < 3) r.push({ type: 'box', layout: 'vertical', flex: 1, contents: [] }); out.push({ type: 'box', layout: 'horizontal', spacing: 'sm', contents: r }); } return out; };
    const body = [
        fText(who ? `${who}，你是名單上哪一位？` : '你是名單上哪一位？', { size: 'md', weight: 'bold', color: HELP_INK }),
        fText(sub, { size: 'xs', color: HELP_SUB }),
        fText(`只有${who || '被問的人'}點才算`, { size: 'xxs', color: '#8A5A70' }),
    ];
    if (top.length) body.push(fText('最像的', { size: 'xxs', color: '#8A5A70', margin: 'md' }), ...rows(top, true));
    if (rest.length) body.push(fText(top.length ? '其他還沒配到的' : '還沒配到 LINE 的球員', { size: 'xxs', color: '#8A5A70', margin: 'md' }), ...rows(rest, false));
    body.push(fText(more ? '沒看到自己的名字：直接打名字也可以' : '也可以直接打自己的名字', { size: 'xxs', color: '#8A5A70', margin: 'md' }));
    body.push({ type: 'box', layout: 'vertical', margin: 'sm', paddingAll: '6px', action: { type: 'postback', label: '我不在名單上', data: `who|n|${userId}` },
        contents: [fText('我不在名單上', { size: 'xs', align: 'center', color: '#8A5A70', decoration: 'underline' })] });
    const flex = { type: 'flex', altText: `${who ? who + '，' : ''}你是名單上哪一位？點自己的名字`, contents: {
        type: 'bubble', size: 'kilo', styles: { body: { backgroundColor: '#FFF0F5' } },
        body: { type: 'box', layout: 'vertical', paddingAll: '14px', spacing: 'sm', contents: body } } };
    return regHelpCard(text, flex, true);
}
// 卡片上點了（postback「who|p|被問的人|名字代號」「who|n|被問的人」）
async function whoPostback(env, event) {
    const p = String((event.postback || {}).data || '').split('|');
    if (p[0] !== 'who' || !pairScope()) return null;
    const src = event.source || {}, uid = src.userId || '', gid = src.groupId || src.roomId || '';
    const [, kind, owner, tag] = p;
    if (!uid || !owner) return null;
    const ownerName = (await lineDisplayName(env, gid, owner)) || '';
    if (uid !== owner) {
        // 別人點：說一次就好（很多人亂點也不會一直跳）
        if (gid && await helpTapRepeat(env, event, `who|${owner}`, 10 * 60 * 1000)) return null;
        const me = await tapName(env, uid, gid);
        return `${me ? me + '，' : ''}這張是問${ownerName || '別人'}的，你點了不算`;
    }
    if (gid && await helpTapRepeat(env, event, `who|${kind}|${tag || ''}`)) return null; // 本人連點同一個：只算第一次
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const mine = members[uid];
    const players = await loadSitePlayers();
    const pl = kind === 'p' ? players.find(x => whoTag(cardOf(x.id)) === tag) : null;
    if (kind === 'n') {
        if (mine) return null;
        const asked = await kvGetJson(env, KV_WHO_ASKED, {});
        asked[uid] = 'skip';
        await kvPutJson(env, KV_WHO_ASKED, asked);
        await env.BALL_KV.delete(whoPendingKey(uid));
        return joinLines(`好，${ownerName || '你'}先跳過～之後打「我是 名字」我就認得你`, await plusAfterWho(env, uid, false));
    }
    if (kind !== 'p') return null;
    if (!pl) return `名單上已經沒有這個名字了，直接打自己的名字就好`;
    const card = cardOf(pl.id);
    if (adminCardSet().has(card)) return null;
    if (mine) {
        if (cardOf(mine.playerId) === card) return null;
        // 剛剛點的、10 分鐘內點錯了可以改；其他的（自己打的、網站上配的）要請人在網站上改
        if (!(mine.auto === 'tap' && Date.now() - (mine.at || 0) < 10 * 60 * 1000)) {
            if (gid && await helpTapRepeat(env, event, `who|bound`, 10 * 60 * 1000)) return null;
            return `已經認得${ownerName || '你'}是 ${shortName(mine.label)} 了，要改請${await helperName()}在網站上配`;
        }
    }
    if ((await kvGetJson(env, KV_PAIR_MANUAL, {}))[uid]) return `${await helperName()}在網站上配過你了，要改請找${await helperName()}`;
    // 點的當下再看一次：那位是不是剛被別人配走了
    if (Object.keys(members).some(u => u !== uid && cardOf(members[u].playerId) === card))
        return `${shortName(pl.label)} 已經配給別的 LINE 了，點別的名字，或直接打自己的名字`;
    if (!(await bindAuto(env, uid, card, 'tap'))) return `配不起來，請${await helperName()}在網站上配`;
    return joinLines(`好，認得你了：${ownerName ? ownerName + ' 就是 ' : ''}${shortName(pl.label)} 🙌${mine ? '（改好了）' : ''}`, mine ? null : await plusAfterWho(env, uid, false));
}

// 「我是 …」後面這些多半是聊天，不回「找不到」
const IAM_CHAT_RE = /^(說|誰|不|沒|在|要|想|來|去|打|新|那|這|你|妳|他|她|真|超|很|有|跟|剛|最|第|也|又|會|可|就|都|還|只)|[的了嗎呢吧啊喔啦耶？?!！~～。，,]|^[0-9０-９]+$/;
// 只有設定頁按鈕的小卡（文字版把網址寫出來）
function setupCard(msgText, title = '要先設定名單') {
    const club = scope().club;
    if (!club) return msgText;
    return linksCard(`${msgText}\n設定頁：${clubLinks(club.code).setup}`, { club, name: cfg().groupName || club.name, title, lines: [msgText], help: false, setupOnly: true, extraFirst: true });
}
// 被問過的人回名字
const WHO_PREFIX_RE = /^(?:我是|我叫|叫我|是|名單上是|名單上的|我在名單上是|我在名單上叫)/;
const WHO_SUFFIX_RE = /(?:就好|就可以|就行|啦|喔|哦|唷|呦|囉|喲|耶|吧|呀|ㄛ|～|~|!|！|。|\.)+$/;
const WHO_NOT_NAME_RE = /^(好|好的|好喔|ok|okay|謝謝|謝啦|感謝|收到|了解|知道了|嗯+|哈+|讚|對|是|沒問題|不用|晚安|早安)$/i;
const WHO_SKIP_RE = /^(跳過|略過|先跳過|不知道|不在名單上?|沒有在名單上?|我不在名單上?|不重要|不用管我)$/;
async function maybeWhoAnswer(env, userId, text) {
    if (!pairScope() || !userId) return null;
    if (!(await env.BALL_KV.get(whoPendingKey(userId)))) return null;
    if ((await kvGetJson(env, KV_MEMBERS, {}))[userId]) { await env.BALL_KV.delete(whoPendingKey(userId)); return null; }
    const raw = String(text || '').replace(/@可愛球經/g, '').trim();
    if (!raw || raw.length > 20 || /[+＋\-－?？\n]/.test(raw)) return null;
    const compact = raw.replace(/\s+/g, '');
    const prefixed = WHO_PREFIX_RE.test(compact);
    // 剛打 +2、+3 還在等他說自己是誰
    const plusP = await kvGetJson(env, plusPendingKey(userId), null);
    const waiting = !!(plusP && plusP.waitWho);
    // 不說自己是誰（跳過）、或直接打好幾個名字（那是朋友）：不問了，接著處理另外幾位
    const skipWho = async (note) => { await env.BALL_KV.delete(whoPendingKey(userId)); return await plusAfterWho(env, userId, note); };
    if (waiting && /^(算了|不用了?|沒有了?|取消)$/.test(compact)) return null; // 交給 +2 那邊收掉
    if (waiting && WHO_SKIP_RE.test(compact)) return joinLines('好，先跳過～之後打「我是 名字」我就認得你', await skipWho(false));
    if (waiting && !prefixed && raw.split(/[\s、，,。/／]+/).filter(Boolean).length > 1) { await skipWho(true); return null; }
    const name = compact.replace(WHO_PREFIX_RE, '').replace(WHO_SUFFIX_RE, '');
    if (!name || WHO_NOT_NAME_RE.test(name)) return null;
    const nameLike = /^[\p{Script=Han}]{1,6}$/u.test(name) || /^[a-z][a-z .'-]{1,11}$/i.test(name);
    const players = await loadSitePlayers();
    // 直接打名字：要剛好對到一位才算（避免把聊天當成回答）；「我是…」才用讀音找
    let card = autoMatchName(name, players);
    let sound = null;
    if (!card && prefixed) {
        const r = resolveTargets(name, players, await loadPinyin());
        if (r.cards.length > 1 && r.lines[0]) return r.lines[0] + '（再回我一次全名就好）';
        if (r.cards.length === 1) { card = r.cards[0]; sound = r.sound[card] || null; }
    }
    if (!card) {
        if (waiting && !prefixed && nameLike) {
            // 對不到：提醒一次；再對不到就不問了，接著問另外幾位
            if (!plusP.whoWarned) {
                await env.BALL_KV.put(plusPendingKey(userId), JSON.stringify({ ...plusP, whoWarned: true }), { expirationTtl: PLUS_PENDING_TTL });
                return `名單上找不到「${name}」。先回我你自己在名單上的名字；不在名單上就打「跳過」，我再問另外 ${plusP.need} 位`;
            }
            return joinLines(`名單上也找不到「${name}」，先跳過～之後打「我是 名字」，或請${await helperName()}在網站上配`, await skipWho(false));
        }
        if (!prefixed || !nameLike) return null;
        await env.BALL_KV.delete(whoPendingKey(userId));
        return joinLines(`名單上找不到「${name}」，之後可以打「我是 名字」，或請${await helperName()}在網站上配`, waiting ? await plusAfterWho(env, userId, false) : null);
    }
    const members = await kvGetJson(env, KV_MEMBERS, {});
    if (Object.keys(members).some(u => u !== userId && cardOf(members[u].playerId) === card)) {
        // +2 等著問自己是誰，卻打了已經配給別人的名字：那是朋友，當成要幫他報名
        if (waiting && !prefixed) { await skipWho(true); return null; }
        await env.BALL_KV.delete(whoPendingKey(userId));
        const pl = players.find(p => cardOf(p.id) === card);
        return joinLines(`${pl ? pl.label : name} 已經配給別的 LINE 了，要改請${await helperName()}在網站上配`, waiting ? await plusAfterWho(env, userId, false) : null);
    }
    if (!(await bindAuto(env, userId, card, 'answer'))) return null;
    const pl = players.find(p => cardOf(p.id) === card);
    return joinLines(`好，認得你了：${pl ? pl.label : name} 🙌${sound ? `（「${name}」照讀音對到${fullNameOf(pl)}）` : ''}`, waiting ? await plusAfterWho(env, userId, false) : null);
}

// 「A=冠勳\nB=裕生」→ 一行一行配對
async function adminPairLines(env, text) {
    const players = await loadSitePlayers();
    const py = await loadPinyin();
    const allNames = await kvGetJson(env, KV_NAMES, {});
    const mine = await groupUserIds(env, allNames);
    const names = Object.fromEntries(Object.entries(allNames).filter(([u]) => mine.has(u)));
    const pending = await kvGetJson(env, KV_PENDING, {});
    const unknown = await kvGetJson(env, KV_UNKNOWN, {});
    const out = [];
    const rows = text.split(/\n+/).map(l => l.trim()).filter(Boolean);
    // 一行剛好一個「=」、兩邊都有字，才算配對；分隔線（====）、說明裡的「LINE名字=名字」、有 → 的說明行都不算
    const pairOf = line => {
        if (/→|->/.test(line)) return null;
        const m = line.match(/^([^=＝]+?)\s*[=＝]\s*([^=＝]+)$/);
        if (!m) return null;
        const a = m[1].trim(), b = m[2].trim();
        if (!/[\p{L}\p{N}]/u.test(a) || !/[\p{L}\p{N}]/u.test(b)) return null;
        if (/^line\s*名字$/i.test(a) && /^(名字|網站上的名字|球員名字)$/.test(b)) return null;
        return [line, a, b];
    };
    const pairs = rows.map(pairOf).filter(Boolean);
    // 大部分不是配對的訊息（例如貼了一整份說明）就不當成配對，不回一堆找不到
    if (!pairs.length || pairs.length * 2 < rows.length) return null;
    for (const m of pairs) {
        const lineName = m[1];
        const lower0 = lineName.toLowerCase();
        if (/^(不是球員|不用配|略過)$/.test(m[2])) {
            const uids0 = Object.keys(names).filter(u => String(names[u]).toLowerCase() === lower0);
            if (uids0.length === 1) {
                const ign = await kvGetJson(env, KV_IGNORED, {}); ign[uids0[0]] = true; await kvPutJson(env, KV_IGNORED, ign);
                if (unknown[uids0[0]]) delete unknown[uids0[0]];
            } else pending[lower0] = { ignore: true, lineName };
            out.push(`${lineName} → 不是球員，不用配`);
            continue;
        }
        const r = resolveTargets(m[2], players, py);
        if (r.cards.length !== 1) { out.push(`${lineName}：${r.lines[0] || `找不到「${m[2]}」`}`); continue; }
        const player = players.find(p => cardOf(p.id) === r.cards[0]);
        const note = r.sound[r.cards[0]] ? `（「${r.sound[r.cards[0]]}」照讀音對到${fullNameOf(player)}）` : '';
        const lower = lineName.toLowerCase();
        const uids = Object.keys(names).filter(u => String(names[u]).toLowerCase() === lower);
        if (uids.length === 1) {
            await bindLineUser(env, uids[0], r.cards[0], true);
            if (unknown[uids[0]]) delete unknown[uids[0]];
            out.push(`${lineName} → ${player.label}，已綁定${note}`);
        } else {
            pending[lower] = { card: r.cards[0], lineName };
            out.push(`${lineName} → ${player.label}，等他第一次在群組說話就會自動綁定${note}`);
        }
    }
    if (!out.length) return null;
    await kvPutJson(env, KV_PENDING, pending);
    await kvPutJson(env, KV_UNKNOWN, unknown);
    return out.join('\n');
}

async function unknownList(env, inGroup = false) {
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const unknown = await kvGetJson(env, KV_UNKNOWN, {});
    const ignored = await kvGetJson(env, KV_IGNORED, {});
    const gone = scope().club ? {} : await kvGetJson(env, KV_ELSEWHERE, {});
    const uids = Object.keys(unknown).filter(u => !members[u] && !ignored[u] && !gone[u]);
    const left = uids.map(u => unknown[u]);
    if (!left.length) return null;
    // 私訊（韋伶）：照舊教她私訊配對
    if (!inGroup) return localizeExamples(`還不認得這幾位：${left.join('、')}\n私訊我「LINE名字=網站上的名字」就能配好，例如「${left[0]}=裕生」`);
    // 群組裡不教私訊配對（韋伶 12-28「都改」）：之後 +1 會跳出名單卡片的人，說點自己的名字就好；
    // 不會再跳卡片的人（網站上手動改過配對、問滿三次、按過「我不在名單上」、名單上沒有還沒配的人）只列名字
    const card = await whoCardLater(env, uids);
    const yes = uids.filter(u => card.has(u)).map(u => unknown[u]);
    const lines = [`還不認得這幾位：${left.join('、')}`];
    if (yes.length) lines.push(`${yes.length === left.length ? '他們' : yes.join('、') + ' '}之後 +1 會跳出名單卡片，點自己的名字就好`);
    return lines.join('\n');
}
// 這些人之後 +1 會不會拿到「你是誰」的卡片（跟 whoAskLine() 同一套規則，只看不寫）
async function whoCardLater(env, uids) {
    const out = new Set();
    if (!pairScope() || !(await loadSitePlayers()).length || !(await whoFreePlayers(env)).length) return out;
    const manual = await kvGetJson(env, KV_PAIR_MANUAL, {});
    const asked = await kvGetJson(env, KV_WHO_ASKED, {});
    for (const u of uids) {
        if (manual[u]) continue;
        const prev = asked[u];
        if (prev === 'skip') continue;
        const n = prev && typeof prev === 'object' ? prev.n || 1 : 0;
        if (n >= WHO_ASK_MAX) continue;
        out.add(u);
    }
    return out;
}

async function unknownNoteForAdmin(env, event) {
    if (event.type !== 'message' || !event.source || !event.message || event.message.type !== 'text') return null;
    const isDm = !event.source.groupId && !event.source.roomId;
    const t = String(event.message.text || '').replace(/\s+/g, '');
    if (!isDm && !/^(重新)?(生通知|產生通知|排名單|排通知|生名單)$/.test(t) && !LIST_SIGNUPS_RE.test(t) && !TOMORROW_LIST_RE.test(t)) return null;
    if (/^(誰還沒對應|還沒對應|沒對應)$/.test(t)) return null; // 已經回過了
    if (!(await isAdmin(env, event.source.userId))) return null;
    return await unknownList(env, !isDm);
}

// 綁定後，把今天這個人之前的報名補上名字
async function relinkTodaySignups(env, userId, player) {
    for (const s of await loadSignups(env, taipeiToday(), false)) {
        if (s.userId === userId && s.via !== 'proxy' && s.playerId !== player.id) {
            await saveSignup(env, s.date, { ...s, playerId: player.id, label: player.label, displayName: undefined });
        }
    }
}

function signupKey(s) {
    return s.playerId ? 'p:' + cardOf(s.playerId)
        : s.rawName ? 'n:' + s.userId + ':' + s.rawName
        : 'u:' + s.userId;
}

// 讀某天的報名（依時間排序）；dedupe=true 時同一個人只留第一筆
async function loadSignups(env, date, dedupe = true) {
    const prefix = `line_signup:${date}:`;
    let list = [];
    let cursor;
    do {
        const page = await env.BALL_KV.list({ prefix, cursor });
        for (const k of page.keys) if (k.metadata) list.push({ ...k.metadata, date, key: k.name });
        cursor = page.list_complete ? null : page.cursor;
    } while (cursor);
    // KV 的 list 在新增、刪除後最多慢一分鐘才更新，所以剛 +1、-1 的另外記在一筆日誌裡補上
    const j = await loadSignupJournal(env, date);
    const removed = new Set(j.removed);
    list = list.filter(s => !removed.has(s.key));
    const seen = new Set(list.map(s => s.key));
    for (const [key, meta] of Object.entries(j.added)) {
        if (!seen.has(key) && !removed.has(key)) list.push({ ...meta, date, key });
        else if (meta.jat && seen.has(key)) list = list.map(s => (s.key === key ? { ...meta, date, key } : s)); // 後台剛改過卡號或名字：KV 的清單還沒更新
    }
    // 剛剛別人同時 +1／-1（Durable Object 記的，比 KV 準）：KV 的清單和日誌可能還沒有，補上或拿掉
    const rec = (scopeStore.getStore() || {}).recentSignups;
    if (rec) for (const r of rec) {
        if (r.date !== date) continue;
        if (r.meta) { if (!removed.has(r.key) && !list.some(s => s.key === r.key)) list.push({ ...r.meta, date, key: r.key }); }
        else list = list.filter(s => s.key !== r.key);
    }
    list.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
    // 報名時還沒配對、後來才配好（網站連連看、「我是」、球經自動配）的人：照現在的配對補上名字，不再顯示「未綁定」
    const members = await kvGetJson(env, KV_MEMBERS, {});
    for (const s of list) {
        if (s.playerId || s.rawName || s.via === 'proxy' || !s.userId || !members[s.userId]) continue;
        s.playerId = members[s.userId].playerId;
        s.label = members[s.userId].label;
    }
    if (!dedupe) return list;
    // 同一位球員只留一筆；別人幫他 +1 之後他自己也 +1，留他自己那筆（排序位置不變）
    const out = [];
    const idx = new Map();
    for (const s of list) {
        const k = signupKey(s);
        if (!idx.has(k)) { idx.set(k, out.length); out.push(s); continue; }
        const old = out[idx.get(k)];
        if (old.via === 'proxy' && s.via !== 'proxy') out[idx.get(k)] = { ...s, at: old.at };
    }
    return out;
}

async function saveSignup(env, date, s) {
    const meta = { id: s.id, userId: s.userId, via: s.via, at: s.at };
    for (const f of ['playerId', 'label', 'displayName', 'rawName', 'src']) if (s[f]) meta[f] = s[f];
    const key = `line_signup:${date}:${s.id}`;
    await env.BALL_KV.put(key, '', { metadata: meta, expirationTtl: SIGNUP_TTL });
    noteSignupChange(date, key, meta);
    const j = await loadSignupJournal(env, date);
    j.added[key] = meta;
    await saveSignupJournal(env, date, j);
}

async function deleteSignupKeys(env, date, keys) {
    if (keys.length === 0) return;
    // 生過通知的日子要知道是誰取消（群組貼的名單上的人 -1 要從名單拿掉）：刪之前看一眼是誰
    // 還沒生通知就記住時間的人取消了，也要拿掉他記住的時間
    const sc = scopeStore.getStore();
    const pre = await loadPretime(env, date);
    const watch = !!(sc && sc.signupChanges), hasPre = Object.keys(pre).length > 0;
    const cards = [];
    if (watch || hasPre) for (const k of keys) {
        let r = null;
        try { r = await env.BALL_KV.getWithMetadata(k); } catch (e) { r = null; }
        const c = r && r.metadata && r.metadata.playerId ? cardOf(r.metadata.playerId) : null;
        if (watch) noteSignupChange(date, k, null, c);
        if (c) cards.push(c);
    }
    for (const k of keys) await env.BALL_KV.delete(k);
    const j = await loadSignupJournal(env, date);
    for (const k of keys) { delete j.added[k]; if (!j.removed.includes(k)) j.removed.push(k); }
    await saveSignupJournal(env, date, j);
    const gone = [...new Set(cards)].filter(c => pre[c]);
    if (gone.length) {
        const left = await loadSignups(env, date, false);
        let changed = false;
        for (const c of gone) if (!left.some(s => s.playerId && cardOf(s.playerId) === c)) { delete pre[c]; changed = true; }
        if (changed) await savePretime(env, date, pre);
    }
}

// 把取消掉的報名放回去（復原名單、後台的復原）。entries：[{ key, meta }]
async function putBackSignups(env, date, entries) {
    const j = await loadSignupJournal(env, date);
    const now = new Date().toISOString();
    for (const { key, meta } of entries) {
        await env.BALL_KV.put(key, '', { metadata: meta, expirationTtl: SIGNUP_TTL });
        noteSignupChange(date, key, meta);
        j.removed = j.removed.filter(k => k !== key);
        j.added[key] = { ...meta, jat: now };
    }
    await saveSignupJournal(env, date, j);
}

// 日誌：added 只留最近 5 分鐘（之後 list 已經看得到），removed 留整天
async function loadSignupJournal(env, date) {
    const j = await kvGetJson(env, `line_signup_journal:${date}`, null) || {};
    const added = {};
    const cutoff = Date.now() - 5 * 60 * 1000;
    for (const [k, m] of Object.entries(j.added || {})) if (m && Date.parse(m.jat || m.at) > cutoff) added[k] = m;
    return { added, removed: Array.isArray(j.removed) ? j.removed : [] };
}
async function saveSignupJournal(env, date, j) {
    await env.BALL_KV.put(`line_signup_journal:${date}`, JSON.stringify(j), { expirationTtl: SIGNUP_TTL });
}

// LINE 名字和大頭照（給網站「LINE 配對」分頁用）。每個人一週最多重新抓一次，改名、換大頭照會跟著更新。
const KV_PICS = 'line_pics'; // { userId: 大頭照網址 }
async function lineDisplayName(env, groupId, userId) {
    const names = await kvGetJson(env, KV_NAMES, {});
    if (names[userId] && await env.BALL_KV.get(`line_prof_seen:${userId}`)) return names[userId];
    try {
        const url = groupId
            ? `https://api.line.me/v2/bot/group/${groupId}/member/${userId}`
            : `https://api.line.me/v2/bot/profile/${userId}`;
        const resp = await fetch(url, { headers: { 'Authorization': `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}` } });
        if (!resp.ok) return null;
        const prof = await resp.json();
        await env.BALL_KV.put(`line_prof_seen:${userId}`, '1', { expirationTtl: 7 * 86400 });
        if (prof.displayName && names[userId] !== prof.displayName) {
            names[userId] = prof.displayName;
            await kvPutJson(env, KV_NAMES, names);
        }
        const pics = await kvGetJson(env, KV_PICS, {});
        if ((prof.pictureUrl || null) !== (pics[userId] || null)) {
            if (prof.pictureUrl) pics[userId] = prof.pictureUrl; else delete pics[userId];
            await kvPutJson(env, KV_PICS, pics);
        }
        return prof.displayName || names[userId] || null;
    } catch (e) {
        return names[userId] || null;
    }
}

async function addSignup(env, { userId, groupId, msgId, via, player = null, rawName = null, date = null, src = null }) {
    const today = date || taipeiToday();
    if (via !== 'proxy' && (await kvGetJson(env, KV_IGNORED, {}))[userId]) return null; // 不是球員的人不算
    if (!player && !rawName) {
        const members = await kvGetJson(env, KV_MEMBERS, {});
        if (members[userId]) player = { id: members[userId].playerId, label: members[userId].label };
    }
    const entry = { id: String(msgId || Date.now()), userId, via, at: new Date().toISOString() };
    if (player) { entry.playerId = player.id; entry.label = player.label; }
    if (rawName) entry.rawName = rawName;
    if (src) entry.src = src;
    const existing = await loadSignups(env, today);
    // 已經報名過就不重複；但別人幫他 +1 過、現在他本人 +1，還是要記（人頭卡本人 +1 才算真的來打）
    const pos = () => existing.findIndex(s => signupKey(s) === signupKey(entry)) + 1;
    const name = player ? shortName(player.label) : rawName;
    if (existing.some(s => signupKey(s) === signupKey(entry) && !(s.via === 'proxy' && via !== 'proxy'))) {
        // 有人貼了名單、名單上沒有他（韋伶 12-27「要，提醒一下」）：不說「已經在名單上」，說怎麼排進去
        const off = player ? await offListHint(env, today, player) : null;
        return { status: 'already', name: name || (await lineDisplayName(env, groupId, userId)) || '你', pos: pos(), total: existing.length, date: today, ...(off ? { offList: off } : {}) };
    }
    if (!player && !rawName) entry.displayName = await lineDisplayName(env, groupId, userId);
    await saveSignup(env, today, entry);
    markSignupTouched(today);
    const after = await loadSignups(env, today);
    const p = after.findIndex(s => signupKey(s) === signupKey(entry)) + 1;
    return { status: 'added', name: name || entry.displayName || '你', pos: p || after.length, total: after.length, date: today };
}

// === +2、+3：問要幫誰報名，下一則打的名字就幫他們報 ===
const PLUS_PENDING_TTL = 15 * 60; // 15 分鐘內打名字才算
function plusPendingKey(userId) { return `line_plus_pending:${userId}`; }

// +N（打字或 +N 貼圖）：自己先報名，再問另外 N-1 位是誰
async function startPlusN(env, userId, groupId, msgId, n, day, via) {
    const res = await addSignup(env, { userId, groupId, msgId, via, date: day });
    const need = n - 1;
    // 球團裡還不認得的人：先只問「你是誰」，配好再問另外幾位（兩個一起問，回「Joe」分不出是在說自己還是朋友）
    let who = await whoAskLine(env, userId, res, true);
    // 之前問過「你是誰」還沒回：也先等他回自己是誰，免得朋友的名字被當成他自己
    if (!who && pairScope() && userId && (await env.BALL_KV.get(whoPendingKey(userId))) && !(await kvGetJson(env, KV_MEMBERS, {}))[userId]) who = true;
    // 這次問的「你是誰」跟著 +2 一起過期：15 分鐘後才回的名字分不出是自己還是朋友，就不當成自己（「我是 名字」隨時都可以）
    if (who) await env.BALL_KV.put(whoPendingKey(userId), '1', { expirationTtl: PLUS_PENDING_TTL });
    await env.BALL_KV.put(plusPendingKey(userId), JSON.stringify({ need, date: day || taipeiToday(), at: Date.now(), ...(who ? { waitWho: true } : {}) }), { expirationTtl: PLUS_PENDING_TTL });
    if (who) return joinLines(signupConfirm(res), day ? null : await unbanSelfHead(env, userId), await whoCard(env, userId, res && res.name, whoAskPlusLine(need), `點自己的名字，我就認得你；另外 ${need} 位等一下再問`));
    return joinLines(signupConfirm(res), plusAskLine(need), day ? null : await unbanSelfHead(env, userId));
}
function plusAskLine(need) { return pickOne(CUTE_ASK)(need) + (need > 1 ? '（用空白或頓號隔開）' : ''); }
function whoAskPlusLine(need) { return `我還不認得你，先回我你在名單上的名字就好 🙏 另外 ${need} 位等一下再問`; }
// 問完「你是誰」（配好、找不到、跳過）就接著問另外幾位
async function plusAfterWho(env, userId, note) {
    const p = await kvGetJson(env, plusPendingKey(userId), null);
    if (!p || !p.waitWho) return null;
    const next = { ...p, at: Date.now(), ...(note ? { whoHint: true } : {}) };
    delete next.waitWho; delete next.whoWarned;
    await env.BALL_KV.put(plusPendingKey(userId), JSON.stringify(next), { expirationTtl: PLUS_PENDING_TTL });
    return note ? null : plusAskLine(p.need);
}

// 「小明小華」→ ['小明','小華']：只用中文，整串切成 2～4 段、每段剛好是名單上一位的名字（不比讀音），切法只有一種才算
function splitGluedNames(s, players) {
    if (!/^[\u4e00-\u9fff]{4,16}$/.test(s)) return null;
    const one = x => players.filter(p => playerNameTokens(p).includes(x)).length === 1;
    const found = [];
    const walk = (i, acc) => {
        if (found.length > 1) return;
        if (i === s.length) { if (acc.length >= 2) found.push(acc); return; }
        if (acc.length >= 4) return;
        for (let j = i + 2; j <= Math.min(s.length, i + 4); j++) if (one(s.slice(i, j))) walk(j, [...acc, s.slice(i, j)]);
    };
    walk(0, []);
    return found.length === 1 ? found[0] : null;
}
// 「十1」前面那段是不是報名的樣子：空的、我、今天…，或每個詞都剛好對到名單上一位（不比讀音）
async function tenPlusOk(text) {
    const m = String(text).match(/^(.*?)十\s*[1１-９1-9]\s*$/);
    if (!m) return false;
    const pre = m[1].replace(/@可愛球經/g, ' ').replace(/今天|今晚|今日|明天|明日/g, ' ').replace(DAY_EXPR_ALL, ' ').trim();
    const compactPre = pre.replace(/\s+/g, '').replace(/也$/, '');
    if (SELF_FILLER_RE.test(compactPre) || LATE_PREFIX_RE.test(compactPre)) return true;
    const players = await loadSitePlayers().catch(() => []);
    const one = n => { const x = String(n).toLowerCase(); return players.filter(p => playerNameTokens(p).includes(x)).length === 1; };
    if (one(compactPre)) return true;
    const tokens = pre.split(/[\s、,，/／&]+|和|跟|還有/).map(x => x.replace(/也$/, '').trim()).filter(Boolean);
    return tokens.length >= 2 && tokens.length <= 10 && tokens.every(tk => tk === '我' || one(tk));
}

// 「冠勳 宇溢 +1」「冠勳、宇溢也+1」「我跟冠勳+1」：一次幫好幾個人報名；一個名字都對不到就回 null
async function proxyMany(env, { userId, groupId, msgId, text, day, players, dayExpr = null, todayWord = null }) {
    let t = text.replace(/＋/g, '+');
    if (dayExpr) { const e = dayExprsIn(t)[0]; if (e) t = t.slice(0, e.index) + ' ' + t.slice(e.index + e[0].length); }
    else if (day) t = t.replace('明天', '');
    else if (todayWord) t = t.replace(todayWord, ' ');
    const m = t.match(/^(.*?)\s*也?\s*(\+\s*[1１一]|\+\+|加[一1]|十\s*1|\+)/);
    if (!m) return null;
    const split = re => m[1].split(re).map(x => x.replace(/也$/, '').trim()).filter(Boolean);
    let tokens = split(/[\s、,，/／&]+/);
    if (tokens.length < 2) tokens = split(/和|跟|還有/);
    // 「小明小華+1」名字黏在一起：整串剛好切成名單上的名字（每段都只對到一位）才算
    if (tokens.length < 2) { const seg = splitGluedNames(m[1].replace(/\s+/g, '').replace(/也$/, ''), players); if (seg) tokens = seg; }
    if (tokens.length < 2 || tokens.length > 10) return null;
    const py = await loadPinyin();
    const added = [], unknown = [], ambiguous = [], sounds = [];
    let selfRes = null;
    for (let i = 0; i < tokens.length; i++) {
        const tk = tokens[i];
        if (tk === '我') {
            const res = await addSignup(env, { userId, groupId, msgId: `${msgId}-${i}`, via: 'text', date: day });
            if (res) { added.push(res); selfRes = res; }
            continue;
        }
        const { matches, bySound } = findPlayersByName(tk, players, py);
        if (matches.length === 1) {
            const res = await addSignup(env, { userId, groupId, msgId: `${msgId}-${i}`, via: 'proxy', player: matches[0], date: day });
            if (res) added.push(res);
            if (bySound) sounds.push(`「${tk}」照讀音對到${fullNameOf(matches[0])}`);
        } else if (matches.length > 1) {
            ambiguous.push(`「${tk}」有 ${matches.length} 位：${matches.map(p => `${p.label}（${fullNameOf(p)}）`).join('、')}，請打中文名`);
        } else {
            unknown.push(tk);
        }
    }
    if (added.length === 0) return null;
    const dayWord = dayWordOf(day);
    const fresh = added.filter(r => r.status === 'added');
    const lines = [];
    if (fresh.length) lines.push(tidy(pickOne(CUTE_PROXY)(fresh.map(r => r.name).join('、'), dayWord, Math.max(...fresh.map(r => r.total)))));
    for (const r of added.filter(r => r.status === 'already')) lines.push(`${r.name}${dayWord}已經報名過了（第 ${r.pos} 位）`);
    lines.push(...sounds, ...ambiguous);
    if (unknown.length) lines.push(`「${unknown.join('、')}」不在名單上，沒有幫他報名（請打網站上的名字）`);
    const who = selfRes ? await whoAskLine(env, userId, selfRes) : null;
    if (who) lines.push(who);
    return lines.join('\n');
}

async function handlePlusNames(env, userId, groupId, msgId, text, compact) {
    let pending = await kvGetJson(env, plusPendingKey(userId), null);
    if (!pending) return null;
    if (/^(算了|不用了?|沒有了?|取消)$/.test(compact)) {
        await env.BALL_KV.delete(plusPendingKey(userId));
        if (pending.waitWho) { await env.BALL_KV.delete(whoPendingKey(userId)); return '好，不幫其他人報名了（之後打「我是 名字」我就認得你）'; }
        return '好，不幫其他人報名了';
    }
    if (pending.waitWho) {
        // 還在等他說自己是誰：這則不當成朋友的名字（例如「好」「等等」）
        if (await env.BALL_KV.get(whoPendingKey(userId))) return null;
        // 「你是誰」已經不用問了（網站上配好了）：照一般 +2 處理
        pending = { ...pending }; delete pending.waitWho; delete pending.whoWarned;
    }
    const hint = pending.whoHint ? '你是誰之後打「我是 名字」我就認得你' : null;
    if (pending.whoHint) { pending = { ...pending }; delete pending.whoHint; await env.BALL_KV.put(plusPendingKey(userId), JSON.stringify(pending), { expirationTtl: PLUS_PENDING_TTL }); }
    // 問句、長句就當聊天，不理（名字等 15 分鐘）
    if (compact.length > 30 || /[?？]/.test(compact)) return null;
    const tokens = text.split(/[\s、，,。/／]+/).map(t => t.replace(/也$/, '').trim()).filter(Boolean);
    if (tokens.length === 0 || tokens.length > pending.need + 2) return null;
    const players = await loadSitePlayers();
    const py = await loadPinyin();
    const added = [], unknown = [], ambiguous = [], sounds = [];
    for (const t of tokens) {
        const { matches, bySound } = findPlayersByName(t, players, py);
        if (matches.length === 1) {
            const res = await addSignup(env, { userId, groupId, msgId: `${msgId}-${added.length}`, via: 'proxy', player: matches[0], date: pending.date });
            if (res) added.push(res);
            if (bySound) sounds.push(`「${t}」照讀音對到${fullNameOf(matches[0])}`);
        } else if (matches.length > 1) {
            ambiguous.push(`「${t}」有 ${matches.length} 位：${matches.map(p => `${p.label}（${fullNameOf(p)}）`).join('、')}，請打中文名`);
        } else {
            unknown.push(t);
        }
    }
    const dayWord = dayWordOf(pending.date);
    if (added.length === 0 && ambiguous.length === 0) {
        // 一個都對不到：提醒一次，再對不到就當作他在聊天，不再追問
        if (pending.warned) { await env.BALL_KV.delete(plusPendingKey(userId)); return null; }
        await env.BALL_KV.put(plusPendingKey(userId), JSON.stringify({ ...pending, warned: true }), { expirationTtl: PLUS_PENDING_TTL });
        return `「${unknown.join('、')}」不在名單上。要幫誰報名？請打網站上的名字；不用了打「算了」`;
    }
    const fresh = added.filter(r => r.status === 'added');
    const lines = [];
    if (fresh.length) lines.push(tidy(pickOne(CUTE_PROXY)(fresh.map(r => r.name).join('、'), dayWord, Math.max(...fresh.map(r => r.total)))));
    for (const r of added.filter(r => r.status === 'already')) lines.push(`${r.name} ${dayWord}已經報名過了（第 ${r.pos} 位）`);
    lines.push(...sounds, ...ambiguous);
    if (unknown.length) lines.push(`「${unknown.join('、')}」不在名單上，沒有幫他報名（請打網站上的名字，或請${await helperName()}把他加進網站名單）`);
    if (hint) lines.push(hint);
    const left = pending.need - added.length;
    if (left > 0) {
        await env.BALL_KV.put(plusPendingKey(userId), JSON.stringify({ ...pending, need: left }), { expirationTtl: PLUS_PENDING_TTL });
        lines.push(`還差 ${left} 位，要幫誰？`);
    } else {
        await env.BALL_KV.delete(plusPendingKey(userId));
    }
    return lines.join('\n');
}

// +1 成功就回一句，讓大家知道有報到（回覆不用錢，不佔訊息額度）
// 每次隨機挑一句，名字和第幾位一定會寫到
function pickOne(list) { return list[Math.floor(Math.random() * list.length)]; }

const CUTE_ADDED = [
    (n, d, p) => `✅ ${n} 報名成功！${d}第 ${p} 位 🏸`,
    (n, d, p) => `收到～${n} +1 🏸（${d}第 ${p} 位）`,
    (n, d, p) => `${n} 來啦 🙌 ${d}第 ${p} 位`,
    (n, d, p) => `記下來了 📝 ${n} ${d}第 ${p} 位`,
    (n, d, p) => `${n} 報到 ✋ ${d}第 ${p} 位，一起流汗吧 💦`,
    (n, d, p) => `耶～${n} 要來打球 ✨ ${d}第 ${p} 位`,
    (n, d, p) => `好的好的 👌 ${n} ${d}第 ${p} 位，球拍準備好囉 🏸`,
];
const CUTE_ALREADY = [
    (n, d, p) => `${n} ${d}已經在名單上囉 😆（第 ${p} 位）`,
    (n, d, p) => `放心～${n} ${d}早就報名了，第 ${p} 位不會跑掉 😉`,
    (n, d, p) => `${n} ${d}已經報過啦 👌（第 ${p} 位）`,
];
const CUTE_MINUS = [
    (n, d, l) => `收到，${n} ${d}先休息 🥲（${d}還有 ${l} 位）`,
    (n, d, l) => `${n} 下次見～ 👋 ${d}還有 ${l} 位`,
    (n, d, l) => `${n} ${d}的報名取消了 🙏（還有 ${l} 位）`,
    (n, d, l) => `${n} -1 了，好好休息 💤（${d}還有 ${l} 位）`,
];
const CUTE_NOT_SIGNED = [
    (n, d) => `${n} ${d}本來就沒有報名喔 🤔`,
    (n, d) => `咦，${n} ${d}還沒報名耶 👀`,
];
const CUTE_PROXY = [
    (names, d, t) => `✅ 已幫 ${names} 報名 🏸（${d}共 ${t} 位）`,
    (names, d, t) => `收到～${names} 也來 🙌（${d}共 ${t} 位）`,
    (names, d, t) => `${names} 加入 ✨ ${d}共 ${t} 位`,
];
const CUTE_ASK = [
    (need) => `還有 ${need} 位要幫誰報名？打名字就好 🏸`,
    (need) => `帶朋友來嗎 👀 另外 ${need} 位是誰？打名字就好`,
    (need) => `還有 ${need} 位是誰呀？打名字我幫忙報 ✍️`,
];

// 中文名字和中文之間不留空格（「韋伶 報到」→「韋伶報到」），讀起來比較像人打的
function tidy(t) {
    return t == null ? t : String(t).replace(/([\u4e00-\u9fff]) (?=[\u4e00-\u9fff])/g, '$1');
}

function signupConfirm(res, extra = null, proxy = false) {
    if (!res) return null;
    const dayWord = dayWordOf(res.date);
    if (res.status === 'already' && res.offList) return `${tidy(`${res.name} ${dayWord}有報名，但貼的名單上沒有`)}，要排進去打「${res.offList}」`;
    const line = tidy(pickOne(res.status === 'already' ? CUTE_ALREADY : CUTE_ADDED)(res.name, dayWord, res.pos));
    const out = extra && res.status !== 'already' ? `${line} ${extra}` : line;
    // 剛報名的：回覆下面一個「我要取消」（點了＝打 -1；幫別人報的＝打「小明-1」）
    // 只在私訊給：群組裡快速回覆按鈕每個人都看得到，別人點了會變成取消他自己（韋伶 12-28「為什麼有人+1我這邊會跳出一個按鈕」）
    if (HELP_QUICK_UNDO && res.status === 'added' && scope().dm) {
        const tmr = res.date === addDays(taipeiToday(), 1), later = res.date !== taipeiToday() && !tmr;
        const dw = tmr ? '明天' : later ? res.date.slice(5).replace(/^0/, '').replace('-0', '/').replace('-', '/') : '';
        regQuick(out, proxy ? [[`取消${res.name}${dw}`, `${res.name}${dw}-1`]] : [[dw ? `我要取消${dw}的` : '我要取消（-1）', dw ? `${dw}-1` : '-1']]);
    }
    return out;
}

async function minusConfirm(env, n, name, date) {
    const day = date || taipeiToday();
    const dayWord = dayWordOf(day);
    if (!n) return tidy(pickOne(CUTE_NOT_SIGNED)(name, dayWord));
    const left = (await loadSignups(env, day)).length;
    return tidy(pickOne(CUTE_MINUS)(name, dayWord, left));
}

async function nameOfUser(env, userId, groupId) {
    const m = (await kvGetJson(env, KV_MEMBERS, {}))[userId];
    if (m && m.label) return shortName(m.label);
    return (await lineDisplayName(env, groupId, userId)) || '你';
}

function joinLines(...parts) {
    const out = parts.filter(Boolean);
    return out.length ? out.join('\n') : null;
}

// 自己 -1：取消自己報的，也取消別人幫自己報的（例如別人打「韋伶+1」），但不動自己幫別人報的
async function removeSignup(env, userId, date = null) {
    const day = date || taipeiToday();
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const myCard = members[userId] && members[userId].playerId ? cardOf(members[userId].playerId) : null;
    const keys = (await loadSignups(env, day, false)).filter(s => {
        if (s.userId === userId && s.via !== 'proxy') return true;
        return !!(myCard && s.playerId && cardOf(s.playerId) === myCard);
    }).map(s => s.key);
    await deleteSignupKeys(env, day, keys);
    if (keys.length) markSignupTouched(day);
    return keys.length;
}

// 幫別人 -1：這個人今天所有的報名（自己 +1、別人幫他 +1、貼圖）都取消，回傳取消幾筆
async function removePlayerSignups(env, player, date = null) {
    const day = date || taipeiToday();
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const card = cardOf(player.id);
    const keys = (await loadSignups(env, day, false)).filter(s => {
        const pid = s.playerId || (members[s.userId] && s.via !== 'proxy' ? members[s.userId].playerId : null);
        return pid && cardOf(pid) === card;
    }).map(s => s.key);
    await deleteSignupKeys(env, day, keys);
    if (keys.length) markSignupTouched(day);
    return keys.length;
}

async function lineListSignups(env, date = null) {
    const day = date || taipeiToday();
    const word = dayWordOf(day);
    const list = await loadSignups(env, day);
    if (list.length === 0) return `${word}還沒有人報名`;
    return `${word}報名 ${list.length} 人：\n` + list.map(s => s.label || (s.rawName ? `${s.rawName}（名字對不到）` : `${s.displayName || 'LINE 用戶'}（未綁定）`)).join('\n');
}

// === 網站用的 API ===
// GET /line-signups?date=YYYY-MM-DD：不回傳 LINE userId
async function getLineSignups(env, url, origin) {
    const date = url.searchParams.get('date') || taipeiToday();
    const signups = (await loadSignups(env, date)).map(s => ({
        id: s.id, playerId: s.playerId || null, label: s.label || null,
        displayName: s.displayName || null, rawName: s.rawName || null, via: s.via, at: s.at,
    }));
    return jsonResp({ success: true, date, signups }, origin);
}

// POST /line-signups/bind { date, id, playerId }：團主在網站上把一筆報名對應到球員。
// 自己 +1 的那筆會一併把這個 LINE 帳號綁定到該球員（以後自動認得）。
async function bindLineSignup(env, body, origin) {
    const { date, id, playerId } = body || {};
    if (!date || !id || !playerId) return jsonResp({ success: false, error: '缺少必要欄位' }, origin, 400);
    const players = await loadSitePlayers();
    const player = players.find(p => p.id === playerId) || players.find(p => cardOf(p.id) === cardOf(playerId));
    const realId = player ? player.id : playerId;
    const label = player ? player.label : (body.playerLabel || cardOf(playerId));
    const list = await loadSignups(env, date, false);
    const entry = list.find(s => s.id === id);
    if (!entry) return jsonResp({ success: false, error: '找不到這筆報名' }, origin, 404);
    if (entry.via !== 'proxy') {
        const members = await kvGetJson(env, KV_MEMBERS, {});
        for (const uid of Object.keys(members)) if (uid !== entry.userId && cardOf(members[uid].playerId) === cardOf(realId)) delete members[uid];
        members[entry.userId] = { playerId: realId, label };
        await kvPutJson(env, KV_MEMBERS, members);
        for (const s of list) if (s.userId === entry.userId && s.via !== 'proxy') {
            await saveSignup(env, date, { ...s, playerId: realId, label, displayName: undefined });
        }
    } else {
        await saveSignup(env, date, { ...entry, playerId: realId, label, rawName: undefined });
    }
    return jsonResp({ success: true }, origin);
}

// DELETE /line-signups/:date/:id：團主在網站上刪掉一筆報名（同一個人的重複報名一起刪）
async function deleteLineSignup(env, date, id, origin) {
    const list = await loadSignups(env, date, false);
    const target = list.find(s => s.id === id);
    if (target) {
        await inScope({ ...scope(), signupChanges: [] }, async () => {
            await deleteSignupKeys(env, date, list.filter(s => signupKey(s) === signupKey(target)).map(s => s.key));
            await autoPlaceDays(env, [date]).catch(e => auditErr('autoplace', e));
        });
    }
    return jsonResp({ success: true }, origin);
}

// === LINE 秘書：生通知 ===
// 任何人在群組或私訊 bot 打「生通知」（同一天再打不會重複記點、也不會打亂已排好的位置）：
//   1. 18:30 排兩張可用的人頭卡（今天已經用過的會沿用；不夠時從沒在禁用中的人頭卡挑「最久沒用過」的），並幫它們記點
//   2. 今天 +1 的人（開團問「打球嗎」的人也算）照報名順序，兩個一組排進 19:00、19:30、20:00…
//   3. 回兩則訊息：第一則是可以直接轉貼的通知，第二則是說明（誰記點了、誰沒對應、誰禁用中沒排）
// 通知開頭、人頭卡時段、第一個報名時段、時段清單：每個球團自己的設定（noticeHeader()、cfg().headCardSlot、cfg().firstPlayerSlot、cfg().times）
const PER_SLOT = 2;
// 人多的時候同一個時段租兩面場：一個時段最多 4 位（只有指定改時間才會超過 2 位），單數（1、3 位）就還差一位
const MAX_PER_SLOT = 4; // 球經自己排人（生通知、+1、補位）一個時段最多幾位；指定改時間不限（韋伶 12-27「可以約到第三面 不限制」）
const courtWord = n => ['', '一', '兩', '三', '四', '五', '六', '七', '八', '九', '十'][n] || String(n);
// 新 +1 的人先補到單數的時段（3 位的湊成兩面），再找還沒滿 2 位的時段
const openSlot = (playerSlots, slots) => playerSlots.find(x => (slots[x] || []).length % 2 === 1 && (slots[x] || []).length < MAX_PER_SLOT)
    || playerSlots.find(x => (slots[x] || []).length < PER_SLOT);

// 今天排好的時段存在 line_notice:<日期> = { slots: { '19:00': [playerId, ...] }, head: [playerId, ...] }
// 再打「生通知」會保留已經排好（含重排過）的位置，只把新 +1 的人補進有空位的時段；「重新生通知」才全部重排。
const noticeKey = date => `line_notice:${date}`;

// === 還沒生通知就改時間（韋伶 12-27「改時間為啥要先生通知才能改」「先合併，改時間也要做」）===
// 那天還沒有存好的通知時，「如瓊 改 19:30」「改 19:30」「這時間不行，7:30 可以」只先記住：
// line_pretime:<日期> = { 卡號: { t: 'HH:MM', id, at } }（每團一份，3 天後自己不見）。不發整份通知、不記點、不提醒打電話。
// 之後生通知、生明天通知、+1 自動排（排在存好的通知上，那時已經記進去了）、後台預排都把這些人當成改過時間的人（pinned）：
// 先放進記住的時段，別人不能把他擠走、湊組也不搬他。那個人那天沒報名了（-1、被取消）就拿掉；全部取消一起清掉、復原名單放回去。
// 「重新生通知」全部重排：跟生過通知後的改時間一樣不保留。存好通知之後就不再看這份（改時間直接改通知）。
const pretimeKey = date => `line_pretime:${date}`;
const PRETIME_TTL = 3 * 86400;
async function loadPretime(env, date) {
    const o = await kvGetJson(env, pretimeKey(date), null);
    return o && typeof o === 'object' && !Array.isArray(o) ? o : {};
}
async function savePretime(env, date, o) {
    if (Object.keys(o).length) await env.BALL_KV.put(pretimeKey(date), JSON.stringify(o), { expirationTtl: PRETIME_TTL });
    else await env.BALL_KV.delete(pretimeKey(date));
}
// 生通知時把記住的時間當成「上一份通知」：照說的先後放進時段，都算改過時間（pinned）
function pretimePrev(pre, players, playerSlots) {
    const slots = {}, pinned = [];
    const list = Object.entries(pre || {}).filter(([, v]) => v && (playerSlots.includes(v.t) || OPEN_SLOT_OK(v.t))).sort((a, b) => String(a[1].at || '').localeCompare(String(b[1].at || '')));
    for (const [card, v] of list) {
        const p = players.find(x => cardOf(x.id) === card);
        if (!p) continue;
        (slots[v.t] = slots[v.t] || []).push(p.id);
        pinned.push(p.id);
    }
    return pinned.length ? { slots, pinned, pre: true } : null;
}
// 生通知的說明：照說好的時間排了誰；說好的時段還只有他一位就提醒（有固定時段的團 pairUpNotes 已經會說）
function pretimeNotes(prev, slots, players) {
    if (!prev || !prev.pre) return [];
    const nm = id => shortName((players.find(p => p.id === id) || {}).label || id);
    const at = id => Object.keys(slots).find(t => (slots[t] || []).includes(id));
    const kept = prev.pinned.filter(id => at(id));
    if (!kept.length) return [];
    const out = [`照生通知前說好的時間排：${kept.map(id => `${nm(id)} ${at(id)}`).join('、')}`];
    if (!Object.keys(cfg().fixedSlots || {}).length) {
        for (const t of [...new Set(kept.map(at))]) if ((slots[t] || []).length === 1) out.push(`${t} 還只有${nm(slots[t][0])}一位，再一位 +1 或「名字 改 ${t}」就湊滿`);
    }
    return out;
}

// === 群組加新球員（韋伶 12-24）：「加入球員 CK55677 朋佳佳 佳佳 193」 ===
// 別團加進那團的名單（跟設定頁一樣）；丹尼斯加到網站名單的板凳（line_extra_players）
const MAIN_ADD_PLAYER_ADMIN_ONLY = false; // 韋伶 12-24：丹尼斯也大家都能用
const ADD_PLAYER_RE = /^(?:加入球員|新增球員|加球員|新球員|加入名單|加進名單|新增名單)\s*[:：]?\s*([\s\S]*)$/;
const addPendingKey = userId => `line_addp_pending:${userId}`;
function parsePlayerParts(body, into = {}) {
    const out = { ...into };
    const norm = String(body || '').normalize('NFKC').trim();
    for (let tok of norm.split(/[\s,，、／/]+/).filter(Boolean)) {
        const cm = tok.match(/^([A-Za-z]{2}[0-9A-Za-z]{5})(.*)$/);
        if (cm && /\d/.test(cm[1])) { out.card = cm[1].toUpperCase(); tok = cm[2]; if (!tok) continue; }
        const dm = tok.match(/^([\u4e00-\u9fff]*)(\d{3})$/);
        if (dm) { out.last3 = dm[2]; tok = dm[1]; if (!tok) continue; }
        if (/^(沒有|無|没有|不知道|沒)$/.test(tok)) { out.last3 = ''; continue; }
        // 「5倫」這種數字開頭的叫法（韋伶 12-27）：當成要叫的名字
        if (/^\d{1,2}[\u4e00-\u9fff]{1,3}$/.test(tok)) { if (tok !== out.short && !out.short) out.short = tok; continue; }
        if (/^[\u4e00-\u9fff]{2,4}$/.test(tok)) {
            if (tok === out.full || tok === out.short) continue; // 前面已經說過的名字
            if (!out.full && tok.length >= 3) out.full = tok;
            else if (!out.short) out.short = tok;
            else if (!out.full) out.full = tok;
            continue;
        }
        const em = tok.match(/^([A-Za-z][A-Za-z.'-]{0,15}?)(\d{3})?$/);
        if (em && !out.eng) { out.eng = em[1]; if (em[2]) out.last3 = em[2]; }
    }
    return out;
}
async function maybeAddPlayer(env, groupId, userId, text) {
    if (!groupId || !userId) return null;
    const t = String(text || '').replace(/@可愛球經\s*/g, '').trim();
    const m = t.match(ADD_PLAYER_RE);
    let parts;
    if (m) {
        parts = parsePlayerParts(m[1]);
    } else {
        const pend = await kvGetJson(env, addPendingKey(userId), null);
        if (!pend || Date.now() - Date.parse(pend.at) > 10 * 60 * 1000) return null;
        if (/^(算了|取消|不用了|不加了|不用)$/.test(t)) { await env.BALL_KV.delete(addPendingKey(userId)); return '好，不加了'; }
        if (t.length > 40 || /[+＋\-－]\s*[0-9１-９]/.test(t)) return null; // 其他指令照常
        if (!/[A-Za-z]{2}[0-9A-Za-z]{5}|\d{3}|沒有/.test(t) && /名單|通知|打球|報名|取消|改|記點|禁用|謝|好|哈|嗎|吧|呢|啦|喔|耶|嗯/.test(t)) return null;
        parts = parsePlayerParts(t, pend.parts);
        if (JSON.stringify(parts) === JSON.stringify(pend.parts)) return null; // 這句跟加球員無關
    }
    return await addPlayerWithParts(env, userId, parts);
}
// 有了卡號、全名、末三碼就加；少了就記著，等他回
async function addPlayerWithParts(env, userId, parts) {
    if (!scope().club && MAIN_ADD_PLAYER_ADMIN_ONLY && !(await isAdmin(env, userId))) return `只有${await adminName()}可以加新球員，請跟${await adminName()}說`;
    const players = await loadSitePlayers();
    const had = parts.card && players.find(p => cardOf(p.id) === parts.card);
    if (had) { await env.BALL_KV.delete(addPendingKey(userId)); return `${parts.card} 已經在名單上了：${had.label}`; }
    // 只有英文名的人（外籍球友）：英文名就是全名
    if (!parts.full && parts.eng && !parts.short) parts = { ...parts, full: parts.eng, short: parts.eng, eng: undefined };
    const missing = [];
    if (!parts.card) missing.push('卡號（例如 CK55677）');
    if (!parts.full) missing.push('全名（例如 朋佳佳）');
    if (parts.last3 === undefined) missing.push('身分證末三碼（沒有就回「沒有」）');
    if (missing.length) {
        await env.BALL_KV.put(addPendingKey(userId), JSON.stringify({ parts, at: new Date().toISOString() }), { expirationTtl: 900 });
        const got = [parts.card, parts.full, parts.short, parts.last3].filter(Boolean).join(' ');
        return `要加新球員，還差${missing.join('、')}，回我就好${got ? `\n目前有：${got}` : ''}\n完整的寫法：加入球員 CK55677 朋佳佳 佳佳 193（卡號 全名 要叫的名字 身分證末三碼）\n不加了打「算了」`;
    }
    await env.BALL_KV.delete(addPendingKey(userId));
    const short = parts.short || (parts.full.length >= 3 ? parts.full.slice(1) : parts.full);
    const label = parts.eng && parts.eng !== short ? `${short} ${parts.eng}` : short;
    const id = `${parts.card}${parts.full}${parts.last3 || ''}`;
    if (!(await addPlayerEntry(env, id, label))) return '這筆資料格式不對，請再打一次，例如：加入球員 CK55677 朋佳佳 佳佳 193';
    return `已加入名單：${label}（${showId(id)}）\n之後打「${short}+1」就可以報名`;
}
// === 隨口說「幫我加小明」（韋伶 12-27）===
// 以前這種話交給聊天的 AI，它只會說「我沒辦法改名單」。現在用固定規則接：
//   名單上沒有小明 → 問「要幫小明報名，還是把他加進球員名單？」：回「加名單」走加球員（問卡號、全名、末三碼）；回「報名」照「小明+1」處理
//   名單上有小明 → 問「要幫他報名今天嗎？」：回「對」就幫他 +1（有人剛喊明天就問今天還是明天，不會連問兩次）
//   說清楚「加進名單」的 → 直接問缺的資料。寫進名單的一律是 addPlayerWithParts()，不是 AI。只在群組；問題存在聊天室的 ChatLog（10 分鐘）
// 「5倫」這種數字開頭的名字也算（韋伶 12-27），但「2個」「5點」「3位」是數量、時間，不是人名
const CASUAL_NAME = "([\\u4e00-\\u9fff]{2,4}?|[A-Za-z][A-Za-z.'-]{1,11}|\\d{1,2}(?![個位人張場面點分號次顆桶天])[\\u4e00-\\u9fff]{1,3}?)";
const CASUAL_TAIL = '(?:嗎|好嗎|好不好|一下|喔|哦|啦|吧|謝謝|拜託)*[?？!！。~～]*$';
const CASUAL_LIST = '(?:球員|我們的|這團的|打球的)?名單(?:裡面|裡|中|上)?';
const CASUAL_PLEASE = '(?:請|麻煩)?(?:你)?(?:幫(?:我|忙|忙我)?|可以幫我|可不可以幫我|能不能幫我)';
// 加進名單說得很清楚的
const CASUAL_ROSTER_RES = [
    new RegExp(`^${CASUAL_PLEASE}?(?:把|將)${CASUAL_NAME}(?:也)?(?:加|放|新增)(?:進|入|到)${CASUAL_LIST}${CASUAL_TAIL}`),
    new RegExp(`^${CASUAL_PLEASE}?(?:加|新增)${CASUAL_NAME}(?:到|進|入)${CASUAL_LIST}${CASUAL_TAIL}`),
    new RegExp(`^${CASUAL_PLEASE}?${CASUAL_NAME}(?:也)?(?:加|放)(?:進|入|到)${CASUAL_LIST}${CASUAL_TAIL}`),
];
// 只說「幫我加小明」：要有「幫我／把」，或是在叫球經
const CASUAL_ADD_RES = [
    new RegExp(`^${CASUAL_PLEASE}(?:把)?加(?:一下)?${CASUAL_NAME}(?:一下|進來|進去)?${CASUAL_TAIL}`),
    new RegExp(`^${CASUAL_PLEASE}把${CASUAL_NAME}加(?:進來|進去|一下)?${CASUAL_TAIL}`),
];
const CASUAL_ADD_BARE_RE = new RegExp(`^加(?:一下)?${CASUAL_NAME}(?:一下|進來|進去)?${CASUAL_TAIL}`);
// 這些不是人名：「幫我加時段」「幫我加場地」「加油」
const CASUAL_NOT_NAME_RE = /^(?:一下|這個|那個|這些|那些|東西|什麼|甚麼|我們|你們|他們|她們|自己|進度|行程|日曆|行事曆|提醒|鬧鐘|通知|備註|照片|相簿|筆記|一個人|兩個人|時段|時間|場地|球場|場次|名單|好友|群組|line|賴|進來|進去|大家|一些|幾個|多少|一個|一位|兩個|兩位|人頭|人頭卡|球員|新人|朋友|同事|一場|一面|一點|預算|錢|球|油|班)$/i;
const CASUAL_WINDOW_MS = 10 * 60 * 1000;
const CASUAL_CANCEL_RE = /^(?:算了|不用了?|不要了?|不加了|先不要|取消|沒事|免了)[!！。~～]*$/;
const CASUAL_TO_LIST_RE = /^(?:要)?(?:幫他|幫她|把他|把她)?(?:加(?:進|入|到)?(?:球員)?名單(?:裡)?|加名單|名單|加球員|新球員|加新球員|加進去|加入|加他|加她|加)[!！。~～喔啦]*$/;
const CASUAL_SIGN_RE = /^(?:幫(?:他|她)?)?(?:報名|\+1|報)(今天|明天|兩天)?(?:的)?[!！。~～喔啦]*$|^(?:報)?(今天|明天|兩天都要|兩天)(?:的)?(?:報名)?[!！。~～喔啦]*$/;
const CASUAL_YES_RE = /^(?:對|要|好|嗯|是|ok|okay|可以|好啊|要啊|對啊|麻煩了?|拜託|好喔|要喔|對喔|好的)[!！。~～]*$/i;
function casualAddMatch(compact, addressed) {
    const c = String(compact || '').replace(/^@?可愛球經/, '').replace(/^球經/, '');
    for (const re of CASUAL_ROSTER_RES) { const m = c.match(re); if (m && !CASUAL_NOT_NAME_RE.test(m[1])) return { name: m[1], kind: 'roster' }; }
    for (const re of CASUAL_ADD_RES) { const m = c.match(re); if (m && !CASUAL_NOT_NAME_RE.test(m[1])) return { name: m[1], kind: 'ask' }; }
    if (addressed) { const m = c.match(CASUAL_ADD_BARE_RE); if (m && !CASUAL_NOT_NAME_RE.test(m[1])) return { name: m[1], kind: 'ask' }; }
    return null;
}
// 幫他報名：跟打「小明+1」一樣（days 是要報的那幾天）
async function casualSignUp(env, event, name, days) {
    const out = [];
    for (const day of days) {
        const message = { ...event.message, id: `${event.message.id || 'm'}_ca${day.slice(-2)}`, type: 'text', text: `${name}+1` };
        const r = await inScope({ ...scope(), forceDay: day }, () => handleLineEventCore(env, { ...event, message }));
        if (r) out.push(...(Array.isArray(r) ? r : [r]));
    }
    return out.length ? out.join('\n') : null;
}
function casualStartParts(name) {
    if (/^[A-Za-z]/.test(name)) return { eng: name };
    return name.length >= 3 ? { full: name } : { short: name };
}
async function maybeCasualAdd(env, event, groupId, userId, text, compact) {
    if (!userId || scope().forceDay) return null;
    // 私訊：加新球員不能在這裡做（名單上有的人照舊交給後面幫他報名）
    if (!groupId) {
        const hit = casualAddMatch(compact, true);
        if (!hit) return null;
        const inList = findPlayersByName(hit.name, await loadSitePlayers()).matches.length > 0;
        return inList && hit.kind === 'ask' ? null : `私訊裡沒辦法加新球員喔 🙏 要在群組裡打「幫我加${hit.name}」，或「加入球員 卡號 全名 要叫的名字 身分證末三碼」`;
    }
    const key = 'add:' + userId;
    const pend = await chatMetaGet(env, event, key);
    const today = taipeiToday();
    if (pend && Date.now() - pend.at < CASUAL_WINDOW_MS && pend.asked === today) {
        const c = compact.replace(/^@?可愛球經/, '').replace(/^球經/, '');
        if (CASUAL_CANCEL_RE.test(c)) { await chatMetaSet(env, event, key, null); return '好，不加了'; }
        const sign = c.match(CASUAL_SIGN_RE);
        const yes = pend.inList && CASUAL_YES_RE.test(c);
        if (sign || yes) {
            await chatMetaSet(env, event, key, null);
            const w = sign ? (sign[1] || sign[2] || '') : '';
            const days = /兩天/.test(w) ? [today, addDays(today, 1)] : w === '明天' ? [addDays(today, 1)] : [today];
            return await casualSignUp(env, event, pend.name, days);
        }
        if (!pend.inList && CASUAL_TO_LIST_RE.test(c)) {
            await chatMetaSet(env, event, key, null);
            return await addPlayerWithParts(env, userId, casualStartParts(pend.name));
        }
        // 直接回了卡號：當成要加名單
        if (!pend.inList) {
            const parts = parsePlayerParts(text, casualStartParts(pend.name));
            if (parts.card) { await chatMetaSet(env, event, key, null); return await addPlayerWithParts(env, userId, parts); }
        }
    }
    const addressed = !!event.message.toBot || /@可愛球經|^\s*(?:可愛)?球經/.test(text);
    const hit = casualAddMatch(compact, addressed);
    if (!hit) return null;
    const players = await loadSitePlayers();
    const inList = findPlayersByName(hit.name, players).matches.length > 0;
    const tmr = await tmrCallActive(env, event);
    if (!inList && hit.kind === 'roster') return await addPlayerWithParts(env, userId, casualStartParts(hit.name));
    await chatMetaSet(env, event, key, { name: hit.name, inList, at: Date.now(), asked: today }, CASUAL_WINDOW_MS);
    if (inList) return tmr
        ? `${hit.name} 已經在名單上了，要幫他報名今天還是明天？回我「今天」或「明天」就好（回了才報）`
        : `${hit.name} 已經在名單上了，要幫他報名今天嗎？回「對」就幫他 +1（要報明天就回「明天」）`;
    return `名單上還沒有 ${hit.name}。要幫 ${hit.name} 報名${tmr ? '（今天還是明天）' : '今天'}，還是把他加進球員名單？\n回「${tmr ? '今天」「明天' : '報名'}」或「加名單」就好，不用了打「算了」`;
}

// 加進這一團的名單（群組打「加入球員」、後台按的都走這裡）
async function addPlayerEntry(env, id, label) {
    if (scope().club) {
        const roster = await kvGetJson(env, ROSTER_KV_KEY, []);
        const entry = normalizeRosterEntry({ id, label });
        if (!entry) return false;
        roster.push(entry);
        await kvPutJson(env, ROSTER_KV_KEY, roster);
        if (scope().roster) scope().roster.push(entry);
    } else {
        const extras = await kvGetJson(env, KV_EXTRA_PLAYERS, []);
        extras.push({ id, label, at: new Date().toISOString() });
        await kvPutJson(env, KV_EXTRA_PLAYERS, extras);
        EXTRA_PLAYERS = extras;
    }
    return true;
}

// === 後台管名單：改名字、綽號、卡號 ===
// 卡號在好多地方當鑰匙，要一起換：名單、LINE 配對、先配好的名字、今天明天的報名和排好的名單、記點、固定時段、清空名單的備份、Monitor 的紀錄。
// 分帳、買球、庫存、分級是用「名字」記的，所以改名字時跟著換。只動這一團；名單最後才寫，中途失敗的話再按一次就會補完
async function rewritePlayer(env, old, entry, was) {
    const oldCard = cardOf(old.id), card = cardOf(entry.id), moved = card !== oldCard;
    const swap = v => typeof v === 'string' ? (cardOf(v) === oldCard ? card + v.slice(7) : v) : Array.isArray(v) ? v.map(swap) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [cardOf(k) === oldCard ? card + k.slice(7) : k, swap(x)])) : v;
    const put = async (key, fn, o) => { const s = await env.BALL_KV.get(key); if (!s) return; const n = JSON.stringify(fn(JSON.parse(s))); if (n !== s) await env.BALL_KV.put(key, n, o); };
    await put(KV_MEMBERS, m => Object.fromEntries(Object.entries(m).map(([u, x]) => [u, x && cardOf(x.playerId) === oldCard ? { ...x, playerId: entry.id, label: entry.label } : x])));
    await put(BAN_RECORDS_KV_KEY, l => l.map(r => (cardOf(r.playerId) === oldCard ? { ...r, playerId: swap(r.playerId), playerLabel: entry.label } : r)));
    const today = taipeiToday();
    for (const day of [today, addDays(today, 1)]) {
        const mine = (await loadSignups(env, day, false)).filter(s => s.playerId && cardOf(s.playerId) === oldCard);
        if (mine.length) await putBackSignups(env, day, mine.map(({ key, date: _d, jat: _j, ...m }) => ({ key, meta: { ...m, playerId: entry.id, label: entry.label } })));
        if (moved) { await put(noticeKey(day), swap); await put(pretimeKey(day), swap, { expirationTtl: PRETIME_TTL }); }
    }
    if (moved) {
        await put(KV_PENDING, m => Object.fromEntries(Object.entries(m).map(([k, x]) => [k, x && x.card === oldCard ? { ...x, card } : x])));
        await put(KV_ENG_PENDING, l => l.map(x => (x.card === oldCard ? { ...x, card } : x)));
        await put(CLEAR_UNDO_KEY, swap, { expirationTtl: 1800 });
        if (scope().club) await put(GROUP_CONFIG_KV_KEY, c => (c.fixedSlots ? { ...c, fixedSlots: swap(c.fixedSlots) } : c));
    }
    if (entry.label !== was) {
        const re = v => v === was ? entry.label : Array.isArray(v) ? v.map(re) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k === was ? entry.label : k, re(x)])) : v;
        for (const k of [BALL_KV_KEY, TIER_KV_KEY, PAYMENT_KV_KEY, BALL_INVENTORY_KV_KEY]) await put(k, re);
    }
}

// 「生明天通知」「明天生通知」「排明天名單」→ 'make'；「重新生明天通知」→ 'fresh'；「明天通知」「明天的通知」→ 'show'
function tomorrowNoticeAsk(compact) {
    const c = String(compact || '').replace(/^(?:可愛)?(?:球經)?/, '');
    if (/^明天(?:的)?通知[?？]?$/.test(c)) return 'show';
    let m = c.match(/^(重新)?(?:生|產生|排)明天(?:的)?(?:通知|名單)$/) || c.match(/^明天(?:的)?(重新)?(?:生通知|產生通知|排名單|排通知|生名單)$/) || c.match(/^(重新)?(?:生通知|排名單|排通知|產生通知)明天(?:的)?$/);
    if (!m) return null;
    return m[1] ? 'fresh' : 'make';
}
// 私訊裡的生通知類：{ tmr, fresh }；「明天通知」（看存好的）不算
function dmNoticeKind(compact) {
    const c = String(compact || '').replace(/^(?:可愛)?(?:球經)?/, '');
    const t = tomorrowNoticeAsk(c);
    if (t === 'make' || t === 'fresh') return { tmr: true, fresh: t === 'fresh' };
    if (/^(生通知|產生通知|排名單|排通知|生名單)$/.test(c)) return { tmr: false, fresh: false };
    if (/^重新生通知$/.test(c)) return { tmr: false, fresh: true };
    return null;
}
// 丹尼斯球友私訊生通知：照現在的報名排一次給他看，什麼都不存（跟韋伶私訊「團名 生通知」一樣）
async function dmNoticePreview(env, tmr, fresh) {
    if (scope().sandbox) return DM_NO_LIST_TEXT;
    const { notice, notes } = await noticePreview(env, env, tmr, fresh);
    const day = tmr ? '明天' : '今天';
    const cmd = (fresh ? '重新' : '') + (tmr ? '生明天通知' : '生通知');
    const head = `👀 ${day}${fresh ? '全部重排' : ''}的預覽（照現在報名${tmr ? '明天' : ''}的人排；只是給你看，沒存、沒記點，群組裡看不到）`;
    const tail = fresh && !scope().club ? `真的要全部重排，要請${await adminName()}在群組打「${cmd}」` : `真的要排，請在群組打「${cmd}」`;
    return [`${head}\n\n${notice}`, ...(notes ? [notes] : []), tail];
}
// 在「今天＝明天」的範圍裡跑：taipeiToday() 回明天，不提醒打電話改場地
function inTomorrow(fn) {
    const d = addDays(taipeiToday(), 1);
    return inScope({ ...scope(), today: d, tmr: true }, fn);
}
// 明天的人頭卡先排不記點（韋伶 12-23）：ban_records 的寫入只留在記憶體，當天打「生通知」才真的記點
function noBanKV(kv) {
    const mem = new Map();
    return {
        get: async (k, o) => (k === 'ban_records' && mem.has(k)) ? (o === 'json' || (o && o.type === 'json') ? JSON.parse(mem.get(k)) : mem.get(k)) : kv.get(k, o),
        getWithMetadata: (k, o) => kv.getWithMetadata(k, o),
        put: async (k, v, o) => { if (k === 'ban_records') mem.set(k, v); else await kv.put(k, v, o); },
        delete: async k => { if (k === 'ban_records') mem.set(k, '[]'); else await kv.delete(k); },
        list: opt => kv.list(opt),
    };
}
async function buildTomorrowNotice(env, fresh) {
    const d = addDays(taipeiToday(), 1);
    const e = { ...env, BALL_KV: noBanKV(env.BALL_KV) };
    const r = await inTomorrow(() => buildNotice(e, fresh));
    const [notice, rawNotes] = Array.isArray(r) ? r : [r, ''];
    const notes = String(rawNotes || '')
        .replace(/，?今天照常用，系統已自動把卡設成禁用（.*?起可再用）/g, '，明天有人打「生通知」時才記點')
        .replace(/，?系統已自動把卡設成禁用（.*?起可再用）/g, '，明天有人打「生通知」時才記點')
        .replace(/，?今天還沒有人 \+1，先不設成禁用；有人 \+1 之後再打一次「生通知」才會設/g, '，明天還沒有人 +1，明天有人打「生通知」時才記點')
        .replace(/今天/g, '明天');
    const head = `📅 明天（${fmtMD(d)}）的通知，過了半夜就照這份排；之後再 +1 的人我會直接排進去`;
    return [`${head}\n\n${notice}`, ...(notes ? [notes] : [])];
}
// 改時間：今天和明天都有通知時，看這句話對哪一天有用；兩天都有用就問「改今天還是明天？」
async function reschedOnDay(env, userId, text, day, dry) {
    const e = dry ? { ...env, BALL_KV: dryKV(env.BALL_KV) } : env;
    const run = async () => (await maybeProxyReschedule(e, text, userId)) || (userId ? await maybeReschedule(e, userId, text) : null);
    if (day !== 'tmr') return await run();
    const r = await inTomorrow(run);
    if (!r) return r;
    // 明天還沒生通知（記住時間）：回覆裡已經寫明天了，不加「明天的通知」
    if (!(await e.BALL_KV.get(noticeKey(addDays(taipeiToday(), 1))))) return r;
    const tag = '📅 明天的通知：';
    return Array.isArray(r) ? [`${tag}\n${r[0]}`, ...r.slice(1)] : `${tag}\n${r}`;
}
async function maybeRescheduleAnyDay(env, userId, text, event = null) {
    // 沒講幾點（「晚一點」「早一點」「這時間我不行」）：不自己挪，整句很清楚要換自己的時段才問幾點，其他（「晚一點簽」「晚一點打電話」）不出聲
    // （韋伶 12-28「晚一點簽和晚一點打電話都會不小心觸動排場」）
    if (!/\d/.test(normalizeClock(text))) return wantsOtherSlot(text) ? await askOwnSlotTime(env, userId, text, event) : null;
    const today = taipeiToday();
    // 有寫「明天」「今天」就照寫的那天
    if (/明天/.test(text) && !/今天/.test(text)) return await reschedOnDay(env, userId, text.replace(/明天(?:的)?/g, ' ').trim(), 'tmr', false);
    if (/今天/.test(text) && !/明天/.test(text)) return await reschedOnDay(env, userId, text.replace(/今天(?:的)?/g, ' ').trim(), 'today', false);
    // 兩天都先試算：還沒生通知的日子也算（記住時間）
    const [a, b] = [await reschedOnDay(env, userId, text, 'today', true), await reschedOnDay(env, userId, text, 'tmr', true)];
    const okA = Array.isArray(a), okB = Array.isArray(b); // 有改到才會回陣列；只有錯誤訊息是字串
    // 那一天沒改成（例如時段滿了），另一天只是還沒生通知、要順便幫他報名：說沒改成的原因，不跑去另一天
    const signOnly = r => /記住了/.test(r[0]) && /還沒報名/.test(r[0]);
    // 那一天本來就排在那個時段，另一天他沒報名也沒排：不要跑去另一天幫他報名（韋伶 12-27「佳佳換到2000」跑去排明天）
    const isIn = r => Array.isArray(r) && (/已幫/.test(r[0]) || (/記住了/.test(r[0]) && !/還沒報名/.test(r[0])));
    const already = r => typeof r === 'string' && /本來就(?:排|記)在/.test(r);
    const stay = (r, here, other) => {
        const m = r.match(/^(.+?)本來就(?:排|記)在\s*(?:今天|明天)?\s*(\d{1,2}:\d{2})/m);
        const line = r.replace(/本來就(排|記)在\s*(?:今天|明天)?\s*/g, (_, x) => `${here}本來就${x}在 `);
        return m ? `${line}\n要排${other}就打「${m[1].trim()} ${other}改 ${m[2]}」` : line;
    };
    if (already(a) && okB && !isIn(b)) return stay(a, '今天', '明天');
    if (already(b) && okA && !isIn(a)) return stay(b, '明天', '今天');
    if (okA && !okB) return b && signOnly(a) ? b : await reschedOnDay(env, userId, text, 'today', false);
    if (okB && !okA) return a && signOnly(b) ? a : await reschedOnDay(env, userId, text, 'tmr', false);
    if (!okA && !okB) return a || b || null;
    // 那個人只在其中一天（排在通知裡，或還沒生通知但有報名）：就改那一天（另一天只是幫他報名排進去）
    const isPre = r => /記住了/.test(r[0]);
    const inDay = r => /已幫/.test(r[0]) || (isPre(r) && !/還沒報名/.test(r[0]));
    const inA = inDay(a), inB = inDay(b);
    if (inA && !inB) return await reschedOnDay(env, userId, text, 'today', false);
    if (inB && !inA) return await reschedOnDay(env, userId, text, 'tmr', false);
    if (!inA && !inB) {
        // 兩天都沒有他：有通知的那天優先（跟以前一樣），兩天都還沒生通知就今天
        if (isPre(a) && !isPre(b)) return await reschedOnDay(env, userId, text, 'tmr', false);
        // 上面剛有人喊明天（跟 +1 一樣）：兩天都還沒生通知、他兩天都沒報名，就先問哪天
        const askDay = isPre(a) && isPre(b) && userId && event && await tmrCallActive(env, event);
        if (askDay) {
            await env.BALL_KV.put(`line_resched_pending:${userId}`, JSON.stringify({ text, at: new Date().toISOString() }), { expirationTtl: 300 });
            return '上面有人在喊明天，這個是改今天還是明天？回我「今天」或「明天」就好（回了才記）';
        }
        if (isPre(a) || isPre(b) || !userId) return await reschedOnDay(env, userId, text, 'today', false);
    }
    if (!userId) return await reschedOnDay(env, userId, text, 'today', false);
    await env.BALL_KV.put(`line_resched_pending:${userId}`, JSON.stringify({ text, at: new Date().toISOString() }), { expirationTtl: 300 });
    return isPre(a) || isPre(b) ? '今天和明天都有報名，要改今天還是明天？回「今天」或「明天」就好' : '今天和明天的通知都有排到，要改今天還是明天？回「今天」或「明天」就好';
}

// === 一次清掉一天的報名 ===
// 「今天全部取消」「明天全部取消」「清空名單」：誰都能用（韋伶 12-23 決定），但要 2 分鐘內有人回「確定」才清；
// 清掉後 30 分鐘內打「復原名單」全部放回去。清今天的會一起清掉今天的通知和通知記的人頭卡點。只在群組裡有用。
const CLEAR_ASK_RE = /^(?:可愛)?(?:球經)?(?:(今天|今日|明天)?(?:的)?(?:報名)?(?:名單)?全部(?:都)?取消(?:報名)?|(?:清空|清掉|清除)(今天|明天)?(?:的)?(?:報名)?名單|取消(今天|明天)(?:的)?全部(?:報名)?)$/;
const CLEAR_YES_RE = /^(?:確定|確認|確定清空|確定清掉|確定取消)[!！]?$/; // 「好」「對」太常講，不算
const CLEAR_UNDO_RE = /^(?:復原|恢復|還原)(?:今天|明天)?(?:的)?(?:報名)?名單$/;
const CLEAR_PENDING_KEY = 'line_clear_pending';
const RENOTICE_PENDING_KEY = 'line_renotice_pending'; // 14:00 後「重新生通知」等「確定」
// 今天已經過了打電話訂場地的時間（cfg().bookingTime，台北時間）
function pastBookingTime() {
    const now = new Date(Date.now() + 8 * 3600 * 1000);
    const [bh, bm] = cfg().bookingTime.split(':').map(Number);
    return now.getUTCHours() * 60 + now.getUTCMinutes() >= bh * 60 + bm;
}
// 打電話約場地的時間（cfg().bookingTime）過了，今天的通知鎖住（韋伶 12-28「14:00開始搶場地之後 觸發重新排場地很容易變超混亂」「都照建議」）：
// 已經排好的人不動；新 +1 不插進時段，放最下面「晚來的」（late），只補進已經搶到場又剛好缺一位的時段；
// 「重新生通知」、明天的通知（scope().tmr）、還沒生通知（prev 是還沒生通知前記住的時間）都不鎖
function bookingLockOn(prev) {
    return !!(prev && prev.slots && !prev.pre && !scope().tmr && pastBookingTime());
}
async function lockedToday(env) {
    if (scope().tmr || !pastBookingTime()) return false;
    return !!(await env.BALL_KV.get(noticeKey(taipeiToday())));
}
// 今天已經打勾的場（開了搶場打勾的球團和丹尼斯）
async function lockTicks(env) {
    if (cfg().grabTick !== true || env.SCOPE === 'group') return {};
    try { return await grabRead(env, env.CLUB ? env.CLUB.gid : 'main', taipeiToday()); } catch (e) { return {}; }
}
// 網站「通知」頁用（韋伶 12-29「竟然沒有按照搶場地的最新資訊更換」）：今天每個時段搶到哪幾面、沒約到，只給顯示
// { 'HH:MM': { c: ['B'], text: 'B' 或 null（通知文字要寫的場地，跟群組的文字一樣：寫的面都搶到了才換）, done, part, miss } }
async function siteGrab(env, date) {
    if (cfg().grabTick !== true || date !== realToday()) return {};
    try {
        const st = await grabState(env, date);
        if (!st) return {};
        const out = {};
        for (const r of grabRows(st, await grabRead(env, env.CLUB ? env.CLUB.gid : 'main', date))) {
            const cs = r.l.length ? [...new Set(r.l.map((x, i) => grabEntryCourt(x, i, r.court0)).filter(Boolean))] : [];
            if (!r.l.length && !r.missAll && !(r.miss || []).length) continue; // 有勾就列，沒說哪一面（「搶到 20:00」「我搶到了」）也算
            out[r.t] = { c: cs, n: r.l.length, text: cs.length && cs.length >= courtList(r.court0).length ? cs.join('、') : null, done: r.done, part: r.part, miss: !!r.missAll, missSome: !r.missAll && (r.miss || []).length > 0 };
        }
        return out;
    } catch (e) { return {}; }
}
// 已經搶到場、人又不夠的時段（搶到的面×2 比人多）：晚來的可以補進去
function lockGap(slots, ticks) {
    return orderedSlots(Object.keys(slots).sort()).find(t => t !== cfg().headCardSlot && slots[t] && (ticks[t] || []).length * 2 > slots[t].length) || null;
}
const lateNote = (late, players) => `晚來的（還沒排）：${late.map(id => shortName((players.find(x => cardOf(x.id) === cardOf(id)) || {}).label || id)).join('、')}；${cfg().bookingTime} 後的 +1 不插進排好的時段，${late.length >= 2 ? '湊滿兩位可以再約一場' : '再一位就可以再約一場'}`;
const SWAP_STRICT_RE = /^(.{1,12}?)\s*換卡\s*(.{1,12}?)\s*(確定)?$/;
const SWAP_BACK_RE = /^(?:(.{1,12}?)\s*換回(?:來|自己的卡)?|取消換卡\s*(.{1,12}))$/;
async function maybeSwapCard(env, groupId, userId, raw) {
    const text = String(raw || '').normalize('NFKC').replace(new RegExp('@' + BOT_NAME + '\\s*', 'g'), '').trim();
    const m = text.match(SWAP_STRICT_RE), b = !m && text.match(SWAP_BACK_RE);
    if (!m && !b) return null;
    if (!groupId) return '「換卡」請到群組打，私訊這裡不會改到名單喔 🙈';
    const today = taipeiToday();
    const { players } = await loadSiteData();
    const one = nm => { const r = findPlayersByName(String(nm).trim(), players).matches; return r.length === 1 ? r[0] : r.length ? 'many' : null; };
    const aName = (m ? m[1] : (b[1] || b[2])).trim();
    const a = one(aName);
    if (a === 'many') return `「${aName}」名單上有好幾位，請打全名`;
    if (!a) return m && /^[\u4e00-\u9fffA-Za-z][\u4e00-\u9fffA-Za-z0-9 ]{1,11}$/.test(aName) && one(m[2].trim()) ? `名單上找不到「${aName}」` : null; // 「我換回來了」這種聊天不出聲
    const notice = await kvGetJson(env, noticeKey(today), null);
    if (!notice) return '今天還沒生通知，生通知之後再打「' + shortName(a.label) + ' 換卡 名字」';
    const where = Object.keys(notice.slots || {}).find(t => notice.slots[t].some(id => cardOf(id) === cardOf(a.id))) || ((notice.head || []).some(id => cardOf(id) === cardOf(a.id)) ? cfg().headCardSlot : null);
    const swaps = (await kvGetJson(env, swapKey(today), null)) || {};
    const sa = shortName(a.label);
    if (b || (m && one(m[2]) && one(m[2]).id === a.id)) {
        const cur = swaps[cardOf(a.id)];
        if (!cur) return `${sa}今天本來就是用自己的卡`;
        delete swaps[cardOf(a.id)];
        await kvPutJson(env, swapKey(today), swaps, { expirationTtl: 3 * 86400 });
        refreshSwaps(swaps);
        return `好，${sa}${where ? ' ' + where : ''} 換回自己的卡：${showId(a.id)}`;
    }
    if (!where) return `${sa}今天沒有排在名單上，排進去之後再換卡`;
    const bName = m[2].trim();
    const bp = one(bName);
    if (bp === 'many') return `「${bName}」名單上有好幾位，請打全名`;
    if (!bp) return [...bName].length >= 2 && !/[了啦喔嗎吧呢]$/.test(bName) ? `名單上找不到「${bName}」，要借的卡要先在名單上（加入球員 卡號 全名 名字 末三碼）` : null;
    const sb = shortName(bp.label);
    // 這張卡今天已經在用（自己排了、或已經借給別人）：先提醒，不直接換
    if (!m[3]) {
        const used = Object.keys(notice.slots || {}).find(t => notice.slots[t].some(id => cardOf(id) === cardOf(bp.id)));
        const lent = Object.entries(swaps).find(([c, x]) => c !== cardOf(a.id) && cardOf(x.id) === cardOf(bp.id));
        const bans = await kvGetJson(env, BAN_RECORDS_KV_KEY, []);
        const ban = bans.find(r => cardOf(r.playerId) === cardOf(bp.id) && r.banDate <= today && r.availDate > today);
        const why = used ? `${sb}的卡今天已經排在 ${used}` : lent ? `${sb}的卡今天已經借給${lent[1].by}了` : ban ? `${sb}的卡禁用中（${fmtMD(ban.availDate)}起才能用）` : '';
        if (why) return `${why}，同一張卡一天只能約一次。真的要換就打「${sa} 換卡 ${sb} 確定」`;
    }
    swaps[cardOf(a.id)] = { id: bp.id, by: sa, at: Date.now() };
    await kvPutJson(env, swapKey(today), swaps, { expirationTtl: 3 * 86400 });
    refreshSwaps(swaps);
    return [`好，${sa}今天 ${where} 先用${sb}的卡約：`, `${showId(bp.id)}（${sa}打）`, `來打的還是${sa}，${sb}不算 +1、不記點。打錯了打「${sa} 換回」`, lockTail()].join('\n');
}
function refreshSwaps(swaps) { const sc = scopeStore.getStore(); if (sc) sc.swaps = swaps; }
const lockTail = () => cfg().grabTick === true ? '最新名單打「搶場狀況」' : '要看整張名單打「生通知」';
// 鎖住後一個時段一行：「19:30 小風（缺一位，✅ B）」「19:30 沒有人了（✅ B，記得跟場館說）」
function lockTickWord(l) {
    if (!l || !l.length) return '';
    const cs = [...new Set(l.map(x => x.court).filter(Boolean))];
    return '✅ ' + (cs.join('、') || '搶到了');
}
function lockSlotLine(slots, ticks, t, nm) {
    const ids = slots[t] || [], tw = lockTickWord(ticks[t]);
    if (!ids.length) return `${t} 沒有人了${tw ? `（${tw}，記得跟場館說）` : ''}`;
    const odd = ids.length % 2 === 1 || (ticks[t] || []).length * 2 > ids.length;
    const tag = [odd ? '缺一位' : '', tw].filter(Boolean).join('，');
    return `${t} ${ids.map(nm).join('、')}${tag ? `（${tag}）` : ''}`;
}
// 那個人在的那一面已經打勾了嗎（兩位以下的時段：有勾就算；三位以上：看他那一組）
function tickedFor(ids, l, card) {
    if (!l || !l.length) return false;
    if (ids.length <= 2) return true;
    const pr = grabPairs(ids, l).find(q => q.ids.some(id => cardOf(id) === card));
    return !!(pr && pr.e);
}
// 打勾的場要搬人（搬走或搬進去）先問：本人按「確定改」才改（韋伶 12-28「都照建議」第 5 點）。後台的改時間不問
async function lockAskMove(env, state, list, userId) {
    const ev = scope().ev;
    if (!ev || !userId) return null;
    const ticks = await lockTicks(env);
    if (!Object.keys(ticks).length) return null;
    const where = card => Object.keys(state.slots || {}).find(t => state.slots[t].some(id => cardOf(id) === card));
    const hits = [];
    for (const m of list) {
        const cur = where(m.card);
        const out = !!(cur && tickedFor(state.slots[cur], ticks[cur], m.card)), into = (ticks[m.target] || []).length > 0;
        if (out || into) hits.push({ ...m, cur, out });
    }
    if (!hits.length) return null;
    if (env.BALL_KV && env.BALL_KV.dry) return [`已幫 ${hits[0].name} 改（${cfg().bookingTime} 後打勾的場要先問）`];
    const text = ev.message && ev.message.text;
    if (!text || [...text].length > 80) return null;
    const gid = (ev.source || {}).groupId || (ev.source || {}).roomId || '';
    const who = (await tapName(env, userId, gid)) || '你';
    const h = hits[0];
    const why = h.out ? `${h.cur} ${lockTickWord(ticks[h.cur]).slice(2)} 已經搶到了` : `${h.target} ${lockTickWord(ticks[h.target]).slice(2)} 已經有人搶到了`;
    const q = `${who}，${why}，確定要把${hits.map(x => x.name).join('、')}改到 ${h.target} 嗎？${h.out ? `改了 ${h.cur} 會缺一位，` : ''}也要記得打給場館（只有${who}按才算）`;
    return regQuick(q, [['確定改', '確定改', `mvok|${userId}|${taipeiToday()}|${text}`], ['不改', '不改', `mvno|${userId}`]]);
}
const CLEAR_UNDO_KEY = 'line_clear_undo';
async function maybeClearList(env, groupId, compact) {
    const ask = compact.match(CLEAR_ASK_RE);
    const isUndo = CLEAR_UNDO_RE.test(compact);
    const pending = await kvGetJson(env, CLEAR_PENDING_KEY, null);
    const pendingLive = pending && Date.now() - Date.parse(pending.at) < 2 * 60 * 1000;
    const isYes = pendingLive && CLEAR_YES_RE.test(compact);
    if (!ask && !isUndo && !isYes) return null;
    if (!groupId) return '清空或復原名單要在群組裡打，大家才看得到';
    const today = taipeiToday();
    if (ask) {
        const word = (ask[1] || ask[2] || ask[3] || '今天') === '明天' ? '明天' : '今天';
        const date = word === '明天' ? addDays(today, 1) : today;
        const n = (await loadSignups(env, date)).length;
        if (!n) return `${word}還沒有人報名，不用清`;
        await env.BALL_KV.delete(RENOTICE_PENDING_KEY); // 一次只等一件事的「確定」
        await env.BALL_KV.put(CLEAR_PENDING_KEY, JSON.stringify({ date, word, n, at: new Date().toISOString() }), { expirationTtl: 300 });
        const heads = word === '今天' && await usesHeadCards(env, today);
        return `要清掉${word} ${n} 位的報名嗎？2 分鐘內回「確定」才會清（${word}排好的通知${heads ? '和人頭卡記點' : ''}也會一起取消），不清就不用理我`;
    }
    if (isYes) {
        await env.BALL_KV.delete(CLEAR_PENDING_KEY);
        const date = pending.date;
        const word = date === today ? '今天' : '明天';
        const entries = await loadSignups(env, date, false);
        const backup = { date, at: new Date().toISOString(), entries: entries.map(({ key, date: _d, ...m }) => ({ key, meta: m })), notice: null, bans: [], pretime: null };
        // 還沒生通知就記住的時間也一起清掉（復原名單放回去）
        backup.pretime = await kvGetJson(env, pretimeKey(date), null);
        if (backup.pretime) await env.BALL_KV.delete(pretimeKey(date));
        await deleteSignupKeys(env, date, entries.map(e => e.key));
        // 那天排好的通知也一起清掉（明天的也是，不然還留著清掉的人）；「復原名單」會放回去
        backup.notice = await kvGetJson(env, noticeKey(date), null);
        if (backup.notice) await env.BALL_KV.delete(noticeKey(date));
        if (date === today) {
            const bans = await loadBanRecords(env);
            const isNoticeBan = r => r.banDate === today && r.source === 'notice';
            backup.bans = bans.filter(isNoticeBan);
            if (backup.bans.length) await saveBanRecords(env, bans.filter(r => !isNoticeBan(r)));
        }
        await env.BALL_KV.put(CLEAR_UNDO_KEY, JSON.stringify(backup), { expirationTtl: 1800 });
        const extra = backup.bans.length ? `，也取消了人頭卡記點：${[...new Set(backup.bans.map(r => shortName(r.playerLabel || cardOf(r.playerId))))].join('、')}` : '';
        return `好，${word}的報名清掉了（${new Set(entries.map(signupKey)).size} 位）${extra}。打錯的話 30 分鐘內打「復原名單」就放回去`;
    }
    // 復原
    const b = await kvGetJson(env, CLEAR_UNDO_KEY, null);
    if (!b || Date.now() - Date.parse(b.at) > 30 * 60 * 1000) return '沒有可以復原的名單（只能復原 30 分鐘內清掉的）';
    await putBackSignups(env, b.date, b.entries);
    if (b.notice && !(await env.BALL_KV.get(noticeKey(b.date)))) await kvPutJson(env, noticeKey(b.date), b.notice);
    if (b.pretime && !(await env.BALL_KV.get(pretimeKey(b.date)))) await savePretime(env, b.date, b.pretime);
    if (b.bans && b.bans.length) {
        const bans = await loadBanRecords(env);
        for (const r of b.bans) if (!bans.some(x => x.id === r.id)) bans.push(r);
        await saveBanRecords(env, bans);
    }
    await env.BALL_KV.delete(CLEAR_UNDO_KEY);
    const word = b.date === today ? '今天' : b.date === addDays(today, 1) ? '明天' : b.date;
    const banBack = b.bans && b.bans.length ? `，人頭卡記點也放回去了：${[...new Set(b.bans.map(r => shortName(r.playerLabel || cardOf(r.playerId))))].join('、')}` : '';
    return `好，${word}的報名放回去了，${word}報名 ${(await loadSignups(env, b.date)).length} 人${banBack}`;
}

// 別的球團設了打電話訂場的順序：時段照那個順序（沒設＝照時間先後）
function orderedSlots(list) {
    const o = cfg().slotOrder || [];
    if (!o.length) return list;
    const at = t => (o.includes(t) ? o.indexOf(t) : 99);
    return [...list].sort((a, b) => at(a) - at(b) || a.localeCompare(b));
}

// 別的球團設了每人固定時段：+1 的人先排進自己的時段。
// 自己的時段已經兩位、其中有「沒固定在這裡、也沒自己改過時間」的人，就請他讓到別的空位。
function fixedSlotOf(p, playerSlots) {
    const t = (cfg().fixedSlots || {})[cardOf(p.id)];
    return t && playerSlots.includes(t) ? t : null;
}
function placeNewPlayer(p, playerSlots, slots, pinned = []) {
    const fx = cfg().fixedSlots || {};
    const f = fixedSlotOf(p, playerSlots);
    if (f) {
        const cur = slots[f] || [];
        if (cur.length >= 2 && cur.length % 2 === 0 && cur.length < MAX_PER_SLOT) {
            const guest = cur.find(id => fx[cardOf(id)] !== f && !pinned.includes(id));
            const to = guest && openSlot(playerSlots.filter(x => x !== f), slots);
            if (to) {
                slots[f] = cur.filter(x => x !== guest);
                (slots[to] = slots[to] || []).push(guest);
            }
        }
        if ((slots[f] || []).length < MAX_PER_SLOT) { (slots[f] = slots[f] || []).push(p.id); return f; }
    }
    const t = openSlot(playerSlots, slots);
    if (t) (slots[t] = slots[t] || []).push(p.id);
    return t;
}
// 韋伶 12-27：固定時段排完，有的時段只有一位（UC 三個人各在不同時段）→ 兩人一組併起來。
// 從打電話訂場順序最前面、只有單數的時段開始補，從最後面的單數時段搬一位過來；搬的人：不是固定在那裡的優先、這次才排進來的優先。
// 不搬：改過時間的人（pinned）、群組貼的名單上的人、人頭卡（keep）。最後剩一位就留在原地，備註說一聲。
// 只有設了每人固定時段的球團才會做（丹尼斯、沒設的照舊）
function pairUpFixed(slots, playerSlots, keep = [], newIds = []) {
    const out = { moved: [], odd: [] };
    const fx = cfg().fixedSlots || {};
    if (!Object.keys(fx).length) return out;
    const keepSet = new Set(keep), fresh = new Set(newIds);
    const oddSlots = () => playerSlots.filter(t => (slots[t] || []).length % 2 === 1);
    const pick = (from) => {
        const c = (slots[from] || []).filter(id => !keepSet.has(id));
        if (!c.length) return null;
        const score = id => (fx[cardOf(id)] === from ? 2 : 0) + (fresh.has(id) ? 0 : 1);
        return c.map((id, i) => [id, score(id), -i]).sort((a, b) => a[1] - b[1] || a[2] - b[2])[0][0];
    };
    const move = (id, from, to) => {
        slots[from] = slots[from].filter(x => x !== id);
        (slots[to] = slots[to] || []).push(id);
        out.moved.push({ id, from, to });
    };
    for (let guard = 0; guard < 40; guard++) {
        const odd = oddSlots();
        if (odd.length < 2) break;
        let done = false;
        // 前面的單數時段收人，從最後面的單數時段搬
        for (let ti = 0; ti < odd.length && !done; ti++) {
            const to = odd[ti];
            if ((slots[to] || []).length >= MAX_PER_SLOT) continue;
            for (let fi = odd.length - 1; fi > ti && !done; fi--) {
                const id = pick(odd[fi]);
                if (id) { move(id, odd[fi], to); done = true; }
            }
        }
        // 後面的都搬不動（改過時間、貼的名單）：反過來把前面的搬到後面
        for (let fi = 0; fi < odd.length && !done; fi++) {
            const id = pick(odd[fi]);
            if (!id) continue;
            const to = odd.find(t => t !== odd[fi] && (slots[t] || []).length < MAX_PER_SLOT);
            if (to) { move(id, odd[fi], to); done = true; }
        }
        if (!done) break;
    }
    // 同一個人來回搬只留最後結果
    const last = new Map();
    for (const m of out.moved) last.set(m.id, { id: m.id, from: last.has(m.id) ? last.get(m.id).from : m.from, to: m.to });
    out.moved = [...last.values()].filter(m => m.from !== m.to);
    // 還是單數的時段全部列出來（兩位以上落單、又都不能搬時也要提醒）
    out.odd = oddSlots().map(t => ({ slot: t, ids: [...slots[t]] }));
    return out;
}
// 韋伶 12-27：cfg().bookingTime（14:00）大家打電話約好場地之後，今天通知上已經排好的人就不換時段了，
// 只有這次新 +1 的人可以湊組或讓位。明天的通知（scope().tmr）不受影響；「重新生通知」prev 是空的，照舊全部重排。
// 後台和私訊預覽跑同一段，用同一個時間判斷。只有設了每人固定時段的球團才有搬人，丹尼斯不受影響
function lockedAfterBooking(prev) {
    if (!prev || !prev.slots || scope().tmr || !Object.keys(cfg().fixedSlots || {}).length) return [];
    const now = new Date(Date.now() + 8 * 3600 * 1000);
    const [bh, bm] = cfg().bookingTime.split(':').map(Number);
    if (now.getUTCHours() * 60 + now.getUTCMinutes() < bh * 60 + bm) return [];
    return Object.values(prev.slots).flat();
}
// 每個人這次排之前在哪個時段：上一份通知裡的人＝上一份的時段；新 +1、有固定時段的人＝他的固定時段。
// 新 +1、沒固定時段的人沒有「原本的時段」，不寫備註
function slotStarts(prev, playerSlots) {
    const start = new Map();
    for (const [t, ids] of Object.entries((prev && prev.slots) || {})) for (const id of ids) if (!start.has(id)) start.set(id, t);
    return {
        start,
        noteNew(p) { const f = fixedSlotOf(p, playerSlots); if (f && !start.has(p.id)) start.set(p.id, f); },
    };
}
// 跟上一份通知（或自己的固定時段）比，時段變了的人：同一人只寫最後結果
function slotChanges(starts, slots) {
    if (!Object.keys(cfg().fixedSlots || {}).length) return [];
    const now = new Map();
    for (const [t, ids] of Object.entries(slots)) for (const id of ids) now.set(id, t);
    const out = [];
    for (const [id, from] of starts.start) {
        const to = now.get(id);
        if (to && to !== from) out.push({ id, from, to });
    }
    return out;
}
function pairUpNotes(res, nameOf, moves = [], locked = []) {
    const notes = [];
    if (moves.length) notes.push('時段有調整：' + moves.map(m => `${nameOf(m.id)} 從 ${m.from} 移到 ${m.to}`).join('、'));
    const ones = res.odd.filter(o => o.ids.length === 1);
    const threes = res.odd.filter(o => o.ids.length >= 3);
    if (ones.length === 1) notes.push(`${nameOf(ones[0].ids[0])} 在 ${ones[0].slot} 還只有一位，再一位 +1 就湊滿`);
    else if (ones.length > 1) notes.push('還沒湊滿兩人：' + ones.map(o => `${nameOf(o.ids[0])} 在 ${o.slot}`).join('、') + '，各再一位 +1 就湊滿' +
        (locked.length ? `（${cfg().bookingTime} 後已經排好的人就不換時段了）` : '（改過時間的人不搬）'));
    for (const o of threes) notes.push(`${o.slot} 有${o.ids.length === 3 ? '三' : ' ' + o.ids.length + ' '}位（${o.ids.map(nameOf).join('、')}），再一位${o.ids.length < MAX_PER_SLOT ? ' +1 ' : `（打「名字 改 ${o.slot}」）`}就湊滿${courtWord((o.ids.length + 1) / 2)}組`);
    return notes;
}
// 有固定時段的人先排，別人再補空位
function fixedFirst(list, playerSlots) {
    if (!Object.keys(cfg().fixedSlots || {}).length) return list;
    return [...list.filter(p => fixedSlotOf(p, playerSlots)), ...list.filter(p => !fixedSlotOf(p, playerSlots))];
}

// 通知裡英文名的人：卡號、名字、末三碼中間空一格比較好讀（韋伶 12-27）：XJ12A34TOM123 → XJ12A34 TOM 123。
// 只改顯示，存的 id 不變；中文名照舊
// === 借卡約場（韋伶 12-28「那如果約到一半發現有一個人卡號到期 先用別人卡號約怎辦」）===
// 固定寫法「韋伶 換卡 裕生」：今天那一格改顯示裕生的卡號、全名、末三碼，後面小字「韋伶打」。
// 只換顯示：報名、時段、記點、改時間、-1、搶場打勾都還是韋伶；裕生不算 +1、不記點、不禁用（韋伶 12-28「1. 不要 2. 不要」）。
// 只有當天：存在 line_swap:<今天>（每團分開），隔天就沒了。「韋伶 換回」或「取消換卡 韋伶」換回來
const swapKey = d => `line_swap:${d}`;
function swapOf(id) {
    const sc = scopeStore.getStore();
    // 只有真的今天：明天的通知（生明天通知、「明天通知」把 today 換成明天）不換
    if (!sc || !sc.swaps || sc.tmr || (sc.today && sc.today !== realToday())) return null;
    return sc.swaps[cardOf(id)] || null;
}
function showId(id) {
    const s = String(id || '');
    const m = s.match(/^([A-Za-z]{2}[0-9A-Za-z]{5})([A-Za-z][A-Za-z .'-]*?)\s*(\d{3})?$/);
    return m ? [m[1], m[2].trim(), m[3]].filter(Boolean).join(' ') : s;
}
// 貼名單時寫的場地（「18:30 A」「19:00 A B」）只是想約哪一面（韋伶 12-29「早上在約搶場地的時候 雖然有指派場地 但是不應該連動到通知也變成會產生場地」）：
// 開了搶場打勾的團，通知（文字、卡片、網站）不寫，真的搶到（按 A/B/C/D 或打「730a」）才寫那一面；沒說哪一面的勾也不拿它當真的。
// 名單照樣讀得懂、notice.courts 照樣存著；設定頁自己填的每個時段場地（slotCourts）照舊；沒開搶場打勾的團照舊寫貼上來的
function pastedCourts(courts) { return cfg().grabTick === true ? {} : (courts || {}); }
function renderNotice(head, slots, courts = {}, late = []) {
    let notice = noticeHeader();
    const all = { ...slots };
    if (head.length) all[cfg().headCardSlot] = [...head, ...(slots[cfg().headCardSlot] || [])];
    const fixed = cfg().slotCourts || {};
    const shown = pastedCourts(courts);
    for (const t of orderedSlots(Object.keys(all).sort())) if (all[t].length) {
        const ct = shown[t] || fixed[t];
        notice += `\n${t}${ct ? ' ' + ct : ''}\n` + all[t].map(id => { const w = swapOf(id); return w ? `${showId(w.id)}（${w.by}打）` : showId(id); }).join('\n');
    }
    regNotice(notice, head, slots, courts, late);
    return notice;
}

// === 通知做成表格卡片（韋伶 12-27「有些球團想要生通知想要表格化」「可以，開始做」）===
// 每團 cfg().noticeStyle：'text'（預設，跟以前一樣）／'card'（LINE 的 Flex 卡片）／'both'（卡片＋原本的文字，方便複製卡號）。
// 程式裡的通知一律還是文字；renderNotice() 產生通知時順便記下「這段文字可以換成哪張卡片」（audit.notices），
// 送出前 lineMessages() 才把那則換成卡片。所以 AI 前文、引用回覆、貼名單辨識拿到的都是文字版。
// 卡片送不出去（太大、LINE 的檢查說不行）就照舊送文字。
const NOTICE_STYLES = ['text', 'card', 'both'];
const CARD_COLORS = [['#FFE4EE', '#B0285E'], ['#E3F6EA', '#1F6E3D'], ['#FFF4C7', '#7A5A00']];
const CARD_MAX_BYTES = 28000; // LINE 一個 bubble 上限 30KB，留一點空間
function realToday() { return new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10); }
// 「CK17509曾宇溢406」→ [CK17509, 曾宇溢, 406]；英文名「CJ07U42RAJATH371」→ [CJ07U42, RAJATH, 371]
function idParts(id) {
    const s = String(id || '');
    const m = s.match(/^([A-Za-z]{2}[0-9A-Za-z]{5})(.*?)\s*(\d{3})?$/);
    return m ? [m[1], m[2].trim(), m[3] || ''] : [s, '', ''];
}
function regNotice(text, head, slots, courts, late = []) {
    const sc = scopeStore.getStore(), a = auditStore.getStore();
    const list = (sc && sc.noticeCards) || (a && a.notices);
    if (!list) return;
    const style = NOTICE_STYLES.includes(cfg().noticeStyle) ? cfg().noticeStyle : 'text';
    if (style === 'text' && !(sc && sc.noticeCards) && cfg().grabTick !== true) return; // 文字的團開了搶場打勾也記（有勾時在後面加一行）
    const data = noticeCardData(head, slots, courts, late);
    list.push({ text, style, data });
}
function noticeCardData(head, slots, courts = {}, late = []) {
    const c = cfg(), day = taipeiToday(), today = realToday();
    const all = { ...slots };
    if (head.length) all[c.headCardSlot] = [...head, ...(slots[c.headCardSlot] || [])];
    const fixed = c.slotCourts || {}, shown = pastedCourts(courts);
    const rows = orderedSlots(Object.keys(all).sort()).filter(t => all[t].length).map(t => ({ t, court: shown[t] || fixed[t] || '', people: all[t].map(id => { const w = swapOf(id); return w ? [...idParts(w.id), w.by + '打', idParts(id)[1]] : idParts(id); }), ids: all[t] }));
    const word = day === today ? '今天' : day === addDays(today, 1) ? '明天' : '';
    const phone = c.venuePhone || '';
    return { day, word, title: `${word ? word + ' ' : ''}${fmtMD(day)}搶場地名單`, lines: noticeHeader().split('\n').map(x => x.trim()).filter(x => x && x !== phone), phone, rows, late: [...(late || [])], bt: c.bookingTime, ...(day === realToday() && !scope().tmr && pastBookingTime() ? { lock: true } : {}) };
}
const fText = (text, o = {}) => ({ type: 'text', text: String(text || ' ').slice(0, 2000) || ' ', wrap: true, ...o });
// 表格卡片的固定欄寬（16px 字：卡號 7 個字、末三碼 3 個數字、時段 5 個字；320 寬的手機三個字的名字也要在一行），不夠時字自己縮小不會被切掉
const NOTICE_COL = { time: '48px', card: '74px', d3: '34px' };
function noticeFlex(data, extra = [], notes = []) {
    const col = (text, flex, o = {}) => fText(text, { size: 'sm', color: '#333333', flex, ...o });
    // 表格卡片：卡號、末三碼固定寬度一行不換（窄手機也不會從中間斷開），名字吃剩下的寬度、太長換行；表頭用一樣的寬度才對得齊
    // 一個字一個 box 很佔卡片大小：字的設定盡量少（沒寫 wrap 就是不換行）
    const fixed = (w, t, o = {}) => ({ type: 'box', layout: 'vertical', width: w, flex: 0, contents: [{ type: 'text', text: String(t || ' ') || ' ', adjustMode: 'shrink-to-fit', ...o }] });
    const W = NOTICE_COL;
    const head = { type: 'box', layout: 'horizontal', spacing: 'sm', paddingStart: '6px', paddingEnd: '6px', contents: [
        fixed(W.time, '時段', { size: 'xs', color: '#8A8A8A' }), fixed(W.card, '卡號', { size: 'xs', color: '#8A8A8A' }), col('名字', 1, { size: 'xs', color: '#8A8A8A' }), fixed(W.d3, '末三碼', { size: 'xxs', color: '#8A8A8A', align: 'end' })] };
    const slotBox = (r, i) => {
        const [bg, fg] = CARD_COLORS[i % CARD_COLORS.length];
        // 沒開搶場打勾的表格卡片照舊（韋伶 12-27「沒開搶場的還可以閱讀」）；開了的一人一行（personLine）
        const people = data.grab ? r.people.map(personLine) : r.people.map(([card, name, d3, note]) => ({ type: 'box', layout: 'horizontal', spacing: 'sm', contents: [
            fixed(W.card, card, { size: 'md' }), note ? { type: 'text', text: `${name}（${note}）`, size: 'md', wrap: true, flex: 1, contents: [{ type: 'span', text: name || ' ', weight: 'bold' }, { type: 'span', text: `（${note}）`, size: 'xs', color: '#8A8A8A' }] }
                : { type: 'text', text: name || ' ', size: 'md', weight: 'bold', wrap: true, flex: 1 }, fixed(W.d3, d3 || ' ', { size: 'md', align: 'end' })] }));
        const lone = r.people.length === 1 ? [fText(data.lock ? '還差一位' : '還差一位，想打的 +1', { size: 'xs', color: fg })] : [];
        if (!data.grab) people.push(...lone);
        const g = data.grab;
        if (!g) return { type: 'box', layout: 'horizontal', spacing: 'sm', backgroundColor: bg, cornerRadius: '10px', paddingAll: '6px', contents: [
            { type: 'box', layout: 'vertical', width: W.time, flex: 0, justifyContent: 'center', contents: [{ type: 'text', text: r.t, size: 'md', weight: 'bold', color: fg, adjustMode: 'shrink-to-fit' }, ...(r.court ? [fText(courtNote(r.court, r.people.length), { size: 'xs', color: fg })] : [])] },
            { type: 'box', layout: 'vertical', flex: 1, spacing: 'xs', contents: people }] };
        // 搶場打勾：時段和場地按鈕同一行，下面名單；搶完了縮成一行「✅ 19:00 D　名字　取消」
        const l = g.ticks[r.t] || [], need = grabNeed(r.people.length);
        return grabSlotBox({ t: r.t, l, need, court0: r.court, people, extra: lone, names: r.people.map(p => p[4] || p[1] || p[0]), ids: r.ids, bg, fg, day: g.day, tag: g.tag, level: g.level || 0, base: g.courts || [], move: g.day === realToday(), miss: g.ticks[GRAB_MISS(r.t)] || [] });
    };
    const body = [];
    for (const x of extra) body.push(fText(x, { size: 'xs', color: '#666666' }));
    if (extra.length) body.push({ type: 'separator', color: '#EEEEEE' });
    if (data.grab && data.rows.length) body.push(fText(grabHint({ t: data.rows[0].t, court0: data.rows[0].court }), { size: 'xs', weight: 'bold', color: GRAB_BTN }));
    body.push(...(data.grab ? [] : [head]), ...data.rows.map(slotBox));
    if (!data.rows.length) body.push(fText('還沒有人排進時段', { size: 'sm', color: '#666666' }));
    if ((data.late || []).length) body.push(lateBox(data.late, data.grab, data.bt));
    if (data.grab && (data.grab.level || 0) >= 2 && data.grab.day === realToday()) body.push(mvTypeHint());
    const ns = notes.filter(Boolean);
    if (ns.length) body.push({ type: 'separator', color: '#EEEEEE', margin: 'md' }, ...ns.map(x => fText(x, { size: 'xs', color: '#555555' })));
    const bubble = {
        type: 'bubble', size: 'giga',
        styles: { header: { backgroundColor: '#FFC7D6' }, body: { backgroundColor: '#FFFFFF' }, footer: { backgroundColor: '#FFFFFF' } },
        header: { type: 'box', layout: 'vertical', paddingAll: '14px', spacing: 'xs', contents: [fText(data.title, { size: 'lg', weight: 'bold', color: '#4A1C38' }), ...data.lines.map(x => fText(x, { size: 'sm', color: '#6B2D52' }))] },
        body: { type: 'box', layout: 'vertical', spacing: data.grab ? 'none' : 'sm', paddingAll: '10px', contents: body },
    };
    const tel = data.phone.replace(/[^\d+]/g, '');
    if (tel.length >= 6) bubble.footer = { type: 'box', layout: 'vertical', paddingAll: '10px', contents: [{ type: 'button', style: 'primary', color: '#C22D63', height: 'sm', action: { type: 'uri', label: ('打電話 ' + data.phone).slice(0, 40), uri: 'tel:' + tel } }] };
    const m = { type: 'flex', altText: (data.title + (data.rows.length ? `，${data.rows.length} 個時段` : '')).slice(0, 400), contents: bubble };
    // 場地按鈕太多、卡片太大：每個時段退回一顆按鈕再試
    if (data.grab && (data.grab.level || 0) < 2 && flexBytes(m) > CARD_MAX_BYTES) return noticeFlex({ ...data, grab: { ...data.grab, level: (data.grab.level || 0) + 1 } }, extra, notes);
    return m;
}
const flexBytes = m => new TextEncoder().encode(JSON.stringify(m.contents)).length;
// 要送出的回覆：登記過的通知文字照那團的樣子換成卡片。一則裡除了通知還有別的字（例如「📅 明天的通知…」），放進卡片上面的小字
// 回 { messages, flex }：messages 給 LINE；flex 是有沒有換成卡片（送不出去時要改送文字）
function lineMessages(list, notices) {
    const texts = (Array.isArray(list) ? list : [list]).filter(Boolean);
    if (!notices || !notices.length) return { messages: texts, flex: false };
    const out = [];
    let flex = false;
    // 快速回覆（+1 之後的「我要取消」、選時間）：放在最後一則下面
    const quick = notices.filter(x => x.style === 'quick' && texts.some(s => typeof s === 'string' && s.includes(x.text))).flatMap(x => x.quick).slice(0, 13);
    for (let i = 0; i < texts.length; i++) {
        const s = texts[i];
        const n = typeof s === 'string' ? notices.filter(x => x.style !== 'text' && x.style !== 'quick' && s.includes(x.text)).sort((a, b) => b.text.length - a.text.length)[0] : null;
        if (!n) { out.push(s); continue; }
        const at = s.indexOf(n.text);
        const extra = [s.slice(0, at), s.slice(at + n.text.length)].join('\n').split('\n').map(x => x.trim()).filter(Boolean);
        // 卡片：緊接在通知後面的說明也放進卡片（只有卡片時就不再另外送那則）
        const next = texts[i + 1];
        const nextIsNotes = !n.flex && n.style === 'card' && typeof next === 'string' && !notices.some(x => next.includes(x.text));
        const card = n.flex || noticeFlex(n.data, extra, nextIsNotes ? next.split('\n') : []);
        // 可以左右滑的卡片（功能說明）整則 50KB 以內、每張 30KB 以內
        const tooBig = card.contents && card.contents.type === 'carousel' ? flexBytes(card) > 49000 || card.contents.contents.some(b => new TextEncoder().encode(JSON.stringify(b)).length > CARD_MAX_BYTES) : flexBytes(card) > CARD_MAX_BYTES;
        if (tooBig) { out.push(s); continue; }
        flex = true;
        if (n.keepExtra && extra.length) { if (n.extraFirst) out.push(extra.join('\n'), card); else out.push(card, extra.join('\n')); } // 功能卡片後面接的話（管理員提示、還沒配對的人）另外送一則
        else if (n.style === 'both') out.push(card, s);
        else { out.push(card); if (nextIsNotes) i++; }
    }
    // 一次最多 5 則：放不下就整份照舊送文字
    if (out.length > 5) return { messages: texts, flex: false };
    if (quick.length && out.length) {
        const i = out.length - 1, last = typeof out[i] === 'string' ? { type: 'text', text: out[i].slice(0, 4900) } : { ...out[i] };
        last.quickReply = { items: quick.map(([label, text, data]) => ({ type: 'action', action: data ? { type: 'postback', label: [...label].slice(0, 20).join(''), data, displayText: text } : { type: 'message', label: [...label].slice(0, 20).join(''), text } })) };
        out[i] = last;
        return { messages: out, flex, quick: true };
    }
    return { messages: out, flex };
}
// 卡片先給 LINE 檢查一次（不會送出、不算則數），不行就送文字
async function lineValidate(env, messages) {
    try {
        const r = await fetch('https://api.line.me/v2/bot/message/validate/reply', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}` }, body: JSON.stringify({ messages: lineWire(messages) }) });
        if (r.ok) return true;
        const why = await lineWhy(r);
        auditErr('reply', new Error(`LINE 不收這張卡片（${r.status}），改送文字${why ? '：' + why : ''}`));
        return false;
    } catch (e) { return true; } // 檢查連不上就直接送，送不出去還會改送文字
}
// 卡片先檢查：拿處理完指令當下的訊息去檢查（不等後面撞卡提醒那些）；回傳檢查過的卡片和結果
function lineCheckEarly(env, list, notices) {
    const m = lineMessages(list, notices);
    if (!m.flex) return null;
    const cards = m.messages.filter(x => typeof x === 'object');
    return { cards: JSON.stringify(cards), ok: lineValidate(env, m.messages) };
}
async function lineReplyNotices(env, replyToken, list, notices, early = null, ms = null) {
    const m = lineMessages(list, notices);
    // 只有快速回覆（沒有卡片）：直接送，LINE 不收就照舊送文字
    if (!m.flex && m.quick) return (await lineReply(env, replyToken, m.messages)) || await lineReply(env, replyToken, list);
    if (!m.flex) return await lineReply(env, replyToken, list);
    // 文字訊息照規格包好（lineWire）一定收；卡片跟先檢查過的一模一樣，就用那次的結果，不然再檢查一次
    const cards = JSON.stringify(m.messages.filter(x => typeof x === 'object'));
    const okNow = early && early.cards === cards ? await early.ok : await lineValidate(env, m.messages);
    if (ms && ms._t) ms.check = Date.now() - ms._t;
    if (okNow) {
        const sent = await lineReply(env, replyToken, m.messages);
        if (sent) return sent;
    }
    return await lineReply(env, replyToken, list);
}

async function buildNotice(env, fresh = false) {
    auditAct(fresh ? 'renotice' : 'notice');
    const today = taipeiToday();
    const site = await loadSiteData();
    const players = site.players;
    if (players.length === 0) return scope().sandbox ? DM_NO_LIST_TEXT : '讀不到網站的球員名單，等一下再試一次';
    const times = site.times.length ? site.times : cfg().times;
    const signups = await loadSignups(env, today);
    // 人頭卡本人自己 +1（不是別人幫他 +1）＝今天真的來打：照一般人排，不當 18:30 人頭卡、不記點
    const selfCards = new Set(signups.filter(s => s.playerId && s.via !== 'proxy').map(s => cardOf(s.playerId)));
    const selfHead = p => p.headCard && selfCards.has(cardOf(p.id));
    let bans = await loadBanRecords(env);
    const unbanned = bans.filter(r => r.banDate === today && players.some(p => selfHead(p) && cardOf(p.id) === cardOf(r.playerId)));
    if (unbanned.length) {
        bans = bans.filter(r => !unbanned.includes(r));
        await saveBanRecords(env, bans);
    }
    const noGame = !!(await kvGetJson(env, noGameKey(today), null));
    const isBanned = p => bans.some(r => cardOf(r.playerId) === cardOf(p.id) && r.availDate > today);
    const usedToday = p => bans.some(r => cardOf(r.playerId) === cardOf(p.id) && r.banDate === today);
    const lastBan = p => bans.filter(r => cardOf(r.playerId) === cardOf(p.id)).map(r => r.banDate).sort().pop() || '';

    // 今天有人在群組貼了自己改好的名單：照那份，只把之後新 +1 的人補進有空位的時段（「重新生通知」才全部重排）
    const savedNotice = await kvGetJson(env, noticeKey(today), null);
    const prevNotice = fresh ? null : savedNotice;
    if (prevNotice && prevNotice.manual) return await buildFromManual(env, prevNotice, players, times, signups, selfHead, isBanned);
    // 還沒生通知就說好的時間：當成上一份通知裡改過時間的人來排；「重新生通知」全部重排，不看
    const pre = !fresh && !savedNotice ? pretimePrev(await loadPretime(env, today), players, orderedSlots(times.filter(t => t >= cfg().firstPlayerSlot))) : null;

    // 別的球團：今天要很多張人頭卡（「配8個人頭 從19:00」或設定頁的張數不是 2）
    const plan = await headPlan(env, today);
    if (plan) return await buildMultiHeadNotice(env, { today, players, times, signups, selfHead, isBanned, usedToday, lastBan, noGame, savedNotice, fresh, plan, pre });

    // 1. 18:30 人頭卡
    const heads = players.filter(p => p.headCard);
    // 只沿用「bot 自己今天排在 18:30」的人頭卡（再打一次生通知不重複記點）。
    // 今天因為別的原因被記點的人頭卡（例如網站複製、別人貼的名單把他排在 20:00）算已經用掉，不再排。
    const ownHead = (savedNotice && !savedNotice.manual && savedNotice.head) || [];
    const pair = heads.filter(p => ownHead.some(id => cardOf(id) === cardOf(p.id)) && usedToday(p) && !selfHead(p)).slice(0, PER_SLOT);
    const reused = pair.length;
    const candidates = heads.filter(p => !pair.includes(p) && !selfHead(p) && !isBanned(p))
        .sort((a, b) => lastBan(a).localeCompare(lastBan(b))); // 最久沒用的優先（從沒記過點的最前面）
    const newly = candidates.slice(0, PER_SLOT - pair.length);
    pair.push(...newly);

    // 2. 今天 +1 的人
    const order = [];
    const unmatched = [];
    for (const s of signups) {
        const p = s.playerId && players.find(x => cardOf(x.id) === cardOf(s.playerId));
        if (!p) { unmatched.push(s.rawName ? `「${s.rawName}」` : (s.displayName || 'LINE 用戶')); continue; }
        if (!order.includes(p)) order.push(p);
    }
    const plays = p => !p.headCard || selfHead(p);
    const skippedBanned = order.filter(p => plays(p) && isBanned(p));
    const toPlace = order.filter(p => plays(p) && !isBanned(p));
    const headSigned = order.filter(p => !plays(p)); // 別人幫人頭卡 +1：不算，本人 +1 才排

    // 保留之前排好的位置（已取消或被禁用的拿掉），新的人補進最早有空位的時段
    const playerSlots = orderedSlots(times.filter(t => t >= cfg().firstPlayerSlot));
    const prev = (fresh ? null : await kvGetJson(env, noticeKey(today), null)) || pre;
    const lockOn = !fresh && bookingLockOn(prev);
    const ticks = lockOn ? await lockTicks(env) : {};
    const late = [];
    const want = new Set(toPlace.map(p => p.id));
    const slots = {};
    const placed = new Set();
    // 人頭卡不夠兩張：18:30 由最早 +1 的人補位（之前補過的保留）
    const fillNeed = PER_SLOT - pair.length;
    const fillers = [];
    if (fillNeed > 0) {
        for (const id of ((prev && prev.slots && prev.slots[cfg().headCardSlot]) || [])) {
            if (fillers.length < fillNeed && want.has(id) && !placed.has(id)) { fillers.push(id); placed.add(id); }
        }
        // 已經排在別的時段的人不拉回來（例如說過 18:30 不行、被改到後面的人）；名單鎖住後也不拉新的人進來
        const prevPlaced = new Set(Object.values((prev && prev.slots) || {}).flat());
        for (const p of lockOn ? [] : toPlace) {
            if (fillers.length >= fillNeed) break;
            if (!placed.has(p.id) && !prevPlaced.has(p.id)) { fillers.push(p.id); placed.add(p.id); }
        }
        if (fillers.length) slots[cfg().headCardSlot] = fillers;
    }
    keepPicked(prev, playerSlots, want, placed, slots);
    for (const t of playerSlots) {
        slots[t] = ((prev && prev.slots && prev.slots[t]) || []).filter(id => want.has(id) && !placed.has(id));
        slots[t].forEach(id => placed.add(id));
    }
    const overflow = [];
    const newIds = [];
    const locked = lockedAfterBooking(prev);
    const keepIds = [...((prev && prev.pinned) || []), ...locked];
    const starts = slotStarts(prev || savedNotice, playerSlots); // 「重新生通知」也跟上一份通知比
    for (const p of fixedFirst(toPlace, playerSlots)) {
        if (placed.has(p.id)) continue;
        if (lockOn) { const g = lockGap(slots, ticks); if (g) { slots[g].push(p.id); placed.add(p.id); } else late.push(p.id); continue; }
        starts.noteNew(p);
        const t = placeNewPlayer(p, playerSlots, slots, keepIds);
        if (t) { placed.add(p.id); newIds.push(p.id); } else overflow.push(p);
    }
    const paired = pairUpFixed(slots, playerSlots, keepIds, newIds);
    const moves = slotChanges(starts, slots);
    const head = pair.map(p => p.id);
    placeCapture({ slots, head, overflow: overflow.map(p => p.label), overIds: overflow.map(p => p.id), banned: skippedBanned.map(p => p.id), moves, lock: lockOn, late, ticks });
    await kvPutJson(env, noticeKey(today), { slots, head, pinned: prev && prev.pre ? prev.pinned.filter(id => placed.has(id)) : (prev && prev.pinned) || [], ...(late.length ? { late } : {}) });
    const notice = renderNotice(head, slots, {}, late);
    const fillerNames = fillers.map(id => (players.find(p => p.id === id) || {}).label || id);

    // 3. 新挑的人頭卡記點（和網站同一規則：今天起禁用，第 8 天可再用）
    const availDate = addDays(today, cfg().banDays);
    // 還沒有人 +1 就先不記點（可能根本沒人打球）；有人 +1 後再打一次生通知才記
    const noSignups = signups.length === 0;
    if (newly.length && !noGame && !noSignups) {
        const all = await loadBanRecords(env);
        newly.forEach((p, k) => all.push({ id: `${Date.now()}${k}`, playerId: p.id, playerLabel: p.label, banDate: today, availDate, source: 'notice' }));
        await saveBanRecords(env, all);
    }

    const notes = [];
    if (noSignups && scope().club) {
        const tmr = await loadSignups(env, addDays(today, 1));
        notes.push('今天還沒有人報名，所以沒有人可以排' + (tmr.length ? `；明天已經有 ${tmr.length} 位報名，明天再打「生通知」就會照他們排（先看打「明天名單」）` : '；有人 +1 之後再打一次「生通知」'));
    }
    if (pair.length && noGame) {
        notes.push(`${cfg().headCardSlot} 人頭卡：${pair.map(p => p.label).join('、')}，今天不成團所以沒有記點（又成團的話打「恢復成團」）`);
    } else if (pair.length && newly.length && noSignups) {
        notes.push(`${cfg().headCardSlot} 人頭卡：${pair.map(p => shortName(p.label)).join('、')}，今天還沒有人 +1，先不設成禁用；有人 +1 之後再打一次「生通知」才會設`);
    } else if (pair.length) {
        notes.push(`${cfg().headCardSlot} 人頭卡：${pair.map(p => shortName(p.label)).join('、')}` +
            (newly.length ? `，今天照常用，系統已自動把卡設成禁用（${fmtMD(availDate)} 起可再用）` : '，今天已經自動設成禁用了'));
    }
    if (pair.length < PER_SLOT) notes.push(`可用的人頭卡只有 ${pair.length} 張` +
        (fillerNames.length ? `，${cfg().headCardSlot} 由最早 +1 的 ${fillerNames.join('、')} 補位` : `，${cfg().headCardSlot} 不夠兩位`));
    if (toPlace.length === 0 && unmatched.length === 0 && !noSignups) notes.push(`今天還沒有人 +1，所以只排了 ${cfg().headCardSlot} 的人頭卡`);
    if (unmatched.length) notes.push(`還沒對應、沒排進去：${unmatched.join('、')}（${await helperName()}配好後再打一次「生通知」）`);
    if (skippedBanned.length) notes.push(`禁用中、沒排：${skippedBanned.map(p => p.label).join('、')}`);
    const selfPlaying = toPlace.filter(p => p.headCard);
    if (selfPlaying.length) notes.push(`人頭卡本人 +1 了：${selfPlaying.map(p => p.label).join('、')}，照一般人排、今天不記點` +
        (unbanned.length ? '（今天原本的記點已取消）' : ''));
    if (headSigned.length) notes.push(`有人幫人頭卡 +1：${headSigned.map(p => p.label).join('、')}，要他本人 +1 才會排進去`);
    if (overflow.length) notes.push(`再約一場：${overflow.map(p => shortName(p.label)).join('、')}`);
    notes.push(...pairUpNotes(paired, id => shortName((players.find(x => x.id === id) || {}).label || id), moves, locked));
    notes.push(...pretimeNotes(prev, slots, players));
    notes.push(...pickedSlotNotes({ slots, head }, playerSlots, id => shortName((players.find(x => x.id === id) || {}).label || id)).filter(n => !notes.some(x => x.startsWith(n.split(' ')[0] + ' 還只有'))));
    if (reused && newly.length) notes.push('（今天已設成禁用的人頭卡不夠兩張，另外補了新的）');
    if (late.length) notes.push(lateNote(late, players));
    return [notice, notes.join('\n')];
}

// === 別的球團：很多張人頭卡 ===
// 「配8個人頭 從19:00」：今天用 8 張人頭卡，從 19:00 起每個時段兩張（19:00、19:30、20:00、20:30），記點規則跟丹尼斯一樣；
// 真人 +1 照常排進還有空位的時段（從「報名的人從幾點開始」起）。「取消人頭」回到設定頁的張數。
const headsKey = date => `line_heads:${date}`;
const HEADS_RESET_RE = /^(取消人頭|人頭取消|人頭恢復|人頭照預設|取消人頭卡)$/;
function eveningSlot(raw) {
    const m = String(raw || '').replace('：', ':').match(/^(\d{1,2}):?(\d{2})$/);
    if (!m) return null;
    let h = Number(m[1]);
    if (h < 12) h += 12; // 打球都在晚上：「7:00」＝19:00
    return `${String(h).padStart(2, '0')}:${m[2]}`;
}
const CN_NUM = { 一: 1, 二: 2, 兩: 2, 两: 2, 三: 3, 四: 4, 五: 5, 六: 6, 七: 7, 八: 8, 九: 9, 十: 10 };
function cnToNum(x) {
    if (/^\d+$/.test(x)) return Number(x);
    if (/^十[一二三四五六七八九]?$/.test(x)) return 10 + (CN_NUM[x[1]] || 0);
    if (/^[二兩两]十$/.test(x)) return 20;
    return CN_NUM[x] || NaN;
}
const NUM = '(\\d{1,2}|[一二兩两三四五六七八九]?十[一二三四五六七八九]?|[一二兩两三四五六七八九])';
// 「排8個人頭 從19:00開始 一個時段排3個」「人頭8張 7點開始 每個時段3張」「配十個人頭從7點半」「人頭一個時段排三個」
// 只有別的球團會看這句；要有「人頭」，不能是問句、記點或報名
function parseHeadsCommand(text) {
    let t = normalizeClock(String(text || '').replace(/\s+/g, '')).replace(/[，,。!！~～、]/g, '');
    if (!/人頭/.test(t) || t.length > 45 || /[?？嗎呢]$|多少|幾(個|張|點)|[+＋\-－]|^(記點|取消記點|禁用|取消禁用)/.test(t)) return null;
    if (/^(?:今天|今晚)?(?:不用|不要|不排|免|沒有)(?:排)?人頭(?:卡)?(?:了|啦)?$|^人頭(?:卡)?(?:今天)?(?:不用|不要|不排|免)(?:排)?(?:了|啦)?$/.test(t)) return { count: 0, start: null, per: null };
    // 一個時段幾張
    let per = null;
    const perRe = new RegExp(`(?:一個|每個|每一個|一|每)時段(?:排|放|配|用)?${NUM}(?:個|張|位)?|${NUM}(?:個|張|位)(?:一個|一)時段`);
    const pm = t.match(perRe);
    if (pm) { per = cnToNum(pm[1] || pm[2]); t = t.replace(pm[0], ''); }
    // 從幾點開始
    let start = null;
    const tm = t.match(/(?:從|在)?(\d{1,2}[:：]\d{2})(?:開始|起|以後|之後)?/);
    if (tm) { start = eveningSlot(tm[1]); t = t.replace(tm[0], ''); }
    // 幾張人頭：數字在「人頭」前面，或「人頭（卡）」後面接數字和單位（「人頭1」這種名字不算）
    let count = null;
    const cm = t.match(new RegExp(`${NUM}(?:個|張|位)人頭`)) || t.match(new RegExp(`人頭(?:卡)?${NUM}(?:個|張|位)`));
    if (cm) { count = cnToNum(cm[1]); t = t.replace(cm[0], ''); }
    if (count == null && per == null && (start == null || !/排|配|安排|開始|起/.test(text))) return null;
    // 剩下的字只能是「幫我 排 配 卡 今天 開始」這類
    const rest = t.replace(/今天|今晚|明天|幫我|幫忙|請|麻煩|球經|可愛|要|改成|改|排|配|用|安排|放|人頭|卡|開始|就好|好了|謝謝|一下|的/g, '');
    if (rest) return null;
    return { count, start, per };
}

// 這團今天用不用人頭卡：丹尼斯和有勾「每天自動排人頭卡」的團都用；沒勾的團只有今天有人說要排人頭才用
async function usesHeadCards(env, today) {
    if (!scope().club || cfg().headAuto !== false) return true;
    const o = await kvGetJson(env, headsKey(today), null);
    return !!(o && o.count > 0);
}
async function headPlan(env, today) {
    if (!scope().club) return null;
    const o = await kvGetJson(env, headsKey(today), null);
    if (o && o.count >= 0) return { count: o.count, start: o.start || cfg().headCardSlot, per: o.per || cfg().headPerSlot || PER_SLOT, manual: true };
    // 沒勾「每天自動排人頭卡」：沒人說就不排
    if (cfg().headAuto === false) return { count: 0, start: cfg().headCardSlot, per: cfg().headPerSlot || PER_SLOT, manual: false, off: true };
    if (cfg().headCount !== 2 || (cfg().headPerSlot || PER_SLOT) !== PER_SLOT) return { count: cfg().headCount, start: cfg().headCardSlot, per: cfg().headPerSlot || PER_SLOT, manual: false };
    return null;
}

async function maybeHeadsCommand(env, compact) {
    const t = normalizeClock(compact);
    if (HEADS_RESET_RE.test(t)) {
        const today = taipeiToday();
        await env.BALL_KV.delete(headsKey(today));
        // 剛剛配的人頭卡今天不用了：拿掉今天的記點，再照預設重排
        const saved = await kvGetJson(env, noticeKey(today), null);
        if (saved && saved.multiHead && saved.multiHead.length) {
            await unbanTodayNotice(env, today, saved.multiHead);
            await kvPutJson(env, noticeKey(today), { ...saved, multiHead: [], slots: Object.fromEntries(Object.entries(saved.slots || {}).map(([k, v]) => [k, v.filter(id => !saved.multiHead.includes(id))])) });
        }
        const r = await buildNotice(env, true);
        const back = cfg().headAuto === false ? '好，今天回到不排人頭卡' : `好，人頭卡回到平常的排法（每天 ${cfg().headCount} 張，從 ${cfg().headCardSlot} 開始，每個時段 ${cfg().headPerSlot || PER_SLOT} 張）`;
        return [back, ...(Array.isArray(r) ? r : [r])].slice(0, 5);
    }
    // 「今天幾個人頭？」「人頭怎麼排」：說今天的排法
    if (/人頭/.test(t) && /幾(?:個|張)人頭|人頭(?:卡)?(?:今天)?(?:怎麼排|排幾|幾個|幾張|排了嗎|有排嗎|排哪|排在哪)/.test(t)) return await headsStatusText(env);
    let m = parseHeadsCommand(compact);
    let lead = '';
    if (!m) {
        m = await aiHeads(env, compact);
        if (!m) return null;
        if (m.reset) {
            const rr = await maybeHeadsCommand(env, '取消人頭');
            return Array.isArray(rr) ? ['🤖 我理解成「取消人頭」\n' + rr[0], ...rr.slice(1)] : '🤖 我理解成「取消人頭」\n' + rr;
        }
        lead = `🤖 我理解成「${headsCanon(m)}」\n`;
    }
    const r = await applyHeads(env, m);
    if (!lead) return r;
    return Array.isArray(r) ? [lead + r[0], ...r.slice(1)] : lead + r;
}

// 把看懂的意思寫回一句標準說法（AI 的回覆前面會寫「我理解成…」）
function headsCanon(m) {
    if (m.count === 0) return '今天不用人頭';
    const parts = [];
    if (m.count != null) parts.push(`排${m.count}個人頭`);
    if (m.start) parts.push(`從${m.start}開始`);
    if (m.per != null) parts.push(`一個時段${m.per}個`);
    return parts.join(' ') || '人頭卡';
}

async function headsStatusText(env) {
    const plan = await headPlan(env, taipeiToday());
    if (!plan) return `今天照平常排：${cfg().headCardSlot} 兩張人頭卡`;
    if (!plan.count) return plan.off && !plan.manual ? '今天還沒排人頭卡，要排就跟我說，例如「排8個人頭 從19:00開始 一個時段排3個」' : '今天不排人頭卡';
    const used = cfg().times.filter(x => x >= plan.start).slice(0, Math.ceil(plan.count / plan.per));
    return `今天 ${plan.count} 張人頭卡，從 ${plan.start} 開始，每個時段 ${plan.per} 張（${used.join('、')}）${plan.manual ? '' : '，這是平常的排法'}`;
}

// 規則看不懂、但有講到人頭：請 AI 看是不是在交代人頭卡怎麼排（別的球團一律可以用，不用先開 AI）
const AI_HEADS_PROMPT = `你是羽球團 LINE 群組的小幫手，只負責看懂「人頭卡要怎麼排」的訊息。人頭卡是借來排場地的卡，一個時段排幾張。
只回一個 JSON，不要其他字：
{"about":true|false,"count":整數或null,"start":"HH:MM"或null,"per":整數或null,"reset":true|false}
about：這句是在交代今天人頭卡怎麼排才是 true（問問題、閒聊、抱怨都是 false）
count：今天總共幾張；說不要人頭卡就是 0；沒講就 null
start：從幾點開始，24 小時制，打球都在晚上（7 點＝19:00、7點半＝19:30）；沒講就 null
per：一個時段排幾張；沒講就 null
reset：說回到平常、照預設、取消剛剛的人頭安排就是 true`;
async function aiHeads(env, text) {
    if (!env.AI || !text || text.length > 60 || !/人頭/.test(text)) return null;
    if (/^(記點|取消記點|禁用|取消禁用)|[+＋]\d|[-－]\d/.test(text)) return null;
    if (!/排|配|安排|用|要|改|加|減|少|多|開始|起|取消|換|調|放|弄|回|平常|預設|\d|[一二兩三四五六七八九十]/.test(text)) return null;
    let j = null;
    try {
        const out = await aiRun(env, {
            messages: [{ role: 'system', content: AI_HEADS_PROMPT }, { role: 'user', content: text }],
            max_tokens: 120, chat_template_kwargs: { enable_thinking: false },
        }, AI_MODEL, 'heads');
        let c = out && (out.response ?? (out.choices && out.choices[0] && out.choices[0].message && out.choices[0].message.content));
        if (typeof c !== 'string') c = JSON.stringify(c || {});
        const mm = c.match(/\{[\s\S]*\}/);
        j = mm ? JSON.parse(mm[0]) : null;
    } catch (e) { console.log('ai heads failed', e && e.message); return null; }
    if (!j || j.about !== true) return null;
    if (j.reset === true) return { reset: true };
    const num = (x, lo, hi) => (Number.isInteger(x) && x >= lo && x <= hi ? x : null);
    const count = num(j.count, 0, 20), per = num(j.per, 1, MAX_PER_SLOT);
    const start = typeof j.start === 'string' ? eveningSlot(j.start) : null;
    if (count == null && per == null && !start) return null;
    return { count, start, per };
}

async function applyHeads(env, m) {
    const today = taipeiToday();
    const prev = await kvGetJson(env, headsKey(today), null);
    // 沒講的部分：沿用今天剛說過的，沒有就用設定頁的
    const count = m.count != null ? m.count : (prev ? prev.count : (cfg().headAuto === false ? 2 : cfg().headCount));
    const per = m.per != null ? m.per : ((prev && prev.per) || cfg().headPerSlot || PER_SLOT);
    const times = cfg().times;
    const start = m.start || (prev && prev.start) || cfg().headCardSlot;
    if (!(count >= 0 && count <= 20)) return '人頭卡一次可以配 0 到 20 張';
    if (!(per >= 1 && per <= MAX_PER_SLOT)) return `一個時段可以排 1 到 ${MAX_PER_SLOT} 張人頭卡`;
    if (!times.includes(start)) return `時段裡沒有 ${start}，可以排的時段是：${times.join('、')}`;
    await kvPutJson(env, headsKey(today), { count, start, per, at: new Date().toISOString() });
    const r = await buildNotice(env, true);
    if (!count) return ['好，今天不排人頭卡（要排再跟我說）', ...(Array.isArray(r) ? r : [r])].slice(0, 5);
    const used = times.filter(x => x >= start).slice(0, Math.ceil(count / per));
    return [`好，今天配 ${count} 張人頭卡，從 ${start} 開始，每個時段 ${per} 張（${used.join('、')}）`, ...(Array.isArray(r) ? r : [r])].slice(0, 5);
}

async function buildMultiHeadNotice(env, c) {
    const { today, players, times, signups, selfHead, isBanned, usedToday, lastBan, noGame, savedNotice, fresh, plan } = c;
    const heads = players.filter(p => p.headCard && !selfHead(p));
    // 再打一次生通知：沿用今天已經排好的人頭卡（不重複記點）
    // 今天已經排過的人頭卡（不管是很多張的排法，還是原本 2 張的排法）先沿用，不重複記點
    const prevIds = savedNotice && !savedNotice.manual ? [...(savedNotice.multiHead || []), ...(savedNotice.head || [])] : [];
    const chosen = heads.filter(p => prevIds.some(id => cardOf(id) === cardOf(p.id)) && (usedToday(p) || !isBanned(p))).slice(0, plan.count);
    const candidates = heads.filter(p => !chosen.includes(p) && !isBanned(p)).sort((a, b) => lastBan(a).localeCompare(lastBan(b)));
    chosen.push(...candidates.slice(0, plan.count - chosen.length));
    // 從開始時段起每個時段兩張
    const headTimes = times.filter(t => t >= plan.start);
    const slots = {};
    const placedHeads = [];
    chosen.forEach((p, i) => {
        const t = headTimes[Math.floor(i / (plan.per || PER_SLOT))];
        if (!t) return;
        (slots[t] = slots[t] || []).push(p.id);
        placedHeads.push(p);
    });
    const noRoom = chosen.filter(p => !placedHeads.includes(p));
    const newly = placedHeads.filter(p => !usedToday(p));
    // 張數改少或換了時段：今天被球經記點、但這次沒排到的人頭卡，把今天的記點拿掉
    const dropped = prevIds.filter(id => !placedHeads.some(p => cardOf(p.id) === cardOf(id)));
    if (dropped.length) await unbanTodayNotice(env, today, dropped);

    // 今天 +1 的人（跟丹尼斯一樣：人頭卡本人 +1 才算真人）
    const order = [], unmatched = [];
    for (const s of signups) {
        const p = s.playerId && players.find(x => cardOf(x.id) === cardOf(s.playerId));
        if (!p) { unmatched.push(s.rawName ? `「${s.rawName}」` : (s.displayName || 'LINE 用戶')); continue; }
        if (!order.includes(p)) order.push(p);
    }
    const plays = p => !p.headCard || selfHead(p);
    const skippedBanned = order.filter(p => plays(p) && isBanned(p));
    const toPlace = order.filter(p => plays(p) && !isBanned(p));
    const headSigned = order.filter(p => !plays(p));
    const playerSlots = orderedSlots(times.filter(t => t >= cfg().firstPlayerSlot));
    const prev = fresh ? null : (savedNotice || c.pre || null);
    const lockOn = !fresh && bookingLockOn(prev);
    const ticks = lockOn ? await lockTicks(env) : {};
    const late = [];
    const want = new Set(toPlace.map(p => p.id));
    const placed = new Set();
    keepPicked(prev, playerSlots, want, placed, slots);
    for (const t of playerSlots) {
        // 記住的時間（還沒生通知）：說好幾點就排幾點，人數不限（可以約到第三面）
        const keep = ((prev && prev.slots && prev.slots[t]) || []).filter(id => want.has(id) && !placed.has(id));
        if (keep.length) slots[t] = [...(slots[t] || []), ...keep];
        keep.forEach(id => placed.add(id));
    }
    const overflow = [];
    const newIds = [];
    const locked = lockedAfterBooking(prev);
    const keepIds = [...placedHeads.map(x => x.id), ...((prev && prev.pinned) || []), ...locked];
    const starts = slotStarts(prev || savedNotice, playerSlots); // 「重新生通知」也跟上一份通知比
    for (const p of fixedFirst(toPlace, playerSlots)) {
        if (placed.has(p.id)) continue;
        if (lockOn) { const g = lockGap(slots, ticks); if (g) { slots[g].push(p.id); placed.add(p.id); } else late.push(p.id); continue; }
        starts.noteNew(p);
        const t = placeNewPlayer(p, playerSlots, slots, keepIds);
        if (t) { placed.add(p.id); newIds.push(p.id); } else overflow.push(p);
    }
    const paired = pairUpFixed(slots, playerSlots, keepIds, newIds);
    const moves = slotChanges(starts, slots).filter(m => !placedHeads.some(x => x.id === m.id));
    const multiHead = placedHeads.map(p => p.id);
    const pinned = [...new Set([...multiHead, ...((prev && prev.pinned) || []).filter(id => placed.has(id))])];
    placeCapture({ slots, head: [], multiHead, overflow: overflow.map(p => p.label), overIds: overflow.map(p => p.id), banned: skippedBanned.map(p => p.id), moves, lock: lockOn, late, ticks });
    await kvPutJson(env, noticeKey(today), { slots, head: [], multiHead, pinned, ...(late.length ? { late } : {}) });
    const notice = renderNotice([], slots, {}, late);

    const availDate = addDays(today, cfg().banDays);
    const noSignups = signups.length === 0;
    if (newly.length && !noGame && !noSignups) {
        const all = await loadBanRecords(env);
        newly.forEach((p, k) => all.push({ id: `${Date.now()}${k}`, playerId: p.id, playerLabel: p.label, banDate: today, availDate, source: 'notice' }));
        await saveBanRecords(env, all);
    }
    const notes = [];
    if (noSignups) {
        const tmr = await loadSignups(env, addDays(c.today, 1));
        notes.push('今天還沒有人報名，所以沒有人可以排' + (tmr.length ? `；明天已經有 ${tmr.length} 位報名，明天再打「生通知」就會照他們排（先看打「明天名單」）` : '；有人 +1 之後再打一次「生通知」'));
    }
    const names = placedHeads.map(p => shortName(p.label)).join('、');
    if (placedHeads.length) {
        const what = `人頭卡 ${placedHeads.length} 張（從 ${plan.start} 開始，每個時段 ${plan.per || PER_SLOT} 張）：${names}`;
        if (noGame) notes.push(`${what}，今天不成團所以沒有記點（又成團的話打「恢復成團」）`);
        else if (newly.length && noSignups) notes.push(`${what}，今天還沒有人 +1，先不設成禁用；有人 +1 之後再打一次「生通知」才會設`);
        else notes.push(what + (newly.length ? `，系統已自動把卡設成禁用（${fmtMD(availDate)} 起可再用）` : '，今天已經自動設成禁用了'));
    }
    // 設定頁沒勾「每天自動排人頭卡」的團，生通知不再提醒怎麼排人頭卡（韋伶 12-27：UC 沒在用人頭，關掉就不要提示）；
    // 有人問「今天幾個人頭」或打指令排，照樣回答（headsStatusText）
    if (chosen.length < plan.count) notes.push(`可用的人頭卡只有 ${chosen.length} 張，不夠 ${plan.count} 張`);
    if (noRoom.length) notes.push(`時段不夠排人頭卡：${noRoom.map(p => shortName(p.label)).join('、')} 沒排進去`);
    if (unmatched.length) notes.push(`還沒對應、沒排進去：${unmatched.join('、')}（到網站「LINE 配對」選一次是誰，再打一次「生通知」）`);
    if (skippedBanned.length) notes.push(`禁用中、沒排：${skippedBanned.map(p => p.label).join('、')}`);
    const selfPlaying = toPlace.filter(p => p.headCard);
    if (selfPlaying.length) notes.push(`人頭卡本人 +1 了：${selfPlaying.map(p => p.label).join('、')}，照一般人排、今天不記點`);
    if (headSigned.length) notes.push(`有人幫人頭卡 +1：${headSigned.map(p => p.label).join('、')}，要他本人 +1 才會排進去`);
    if (overflow.length) notes.push(`再約一場：${overflow.map(p => shortName(p.label)).join('、')}`);
    notes.push(...pairUpNotes(paired, id => shortName((players.find(x => x.id === id) || {}).label || id), moves, locked));
    notes.push(...pretimeNotes(prev, slots, players));
    notes.push(...pickedSlotNotes({ slots, multiHead }, [...new Set([...playerSlots, ...times])], id => shortName((players.find(x => x.id === id) || {}).label || id)).filter(n => !notes.some(x => x.startsWith(n.split(' ')[0] + ' 還只有'))));
    if (placedHeads.some(usedToday) && newly.length) notes.push('（今天已設成禁用的人頭卡不夠，另外補了新的）');
    if (late.length) notes.push(lateNote(late, players));
    return notes.length ? [notice, notes.join('\n')] : notice;
}

// 今天球經自己記的點（source notice）裡，拿掉這些卡
async function unbanTodayNotice(env, today, ids) {
    const bans = await loadBanRecords(env);
    const hit = r => r.banDate === today && r.source === 'notice' && ids.some(id => cardOf(id) === cardOf(r.playerId));
    if (bans.some(hit)) await saveBanRecords(env, bans.filter(r => !hit(r)));
}

// 網站的球員名單（含 headCard）和時段
async function loadSiteData() {
    if (scope().club) return { players: withExtraPlayers(clubRosterPlayers()), times: cfg().times };
    if (scope().sandbox) return { players: [], times: cfg().times };
    const { players, times } = await loadMainRoster();
    return { players: withExtraPlayers(players), times };
}

// 人頭卡本人 +1：如果他今天已經被當成 18:30 人頭卡記點了，馬上取消，並回一句讓大家知道
async function unbanSelfHead(env, userId) {
    const m = (await kvGetJson(env, KV_MEMBERS, {}))[userId];
    if (!m || !m.playerId) return null;
    const today = taipeiToday();
    const bans = await loadBanRecords(env);
    const mine = bans.filter(r => r.banDate === today && cardOf(r.playerId) === cardOf(m.playerId));
    if (!mine.length) return null;
    const p = (await loadSiteData()).players.find(x => cardOf(x.id) === cardOf(m.playerId));
    if (!p || !p.headCard) return null;
    await saveBanRecords(env, bans.filter(r => !mine.includes(r)));
    return `${p.label} 自己 +1 了，今天人頭卡記點已取消；再打一次「生通知」會換別張人頭卡排 ${cfg().headCardSlot}`;
}

// === LINE 秘書：有人在群組貼自己改好的名單 ===
// 例如有人說不能來，另一個人回覆一份新的名單：
//   18:30 B / CK17671賴韋伶052 / CK17759陳冠勳033 / 19:00 A / ... / 20:00A / CK17658林裕生734
// 時段後面可以接場地字母（A、B），要有兩個以上時段、兩個以上的人；時段之間夾一般聊天的句子就不當成名單。
// 收到後：今天的安排換成這份（網站也會照這份排），名單上的人頭卡記點、不在名單上的人頭卡今天的記點取消
// （不成團、人頭卡本人 +1 的規則照舊）。都對得到就不回話；有對不到的卡號或禁用中的卡才回一句。
// 時段後面可以寫好幾面場地（韋伶 12-29：群組貼「19:00  A   B」整份沒收）：「A B」「A、B」「AB」「A/B」「A,B」，全形也算，最多四面
const SLOT_HEADER_RE = /^(\d{1,2})[:：](\d{2})\s*([A-Ha-hＡ-Ｈａ-ｈ](?:\s*[、,，/／&＆+＋]?\s*[A-Ha-hＡ-Ｈａ-ｈ]){0,3})?\s*$/;

// 看起來就是名單：兩行以上「時間開頭」、兩行以上卡號
function looksLikeList(text) {
    const ls = String(text).split(/\r?\n/).map(l => l.trim().normalize('NFKC').toUpperCase());
    return ls.filter(l => /^\d{1,2}[:：]\d{2}(?!\d)/.test(l)).length >= 2 && ls.filter(l => /(?:^|[^0-9A-Z])[A-Z]{2}[0-9A-Z]{5}/.test(l)).length >= 2;
}
function parseScheduleText(text, times, players, why = {}) {
    const lines = String(text).split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const slots = {}, courts = {}, unknown = [];
    let cur = null, headers = 0, entries = 0;
    for (const line of lines) {
        const h = line.match(SLOT_HEADER_RE);
        if (h) {
            let hh = Number(h[1]);
            if (hh >= 1 && hh <= 11) hh += 12; // 7:30 → 19:30
            const t = `${String(hh).padStart(2, '0')}:${h[2]}`;
            if (!times.includes(t) && !OPEN_SLOT_OK(t)) { why.line = line; return null; } // 設定頁沒有的整點、半點也照貼的排（韋伶 12-27）
            cur = t; headers++;
            slots[t] = slots[t] || [];
            if (h[3]) courts[t] = courtList(h[3]).join(' ');
            continue;
        }
        if (!cur) continue; // 第一個時段前面的說明（像「麻煩14:00幫忙一起搶場地」）不管
        // 卡號前面不能黏著英文或數字（XJ12A34ROBERT123 裡的 ROBERT1 不是第二張卡）
        const cards = [...line.normalize('NFKC').toUpperCase().matchAll(/(?:^|[^0-9A-Z])([A-Z]{2}[0-9A-Z]{5})/g)].map(m => m[1]);
        let id = null;
        // 借卡約的那一行「CK…裕生…（韋伶打）」：算韋伶，裕生不算報名（換卡照舊留著）
        const lent = line.match(/[（(]\s*([^（）()]{1,12}?)\s*打\s*[）)]\s*$/);
        const lentP = lent && findPlayersByName(lent[1].trim(), players, null).matches;
        if (lentP && lentP.length === 1) id = lentP[0].id;
        else if (cards.length === 1) {
            const p = players.find(x => cardOf(x.id) === cards[0]);
            if (p) id = p.id; else { id = cards[0]; unknown.push(line); }
        } else if (cards.length === 0 && line.length <= 12) {
            const { matches, bySound } = findPlayersByName(line, players, null);
            if (matches.length === 1 && !bySound) id = matches[0].id;
        }
        if (!id) { why.line = line; return null; } // 名單中間夾一般聊天：不是名單
        if (!slots[cur].includes(id)) slots[cur].push(id);
        entries++;
    }
    if (headers < 2 || entries < 2) return null;
    for (const t of Object.keys(slots)) if (!slots[t].length) delete slots[t];
    return { slots, courts, unknown };
}

// 名單上網站沒有的卡號：有名字就自動加成新球員，英文名問團主
async function addPlayersFromLines(env, parsed, players) {
    const added = [];
    const extras = await kvGetJson(env, KV_EXTRA_PLAYERS, []);
    const pending = await kvGetJson(env, KV_ENG_PENDING, []);
    const stillUnknown = [];
    for (const line of parsed.unknown) {
        const norm = line.normalize('NFKC').trim();
        const card = (norm.toUpperCase().match(/([A-Z]{2}[0-9A-Z]{5})/) || [])[1];
        const rest = norm.slice(7).replace(/[0-9]/g, ' ').trim();
        const zh = (rest.match(/[\u4e00-\u9fff]{2,4}/) || [])[0];
        const en = !zh && (rest.match(/[A-Za-z][A-Za-z ]{1,20}/) || [])[0];
        if (!card || norm.toUpperCase().indexOf(card) !== 0 || (!zh && !en)) { stillUnknown.push(line); continue; }
        const id = zh ? norm.replace(/\s+/g, '') : norm;
        const label = zh ? (zh.length >= 3 ? zh.slice(1) : zh) : en.trim();
        if (!extras.some(p => cardOf(p.id) === card)) extras.push({ id, label, at: new Date().toISOString() });
        if (zh && !pending.some(x => x.card === card)) pending.push({ card, short: label, full: zh, at: Date.now() });
        const np = { id, label, headCard: false, nicks: [], extra: true };
        players.push(np);
        for (const t of Object.keys(parsed.slots)) parsed.slots[t] = parsed.slots[t].map(x => x === card ? id : x);
        added.push({ card, zh, label });
    }
    if (added.length) {
        await kvPutJson(env, KV_EXTRA_PLAYERS, extras);
        await kvPutJson(env, KV_ENG_PENDING, pending);
        EXTRA_PLAYERS = extras;
    }
    parsed.unknown = stillUnknown;
    return added;
}

function adminShortName(players) {
    const p = players.find(x => cfg().adminCards.includes(cardOf(x.id)));
    return p ? shortName(p.label) : (cfg().organizerName || '團主');
}

// 回給群組的話寫管理員的名字（例如「韋伶」），大家不一定知道「團主」指誰
// 別的球團：有事找誰（設定頁填的「有問題找誰」，沒填就說負責設定的人）
const helperName = async () => (scope().club ? (cfg().organizerName || '負責設定的人') : await adminName());
// 「管理員是誰」「誰是球經的管理員」「誰在管球經」：不用 AI 也會回（不接「團主是誰」，那是丹尼斯網站的密碼題）
const ADMIN_WHO_RE = /^(?:@?可愛球經|球經)?(?:請問|那|所以)?(?:誰是(?:球經的?|這裡的?|我們的?|這團的?)?管理員|(?:球經的?|這裡的?|我們的?|這團的?)?管理員是(?:誰|哪位)|誰(?:在)?管(?:理)?球經|(?:球經)?是誰(?:在)?管(?:理)?(?:球經)?的?)(?:啊|呀|呢|啦|阿)?[?？!！。~～]*$/;
function adminWhoReply(t) {
    if (!ADMIN_WHO_RE.test(t)) return null;
    let r = `球經的管理員是${SUPER_ADMIN_NAME} 💛 開關 AI、教我記事情這些都要找${SUPER_ADMIN_NAME}`;
    if (scope().club && cfg().organizerName && cfg().organizerName !== SUPER_ADMIN_NAME) r += `\n這團的設定有問題可以找${cfg().organizerName}`;
    return r;
}
async function adminName() {
    // 別的球團、陌生人私訊：也寫韋伶（韋伶 12-26：其他團也可以講管理員是韋伶）
    if (scope().club || scope().sandbox) return SUPER_ADMIN_NAME;
    try { return adminShortName(await loadSitePlayers()); } catch (e) { return cfg().organizerName || '團主'; }
}

// 團主回英文名：直接打「Adam」（有在等英文名的時候），或隨時打「杰凱英文名Adam」「杰凱 英文 Adam」；「沒有」＝沒有英文名
const ENG_STOP = /^(ok|okay|k|yes|no|yep|nope|thx|thanks|thank you|lol|haha|hi|hello|good|nice|sorry|bye|on|off|ai)$/i;
async function maybeSetEnglishName(env, userId, text) {
    const t = String(text || '').trim();
    const explicit = t.match(/^([\u4e00-\u9fff]{1,4})\s*(?:的)?英文(?:名字?)?\s*(?:是|叫|=|：|:)?\s*([A-Za-z][A-Za-z .'\-]{0,24})$/);
    const bare = !explicit && /^[A-Za-z][A-Za-z .'\-]{1,24}$/.test(t) && !ENG_STOP.test(t);
    const none = !explicit && /^(沒有|沒有英文名|不用|沒有喔|沒)$/.test(t);
    if (!explicit && !bare && !none) return null;
    if (!(await isAdmin(env, userId))) return null;
    let pending = await kvGetJson(env, KV_ENG_PENDING, []);
    pending = pending.filter(x => Date.now() - x.at < 3 * 86400 * 1000);
    let item;
    if (explicit) item = pending.find(x => x.short === explicit[1] || x.full === explicit[1]) || { short: explicit[1], full: explicit[1] };
    else item = pending[0];
    if (!item) return null;
    const extras = await kvGetJson(env, KV_EXTRA_PLAYERS, []);
    const p = extras.find(x => !x.nickOnly && (item.card && cardOf(x.id) === item.card) || (!x.nickOnly && x.label.split(/\s+/)[0] === item.short));
    const roster = !p && item.card && scope().club ? await kvGetJson(env, ROSTER_KV_KEY, []) : null;
    const q = roster && roster.find(x => cardOf(x.id) === item.card);
    if (q) {
        const eng = none ? '' : (explicit ? explicit[2] : t).trim().replace(/^./, c => c.toUpperCase()), name = q.label.split(/\s+/)[0];
        q.label = eng ? `${name} ${eng}` : name;
        await kvPutJson(env, ROSTER_KV_KEY, roster);
        await kvPutJson(env, KV_ENG_PENDING, pending.filter(x => x !== item && x.card !== item.card));
        return eng ? `好，${name}的英文名是 ${eng}，網站和 bot 都會顯示「${q.label}」` : `好，${name}沒有英文名，就顯示「${name}」`;
    }
    if (!p) return explicit ? `「${item.short}」不是 bot 自動加的新球員，網站上原本的名字要改網站名單` : null;
    const short = p.label.split(/\s+/)[0];
    let reply;
    if (none) { p.label = short; reply = `好，${short}沒有英文名，就顯示「${short}」`; }
    else {
        const eng = (explicit ? explicit[2] : t).trim().replace(/^./, c => c.toUpperCase());
        p.label = `${short} ${eng}`;
        reply = `好，${short}的英文名是 ${eng}，網站和 bot 都會顯示「${p.label}」`;
    }
    await kvPutJson(env, KV_EXTRA_PLAYERS, extras);
    await kvPutJson(env, KV_ENG_PENDING, pending.filter(x => x !== item && x.card !== cardOf(p.id)));
    EXTRA_PLAYERS = extras;
    return reply;
}

// 貼的名單第一個時段前面寫了明天（或明天的日期，例如網站「明天」那份開頭的「📅 明天（12/28（週一））的通知」）→ 'tmr'。
// 寫的日期是今天（過了半夜才貼）就還是今天的
function pastedListDay(text) {
    const pre = [];
    for (const l of String(text).split(/\r?\n/)) { if (SLOT_HEADER_RE.test(l.trim())) break; pre.push(l); }
    const p = pre.join(' ').normalize('NFKC');
    const today = taipeiToday(), tmr = addDays(today, 1);
    const md = d => `${Number(d.slice(5, 7))}/${Number(d.slice(8))}`;
    const dates = [...p.matchAll(/(\d{1,2})\/(\d{1,2})/g)].map(m => `${Number(m[1])}/${Number(m[2])}`);
    if (dates.length) return dates.includes(md(tmr)) && !dates.includes(md(today)) ? 'tmr' : null;
    return /明天|明日/.test(p) ? 'tmr' : null;
}
async function adoptSchedule(env, parsed, players, posterId = null, opts = {}) {
    auditAct('sched');
    const today = taipeiToday();
    const newPlayers = await addPlayersFromLines(env, parsed, players);
    const postedAt = new Date().toISOString();
    // banLater：前一天貼的明天名單，人頭卡當天有人打「生通知」才記點（跟「生明天通知」一樣）
    await kvPutJson(env, noticeKey(today), { slots: parsed.slots, head: [], courts: parsed.courts, manual: true, at: postedAt, ...(opts.banLater ? { banLater: true } : {}) });
    await signupFromSchedule(env, today, parsed, players, posterId, postedAt); // 新球員已經加進 players 了

    const noGame = !!(await kvGetJson(env, noGameKey(today), null));
    const signups = await loadSignups(env, today);
    const selfCards = new Set(signups.filter(s => s.playerId && s.via !== 'proxy').map(s => cardOf(s.playerId)));
    const listed = new Set(Object.values(parsed.slots).flat().map(cardOf));
    const heads = players.filter(p => p.headCard);
    const headByCard = c => heads.find(p => cardOf(p.id) === c);
    let bans = await loadBanRecords(env);
    const availDate = addDays(today, cfg().banDays);

    // 不在名單上（或本人 +1）的人頭卡：今天自動記的點取消（用「記點」指令記的不動）
    const drop = bans.filter(r => {
        const p = r.banDate === today && r.source !== 'line' && headByCard(cardOf(r.playerId));
        return p && (!listed.has(cardOf(p.id)) || selfCards.has(cardOf(p.id)));
    });
    bans = bans.filter(r => !drop.includes(r));
    // 名單上的人頭卡記點（不成團、本人 +1 的不記；之前就禁用中的不重複記）
    const added = [];
    const bannedListed = [];
    for (const c of listed) {
        const p = players.find(x => cardOf(x.id) === c);
        if (!p) continue;
        const active = bans.find(r => cardOf(r.playerId) === c && r.availDate > today);
        if (active && active.banDate !== today) { bannedListed.push(`${p.label}（${fmtMD(active.availDate)} 可再用）`); continue; }
        if (!p.headCard || noGame || selfCards.has(c) || active) continue;
        bans.push({ id: `${Date.now()}${added.length}`, playerId: p.id, playerLabel: p.label, banDate: today, availDate, source: 'notice' });
        added.push(p.label);
    }
    if (drop.length || added.length) await saveBanRecords(env, bans);

    const notes = [];
    if (newPlayers.length) {
        notes.push(`新球員 ${newPlayers.map(n => `${n.zh || n.label}（${n.card}）`).join('、')} 已自動加進球員名單（網站放在板凳）`);
        const ask = newPlayers.filter(n => n.zh);
        if (ask.length) notes.push(`${adminShortName(players)}，${ask.map(n => n.label).join('、')}的英文名是什麼？直接打英文名就好，例如「Adam」；沒有英文名就打「沒有」`);
    }
    if (parsed.unknown.length) notes.push(`名單裡這幾行對不到網站上的人：${parsed.unknown.join('、')}`);
    if (bannedListed.length) notes.push(`名單裡這幾張卡還在禁用中：${bannedListed.join('、')}`);
    // 有報名、但貼的名單上沒有的人（人頭卡、禁用中的不算）：照貼的排，提醒一聲（韋伶 12-27「要，提醒一下」）
    const missing = [];
    for (const s of signups) {
        const p = s.playerId && players.find(x => cardOf(x.id) === cardOf(s.playerId));
        if (!p || listed.has(cardOf(p.id)) || p.headCard || bans.some(r => cardOf(r.playerId) === cardOf(p.id) && r.availDate > today)) continue;
        if (!missing.includes(p)) missing.push(p);
    }
    if (missing.length) notes.push(`${missing.map(p => shortName(p.label)).join('、')}有報名，但貼的名單上沒有；要排進去打「${slotHintCmd(parsed.slots, shortName(missing[0].label), today)}」`);
    // 私訊貼的、或叫了球經貼的：說一聲換好了，附時段和名字（不列卡號），有備註就接在後面（韋伶 12-29「應該要可以吧」）
    if (opts.say) return (opts.tmr ? '明天' : '今天') + '的名單換好了：\n' + listSummary(parsed, players).join('\n') + (notes.length ? '\n' + notes.join('\n') : '');
    if (!notes.length) return null; // 群組裡沒叫球經、都對得到：不回話
    return '收到新名單。' + notes.join('\n');
}
// 貼的名單收下了：這則就算處理完，後面的 AI（聽指令、聊天、插話）都不接話（韋伶 12-29：私訊貼名單 AI 回了「沒法幫你預約場地」）
function listHandled() { const sc = scopeStore.getStore(); if (sc && sc.flags) sc.flags.handled = true; }
function handledQuiet() { const sc = scopeStore.getStore(); return !!(sc && sc.flags && sc.flags.handled); }
// 要不要回「名單換好了」：私訊、或在群組叫了球經（@ 或開頭叫球經）
const listSay = (msg, groupId) => !groupId || !!(msg && msg.toBot);
// 「19:00（A B）韋伶、友志」：照叫號順序，只有短名字
function listSummary(parsed, players) {
    const nameOf = id => { const p = players.find(x => cardOf(x.id) === cardOf(id)); return p ? shortName(p.label) : cardOf(id); };
    return orderedSlots(Object.keys(parsed.slots || {}).sort()).filter(t => (parsed.slots[t] || []).length).map(t => {
        const ids = parsed.slots[t], c = courtList((parsed.courts || {})[t]);
        return `${t}${c.length ? '（' + c.join(' ') + '）' : ''} ${ids.map(nameOf).join('、')}${ids.length === 1 ? '（差一位）' : ''}`;
    });
}

// 貼的名單上有排到的人＝今天 +1（人頭卡不算，因為那是借卡、不是本人來打）。
// 記成別人幫他 +1（via proxy、src schedule），所以他自己 -1、「名字-1」都取消得掉；
// 再貼一份新名單時，上一份名單幫他 +1、這份沒有他的，那筆自動取消（自己或別人另外 +1 的不動）。
// 貼的名單（manual）上沒有這個人：回「名字 改 幾點」讓大家照打（先找還差一位的時段，再找有空的）；在名單上或不是貼的名單就回 null
async function offListHint(env, day, player) {
    const n = await kvGetJson(env, noticeKey(day), null);
    if (!n || !n.manual || !player) return null;
    const c = cardOf(player.id);
    if ([...Object.values(n.slots || {}).flat(), ...(n.head || [])].some(id => cardOf(id) === c)) return null;
    return slotHintCmd(n.slots || {}, shortName(player.label), day);
}
function slotHintCmd(slots, name, day) {
    const order = orderedSlots(cfg().times.filter(t => t >= cfg().firstPlayerSlot));
    const t = order.find(x => (slots[x] || []).length % 2 === 1) || order.find(x => (slots[x] || []).length < MAX_PER_SLOT) || order[0];
    return `${scope().tmr || day !== taipeiToday() ? '明天 ' : ''}${name} 改 ${t}`;
}
async function signupFromSchedule(env, day, parsed, players, posterId, postedAt) {
    const signups = await loadSignups(env, day, false);
    const listed = new Set();
    for (const id of Object.values(parsed.slots).flat()) {
        const card = cardOf(id);
        const p = players.find(x => cardOf(x.id) === card);
        if (!p || p.headCard) continue;
        listed.add(card);
        if (signups.some(s => s.playerId && cardOf(s.playerId) === card)) continue;
        await saveSignup(env, day, { id: `sched${Date.parse(postedAt)}_${card}`, userId: posterId || 'schedule', via: 'proxy', src: 'schedule', at: postedAt, playerId: p.id, label: p.label });
    }
    const stale = signups.filter(s => s.src === 'schedule' && s.playerId && !listed.has(cardOf(s.playerId))).map(s => s.key);
    await deleteSignupKeys(env, day, stale);
}

async function buildFromManual(env, prev, players, times, signups, selfHead, isBanned) {
    const today = taipeiToday();
    const slots = {};
    for (const t of Object.keys(prev.slots)) slots[t] = [...prev.slots[t]];
    // 生過通知後名單上的人 -1（只有自動排的時候；人頭卡照名單留著）：從貼的名單拿掉
    const drop = new Set((scope().dropCards || []).filter(c => !signups.some(s => s.playerId && cardOf(s.playerId) === c)));
    let dropped = 0;
    if (drop.size) for (const t of Object.keys(slots)) {
        const keepIt = id => !drop.has(cardOf(id)) || !!(players.find(x => cardOf(x.id) === cardOf(id)) || {}).headCard;
        const n = slots[t].length;
        slots[t] = slots[t].filter(keepIt);
        dropped += n - slots[t].length;
    }
    if (dropped) prev = { ...prev, slots: Object.fromEntries(Object.entries(slots).map(([t, v]) => [t, [...v]])), pinned: (prev.pinned || []).filter(id => !drop.has(cardOf(id))) };
    const listed = new Set(Object.values(slots).flat().map(cardOf));
    const playerSlots = orderedSlots(times.filter(t => t >= cfg().firstPlayerSlot));
    const added = [], overflow = [], unmatched = [], skipped = [];
    const starts = slotStarts(prev, playerSlots);
    const lockOn = bookingLockOn(prev), ticks = lockOn ? await lockTicks(env) : {}, late = [];
    for (const s of signups) {
        const p = s.playerId && players.find(x => cardOf(x.id) === cardOf(s.playerId));
        if (!p) { unmatched.push(s.rawName ? `「${s.rawName}」` : (s.displayName || 'LINE 用戶')); continue; }
        if (listed.has(cardOf(p.id)) || s.at <= prev.at) continue; // 貼名單之前就 +1 的，照名單（沒列上就是被換掉了）
        if (p.headCard && !selfHead(p)) continue;
        if (isBanned(p)) { skipped.push({ id: p.id, label: p.label }); continue; }
        if (lockOn) { const g = lockGap(slots, ticks); listed.add(cardOf(p.id)); if (g) { slots[g].push(p.id); added.push({ id: p.id, label: p.label, t: g }); } else late.push(p.id); continue; }
        starts.noteNew(p);
        const t = placeNewPlayer(p, playerSlots, slots, Object.values(prev.slots).flat()) // 貼的名單上的人不讓位;
        if (!t) { overflow.push(p.label); continue; }
        listed.add(cardOf(p.id));
        added.push({ id: p.id, label: p.label, t });
    }
    // 貼的名單上的人不搬；之後才 +1 的人湊兩人一組
    const paired = pairUpFixed(slots, playerSlots, [...Object.values(prev.slots).flat(), ...(prev.pinned || [])], added.map(a => a.id));
    const where = id => Object.keys(slots).find(t => slots[t].includes(id));
    // 前一天貼的明天名單：當天第一次「生通知」才幫名單上的人頭卡記點（不成團、本人 +1、已經禁用中的不記）
    let banLater = !!prev.banLater, headNote = '';
    // 自動排（+1 後）不記點、不動 banLater：只有真的打「生通知」才記
    if (banLater && !scope().tmr && !scope().autoPlace) {
        const noGame = !!(await kvGetJson(env, noGameKey(today), null));
        if (!noGame) {
            const bans = await loadBanRecords(env), availDate = addDays(today, cfg().banDays), done = [];
            for (const id of Object.values(prev.slots).flat()) {
                const p = players.find(x => cardOf(x.id) === cardOf(id));
                if (!p || !p.headCard || selfHead(p) || bans.some(r => cardOf(r.playerId) === cardOf(p.id) && r.availDate > today)) continue;
                bans.push({ id: `${Date.now()}${done.length}`, playerId: p.id, playerLabel: p.label, banDate: today, availDate, source: 'notice' });
                done.push(shortName(p.label));
            }
            if (done.length) await saveBanRecords(env, bans);
            if (done.length) headNote = `名單上的人頭卡：${done.join('、')}，今天照常用，系統已自動把卡設成禁用（${fmtMD(availDate)} 起可再用）`;
            banLater = false;
        }
    }
    const { banLater: _was, ...rest } = prev;
    const moves = slotChanges(starts, slots);
    placeCapture({ slots, head: [], overflow, banned: skipped.map(x => x.id), moves, lock: lockOn, late, ticks });
    const { late: _late, ...rest2 } = rest;
    if (added.length || dropped || !!prev.banLater !== banLater || JSON.stringify(late) !== JSON.stringify(prev.late || [])) await kvPutJson(env, noticeKey(today), { ...rest2, slots, ...(banLater ? { banLater: true } : {}), ...(late.length ? { late } : {}) });
    const redo = scope().tmr ? '重新生明天通知' : '重新生通知';
    const notes = [scope().club ? `今天照群組裡貼的新名單（要全部重排打「${redo}」）` : `今天照群組裡貼的新名單（要全部重排請${adminShortName(players)}打「${redo}」）`];
    if (added.length) notes.push(`之後新 +1 的已補上：${added.map(a => `${a.label}（${where(a.id) || a.t}）`).join('、')}`);
    notes.push(...pairUpNotes(paired, id => shortName((players.find(x => x.id === id) || {}).label || id), moves));
    if (unmatched.length) notes.push(`還沒對應、沒排進去：${unmatched.join('、')}`);
    if (skipped.length) notes.push(`禁用中、沒排：${skipped.map(x => x.label).join('、')}`);
    if (overflow.length) notes.push(`再約一場：${overflow.map(shortName).join('、')}`);
    notes.push(...pickedSlotNotes({ slots, manual: true }, playerSlots, id => shortName((players.find(x => cardOf(x.id) === cardOf(id)) || {}).label || id)));
    if (headNote) notes.push(headNote);
    if (late.length) notes.push(lateNote(late, players));
    return [renderNotice([], slots, prev.courts, late), notes.join('\n')];
}

// === LINE 秘書：今天不成團 ===
// 群組有人說「今天不成團」「流團」「人數不夠」之類的（問句不算），當天的人頭卡就不記點：
//   已經記的（生通知或網站複製時記的）全部取消，今天之後再生通知也不會記點。
// 打「恢復成團」（或網站上再按一次）就取消這個標記，並把今天通知裡 18:30 的人頭卡記回去。
// 「我今天不打」是自己 -1，不算不成團。
const noGameKey = date => `line_nogame:${date}`;
const NO_GAME_RE = /(不成團|滅團|沒成團|成不了團|無法成團|流團|不開團|沒開團|團取消|今天取消|今晚取消|今天停打|人數不夠|人不夠)/;
const RESTORE_GAME_RE = /^(恢復成團|取消不成團|又成團了?|有成團了?|成團了)[!！~～]*$/;

// 「今天有成團嗎」「會成團嗎」「有沒有成團」：直接回答有沒有成團，不是丟名單
const GAME_ON_Q_RE = /^(今天|今晚)?(有|會|能)?成團(了)?(嗎|沒|了嗎|沒有|呢|吧)[?？!！~～]*$|^(今天|今晚)?(有沒有|會不會|能不能|可不可以)成團[?？!！~～]*$|^(今天|今晚)?(有打嗎|有要打嗎|打得成嗎|打得起來嗎)[?？!！~～]*$/;
async function gameOnAnswer(env) {
    const day = taipeiToday();
    if (await kvGetJson(env, noGameKey(day), null)) return '今天有人說不成團了 🥲 人頭卡也不會記點。要打的話打「恢復成團」就好～';
    const list = await playingSignups(env, day); // 別人幫人頭卡喊的 +1 不算（人頭卡本人 +1 才算）
    const names = list.map(s => s.label ? shortName(s.label) : (s.rawName || s.displayName || '未知')).join('、');
    if (list.length === 0) return '今天還沒有人 +1 耶 👀 想打的快喊 +1～';
    if (list.length >= 4) return tidy(`有喔！今天已經 ${list.length} 位 +1 了（${names}），成團啦 🏸🎉`);
    return tidy(`目前 ${list.length} 位 +1（${names}），還差 ${4 - list.length} 位才夠開一場雙打～ 快來 +1 💪`);
}

// === 球經自己喊缺人（韋伶 12-26）===
// 4 人成團。+1／-1 之後（今天、明天分開算）：剛好 3 人 → 喊缺一就成團；5、7… 奇數 → 喊缺一可以湊滿一個時段。
// 1 人不喊；不成團的日子不喊；人頭卡不算人（別人幫人頭卡 +1 的不算，人頭卡本人自己 +1 的算）。
// 接在同一則回覆後面，不另外推播（推播會用掉 LINE 的免費則數）。設定頁可以關（cfg().shortCall）。
function markSignupTouched(day) {
    const sc = scopeStore.getStore();
    if (!sc || !day) return;
    (sc.signupTouched || (sc.signupTouched = new Set())).add(day);
}
async function playingSignups(env, day) {
    const list = await loadSignups(env, day);
    const heads = new Set((await loadSitePlayers()).filter(p => p.headCard).map(p => cardOf(p.id)));
    return list.filter(s => !(s.via === 'proxy' && s.playerId && heads.has(cardOf(s.playerId))));
}
// 後台的「喊缺人」開關（後台網頁那邊呼叫）：target 是 'main'（丹尼斯）或球團代碼。
// 存在那團的 group_config.shortCall：丹尼斯是 KV「group_config」，球團是「g:<群組ID>:group_config」（設定頁也是存這裡）
async function shortCallConfigKey(rawEnv, target) {
    if (target === 'main') return { key: GROUP_CONFIG_KV_KEY, base: DEFAULT_GROUP_CONFIG, name: DEFAULT_GROUP_CONFIG.groupName || '丹尼斯羽球團' };
    const club = /^[a-z0-9]{6,20}$/.test(String(target || '')) ? await kvGetJson(rawEnv, CLUB_KEY_PREFIX + target, null) : null;
    if (!club) return null;
    return { key: `g:${club.gid}:${GROUP_CONFIG_KV_KEY}`, base: CLUB_DEFAULT_CONFIG, name: club.name || target, left: !!club.leftAt };
}
export async function setShortCall(rawEnv, target, on) {
    const k = await shortCallConfigKey(rawEnv, target);
    if (!k) return { ok: false, error: '找不到這個球團' };
    const saved = (await kvGetJson(rawEnv, k.key, null)) || {};
    saved.shortCall = !!on;
    await kvPutJson(rawEnv, k.key, saved);
    return { ok: true, target, name: k.name, on: !!on };
}
// 每團現在開了沒：[{ target: 'main' | 球團代碼, name, on, left }]
export async function shortCallList(rawEnv) {
    const out = [];
    for (const target of ['main', ...(await allClubs(rawEnv)).map(c => c.code)]) {
        const k = await shortCallConfigKey(rawEnv, target);
        if (!k) continue;
        const c = normalizeGroupConfig(await kvGetJson(rawEnv, k.key, null), k.base);
        out.push({ target, name: k.name, on: c.shortCall === true, left: !!k.left });
    }
    return out;
}
async function shortCallLine(env, day) {
    if (cfg().shortCall !== true) return null;
    if (await kvGetJson(env, noGameKey(day), null)) return null;
    const n = (await playingSignups(env, day)).length;
    const word = dayWordOf(day);
    // 名單裡有別人幫人頭卡 +1 的：人數會比「第幾位」少，說一下人頭卡不算
    const note = n < (await loadSignups(env, day)).length ? '（人頭卡不算）' : '';
    if (n === 3) return `📣 ${word}目前 3 人${note}，缺一就成團！想打的快 +1`;
    if (n >= 5 && n % 2 === 1) return `📣 ${word}目前 ${n} 人${note}，缺一可以再湊滿一個時段！想打的快 +1`;
    return null;
}
// 這則訊息有人 +1／-1：回覆後面接上喊缺人的話
async function shortCallLines(env) {
    const sc = scopeStore.getStore();
    const days = sc && sc.signupTouched ? [...sc.signupTouched].sort() : [];
    if (!days.length || sc.preview || (sc.flags && sc.flags.gapSaid)) return []; // 改時間的回覆已經說了哪個時段還差一位
    const out = [];
    for (const d of days) { const l = await shortCallLine(env, d).catch(() => null); if (l) out.push(l); }
    return out;
}

// === 生過通知之後的 +1／-1：直接排進存好的通知（韋伶 12-27「可以，開始做」）===
// 那天已經有存好的通知（生通知、生明天通知、群組貼的名單）才做；用跟「生通知」同一套排法（buildNotice），
// 結果和這時候打一次「生通知」一樣，只是：不記點、不多記人頭卡、不取消記點、不動 banLater（ban_records 的寫入只留在記憶體）。
// 貼的名單上的人 -1：從名單拿掉。回覆後面簡短列出每個時段是誰，最後提醒要完整通知打「生通知」／「生明天通知」。
// 時段都滿了不說沒空位（有四個場地可以約別場），列在「再約一場」。不成團的日子不排。
const PLACE_LOCK_MS = 8000;
const PLACE_RECENT_MS = 3 * 60 * 1000;
function noteSignupChange(date, key, meta, card = null) {
    const sc = scopeStore.getStore();
    if (sc && sc.signupChanges) sc.signupChanges.push(meta ? { date, key, meta } : { date, key, card });
}
function placeCapture(x) { const c = scope().cap; if (c) Object.assign(c, x); }
// 同一團一次只排一個：等前一個排完（最多約 5 秒），拿到前一個剛改的報名
async function withPlaceLock(env, fn) {
    const ns = env && env.CHAT_LOG;
    let stub = null, held = false, recent = [];
    try { if (ns) stub = ns.get(ns.idFromName('place:' + (scope().club ? scope().club.gid : 'main'))); } catch (e) { stub = null; }
    if (stub) {
        try {
            for (let i = 0; i < 20; i++) {
                const r = await stub.placeLock(PLACE_LOCK_MS);
                if (r && r.ok) { held = true; recent = r.recent || []; break; }
                await new Promise(res => setTimeout(res, 250));
            }
        } catch (e) { stub = null; }
    }
    const sc = scopeStore.getStore() || {};
    // 拿到鎖之後，這則訊息先前讀過的都重讀（前一個人剛改的要看得到）
    { const a = auditStore.getStore(); if (a && a.ra) a.ra.forget(); }
    try {
        return await inScope({ ...scope(), recentSignups: recent }, fn);
    } finally {
        if (stub && held) {
            const mine = (sc.signupChanges || []).map(x => (x.meta ? { date: x.date, key: x.key, meta: x.meta } : { date: x.date, key: x.key }));
            try { await stub.placeUnlock(mine); } catch (e) { /* 鎖 8 秒後自己失效 */ }
        }
    }
}
// 網頁、後台這種一次一天的：排好就好，不回話
async function autoPlaceDays(env, days) {
    const sc = scopeStore.getStore();
    if (sc && !sc.signupChanges) sc.signupChanges = [];
    return await autoPlaceRun(env, days, () => false);
}
// LINE 訊息：這則訊息有動到報名的日子（命令自己已經改過通知的，例如改時間、貼名單、全部取消，就不再排）
async function autoPlaceTouched(env, audit) {
    const sc = scopeStore.getStore();
    const days = sc && sc.signupTouched ? [...sc.signupTouched] : [];
    if (!days.length) return [];
    const wrote = new Set([...((audit && audit.wrote) || [])].filter(k => /line_notice:/.test(k)).map(k => k.slice(k.indexOf('line_notice:') + 12)));
    return await autoPlaceRun(env, days, d => wrote.has(d));
}
async function autoPlaceRun(env, days, skip) {
    const sc = scope();
    if (sc.preview) return [];
    const today = taipeiToday(), tmr = addDays(today, 1);
    const list = [...new Set(days)].filter(d => (d === today || d === tmr) && !skip(d)).sort();
    if (!list.length) return [];
    // 先看有沒有存好的通知，沒有就不用排隊
    const have = [];
    for (const d of list) if (await env.BALL_KV.get(noticeKey(d))) have.push(d);
    if (!have.length) return [];
    return await withPlaceLock(env, async () => {
        const out = [];
        for (const d of have) {
            const lines = await autoPlaceOne(env, d, d === tmr);
            if (lines) out.push(lines);
        }
        return out;
    });
}
async function autoPlaceOne(env, day, isTmr) {
    const cur = await env.BALL_KV.get(noticeKey(day));
    if (!cur) return null;
    if (await kvGetJson(env, noGameKey(day), null)) return null;
    let prev;
    try { prev = JSON.parse(cur); } catch (e) { return null; }
    const sc = scopeStore.getStore() || {};
    const changes = (sc.signupChanges || []).filter(x => x.date === day);
    const dropCards = [...new Set(changes.filter(x => !x.meta && x.card).map(x => x.card))];
    // 記點的寫入只留在記憶體；通知一樣就不重寫（每次 +1 最多多寫一次）
    const base = noBanKV(env.BALL_KV);
    let wrote = null;
    const kv = { ...base, put: async (k, v, o) => { if (k === noticeKey(day)) { if (v === cur) return; wrote = v; } return base.put(k, v, o); } };
    const e = { ...env, BALL_KV: kv };
    const cap = {};
    const a = auditStore.getStore(), wasAct = a && a.act;
    const run = () => buildNotice(e);
    await inScope({ ...scope(), cap, autoPlace: true, dropCards }, () => (isTmr ? inTomorrow(run) : run()));
    if (a) a.act = wasAct || 'autoplace';
    if (!cap.slots || (!wrote && !changes.length)) return null;
    const players = (await loadSiteData()).players;
    const nameOf = id => { const p = players.find(x => cardOf(x.id) === cardOf(id)); return shortName(p ? p.label : String(id).slice(7).replace(/\d+$/, '')); };
    const headSlot = cfg().headCardSlot;
    // 名單鎖住（打電話約場地的時間過了）：只回改了什麼，不列整份（韋伶 12-28「都照建議」）
    if (cap.lock && !isTmr) {
        const pos = ns => { const m = new Map(); for (const [t, ids] of Object.entries(ns || {})) for (const id of ids) m.set(cardOf(id), t); return m; };
        const before = pos(prev.slots), after = pos(cap.slots), ticks = cap.ticks || {};
        const touched = new Set(), out = [];
        for (const [c, t] of after) if (!before.has(c)) { out.push(`${nameOf(c)} 補進 ${t}（已經搶到場，剛好缺一位）`); touched.add(t); }
        for (const [c, t] of before) if (after.get(c) !== t) touched.add(t);
        for (const t of orderedSlots([...touched].sort())) if (t !== headSlot) out.push(lockSlotLine(cap.slots, ticks, t, nameOf));
        const prevLate = new Set((prev.late || []).map(cardOf)), late = cap.late || [];
        const newLate = late.filter(id => !prevLate.has(cardOf(id)));
        if (newLate.length) out.push(`${newLate.map(nameOf).join('、')} 排在「晚來的」（${cfg().bookingTime} 後名單已經在約了，不插進去）`);
        if (newLate.length || [...prevLate].some(c => !late.some(id => cardOf(id) === c)))
            out.push(!late.length ? '晚來的沒有人了' : `晚來的：${late.map(nameOf).join('、')}，` + (late.length < 2 ? '再一位就可以再約一場'
                : cfg().grabTick === true ? '湊滿兩位可以再約一場，約到了按卡上的「約到了」' : `湊滿兩位可以再約一場，約到了打「${late.slice(0, 2).map(nameOf).join(' ')} 改 20:30」（換成約到的時間）`));
        const just = new Set(changes.filter(x => x.meta && x.meta.playerId).map(x => cardOf(x.meta.playerId)));
        const ban = (cap.banned || []).filter(id => just.has(cardOf(id)));
        if (ban.length) out.push(`${ban.map(nameOf).join('、')} 卡還在禁用中，沒排進去`);
        if (pairScope()) {
            const unk = [...new Set(changes.filter(x => x.meta && !x.meta.playerId && !x.meta.rawName && x.meta.via !== 'proxy').map(x => x.meta.displayName).filter(Boolean))];
            if (unk.length) out.push(`${unk.join('、')} 還不認得是誰，先沒排；說了是誰就會排進去`);
        }
        if (!out.length) return null;
        out.push(lockTail());
        return out.join('\n');
    }
    const all = {};
    for (const [t, ids] of Object.entries(cap.slots)) all[t] = [...ids];
    if (cap.head && cap.head.length) all[headSlot] = [...cap.head, ...(all[headSlot] || [])];
    const pre = isTmr ? '明天 ' : '';
    const lines = [];
    for (const t of orderedSlots(Object.keys(all).sort())) {
        if (!all[t].length) continue;
        lines.push(`${pre}${t} ${all[t].map(nameOf).join('、')}${all[t].length === 1 ? '（差一位）' : ''}`);
    }
    // 因為湊組被換時段的人：跟生通知的「時段有調整」同一份（上一份通知裡的人，或新 +1 的人自己的固定時段）
    for (const m of cap.moves || []) lines.push(`${nameOf(m.id)} 從 ${m.from} 移到 ${m.to}`);
    if (cap.overflow && cap.overflow.length) lines.push(`${pre}再約一場：${cap.overflow.map(l => shortName(l)).join('、')}`);
    // 這次才 +1、但禁用中沒排的人
    const just = new Set(changes.filter(x => x.meta && x.meta.playerId).map(x => cardOf(x.meta.playerId)));
    const ban = (cap.banned || []).filter(id => just.has(cardOf(id)));
    if (ban.length) lines.push(`${ban.map(nameOf).join('、')} 卡還在禁用中，沒排進去`);
    // 球團和丹尼斯：這次 +1 但還不認得是誰的（沒配到名單上的名字）先沒排；配好（點卡片上的名字或打名字）就會排進去（韋伶 12-28）
    if (pairScope()) {
        const unk = [...new Set(changes.filter(x => x.meta && !x.meta.playerId && !x.meta.rawName && x.meta.via !== 'proxy').map(x => x.meta.displayName).filter(Boolean))];
        if (unk.length) lines.push(`${pre}${unk.join('、')} 還不認得是誰，先沒排；說了是誰就會排進去`);
    }
    if (!lines.length) return null;
    lines.push(isTmr ? '要完整通知打「生明天通知」' : '要完整通知打「生通知」');
    return lines.join('\n');
}

function isNoGameMessage(compact) {
    if (compact.length > 15 || !NO_GAME_RE.test(compact)) return false; // 長句多半是在討論，不是宣布
    if (/[?？]$|(嗎|嘛|ㄇ|呢|沒|吧|否)[!！~～.。]*$/.test(compact)) return false; // 問句、提議
    if (/(如果|要是|萬一|會不會|是不是|怕|可能|關鍵字|應該|要不要|是否)/.test(compact)) return false;
    return true;
}

async function setNoGame(env, on, by = 'LINE') {
    const today = taipeiToday();
    const players = (await loadSiteData()).players;
    const headCards = new Set(players.filter(p => p.headCard).map(p => cardOf(p.id)));
    const labelOf = id => (players.find(p => cardOf(p.id) === cardOf(id)) || {}).label || cardOf(id);
    const already = !!(await kvGetJson(env, noGameKey(today), null));
    if (on) {
        await env.BALL_KV.put(noGameKey(today), JSON.stringify({ at: new Date().toISOString(), by }), { expirationTtl: 3 * 86400 });
        const bans = await loadBanRecords(env);
        const isTodayHead = r => r.banDate === today && (headCards.has(cardOf(r.playerId)) || r.source === 'notice');
        const removed = bans.filter(isTodayHead);
        if (removed.length) await saveBanRecords(env, bans.filter(r => !isTodayHead(r)));
        const names = [...new Set(removed.map(r => shortName(r.playerLabel || labelOf(r.playerId))))];
        const reply = (already && !removed.length ? '今天已經標記不成團了' : '收到，今天不成團') +
            (names.length ? `，已取消人頭卡記點：${names.join('、')}` : await usesHeadCards(env, today) ? '，人頭卡今天不會記點' : '') +
            '。又成團的話打「恢復成團」';
        return { noGame: true, removed: names, reply };
    }
    await env.BALL_KV.delete(noGameKey(today));
    // 把今天通知裡 18:30 的人頭卡記回去
    const notice = await kvGetJson(env, noticeKey(today), null);
    const bans = await loadBanRecords(env);
    const availDate = addDays(today, cfg().banDays);
    const rebanned = [];
    // 群組貼的名單（manual）沒有分 head，名單上的人頭卡都記回去
    const restoreIds = !notice ? [] : notice.manual
        ? Object.values(notice.slots || {}).flat().filter(id => headCards.has(cardOf(id)))
        : [...(notice.head || []), ...(notice.multiHead || [])];
    for (const id of restoreIds) {
        if (bans.some(r => cardOf(r.playerId) === cardOf(id) && (r.banDate === today || r.availDate > today))) continue; // 今天記過或還在禁用中
        bans.push({ id: `${Date.now()}${rebanned.length}`, playerId: id, playerLabel: labelOf(id), banDate: today, availDate, source: 'notice' });
        rebanned.push(labelOf(id));
    }
    if (rebanned.length) await saveBanRecords(env, bans);
    const reply = !already ? '今天本來就沒有標記不成團' :
        '好，今天恢復成團' + (rebanned.length ? `，人頭卡已重新設成禁用：${rebanned.map(shortName).join('、')}（${fmtMD(availDate)} 起可再用）` : await usesHeadCards(env, today) ? '，之後生通知會照常把人頭卡設成禁用' : '');
    return { noGame: false, rebanned, reply };
}

// === LINE 秘書：時間不行就重排 ===
// 只處理「已經排進今天通知」的人自己說的話（其他人說的不理），例如：
//   這時間我不行／要更晚／晚一點／來不及   → 排到比現在晚、最早還有空位的時段
//   19:30可以／改 7:30／我可能 7:00 可以   → 排到那個時段（那個時段滿了就不動，請團主調整）
// 「730a」「6:30 b」這種後面接場地英文字母的是搶到場地的回報，不算。
const LATER_WORDS = /(晚一點|晚點|更晚|晚到|來不及|趕不上|遲到|時間不行|時段不行|我不行|沒辦法那麼早|\d\s*不行)/;
// 有講明時間的「8點不行」「19:30 不行」：往後一個時段（照舊）；沒講幾點的「晚一點」不再自己挪
const TIME_NOT_OK_RE = /\d\s*(?:我|的)?\s*(?:不行|不可以|沒辦法|不方便)/;
// 整句很清楚是要換自己的時段、但沒說幾點：問「要改到幾點？」（韋伶 12-28）。後面接別的事（簽、打電話、到…）或長句順口提到都不算
const WANTS_OTHER_SLOT_RE = new RegExp('^(?:我|本人)?(?:今天|今晚|明天)?(?:的)?(?:可能|應該|也)?(?:想|要|需要|得|可以|能|可不可以|能不能|可否|想要)?(?:' + [
    '(?:改|換|調|排)(?:到|成|去)?(?:晚|早)(?:一點|點|一些|些|一場|一個時段|一點的時段|一點的場|的時段|的場)',
    '(?:改|換|調)(?:時間|時段)',
    '(?:晚|早)(?:一點|點|一些|些)(?:再)?打球',
    '(?:更晚|更早|晚一場|早一場|晚一點的時段|早一點的時段|晚一點的場|早一點的場)',
].join('|') + ')(?:好了|好嗎|可以嗎|行嗎|嗎|好|可以|一點)?$');
// 「我想晚一點」「我要晚一點打」：要有「想／要」才算（單打「晚點」「晚點打」可能是晚點打電話、晚點回）
const WANTS_LATER_SELF_RE = /^(?:我|本人)?(?:今天|今晚|明天)?(?:的)?(?:可能|應該|也)?(?:想|要|想要|需要)(?:晚|早)(?:一點|點|一些|些)(?:再)?(?:打(?:球)?)?(?:好了)?$/;
const WANTS_OTHER_SLOT_ALSO_RE = /^(?:這個?|那個?|我這個?|我)?(?:時間|時段|場)(?:我)?(?:不行|不可以|沒辦法|不方便|有點趕|太早了?)$/;
function wantsOtherSlot(text) {
    const t = String(text || '').normalize('NFKC').replace(/@可愛球經/g, '').replace(/^(?:可愛)?球經/, '').replace(/\s+/g, '')
        .replace(/[!！~～。.，,…]+$/u, '').replace(/(?:啦|喔|哦|囉|欸|耶|呢|唷|呀)+$/, '').replace(/[\p{Extended_Pictographic}\u{FE0F}]+$/u, '');
    if (!t || t.length > 16 || /[?？]$/.test(String(text || '').trim()) && !/(嗎|可以|行)[?？]$/.test(String(text || '').trim())) return false;
    const u = t.replace(/[?？]+$/, '');
    // 「我只是要晚一點」「晚一點到」「晚一點再說」這類就不是
    if (/到$|來$|再說|再看|再講|才到|出門|出發|下班|回你|回覆|回妳/.test(u)) return false;
    return WANTS_OTHER_SLOT_RE.test(u) || WANTS_LATER_SELF_RE.test(u) || WANTS_OTHER_SLOT_ALSO_RE.test(u);
}
// 想換時段沒說幾點：今天或明天有報名（或排在通知上）的人才問；寫了今天／明天就照寫的那天
async function askOwnSlotTime(env, userId, text, event) {
    if (!userId) return null;
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const me = members[userId];
    if (!me || !me.playerId) return null;
    const card = cardOf(me.playerId);
    const today = taipeiToday(), tmrDay = addDays(today, 1);
    const onDay = async d => {
        const n = await kvGetJson(env, noticeKey(d), null);
        if (n && Object.values(n.slots || {}).flat().some(id => cardOf(id) === card)) return true;
        return (await loadSignups(env, d, false)).some(s => s.playerId && cardOf(s.playerId) === card);
    };
    let tmr;
    if (/明天/.test(text) && !/今天/.test(text)) tmr = true;
    else if (/今天|今晚/.test(text)) tmr = false;
    else tmr = !(await onDay(today)) && await onDay(tmrDay);
    if (!(await onDay(tmr ? tmrDay : today))) return null; // 那天沒報名、也沒排：多半在聊天
    const gid = (event && event.source && (event.source.groupId || event.source.roomId)) || '';
    return await askPickTime(env, userId, gid, tmr);
}
const PICK_WORDS = /(可以|改|排|換|才)/;

// open：有人指定的時間（韋伶 12-27「不管有沒有在設定頁設定該時段 有人指定就要過去」），設定頁沒有的整點、半點也算，只多那一天。
// 「6:00」「7點」照舊當晚上；寫了「早上」「上午」才算早上。「18:07」這種不是整點半點的照舊不認
const OPEN_SLOT_OK = t => /^(?:0[6-9]|1\d|2[0-3]):[03]0$/.test(String(t || ''));
function parseSlotTimes(text, times, open = false) {
    const found = [];
    const morning = open && /早上|上午|清晨|一早/.test(text);
    for (const m of text.matchAll(/(\d{1,2})[:：]?(\d{2})(?!\d)(?!\s*[A-Da-dＡ-Ｄａ-ｄ])/g)) {
        let h = Number(m[1]); const mm = m[2];
        if (h >= 1 && h <= 11 && !morning) h += 12; // 7:30 → 19:30
        const t = `${String(h).padStart(2, '0')}:${mm}`;
        if (times.includes(t) || (open && OPEN_SLOT_OK(t))) found.push(t);
    }
    return found;
}
// 設定頁沒有的時段（有人指定的）、或排了真人的人頭卡時段：指定的人照留，生通知、+1 重算都不移走、不拿掉。球經自己排人不會排進去
function keepPicked(prev, playerSlots, want, placed, slots) {
    if (!prev || !prev.slots) return;
    const pin = new Set(prev.pinned || []);
    for (const [t, ids] of Object.entries(prev.slots)) {
        if (playerSlots.includes(t)) continue;
        const keep = (ids || []).filter(id => pin.has(id) && want.has(id) && !placed.has(id));
        if (!keep.length) continue;
        slots[t] = [...(slots[t] || []), ...keep];
        keep.forEach(id => placed.add(id));
    }
}
// 多出來的時段（設定頁沒有）單數時提醒；球經不會自己排人進去，所以請想一起打的人自己改過去
function pickedSlotNotes(state, playerSlots, nm) {
    const out = [], hs = cfg().headCardSlot;
    for (const t of Object.keys(state.slots || {}).sort()) {
        const ids = state.slots[t] || [];
        if (!ids.length || playerSlots.includes(t) || t === hs) continue; // 人頭卡時段：人頭卡不夠時 +1 的人會補進去，照舊不另外說
        if (ids.length % 2 === 0) continue;
        const how = `想一起打 ${t} 的打「名字 改 ${t}」`;
        out.push(ids.length === 1 ? `${t} ${nm(ids[0])}還差一位，${how}` : `${t} 有 ${ids.length} 位（${ids.map(nm).join('、')}），再一位就湊滿${courtWord((ids.length + 1) / 2)}面，${how}`);
    }
    return out;
}

// 幫別人排時間：「Roger 改 20:00」「把富翔換到7:30」「顯德 7:30 可以」「Roger排20:00」；誰都可以幫忙
// 還沒排進通知的人也可以直接排進去（那個時段有空位才排）
const PROXY_RESCHED_RE = /^(?:把|幫)?\s*(.+?)\s*(?:改到|改成|改去|改|換到|換成|換去|換|排到|排在|排進|排|移到|移去|移)\s*(?:時間|時段)?\s*(?:到|在|成)?\s*(\d{1,2}[:：]?\d{2})\s*(?:那場|的場|場)?\s*(?:吧|喔|好了|好嗎|可以嗎|[!！。~～])*$|^(.+?)\s*(\d{1,2}[:：]?\d{2})\s*(?:可以|ok|OK|Ok)\s*[!！。~～]*$/;
// 一則可以改好幾個人：「Roger 改 20:00，富翔 改 7:00」「冠勳 友志 改 7:30」，每行或每個逗號一組
// 「8點」「7點半」「8點30」也算時間
function normalizeClock(t) {
    return t.replace(/(\d{1,2})\s*點\s*半/g, '$1:30').replace(/(\d{1,2})\s*點\s*(\d{2})/g, '$1:$2').replace(/(\d{1,2})\s*點(?!\d)/g, '$1:00');
}
// 時間寫在前面也可以：「20:00 Roger」「7點半 冠勳 友志」（後面要全部都是名單上的名字，免得把「730a」這種搶場回報當成改時間）
const TIME_FIRST_RE = /^(?:改到?|換到?|排到?)?\s*(\d{1,2}[:：]?\d{2})\s*(?:改|換|排|給|是)?\s*[:：]?\s*([^\d:：].*)$/;

// 改時間句子前面的客氣話：「請」「麻煩」「幫我」「把」「將」
const RESCHED_POLITE_RE = /^(?:請|麻煩|那|可以)?(?:幫忙|幫我|幫)?(?:把|將)?/;
// 「20:30的時間」「20:30 那組」：說的是一個時段
const SLOT_FROM_RE = /^(\d{1,2}[:：]?\d{2})\s*(的時間|的時段|的人|時段|那組|那一組|那場|的場)?$/;
// 「將20:30的時間改成19:30」：那個時段的人一起搬（還沒搶場前）；1～2 位直接搬，3 位以上先問搬哪幾位（韋伶 12-28 四個人不能一起搬）
async function slotMove(env, fromText, toText, userId) {
    const site = await loadSiteData();
    const times = (site.times.length ? site.times : cfg().times).filter(t => t >= cfg().firstPlayerSlot);
    const from = parseSlotTimes(fromText, times, true)[0], to = parseSlotTimes(toText, times, true)[0];
    if (!from || !to || from === to) return null;
    const state = await kvGetJson(env, noticeKey(taipeiToday()), null);
    if (!state || !state.slots) return `還沒生通知，時段還沒排。要改誰就打「名字 改 ${to}」`;
    const head = new Set([...(state.head || []), ...(state.multiHead || [])].map(cardOf));
    const ids = (state.slots[from] || []).filter(id => !head.has(cardOf(id)));
    const pl = id => site.players.find(p => cardOf(p.id) === cardOf(id));
    const nm = id => shortName((pl(id) || {}).label || id);
    if (!ids.length) return `${from} 現在沒有人，要搬誰？打「名字 改 ${to}」`;
    if (ids.length > 2) return `${from} 有 ${ids.length} 位（${ids.map(nm).join('、')}），要搬哪幾位到 ${to}？打「名字 改 ${to}」，好幾位可以寫在一起，例如「${nm(ids[0])} ${nm(ids[1])} 改 ${to}」`;
    const moves = ids.map(id => ({ player: pl(id) || { id, label: nm(id) }, target: to }));
    return await rescheduleMoves(env, site, times, moves, { userId });
}
// 自己改時間之前先看：句子寫的是別人或某個時段，就不能搬說話的人（UC 12-30「將經絡改成20:00」搬成 Carol）
// 回 'ask'（沒說誰去哪：問一句）、'other'（說的是別人：不搬自己）、null（說自己，照舊）
function reschedNotSelf(raw, players, me) {
    const t = normalizeClock(String(raw).normalize('NFKC')).replace(/\s+/g, '');
    const m = t.match(/^(.*?)(改成|改到|改去|改|換到|換成|換去|換|調到|調成|調|移到|移)(.*)$/);
    if (!m) return null;
    const pre = m[1].replace(RESCHED_POLITE_RE, '').replace(/(的)?(時間|時段|那場|場|那組|那一組|的人)$/, '');
    if (!pre) return new Set(t.match(/\d{1,2}[:：]\d{2}/g) || []).size >= 2 ? 'ask' : null;
    if (/^\d{1,2}[:：]?\d{2}$/.test(pre)) return 'ask';
    const low = pre.toLowerCase();
    const hit = (players || []).filter(p => playerNameTokens(p).some(tk => tk.length >= 2 && low.includes(tk)));
    if (hit.length) return hit.some(p => me && cardOf(p.id) === cardOf(me.playerId)) ? null : 'other';
    return null;
}
const RESCHED_WHO_TEXT = '要把誰改到幾點？打「名字 改 19:30」就好，好幾位可以一行一個';

async function maybeProxyReschedule(env, text, userId = null) {
    if (text.length > 150) return null;
    const segs = normalizeClock(text).split(/[，,；;。\n]+/).map(t => t.trim()).filter(Boolean);
    if (!segs.length || segs.length > 8) return null;
    const parsed = [];
    let clearAsk = null; // 「將阿貓改成19:30」：寫明要搬別人但名單上找不到，回一句，不當聊天
    for (let seg of segs) {
        let strict = false;
        if (!PROXY_RESCHED_RE.test(seg)) {
            const tf = seg.match(TIME_FIRST_RE);
            if (tf) { seg = `${tf[2].trim()} 改 ${tf[1]}`; strict = true; }
        }
        const m = seg.length <= 40 && seg.match(PROXY_RESCHED_RE);
        if (!m) return null;
        let rawAll = (m[1] || m[3]).replace(/[，,、\s]+$/, '').replace(/也$/, '');
        // 「將經絡改成20:00」「請把小明改到 19:30」「麻煩幫小明改 20:00」：前面的「將、把、請、幫、麻煩」不是名字（UC 12-30 搬錯成說話的人）
        const polite = rawAll.match(RESCHED_POLITE_RE)[0];
        if (polite && rawAll.length > polite.length) rawAll = rawAll.slice(polite.length).trim();
        // 「將20:30的時間改成19:30」「把 20:30 那組改到 19:30」：搬那個時段的人（只寫一句時才算）
        const slotFrom = rawAll.match(SLOT_FROM_RE);
        if (slotFrom && (/[把將]/.test(polite) || slotFrom[2]) && segs.length === 1) return await slotMove(env, slotFrom[1], m[2] || m[4], userId);
        // 「我改 20:00」「這時間我不行」是自己改，交給 maybeReschedule
        if (!rawAll || /^(我|我要|我想|我可以|那我|這時間我|這個時間我|時間|時段)$/.test(rawAll) || rawAll.length > 30) return null;
        if (/[把將]/.test(polite)) clearAsk = rawAll;
        // 名單鎖住後「19:30 沒了 改 20:30」：名字那段有時間，是在講電話，不是幫人改
        if (/\d{1,2}[:：]\d{2}|\d{3,4}/.test(rawAll) && pastBookingTime() && await env.BALL_KV.get(noticeKey(realToday()))) return null; // 明天那份試排也一樣不理
        parsed.push({ rawAll, timeText: m[2] || m[4], strict });
    }
    const site = await loadSiteData();
    const py = await loadPinyin();
    const times = (site.times.length ? site.times : cfg().times).filter(t => t >= cfg().firstPlayerSlot);
    const single = parsed.length === 1;
    const moves = [], errors = [], sounds = [];
    for (const { rawAll, timeText, strict } of parsed) {
        const target = parseSlotTimes(timeText, times, true)[0];
        let groups = [rawAll];
        const whole = findPlayersByName(rawAll, site.players, py);
        if (whole.matches.length === 0) groups = rawAll.split(/[\s、,，和跟]+/).filter(Boolean);
        for (const raw of groups) {
            const { matches, bySound } = groups.length === 1 ? whole : findPlayersByName(raw, site.players, py);
            if (matches.length > 1) { errors.push(`「${raw}」有 ${matches.length} 位：${matches.map(p => `${p.label}（${fullNameOf(p)}）`).join('、')}，請打中文名`); continue; }
            if (matches.length === 0) {
                if (single && groups.length === 1 && clearAsk) return `名單上找不到「${raw}」，要搬誰？打「名字 改 ${timeText}」，名字照名單上的寫`;
                if (strict || (single && groups.length === 1)) return null; // 對不到名字的多半是聊天或搶場回報
                errors.push(`「${raw}」不在名單上`); continue;
            }
            if (bySound) sounds.push(`「${raw}」照讀音對到${fullNameOf(matches[0])}`);
            if (!target) { errors.push(`${shortName(matches[0].label)}：沒有 ${timeText} 這個時段（可以排 ${times.join('、')}）`); continue; }
            moves.push({ player: matches[0], target });
        }
    }
    if (!moves.length) return errors.length ? errors.join('\n') : null;
    return await rescheduleMoves(env, site, times, moves, { errors, sounds, userId });
}

// 把這些人移到指定的時段、補位、存起來（群組打「名字 改 20:00」和後台按「改時間」都走這裡）
async function rescheduleMoves(env, site, times, moves, { errors = [], sounds = [], userId = null } = {}) {
    const today = taipeiToday();
    const state = await kvGetJson(env, noticeKey(today), null);
    if (!state) return await rememberMoves(env, site, times, moves, { errors, sounds, userId });
    state.slots = state.slots || {};
    const lockOn = bookingLockOn(state);
    if (lockOn && !(scope().flags || {}).mvok) {
        const ask = await lockAskMove(env, state, moves.map(m => ({ card: cardOf(m.player.id), target: m.target, name: shortName(m.player.label) })), userId);
        if (ask) return ask;
    }
    const where = () => { const w = {}; for (const t of Object.keys(state.slots)) for (const id of state.slots[t]) w[cardOf(id)] = t; return w; };
    const before = where();
    const was = Object.fromEntries(Object.keys(state.slots).map(t => [t, slotCount(state, t)]));
    const lines = [], touched = [], movedCards = new Set();
    for (const { player, target } of moves) {
        const name = shortName(player.label);
        if ((state.head || []).some(id => cardOf(id) === cardOf(player.id))) { errors.push(`${name} 是今天 ${cfg().headCardSlot} 的人頭卡，沒幫他改，請${scope().club ? await helperName() : '團主'}調整`); continue; }
        const curId = Object.values(state.slots).flat().find(id => cardOf(id) === cardOf(player.id));
        const current = curId ? Object.keys(state.slots).find(t => state.slots[t].includes(curId)) : null;
        if (current === target) { lines.push(`${name} 本來就排在 ${target}`); continue; }
        // 一次改好幾個人時，全部移完再一起補位，免得剛補上的人又被移走
        const res = moveInNotice(state, curId || player.id, current, target, times, site.players, false);
        if (!res.ok) { errors.push(`${name}：${res.msg}`); continue; }
        movedCards.add(cardOf(player.id));
        touched.push(target); if (current) touched.push(current);
    }
    if (!touched.length) return tidy([...lines, ...errors].join('\n')) || null;
    const nm = x => shortName((site.players.find(p => p.id === x || cardOf(p.id) === cardOf(x)) || {}).label || x);
    // 名單鎖住後不拉別人來補（韋伶 12-28「都照建議」）
    const warns = lockOn ? [] : await fillGaps(env, state, times, site.players, nm);
    // 最後的結果一次說清楚：指定的人改到哪、誰被對調或往前補到哪
    const after = where();
    // 從「晚來的」排進時段的人，晚來的就拿掉
    if ((state.late || []).length) { state.late = state.late.filter(id => !after[cardOf(id)]); if (!state.late.length) delete state.late; }
    for (const card of movedCards) lines.push(before[card] ? `已幫 ${nm(card)} 從 ${before[card]} 改到 ${after[card]}` : `已把 ${nm(card)} 排進 ${after[card]}`);
    for (const card of Object.keys(after)) {
        if (movedCards.has(card) || !before[card] || before[card] === after[card]) continue;
        lines.push(`${nm(card)} 從 ${before[card]} 換到 ${after[card]}（補位）`);
        touched.push(before[card], after[card]);
    }
    lines.push(...warns);
    // 幫人改時間＝幫他報名（韋伶 12-23）：還沒報名的人一起報上去，之後生通知才不會把他拿掉
    const signed = await loadSignups(env, today, false);
    for (const { player } of moves) {
        const card = cardOf(player.id);
        if (!movedCards.has(card) || player.headCard || signed.some(s => s.playerId && cardOf(s.playerId) === card)) continue;
        await saveSignup(env, today, { id: `resched${Date.now()}_${card}`, userId: userId || 'resched', via: 'proxy', src: 'resched', at: new Date().toISOString(), playerId: player.id, label: player.label });
        lines.push(`${nm(card)} ${scope().tmr ? '明天' : '今天'}還沒報名，順便幫他報名了`);
    }
    await kvPutJson(env, noticeKey(today), state);
    // 打電話提醒只看真的有人離開的時段（韋伶 12-27）
    const left = [];
    for (const card of movedCards) {
        const t = before[card];
        if (t && t !== after[card] && !left.some(x => x.t === t)) left.push({ t, to: after[card], before: was[t] || 0, after: slotCount(state, t) });
    }
    const call = await callGymReminder(env, left, state.courts);
    if (lockOn) {
        const ticks = await lockTicks(env), ts = new Set();
        for (const card of movedCards) { if (before[card]) ts.add(before[card]); if (after[card]) ts.add(after[card]); }
        const sl = orderedSlots([...ts].sort()).filter(t => t !== cfg().headCardSlot).map(t => lockSlotLine(state.slots, ticks, t, nm));
        return [tidy([...lines, ...sl, ...errors, ...sounds.map(x => `（${x}）`)].join('\n')) + call + '\n' + lockTail()];
    }
    return [tidy([...lines, ...errors, ...sounds.map(x => `（${x}）`)].join('\n')) + call, renderNotice(state.head || [], state.slots, state.courts, state.late || [])];
}

// 還沒生通知：照現在的報名和記住的時間預排一次（只在記憶體裡排，不存、不記點），回傳 cap：每個時段誰、誰沒排到、誰禁用中。
// extra(d) 可以先在那份記憶體裡多寫東西（例如這次要記住的時間、要順便幫忙報名的人）
async function planDry(env, extra = null) {
    const d = { ...env, BALL_KV: dryKV(env.BALL_KV) };
    const cap = {};
    const a = auditStore.getStore(), wasAct = a && a.act;
    await inScope({ ...scope(), cap, preview: true, signupChanges: [], signupTouched: new Set() }, async () => {
        if (extra) await extra(d);
        await buildNotice(d);
    });
    if (a) a.act = wasAct;
    return cap.slots ? cap : null;
}
const slotOfCard = (cap, card) => {
    if (!cap) return null;
    for (const [t, ids] of Object.entries(cap.slots || {})) if (ids.some(id => cardOf(id) === card)) return t;
    return null;
};

// 還沒生通知的日子改時間：記住這些人要排的時段（看最上面 pretimeKey 的說明）。回 [回覆] 或 說明為什麼沒改的字串
async function rememberMoves(env, site, times, moves, { errors = [], sounds = [], userId = null } = {}) {
    const day = taipeiToday();
    const word = scope().tmr ? '明天' : '今天';
    const nm = c => shortName((site.players.find(p => cardOf(p.id) === c) || {}).label || c);
    const run = async () => {
        const pre = await loadPretime(env, day);
        const signed = await loadSignups(env, day, false);
        const signedCard = c => signed.some(s => s.playerId && cardOf(s.playerId) === c);
        const selfCard = c => signed.some(s => s.playerId && s.via !== 'proxy' && cardOf(s.playerId) === c);
        const lines = [], done = [];
        for (const { player, target } of moves) {
            const card = cardOf(player.id), name = shortName(player.label);
            if (player.headCard && !selfCard(card)) { errors.push(`${name} 是人頭卡，時段由球經排，沒幫他改`); continue; }
            if (pre[card] && pre[card].t === target) { lines.push(`${name} 本來就記在${word} ${target}`); continue; }
            const there = Object.keys(pre).filter(c => c !== card && pre[c].t === target && signedCard(c));
            done.push({ player, card, target, was: pre[card] || null, sign: !signedCard(card) });
            pre[card] = { t: target, id: player.id, at: new Date().toISOString() };
        }
        if (!done.length) return tidy([...lines, ...errors].join('\n')) || null;
        // 先預排一次看看排不排得進去（很多張人頭卡的團，時段可能被人頭卡佔滿）
        const cap = await planDry(env, async d => {
            await savePretime(d, day, pre);
            for (const x of done) if (x.sign) await saveSignup(d, day, { id: `resched${Date.now()}_${x.card}`, userId: userId || 'resched', via: 'proxy', src: 'resched', at: new Date().toISOString(), playerId: x.player.id, label: x.player.label });
        });
        const ok = [];
        for (const x of done) {
            const at = slotOfCard(cap, x.card);
            const banned = cap && (cap.banned || []).some(id => cardOf(id) === x.card);
            if (cap && !banned && at !== x.target) {
                if (x.was) pre[x.card] = x.was; else delete pre[x.card];
                errors.push(`${shortName(x.player.label)}：${x.target} 已經排滿了（人頭卡加上說好要打的人），這次沒改，可以改別的時段`);
                continue;
            }
            ok.push({ ...x, banned });
        }
        if (!ok.length) return tidy([...lines, ...errors].join('\n')) || null;
        await savePretime(env, day, pre);
        for (const x of ok) {
            lines.push(`記住了，${shortName(x.player.label)} ${word}排 ${x.target}`);
            if (x.banned) lines.push(`${shortName(x.player.label)} 的卡還在禁用中，生通知時不會排進去`);
        }
        // 幫人改時間＝幫他報名（韋伶 12-23，跟生過通知後一樣）
        for (const x of ok) {
            if (!x.sign || x.player.headCard) continue;
            await saveSignup(env, day, { id: `resched${Date.now()}_${x.card}`, userId: userId || 'resched', via: 'proxy', src: 'resched', at: new Date().toISOString(), playerId: x.player.id, label: x.player.label });
            lines.push(`${shortName(x.player.label)} ${word}還沒報名，順便幫他報名了`);
        }
        lines.push(`還沒生通知，生${scope().tmr ? '明天' : ''}通知時會照這個時間排`);
        return [tidy([...lines, ...errors, ...sounds.map(x => `（${x}）`)].join('\n'))];
    };
    // 兩個人同時改：一次一個（預覽、試算不用排隊）
    if (env.BALL_KV.dry || scope().preview) return await run();
    return await withPlaceLock(env, run);
}

// 還沒生通知，自己說時間：要說得很清楚才算（「改 19:30」「7:30 可以」「這時間不行，7:30 可以」「我要晚一點」），
// 那天要有報名；問句、「我 7:30 到」「晚一點到」這種說幾點到的、「晚一點再說」都不算。
// 「晚一點」沒說幾點：照記住的時間或預排的位置往後一個時段；看不出來就問幾點，不亂猜
const PRE_PICK_WORDS = /(可以|改|排|換)/;
const PRE_LATER_RE = /(晚一點|晚點|更晚|晚一些|晚些|時間不行|時段不行|沒辦法那麼早|\d\s*不行)/;
const PRE_NOT_RE = /[?？]|(嗎|嘛|呢|ㄇ|吧)[!！~～.。]*$|晚(?:一)?(?:點|些)(?:才|會|再)?(?:到|來|過去|出門|出發|下班)|晚到|遲到|\d\s*(?:才)?(?:會)?(?:到|來|過去)(?:$|[!！~～.。，,]|喔|哦|囉)|再說|再看|再講|再決定|再約|再回|回你|回妳|有人|誰|可以到|會到|能到|趕到|到得了|之前|以前|\d\s*前|出發|下班|開車|停車/;
async function selfRemember(env, userId, raw) {
    const text = normalizeClock(raw); // 「8點」「7點半」也算時間
    if (!userId || PRE_NOT_RE.test(text)) return null;
    const site = await loadSiteData();
    const times = (site.times.length ? site.times : cfg().times).filter(t => t >= cfg().firstPlayerSlot);
    const mentioned = parseSlotTimes(text, times), picked = parseSlotTimes(text, times, true);
    let target = null, later = false;
    if (picked.length && PRE_PICK_WORDS.test(text)) target = picked[picked.length - 1];
    else if (TIME_NOT_OK_RE.test(text)) later = true;
    else return null;
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const me = members[userId];
    if (!me || !me.playerId) return null;
    const card = cardOf(me.playerId);
    const day = taipeiToday();
    const signed = await loadSignups(env, day, false);
    if (!signed.some(s => s.playerId && cardOf(s.playerId) === card)) return null; // 那天沒報名：多半是在聊天
    const player = site.players.find(p => cardOf(p.id) === card);
    if (!player) return null;
    const name = shortName(player.label);
    if (later) {
        const pre = await loadPretime(env, day);
        const said = (pre[card] && pre[card].t) || mentioned[0];
        const cur = said || slotOfCard(await planDry(env), card);
        if (!cur) return `${name}：還沒生通知，看不出你現在排幾點，要改到幾點？例如「改 20:00」`;
        target = times.find(t => t > cur);
        if (!target) return said ? `${name}：${cur} 之後已經沒有時段了，要改別的時段打「改 幾點」` : `${name}：照現在的報名預排你在 ${cur}，之後已經沒有時段了，要改別的時段打「改 幾點」`;
    }
    return await rememberMoves(env, site, times, [{ player, target }], { userId });
}

// 開頭有這些字就是在說自己（「時間改2000」「不好意思改2000」「幫我把時間改2000」）；只有像名字、又不含這些字的短詞才算別人
const SELF_RESCHED_LEAD_RE = /我|時間|時段|幫|麻煩|可以|想|要|抱歉|不好意思|歹勢|臨時|今天|明天|今晚|晚上|等等|那|先|好|請|還是|也|再|就|改|換|排/;
async function maybeReschedule(env, userId, raw) {
    const today = taipeiToday();
    const state = await kvGetJson(env, noticeKey(today), null);
    if (raw.length > 25) return null; // 長句多半是聊天，不當成改時間
    {
        const ns = reschedNotSelf(raw, (await loadSitePlayers().catch(() => [])) || [], (await kvGetJson(env, KV_MEMBERS, {}))[userId]);
        if (ns === 'other') return null;
        if (ns === 'ask') return RESCHED_WHO_TEXT;
    }
    if (!state) return await selfRemember(env, userId, raw);
    const text = normalizeClock(raw); // 「8點可以」「7點半可以」也算時間（還沒生通知時本來就認得）
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const me = members[userId];
    if (!me) return null;
    // 開頭是別人的名字（「阿貓改2000」）但名單上找不到：不是在說自己，不要把打字的人搬走（12-27 測「Test2改2000」時發現）
    const lead = (String(raw).normalize('NFKC').trim().match(/^([\u4e00-\u9fffA-Za-z][\u4e00-\u9fffA-Za-z0-9]{0,11})\s*(?:改|換到|換成|換)\s*\d/) || [])[1];
    if (lead && !SELF_RESCHED_LEAD_RE.test(lead)) {
        const ps = (await loadSitePlayers().catch(() => [])) || [];
        const hit = findPlayersByName(lead, ps, null).matches;
        if (!hit.some(p => cardOf(p.id) === cardOf(me.playerId))) return null;
    }
    const myId = Object.values(state.slots).flat().find(id => cardOf(id) === cardOf(me.playerId));
    if (!myId) return null;
    const current = Object.keys(state.slots).find(t => state.slots[t].includes(myId));

    const site = await loadSiteData();
    const times = (site.times.length ? site.times : cfg().times).filter(t => t >= cfg().firstPlayerSlot);
    const mentioned = parseSlotTimes(text, times), picked = parseSlotTimes(text, times, true);
    let target = null, mode = null;
    // 設定頁沒有的時間要說得很清楚才算（問句、「我 6:00 到」這種不算），跟還沒生通知時一樣
    if (picked.length && PICK_WORDS.test(text) && (times.includes(picked[picked.length - 1]) || !PRE_NOT_RE.test(text))) { target = picked[picked.length - 1]; mode = 'exact'; }
    else if (TIME_NOT_OK_RE.test(text)) { target = times.find(t => t > (mentioned[0] || current)); mode = 'later'; }
    else return null;

    const name = shortName(me.label);
    if (!target) return `${name}：${current} 之後已經沒有時段了，請${scope().club ? await helperName() : '團主'}調整`;
    if (target === current) return null;
    let dest;
    if (mode === 'exact') {
        dest = target;
    } else {
        // 要更晚：先找後面有空位的時段，都滿了就跟下一個時段的人對調
        dest = times.find(t => t >= target && (state.slots[t] || []).length < PER_SLOT) || target;
    }
    const lockOn = bookingLockOn(state);
    // 名單鎖住後只認「改 20:30」「我改 8點」這種短的寫法；「球場說19:30滿了，我們改20:30」是在講電話，不動（韋伶 12-28）
    if (lockOn && !/^(我)?(要|想)?(改|換)?(到|成|去)?(\d{1,2}([:：]\d{2})?|\d{3,4}|[一二三四五六七八九十]+)(點半?)?(可以|好了)?$/.test(String(raw).replace(/\s+/g, ''))) return null;
    if (lockOn && !(scope().flags || {}).mvok) {
        const ask = await lockAskMove(env, state, [{ card: cardOf(me.playerId), target: dest, name }], userId);
        if (ask) return ask;
    }
    const was = slotCount(state, current);
    const res = moveInNotice(state, myId, current, dest, times, site.players);
    if (!res.ok) return `${name}：${res.msg}`;
    const nm = x => shortName((site.players.find(p => p.id === x || cardOf(p.id) === cardOf(x)) || {}).label || x);
    const gaps = lockOn ? [] : await fillGaps(env, state, times, site.players, nm);
    await kvPutJson(env, noticeKey(today), state);
    const call = await callGymReminder(env, [{ t: current, to: dest, before: was, after: slotCount(state, current) }], state.courts);
    if (lockOn) {
        const ticks = await lockTicks(env);
        const sl = orderedSlots([current, dest].sort()).map(t => lockSlotLine(state.slots, ticks, t, nm));
        return [tidy([`已幫 ${name} 從 ${current} 改到 ${dest}`, ...sl].join('\n')) + call + '\n' + lockTail()];
    }
    return [tidy([`已幫 ${name} 從 ${current} 改到 ${dest}`, ...res.notes, ...gaps].join('\n')) + call, renderNotice(state.head || [], state.slots, state.courts, state.late || [])];
}

// 把一個人移到 dest（current 是他原本的時段，還沒排就是 null），再補位，讓每個時段都是雙數（兩位租一面、四位租兩面）
// - 人數不限（第三面、第四面都可以），不跟別人對調
// - dest 原本 2 位：直接加進去變 3 位（要開第二面），再從後面找人湊成 4 位
// - 變成單數（1 或 3 位）的時段：從後面時段找沒指定過時間的人往前補，後面又變單數的再繼續往前補
// - 說過「這時間不行／改幾點」的人（pinned）不會被拉去補位
// 回傳 { ok, msg } 或 { ok: true, notes: [...] }，notes 是誰被對調、誰去補位、哪個時段還差一位
function moveInNotice(state, id, current, dest, times, players, refill = true) {
    const nm = x => shortName((players.find(p => p.id === x || cardOf(p.id) === cardOf(x)) || {}).label || x);
    state.slots = state.slots || {};
    const pinned = new Set(state.pinned || []);
    const notes = [];
    const destList = state.slots[dest] || [];
    // 只搬說要改的人（韋伶 12-27「只搬改時間的人 但要提醒一下缺一位」），不跟別人對調；
    // 人數不限，可以約到第三面、第四面（韋伶 12-27「可以約到第三面 不限制」），提醒照人數算要租幾面
    if (current) state.slots[current] = state.slots[current].filter(x => x !== id);
    state.slots[dest] = [...destList, id];
    pinned.add(id);
    state.pinned = [...pinned];
    return { ok: true, notes };
}

// 改時間之後（韋伶 12-27「只搬改時間的人 但要提醒一下缺一位」）：已經排好的人都不動。
// 單數（1、3 位）的時段先找「再約一場」的人補（有報名、通知上沒有、沒禁用、照報名先後；貼的名單只算貼了之後才 +1 的），
// 補不了就在回覆說哪個時段還差一位。不成團的日子不補。說過的事，同一則回覆的「缺一就成團」就不再喊。
async function fillGaps(env, state, times, players, nm) {
    const day = taipeiToday();
    const order = orderedSlots(times.filter(t => t >= cfg().firstPlayerSlot));
    const notes = [];
    const noGame = !!(await kvGetJson(env, noGameKey(day), null));
    if (!noGame && order.some(t => (state.slots[t] || []).length % 2 === 1)) {
        const [signups, bans] = await Promise.all([loadSignups(env, day), loadBanRecords(env)]);
        const placed = new Set([...Object.values(state.slots).flat(), ...(state.head || []), ...(state.multiHead || [])].map(cardOf));
        const banned = c => bans.some(r => cardOf(r.playerId) === c && r.availDate > day);
        const waiting = [];
        for (const s of signups) {
            if (!s.playerId || (state.manual && state.at && (!s.at || s.at <= state.at))) continue;
            const p = players.find(x => cardOf(x.id) === cardOf(s.playerId));
            if (!p || placed.has(cardOf(p.id)) || banned(cardOf(p.id)) || (p.headCard && s.via === 'proxy')) continue;
            if (!waiting.includes(p)) waiting.push(p);
        }
        for (const t of order) {
            while ((state.slots[t] || []).length % 2 === 1 && state.slots[t].length < MAX_PER_SLOT && waiting.length) {
                const p = waiting.shift();
                state.slots[t].push(p.id);
                notes.push(`再約一場的 ${shortName(p.label)} 補進 ${t}`);
            }
        }
    }
    let gap = false;
    for (const t of order) {
        const list = state.slots[t] || [];
        if (list.length === 1) { notes.push(`${t} ${nm(list[0])}還差一位，想打的 +1`); gap = true; }
        if (list.length >= 3 && list.length % 2 === 1) { notes.push(`${t} 有 ${list.length} 位（${list.map(nm).join('、')}），再一位就湊滿${courtWord((list.length + 1) / 2)}面，${list.length < MAX_PER_SLOT ? '想打的 +1' : `想來的打「名字 改 ${t}」`}`); gap = true; }
        if (list.length >= 4 && list.length % 2 === 0) notes.push(`📣 ${t} 有 ${list.length} 位，要租${courtWord(list.length / 2)}面`);
    }
    const picked = pickedSlotNotes(state, order, nm);
    if (picked.length) { notes.push(...picked); gap = true; }
    const sc = scopeStore.getStore();
    if (gap && sc && sc.flags) sc.flags.gapSaid = true;
    return notes;
}
// 舊的補位（從後面時段一路往前拉人）：韋伶 12-27 決定改時間只搬改時間的人，已經不用了，留著對照
function refillSlots(state, times, nm) {
    const pinned = new Set(state.pinned || []);
    const notes = [];
    const order = orderedSlots(times.filter(t => t >= cfg().firstPlayerSlot));
    for (let i = 0; i < order.length; i++) {
        const t = order[i];
        while ((state.slots[t] || []).length % 2 === 1 && state.slots[t].length < MAX_PER_SLOT) {
            // 優先找後面「也是單數」的時段（兩個落單的併成一組），沒有再從最近的時段拉
            const later = order.slice(i + 1).filter(u => (state.slots[u] || []).some(x => !pinned.has(x)));
            const from = later.find(u => state.slots[u].length % 2 === 1) || later[0];
            if (!from) break;
            const who = state.slots[from].filter(x => !pinned.has(x)).pop();
            state.slots[from] = state.slots[from].filter(x => x !== who);
            state.slots[t].push(who);
            notes.push(`${nm(who)} 從 ${from} 往前補到 ${t}`);
        }
    }
    const short = t => t.replace(/^1(\d)/, (m, d) => String(Number('1' + d) - 12));
    for (const t of order) {
        const n = (state.slots[t] || []).length;
        if (n === 1) notes.push(`⚠️ ${t} 只有 ${nm(state.slots[t][0])} 一位，還差一位才能租場（打「名字 改 ${short(t)}」補）`);
        if (n === 4) notes.push(`📣 ${t} 有 4 位，要租兩面`);
        if (n === 3) notes.push(`⚠️ ${t} 有 3 位，要租第二面還差一位（打「名字 改 ${short(t)}」補，或把一位改到別的時段）`);
    }
    return notes;
}

// 一個時段的人數（丹尼斯的人頭卡時段連人頭卡一起算）
function slotCount(state, t) {
    if (!t) return 0;
    return ((state.slots || {})[t] || []).length + (t === cfg().headCardSlot && !state.manual ? (state.head || []).length : 0);
}
// 14:00 起大家就打電話約場地了，之後改時間要提醒（韋伶 12-27「他怎麼知道我們已經約好場地了」「離打球一小時也是錯的」「離時段不到一小時要提醒應該不能改了」）：
// - 只看有人離開的時段（left：{ t 原本的時段, to 改去的時段, before/after 人數 }）；還有人留著、面數沒變的不提醒
// - 開了搶場打勾：原本的時段有打勾才提醒，寫哪一面；沒打勾不提醒。沒開：球經不知道約好沒有，寫「如果…已經約好」
// - 原本的時段和新的時段，看還沒開始、比較早的那個：還超過一小時寫「在幾點前打」；0 到 60 分鐘內寫「應該不能改了」；都開始了不提醒
async function callGymReminder(env, left, courts = {}) {
    if (scope().tmr || scope().preview || !left || !left.length) return ''; // 明天的通知：場地還沒約；預覽：沒真的改，不用打電話
    const now = new Date(Date.now() + 8 * 3600 * 1000);
    const nowMin = now.getUTCHours() * 60 + now.getUTCMinutes();
    const [bh, bm] = cfg().bookingTime.split(':').map(Number);
    if (nowMin < bh * 60 + bm) return '';
    const phone = cfg().venuePhone ? `打 ${cfg().venuePhone} ` : '打電話';
    const toMin = t => { const [h, m] = t.split(':').map(Number); return h * 60 + m; };
    const hhmm = m => `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;
    const grab = cfg().grabTick === true;
    let ticks = null;
    if (grab) {
        const a = auditStore.getStore();
        ticks = await grabRead(env, grabSpace(env, a && a.event), taipeiToday()).catch(() => ({}));
    }
    const out = [];
    for (const x of left) {
        if (x.after > 0 && grabNeed(x.after) === grabNeed(x.before)) continue; // 還有人留著、面數一樣
        const up = [x.t, x.to].filter(t => t && toMin(t) > nowMin).sort();
        if (!up.length) continue; // 都已經開始了
        const first = up[0], until = toMin(first) - nowMin;
        let what;
        if (grab) {
            const l = (ticks && ticks[x.t]) || [];
            if (!l.length) continue;
            const court0 = pastedCourts(courts)[x.t] || (cfg().slotCourts || {})[x.t] || '';
            const cs = [...new Set(l.map((y, i) => grabEntryCourt(y, i, court0)).filter(Boolean))].join('、');
            what = `${x.t}${cs ? ' ' + cs : ''} 已經搶到了`;
        }
        if (until <= 60) out.push(grab ? `⚠ ${what}，離 ${first} 不到一小時，場館那邊應該不能改了` : `⚠ 離 ${first} 不到一小時，場地如果已經約好，應該不能改了`);
        else out.push(grab ? `📞 ${what}，記得在 ${hhmm(toMin(first) - 60)} 前${phone}跟場館改時間` : `📞 如果 ${x.t} 的場地已經約好，記得在 ${hhmm(toMin(first) - 60)} 前${phone}跟場館改時間`);
    }
    return out.length ? '\n' + out.join('\n') : '';
}

// === 網站「LINE 配對」分頁 API ===
// GET /line-members（要社團密碼）→ { members: [{ key, lineName, pictureUrl, playerId, label, status }] }
//   status：bound 已配對 / unknown 說過話但還不認得 / ignored 不是球員 / pending 先用名字配好、等他第一次說話
// LINE 名字和大頭照是所有群組共用的快取。配對頁、「LINE名字=名字」只看「這個」群組的人：
// 球團 = 在這團說過話、配過或標過的人。
// 丹尼斯 = 配過、標過的人，加上「LINE 說人在這個群組」的沒配對的人（韋伶 12-26：私訊過球經的人、別的群組的人不要出現）。
//   自己這份 line_unknown 裡的：LINE 確定說不在才不列（查不到照舊列）；只有共用名字、沒記在這份的：LINE 確定說在才列
const KV_ELSEWHERE = 'line_elsewhere'; // { userId: 查的時間 } LINE 說不在丹尼斯群組的人，7 天內不重查；他在群組一說話就拿掉
// 配過、標過的人也問，只是用來在後台標「不在群組」（回傳的 .away）：一天最多問一次
const KV_HERE = 'line_here'; // { userId: 查的時間 } LINE 說在丹尼斯群組的人
const ELSEWHERE_MS = 7 * 86400e3, HERE_MS = 86400e3, IN_GROUP_MAX = 40;
async function inGroupNow(env, gid, uid) { // true 在 / false 不在 / null 查不到
    try {
        const r = await fetch(`https://api.line.me/v2/bot/group/${gid}/member/${uid}`, { headers: { Authorization: `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}` } });
        return r.ok ? true : r.status === 404 ? false : null;
    } catch (e) { return null; }
}
async function groupUserIds(env, names) {
    const [unknown, members, ignored] = await Promise.all([KV_UNKNOWN, KV_MEMBERS, KV_IGNORED].map(k => kvGetJson(env, k, {})));
    const own = new Set([...Object.keys(unknown), ...Object.keys(members), ...Object.keys(ignored)]);
    if (scope().club) return own;
    const [gone, here] = await Promise.all([KV_ELSEWHERE, KV_HERE].map(k => kvGetJson(env, k, {}))), now = Date.now();
    const fresh = (at, ms) => now - at < ms;
    const settled = u => members[u] || ignored[u];
    const ask = [...new Set([...Object.keys(unknown), ...Object.keys(members), ...Object.keys(ignored), ...Object.keys(names)])].filter(u => settled(u) ? !fresh(gone[u], HERE_MS) && !fresh(here[u], HERE_MS) : !fresh(gone[u], ELSEWHERE_MS)).slice(0, IN_GROUP_MAX);
    const gid = ask.length ? await env.BALL_KV.get(KV_MAIN_GROUP) : null;
    const said = new Map(gid ? await Promise.all(ask.map(async u => [u, await inGroupNow(env, gid, u)])) : []);
    // 說「不在」要球經自己還在群組裡才算數，不然每個人都會查成不在
    if ([...said.values()].includes(false) && !(await botSurelyInGroup(env, gid))) for (const [u, v] of said) if (v === false) said.set(u, null);
    const found = [...said].filter(([, v]) => v === false).map(([u]) => u);
    const came = [...said].filter(([u, v]) => v && gone[u]).map(([u]) => u), seen = [...said].filter(([u, v]) => v && settled(u)).map(([u]) => u);
    try {
        if (found.length || came.length) {
            for (const u of Object.keys(gone)) if (!fresh(gone[u], ELSEWHERE_MS)) delete gone[u];
            for (const u of came) delete gone[u];
            for (const u of found) gone[u] = now;
            await kvPutJson(env, KV_ELSEWHERE, gone);
        }
        if (seen.length) {
            for (const u of Object.keys(here)) if (!fresh(here[u], HERE_MS)) delete here[u];
            for (const u of seen) here[u] = now;
            await kvPutJson(env, KV_HERE, here);
        }
    } catch (e) { /* 存不了就下次再查 */ }
    const uids = new Set([...own].filter(u => settled(u) || !fresh(gone[u], ELSEWHERE_MS)));
    for (const [u, v] of said) if (v) uids.add(u);
    uids.away = new Set([...own].filter(u => settled(u) && fresh(gone[u], ELSEWHERE_MS)));
    return uids;
}

async function getLineMembers(env, origin) {
    const names = await kvGetJson(env, KV_NAMES, {});
    const pics = await kvGetJson(env, KV_PICS, {});
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const ignored = await kvGetJson(env, KV_IGNORED, {});
    const pending = await kvGetJson(env, KV_PENDING, {});
    const players = await loadSitePlayers();
    const unknown = await kvGetJson(env, KV_UNKNOWN, {});
    const list = [];
    const uids = await groupUserIds(env, names);
    for (const uid of uids) {
        const m = members[uid];
        list.push({
            key: uid, lineName: names[uid] || unknown[uid] || '（還沒抓到 LINE 名字）', pictureUrl: pics[uid] || null,
            playerId: m ? m.playerId : null, label: m ? m.label : null, auto: m && m.auto ? m.auto : undefined,
            status: m ? 'bound' : ignored[uid] ? 'ignored' : 'unknown', away: uids.away && uids.away.has(uid) ? true : undefined,
        });
    }
    for (const lower of Object.keys(pending)) {
        const pe = pending[lower];
        const pl = pe.card && players.find(p => cardOf(p.id) === pe.card);
        list.push({ key: 'name:' + lower, lineName: pe.lineName || lower, pictureUrl: null,
            playerId: pl ? pl.id : null, label: pl ? pl.label : null, status: pe.ignore ? 'ignored' : 'pending' });
    }
    return jsonResp({ success: true, members: list }, origin);
}

// POST /line-members/pair { key, playerId }：playerId = 球員 id；'__none' = 不是球員；'' = 取消配對
async function pairLineMember(env, body, origin) {
    const { key, playerId } = body || {};
    if (!key) return jsonResp({ success: false, error: '缺少 key' }, origin, 400);
    const players = await loadSitePlayers();
    const player = playerId && playerId !== '__none' ? players.find(p => p.id === playerId || cardOf(p.id) === cardOf(playerId)) : null;
    if (playerId && playerId !== '__none' && !player) return jsonResp({ success: false, error: '找不到這位球員' }, origin, 400);
    if (key.startsWith('name:')) {
        const lower = key.slice(5);
        const pending = await kvGetJson(env, KV_PENDING, {});
        const lineName = (pending[lower] && pending[lower].lineName) || body.lineName || lower;
        if (!playerId) delete pending[lower];
        else if (playerId === '__none') pending[lower] = { ignore: true, lineName };
        else pending[lower] = { card: cardOf(player.id), lineName };
        await kvPutJson(env, KV_PENDING, pending);
        return jsonResp({ success: true }, origin);
    }
    const members = await kvGetJson(env, KV_MEMBERS, {});
    const ignored = await kvGetJson(env, KV_IGNORED, {});
    const unknown = await kvGetJson(env, KV_UNKNOWN, {});
    const wasIgnored = ignored[key], names = await kvGetJson(env, KV_NAMES, {});
    delete ignored[key];
    // 取消配對的、被別人換掉的帳號放回「還不認得」，清單上才找得到
    const back = u => { if (!unknown[u]) unknown[u] = names[u] || 'LINE 用戶'; };
    if (player) {
        const owner = Object.keys(members).find(u => u !== key && cardOf(members[u].playerId) === cardOf(player.id));
        await bindLineUser(env, key, cardOf(player.id), true);
        delete unknown[key];
        if (owner) back(owner);
    } else {
        const had = members[key];
        delete members[key];
        await kvPutJson(env, KV_MEMBERS, members);
        if (playerId === '__none') { ignored[key] = true; delete unknown[key]; }
        else if (had || wasIgnored) back(key);
    }
    await kvPutJson(env, KV_IGNORED, ignored);
    await kvPutJson(env, KV_UNKNOWN, unknown);
    // 球團：網站上配過、改過或取消的人，球經之後不再自動配、也不再問
    if (scope().club) {
        const manual = await kvGetJson(env, KV_PAIR_MANUAL, {});
        if (!manual[key]) { manual[key] = true; await kvPutJson(env, KV_PAIR_MANUAL, manual); }
        await env.BALL_KV.delete(whoPendingKey(key));
    }
    return jsonResp({ success: true }, origin);
}
