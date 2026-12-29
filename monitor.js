import { DurableObject } from 'cloudflare:workers';
import { MONITOR_PAGE } from './monitor_page.js';

/**
 * 球經監控後台（韋伶 12-26）：/admin
 * - 只有韋伶進得去：Cloudflare Secret「ADMIN_PASSWORD」（至少 6 個字，見 adminReady）。沒設這個 Secret 時 /admin 跟不存在的網址一樣。
 * - 這個檔不直接改 KV。後台的按鈕（開關、幫人報名、取消、改時間、配對 LINE、改 AI 記憶）送到 POST /admin/api/do，由 worker.js 的 adminAct 用 LINE 那一套函式做。
 * - 不記聊天內容：只記「誰、幾點、做了什麼報名動作」、AI 用量的數字、KV 次數、出錯訊息。
 * 紀錄怎麼來：worker.js 的 watchKV() 在每則 LINE 訊息、每個網站請求旁邊看著 KV 的變化，做完、回覆完才送到這裡（auditFlush）；
 * 送不到就算了，不影響 +1、生通知。
 */

const KEEP_DAYS = 365;        // 報名、動作、AI 用量留一年
const ERR_KEEP_DAYS = 30;
const SETTLE_MS = 5 * 60e3;   // 5 分鐘內剛變動的不跟 KV 對帳（KV 的 list 會慢一分鐘）
const SYNC_EVERY_MS = 30 * 60e3; // KV 的 list 免費一天只有 1,000 次（跟 +1 共用），所以平常看自己的紀錄，半小時才跟 KV 對一次帳
const FAIL_WINDOW_MS = 15 * 60e3, FAIL_MAX = 5;            // 同一個來源 15 分鐘內猜錯 5 次就先擋
const FAIL_ALL_WINDOW_MS = 60 * 60e3, FAIL_ALL_MAX = 100;  // 全部加起來一小時 100 次
const SESSION_DAYS = 30;
const UNDO_MS = 10 * 60e3;
const STK_MS = 30 * 86400e3; // 傳過的貼圖記 30 天
export const ADMIN_PW_MIN = 6; // 韋伶 12-26 選的
// 「至少 6 個字…」：後台頁和球經私訊用同一句
export const ADMIN_PW_RULE = `至少 ${ADMIN_PW_MIN} 個字，不能跟網站的密碼一樣`;

const dayOf = ms => new Date(ms + 8 * 3600e3).toISOString().slice(0, 10);   // 台北日期
const utcDay = ms => new Date(ms).toISOString().slice(0, 10);               // Cloudflare 額度照 UTC（台北早上 8 點換日）
const shiftDay = (d, n) => { const x = new Date(d + 'T00:00:00Z'); x.setUTCDate(x.getUTCDate() + n); return x.toISOString().slice(0, 10); };

export class Monitor extends DurableObject {
    constructor(ctx, env) {
        super(ctx, env);
        this.sql = ctx.storage.sql;
        ctx.blockConcurrencyWhile(async () => {
            this.sql.exec(`
                CREATE TABLE IF NOT EXISTS ev (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, day TEXT, gid TEXT, act TEXT, tday TEXT, src TEXT, uid TEXT, who TEXT, wcard TEXT, card TEXT, name TEXT, d TEXT, k TEXT UNIQUE);
                CREATE INDEX IF NOT EXISTS ev_day ON ev(day);
                CREATE TABLE IF NOT EXISTS su (gid TEXT, k TEXT, day TEXT, at INTEGER, uid TEXT, who TEXT, wcard TEXT, card TEXT, name TEXT, raw TEXT, via TEXT, src TEXT, gone INTEGER, goneby TEXT, seen INTEGER, PRIMARY KEY (gid, k));
                CREATE INDEX IF NOT EXISTS su_day ON su(day);
                CREATE TABLE IF NOT EXISTS nt (gid TEXT, day TEXT, j TEXT, at INTEGER, ng INTEGER DEFAULT 0, PRIMARY KEY (gid, day));
                CREATE TABLE IF NOT EXISTS ai (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, uday TEXT, model TEXT, purpose TEXT, gid TEXT, uid TEXT, who TEXT, tin INTEGER, tout INTEGER, neu REAL, ok INTEGER, note TEXT);
                CREATE INDEX IF NOT EXISTS ai_day ON ai(uday);
                CREATE TABLE IF NOT EXISTS kvu (uday TEXT, gid TEXT, r INTEGER, w INTEGER, d INTEGER, l INTEGER, PRIMARY KEY (uday, gid));
                CREATE TABLE IF NOT EXISTS err (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, place TEXT, gid TEXT, msg TEXT);
                CREATE TABLE IF NOT EXISTS sess (h TEXT PRIMARY KEY, exp INTEGER);
                CREATE TABLE IF NOT EXISTS fail (b TEXT PRIMARY KEY, n INTEGER, since INTEGER);
                CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
                CREATE TABLE IF NOT EXISTS undo (id TEXT PRIMARY KEY, at INTEGER, gid TEXT, g TEXT, t TEXT, j TEXT);
                CREATE TABLE IF NOT EXISTS touch (k TEXT PRIMARY KEY, at INTEGER);
                CREATE TABLE IF NOT EXISTS stk (gid TEXT, p TEXT, s TEXT, at INTEGER, PRIMARY KEY (gid, p, s));
            `);
            this.sql.exec("INSERT OR IGNORE INTO meta VALUES ('born', ?)", String(Date.now()));
        });
    }
    all(q, ...a) { return this.sql.exec(q, ...a).toArray(); }
    meta(k) { const r = this.all('SELECT v FROM meta WHERE k = ?', k)[0]; return r ? r.v : null; }
    setMeta(k, v) { this.sql.exec('INSERT INTO meta VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', k, String(v)); }

    putEv(e) {
        this.sql.exec('INSERT OR IGNORE INTO ev (at, day, gid, act, tday, src, uid, who, wcard, card, name, d, k) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
            e.at, dayOf(e.at), e.gid, e.act, e.tday || null, e.src || null, e.uid || null, e.who || null, e.wcard || null, e.card || null, e.name || null,
            e.d ? JSON.stringify(e.d) : null, e.k || null);
    }
    putSu(gid, s, seen) {
        this.sql.exec('INSERT INTO su (gid, k, day, at, uid, who, wcard, card, name, raw, via, src, seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(gid, k) DO UPDATE SET card = excluded.card, name = excluded.name, raw = excluded.raw, gone = NULL, goneby = NULL, seen = excluded.seen',
            gid, s.k, s.day, s.at, s.uid || null, s.who || null, s.wcard || null, s.card || null, s.name || null, s.raw || null, s.via || null, s.src || null, seen);
    }

    // worker.js 做完一則訊息或一個請求送來的一包
    async log(b) {
        this.ctx.storage.transactionSync(() => {
            for (const s of b.su || []) {
                if (s.op === 'del') {
                    if (!this.all('SELECT 1 FROM su WHERE gid = ? AND k = ?', s.gid, s.k).length) this.putSu(s.gid, s, b.at);
                    this.sql.exec('UPDATE su SET gone = ?, goneby = ?, seen = ? WHERE gid = ? AND k = ?', b.at, s.by || null, b.at, s.gid, s.k);
                } else this.putSu(s.gid, s, b.at);
            }
            this.undoClean();
            for (const k of b.touch || []) {
                this.sql.exec('INSERT OR REPLACE INTO touch VALUES (?, ?)', k, Date.now());
                if (b.out) this.sql.exec('INSERT OR REPLACE INTO touch VALUES (?, ?)', 'out ' + k, Date.now()); // 不是後台動的
            }
            this.setHashes(b.hash || [], b.at);
            if (b.stk && b.gid && b.gid !== 'dm') this.sql.exec('INSERT OR REPLACE INTO stk VALUES (?,?,?,?)', b.gid, b.stk.p, b.stk.s, b.at);
            for (const n of b.nt || []) this.putNt(n, b.at);
            for (const e of b.ev || []) this.putEv(e);
            for (const a of b.ai || []) this.sql.exec('INSERT INTO ai (at, uday, model, purpose, gid, uid, who, tin, tout, neu, ok, note) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                a.at, utcDay(a.at), a.model, a.purpose || null, a.gid || null, a.uid || null, a.who || null, a.tin || 0, a.tout || 0, a.neu || 0, a.ok ? 1 : 0, a.note || null);
            for (const e of b.err || []) this.sql.exec('INSERT INTO err (at, place, gid, msg) VALUES (?,?,?,?)', b.at, e.place, b.gid || null, e.msg);
            const c = b.kv;
            if (c && (c.r || c.w || c.d || c.l)) this.sql.exec('INSERT INTO kvu VALUES (?,?,?,?,?,?) ON CONFLICT(uday, gid) DO UPDATE SET r = r + excluded.r, w = w + excluded.w, d = d + excluded.d, l = l + excluded.l',
                utcDay(b.at), b.gid || 'web', c.r, c.w, c.d, c.l);
            this.purge();
        });
        return true;
    }
    // === 復原：改之前的樣子只留 10 分鐘 ===
    undoClean() {
        this.sql.exec('DELETE FROM undo WHERE at < ?', Date.now() - UNDO_MS);
        this.sql.exec('DELETE FROM touch WHERE at < ?', Date.now() - 2 * UNDO_MS);
    }
    async undoAdd(r) {
        this.undoClean();
        const id = [...crypto.getRandomValues(new Uint8Array(8))].map(b => b.toString(16).padStart(2, '0')).join('');
        this.sql.exec('INSERT INTO undo VALUES (?,?,?,?,?,?)', id, Date.now(), r.gid, r.g, r.t, JSON.stringify(r.rows));
        this.ctx.storage.setAlarm(Date.now() + UNDO_MS + 1000);
        return id;
    }
    async alarm() { this.undoClean(); }
    // 名單剛剛寫成什麼樣子（雜湊）。KV 兩分鐘後各地就都一樣了，更早的不用看
    setHashes(l, at) { for (const [k, h] of l) { const o = this.meta('h ' + k); if (!o || JSON.parse(o).at <= at) this.setMeta('h ' + k, JSON.stringify({ h, at })); } }
    async hashes(ks) { const r = {}; for (const k of ks) { const o = JSON.parse(this.meta('h ' + k) || 'null'); if (o && o.at > Date.now() - 120e3) r[k] = o.h; } return r; }
    async touchedOut(k, since) { return this.all('SELECT 1 FROM touch WHERE k = ? AND at > ?', 'out ' + k, since).length > 0; }
    // 最後一次不是後台改的時間（沒有就 0），後台算還要等幾秒
    async touchedLast(k, since) { return Number(this.all('SELECT MAX(at) AS at FROM touch WHERE k = ? AND at > ?', 'out ' + k, since)[0].at) || 0; }
    // 最近傳過的貼圖（只有哪一張、哪一團）
    async stickersSeen() { return this.all('SELECT * FROM stk WHERE at > ? ORDER BY at DESC LIMIT 60', Date.now() - STK_MS); }
    // 存下來之後又被動過的鑰匙；報名的那天，排好的名單被動過也算
    touched(u) {
        const ks = new Set();
        for (const [k] of JSON.parse(u.j)) {
            ks.add(k);
            const m = k.match(/^((?:g:[^:]+:)?)line_signup:([\d-]+):/);
            if (m) ks.add(m[1] + 'line_notice:' + m[2]);
        }
        return [...ks].filter(k => this.all('SELECT 1 FROM touch WHERE k = ? AND at > ?', k, u.at).length);
    }
    async undoGet(id) {
        this.undoClean();
        const u = this.all('SELECT * FROM undo WHERE id = ?', id)[0];
        return u ? { id: u.id, gid: u.gid, g: u.g, t: u.t, rows: JSON.parse(u.j), touched: this.touched(u) } : null;
    }
    async undoDone(id) { this.sql.exec('DELETE FROM undo WHERE id = ?', id); }
    async undoList() {
        this.undoClean();
        return this.all('SELECT * FROM undo ORDER BY at DESC LIMIT 8').map(u => ({ id: u.id, at: u.at, g: u.g, t: u.t, stale: this.touched(u).length > 0 }));
    }
    putNt(n, at) {
        if ('j' in n) this.sql.exec('INSERT INTO nt (gid, day, j, at) VALUES (?,?,?,?) ON CONFLICT(gid, day) DO UPDATE SET j = excluded.j, at = excluded.at', n.gid, n.day, n.j ? JSON.stringify(n.j) : null, at);
        if ('ng' in n) this.sql.exec('INSERT INTO nt (gid, day, j, at, ng) VALUES (?,?,NULL,?,?) ON CONFLICT(gid, day) DO UPDATE SET ng = excluded.ng', n.gid, n.day, at, n.ng ? 1 : 0);
    }
    purge() {
        const today = dayOf(Date.now());
        if (this.meta('purged') === today) return;
        const old = shiftDay(today, -KEEP_DAYS);
        this.sql.exec('DELETE FROM ev WHERE day < ?', old);
        this.sql.exec('DELETE FROM su WHERE day < ?', old);
        this.sql.exec('DELETE FROM nt WHERE day < ?', old);
        this.sql.exec('DELETE FROM ai WHERE uday < ?', old);
        this.sql.exec('DELETE FROM kvu WHERE uday < ?', old);
        this.sql.exec('DELETE FROM err WHERE at < ?', Date.now() - ERR_KEEP_DAYS * 86400e3);
        this.sql.exec('DELETE FROM sess WHERE exp < ?', Date.now());
        this.sql.exec('DELETE FROM stk WHERE at < ?', Date.now() - STK_MS);
        this.sql.exec('DELETE FROM fail WHERE since < ?', Date.now() - FAIL_ALL_WINDOW_MS);
        this.setMeta('purged', today);
    }

    // 跟 KV 對帳：上線前的報名補進來；漏記的補上；KV 已經沒有的標成取消（時間不明）
    async state() {
        return { born: Number(this.meta('born')), synced: Number(this.meta('synced') || 0), groups: JSON.parse(this.meta('groups') || '[]'), done: JSON.parse(this.meta('done') || '[]') };
    }
    async sync(p) {
        this.ctx.storage.transactionSync(() => {
            const from = shiftDay(dayOf(p.at), -12); // KV 的報名 14 天後自動刪，太舊的不比
            for (const g of p.data) {
                const kv = new Map(g.su.map(s => [s.k, s]));
                const mine = new Map(this.all('SELECT k, day, gone, seen FROM su WHERE gid = ? AND day >= ?', g.gid, from).map(r => [r.k, r]));
                for (const s of kv.values()) {
                    const m = mine.get(s.k);
                    if (!m && s.day >= from) {
                        this.putSu(g.gid, s, p.at);
                        this.putEv({ at: s.at, gid: g.gid, act: s.via === 'proxy' ? 'proxy' : 'plus', tday: s.day, uid: s.uid, who: s.who, wcard: s.wcard, card: s.card, name: s.name, d: { via: s.via, src: s.src, bf: 1 }, k: g.gid + '|' + s.k });
                    } else if (m && m.gone && m.seen < p.at - SETTLE_MS) this.sql.exec('UPDATE su SET gone = NULL, goneby = NULL, seen = ? WHERE gid = ? AND k = ?', p.at, g.gid, s.k);
                }
                for (const m of mine.values()) if (!m.gone && !kv.has(m.k) && m.seen < p.at - SETTLE_MS) {
                    this.sql.exec('UPDATE su SET gone = ?, seen = ? WHERE gid = ? AND k = ?', p.at, p.at, g.gid, m.k);
                    const s = this.all('SELECT card, name FROM su WHERE gid = ? AND k = ?', g.gid, m.k)[0];
                    this.putEv({ at: p.at, gid: g.gid, act: 'gone', tday: m.day, card: s.card, name: s.name });
                }
                for (const n of g.nt) {
                    const cur = this.all('SELECT at, j FROM nt WHERE gid = ? AND day = ?', g.gid, n.day)[0];
                    if (!cur || cur.at < p.at - SETTLE_MS) {
                        // 時間：貼的名單自己有寫；內容沒變就留原本的；第一次看到又沒寫就是 0（不知道幾點排的）
                        const js = n.j && JSON.stringify(n.j);
                        const at = n.at || (cur ? (cur.j === js ? cur.at : p.at) : 0);
                        if (n.j) this.sql.exec('INSERT INTO nt (gid, day, j, at, ng) VALUES (?,?,?,?,?) ON CONFLICT(gid, day) DO UPDATE SET j = excluded.j, at = excluded.at, ng = MAX(ng * ?, excluded.ng)', g.gid, n.day, js, at, n.ng ? 1 : 0, n.ngOld ? 1 : 0);
                        else if (cur) this.sql.exec('UPDATE nt SET j = NULL, ng = MAX(ng * ?, ?) WHERE gid = ? AND day = ?', n.ngOld ? 1 : 0, n.ng ? 1 : 0, g.gid, n.day);
                        else if (n.ng) this.sql.exec('INSERT INTO nt (gid, day, j, at, ng) VALUES (?,?,NULL,?,1)', g.gid, n.day, p.at);
                    }
                }
            }
            this.setMeta('groups', JSON.stringify(p.groups));
            this.setMeta('done', JSON.stringify([...new Set([...JSON.parse(this.meta('done') || '[]'), ...p.data.map(g => g.gid)])]));
            this.setMeta('synced', p.at);
        });
        return true;
    }

    // 換卡號、換名字：這一團以前的紀錄一起換，個人頁和時間軸才對得上
    async rekey(gid, was, card, name) {
        this.ctx.storage.transactionSync(() => {
            this.sql.exec('UPDATE su SET card = ?, name = ? WHERE gid = ? AND card = ?', card, name, gid, was);
            this.sql.exec('UPDATE su SET wcard = ?, who = ? WHERE gid = ? AND wcard = ?', card, name, gid, was);
            this.sql.exec('UPDATE ev SET card = ?, name = ? WHERE gid = ? AND card = ?', card, name, gid, was);
            this.sql.exec('UPDATE ev SET wcard = ?, who = ? WHERE gid = ? AND wcard = ?', card, name, gid, was);
            if (was !== card) for (const [t, c] of [['ev', 'd'], ['nt', 'j']]) this.sql.exec(`UPDATE ${t} SET ${c} = REPLACE(${c}, ?, ?) WHERE gid = ? AND ${c} LIKE ?`, '"' + was, '"' + card, gid, '%"' + was + '%');
        });
    }
    async touchedGroup(gid, since) { return this.all("SELECT k FROM touch WHERE at > ? AND k LIKE 'out %'", since).some(r => (r.k.match(/^out g:([^:]+):/) || [0, 'main'])[1] === gid && /line_signup:|line_notice:|line_pretime:|ban_records$|line_members$|roster$|line_extra_players$|group_config$/.test(r.k)); }
    async rename(key, name) { this.setMeta('groups', JSON.stringify(JSON.parse(this.meta('groups') || '[]').map(g => g.key === key ? { ...g, name, line: name } : g))); }
    // === 給後台頁看的 ===
    async days(gids, days) {
        const q = days.map(() => '?').join(',');
        return { su: this.all(`SELECT * FROM su WHERE gone IS NULL AND day IN (${q}) ORDER BY at`, ...days), nt: this.all(`SELECT * FROM nt WHERE day IN (${q})`, ...days),
            last: this.all('SELECT gid, MAX(at) AS at FROM ev GROUP BY gid') };
    }
    async timeline({ gid, day, limit = 300 }) {
        return gid ? this.all('SELECT * FROM ev WHERE day = ? AND gid = ? ORDER BY at DESC, id DESC LIMIT ?', day, gid, limit)
            : this.all('SELECT * FROM ev WHERE day = ? ORDER BY at DESC, id DESC LIMIT ?', day, limit);
    }
    // 這一團這天排好的名單，剛剛有沒有人（不是後台）動過
    async busy(gid, day, since) { return this.all("SELECT 1 FROM ev WHERE gid = ? AND tday = ? AND at > ? AND COALESCE(src, '') <> 'admin' AND act IN ('move','notice','renotice','sched','clear','restore') LIMIT 1", gid, day, since).length > 0; }
    async busyLast(gid, day, since) { return Number(this.all("SELECT MAX(at) AS at FROM ev WHERE gid = ? AND tday = ? AND at > ? AND COALESCE(src, '') <> 'admin' AND act IN ('move','notice','renotice','sched','clear','restore')", gid, day, since)[0].at) || 0; }
    // 卡號 → 最近一次報名時的名字（通知裡只有全名，換成大家平常叫的）
    async names() { return Object.fromEntries(this.all('SELECT card, name, MAX(at) FROM su WHERE card IS NOT NULL GROUP BY card').map(r => [r.card, r.name])); }
    // 只刪給人看的紀錄（ev）。報名（su）、排好的名單（nt）留著，所以對帳不會把刪掉的補回來
    async evDelete({ id, day, gid, max }) {
        const w = id !== undefined ? 'id = ?' : 'day = ? AND id <= ?' + (gid ? ' AND gid = ?' : ''), a = id !== undefined ? [id] : gid ? [day, max, gid] : [day, max];
        const bk = this.all(`SELECT MAX(at) AS at FROM ev WHERE act = 'backup' AND ${w}`, ...a)[0].at;
        if (bk) this.setMeta('backup', Math.max(bk, Number(this.meta('backup') || 0))); // 「上次備份」不跟著不見
        const n = this.all(`SELECT COUNT(*) AS n FROM ev WHERE ${w}`, ...a)[0].n;
        this.sql.exec(`DELETE FROM ev WHERE ${w}`, ...a);
        return n;
    }
    async evCount(day, gid) { return this.all('SELECT COUNT(*) AS n, MAX(id) AS max FROM ev WHERE day = ?' + (gid ? ' AND gid = ?' : ''), ...(gid ? [day, gid] : [day]))[0]; }
    async evDays() { return this.all('SELECT day, COUNT(*) AS n FROM ev GROUP BY day ORDER BY day DESC LIMIT 60'); }
    async people() {
        return this.all('SELECT gid, day, card, uid, name, raw, via, at, gone, seen FROM su ORDER BY at');
    }
    async notices() { return this.all('SELECT gid, day, j, ng FROM nt WHERE j IS NOT NULL'); }
    async personEvents(card, uid) {
        if (card) return this.all('SELECT * FROM ev WHERE card = ? OR wcard = ? OR d LIKE ? ORDER BY at DESC, id DESC LIMIT 60', card, card, '%"' + card + '"%');
        return this.all('SELECT * FROM ev WHERE uid = ? ORDER BY at DESC, id DESC LIMIT 60', uid);
    }
    async aiRows(from) {
        return {
            rows: this.all('SELECT uday, model, purpose, gid, COUNT(*) AS n, SUM(1 - ok) AS bad, SUM(tin) AS tin, SUM(tout) AS tout, SUM(neu) AS neu FROM ai WHERE uday >= ? GROUP BY uday, model, purpose, gid', from),
            people: this.all('SELECT uday, uid, MAX(who) AS who, COUNT(*) AS n, SUM(neu) AS neu FROM ai WHERE uday >= ? AND uid IS NOT NULL GROUP BY uday, uid', from),
            models: this.all('SELECT model, MIN(id) AS f FROM ai GROUP BY model ORDER BY f').map(r => r.model),
        };
    }
    // 備份：一張表一次最多 1,000 列，網頁接著往下拿
    async dump(t, after) {
        if (!['ev', 'su', 'nt', 'ai'].includes(t)) return [];
        return this.all(`SELECT rowid AS _r, * FROM ${t} WHERE rowid > ? ORDER BY rowid LIMIT 1000`, Number(after) || 0);
    }
    async system() {
        const bk = this.all("SELECT MAX(at) AS at FROM ev WHERE act = 'backup'")[0];
        return { backup: Math.max(bk && bk.at || 0, Number(this.meta('backup') || 0)) || null, born: Number(this.meta('born')), synced: Number(this.meta('synced') || 0),
            kvu: this.all('SELECT * FROM kvu WHERE uday >= ? ORDER BY uday', shiftDay(utcDay(Date.now()), -13)),
            err: this.all('SELECT at, place, gid, msg FROM err ORDER BY id DESC LIMIT 40') };
    }

    // === 登入 ===
    // 先算次數再比密碼：同時很多個請求也不能多猜
    async tryLogin(bucket) {
        const now = Date.now();
        const hit = (b, win, max) => {
            const r = this.all('SELECT n, since FROM fail WHERE b = ?', b)[0];
            const cur = r && now - r.since < win ? r : { n: 0, since: now };
            if (cur.n >= max) return Math.ceil((cur.since + win - now) / 60e3);
            this.sql.exec('INSERT INTO fail VALUES (?,?,?) ON CONFLICT(b) DO UPDATE SET n = excluded.n, since = excluded.since', b, cur.n + 1, cur.since);
            return 0;
        };
        return hit('ip:' + bucket, FAIL_WINDOW_MS, FAIL_MAX) || hit('all', FAIL_ALL_WINDOW_MS, FAIL_ALL_MAX);
    }
    async loginBad() { this.sql.exec("INSERT INTO err (at, place, msg) VALUES (?, 'login', '後台有人輸入錯的密碼')", Date.now()); }
    async loginOk(bucket, h) {
        this.sql.exec('DELETE FROM fail WHERE b = ?', 'ip:' + bucket);
        this.sql.exec("UPDATE fail SET n = n - 1 WHERE b = 'all' AND n > 0");
        this.sql.exec('INSERT OR REPLACE INTO sess VALUES (?, ?)', h, Date.now() + SESSION_DAYS * 86400e3);
    }
    async session(h) { return this.all('SELECT 1 FROM sess WHERE h = ? AND exp > ?', h, Date.now()).length > 0; }
    async logout(h) { this.sql.exec('DELETE FROM sess WHERE h = ?', h); }
}

export function monitorStub(env) {
    const ns = env && env.MONITOR;
    if (!ns) return null;
    try { return ns.get(ns.idFromName('monitor')); } catch (e) { return null; }
}

// === /admin ===
const SEC_HEADERS = {
    'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
    'X-Robots-Tag': 'noindex, nofollow', 'Strict-Transport-Security': 'max-age=31536000', 'Cross-Origin-Resource-Policy': 'same-origin',
};
const COOKIE = '__Host-qj';
const json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...SEC_HEADERS, ...extra } });

async function sha(text) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function sameText(a, b) {
    const [x, y] = await Promise.all([sha('cmp:' + a), sha('cmp:' + b)]);
    let diff = 0;
    for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
    return diff === 0;
}
// 同一個人用 IPv6 可以一直換尾巴，所以只看前 4 段
function ipBucket(request) {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    if (!ip.includes(':')) return ip;
    const [head, tail = ''] = ip.split('::');
    const a = head.split(':').filter(Boolean);
    const b = tail.split(':').filter(Boolean);
    const full = ip.includes('::') ? [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b] : a;
    return full.slice(0, 4).join(':');
}
const cookieOf = request => { const m = (request.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([a-f0-9]{64})(?:;|$)')); return m ? m[1] : null; };

// 後台開了沒：none 沒設密碼（整個關著）、weak 密碼太短或跟網站的一樣（也不給進）、ok
export function adminReady(env) {
    const pw = String((env && env.ADMIN_PASSWORD) || '').trim();
    if (!pw || !monitorStub(env)) return 'none';
    return [...pw].length < ADMIN_PW_MIN || pw === String(env.CLUB_PASSWORD || '').trim() ? 'weak' : 'ok';
}

// 網頁的版本：內容一變就不一樣
const PAGE_VER = (() => { let x = 5381; for (let i = 0; i < MONITOR_PAGE.length; i++) x = (x * 33 + MONITOR_PAGE.charCodeAt(i)) >>> 0; return x.toString(36); })();

// 不是 /admin、或 Secret 沒設：回 null，照原本的路走（看起來跟不存在的網址一樣）
export async function handleAdmin(request, env, ctx, d) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '');
    if (path !== '/admin' && !path.startsWith('/admin/')) return null;
    const pw = String(env.ADMIN_PASSWORD || '').trim();
    const stub = monitorStub(env);
    const ready = adminReady(env);
    if (ready === 'none') return null;
    let authed = false;
    try {
        if (ready === 'weak') {
            return new Response(`後台還沒開：ADMIN_PASSWORD 要${ADMIN_PW_RULE}。`, { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8', ...SEC_HEADERS } });
        }
        if (path === '/admin' && request.method === 'GET') {
            const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join('');
            return new Response(MONITOR_PAGE.replaceAll('__NONCE__', nonce).replaceAll('__VER__', PAGE_VER), { headers: { 'Content-Type': 'text/html; charset=utf-8', ...SEC_HEADERS,
                'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; style-src-attr 'unsafe-inline'; connect-src 'self'; img-src data: https://*.line-scdn.net; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` } });
        }
        if (request.method === 'POST') {
            if (request.headers.get('Origin') !== url.origin) return json({ error: '不能從別的網站登入' }, 403);
            if (path === '/admin/login') {
                const bucket = ipBucket(request);
                const wait = await stub.tryLogin(bucket);
                if (wait) return json({ error: `試太多次了，${wait} 分鐘後再試`, wait }, 429);
                const text = await request.text();
                let got = '';
                try { got = text.length < 2000 ? String(JSON.parse(text).password || '').trim() : ''; } catch (e) { /* 當作錯的 */ }
                if (!(await sameText(got, pw))) { await stub.loginBad(); return json({ error: '密碼不對' }, 401); }
                const token = [...crypto.getRandomValues(new Uint8Array(32))].map(b => b.toString(16).padStart(2, '0')).join('');
                await stub.loginOk(bucket, await sha(token + '\n' + pw)); // 換了 ADMIN_PASSWORD，以前的登入就全部失效
                return json({ ok: true }, 200, { 'Set-Cookie': `${COOKIE}=${token}; Path=/; Max-Age=${SESSION_DAYS * 86400}; HttpOnly; Secure; SameSite=Strict` });
            }
            if (path === '/admin/logout') {
                const t = cookieOf(request);
                if (t) await stub.logout(await sha(t + '\n' + pw));
                return json({ ok: true }, 200, { 'Set-Cookie': `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict` });
            }
            if (path !== '/admin/api/do') return json({ error: '沒有這個動作' }, 405);
        } else if (request.method !== 'GET') return json({ error: '沒有這個動作' }, 405);
        const t = cookieOf(request);
        if (!t || !(await stub.session(await sha(t + '\n' + pw)))) return json({ error: '請先登入', login: true }, 401);
        authed = true;
        if (request.method === 'POST') {
            const text = await request.text();
            let b = null;
            try { b = text.length < 4000 ? JSON.parse(text) : null; } catch (e) { /* 當作沒有 */ }
            if (!b || typeof b !== 'object') return json({ error: '看不懂要做什麼' }, 400);
            return json(await d.act(env, b));
        }
        const view = VIEWS[path.slice('/admin/api/'.length)];
        if (!path.startsWith('/admin/api/') || !view) return json({ error: '沒有這一頁' }, 404);
        const st = await ensureSync(env, stub, d, url.searchParams.get('fresh') === '1');
        return json({ ...await view({ env, stub, d, st, q: url.searchParams }), v: PAGE_VER }); // 頁面看到版本不一樣就自己換新版
    } catch (e) {
        console.log('admin failed', e && e.stack || e);
        return json({ error: request.method === 'POST' ? '沒有做完，按「更新」看現在的樣子再試' : '讀取失敗，等一下再試', detail: authed ? String(e && e.message || e).slice(0, 200) : undefined }, 500);
    }
}

// 半小時（或按「重新整理」、至少隔 1 分鐘）跟 KV 對一次帳
async function ensureSync(env, stub, d, fresh) {
    const st = await stub.state();
    const age = Date.now() - st.synced;
    if (st.groups.length && age < (fresh ? 60e3 : SYNC_EVERY_MS)) return st;
    try {
        const now = Date.now(), today = dayOf(now);
        const clubs = await d.allClubs(env);
        let mainName = d.mainName;
        try { mainName = await d.followNames(env, clubs) || mainName; } catch (e) { console.log('group names failed', e && e.message); } // LINE 的群組改名了就跟著換
        const groups = [{ gid: 'main', key: 'main', name: mainName }, ...clubs.map(c => ({ gid: c.gid, key: c.code, name: c.name, line: c.lineName || undefined, left: c.leftAt || undefined }))];
        const names = await d.kvGetJson(env, 'line_names', {});
        const data = [];
        for (const g of groups) {
            const first = !st.done.includes(g.gid);
            if (g.left && !first) continue;
            const kv = g.gid === 'main' ? env.BALL_KV : d.clubEnv(env, { gid: g.gid, code: g.key }).BALL_KV;
            const getJ = async k => { const r = await kv.get(k); return r ? JSON.parse(r) : null; };
            const members = (await getJ('line_members')) || {};
            const removed = new Set();
            for (const day of [today, shiftDay(today, 1)]) for (const k of ((await getJ('line_signup_journal:' + day)) || {}).removed || []) removed.add(k);
            const su = [];
            let cursor;
            do {
                const page = await kv.list({ prefix: 'line_signup:', cursor });
                for (const k of page.keys) if (k.metadata && !removed.has(k.name)) su.push(signupRow(k.name, k.metadata, members, names, d));
                cursor = page.list_complete ? null : page.cursor;
            } while (cursor);
            const nt = [];
            for (let i = first ? -14 : 0; i <= 1; i++) {
                const day = shiftDay(today, i);
                const [n, ng] = await Promise.all([getJ('line_notice:' + day), i >= -2 ? kv.get('line_nogame:' + day) : null]);
                if (n || ng || i >= 0) nt.push({ day, j: slimNotice(n, d), at: n && n.at ? Date.parse(n.at) : 0, ng: !!ng, ngOld: i < -2 });
            }
            data.push({ gid: g.gid, su, nt });
        }
        await stub.sync({ at: now, groups, data });
        return await stub.state();
    } catch (e) {
        console.log('monitor sync failed', e && e.message);
        return { ...st, stale: true, groups: st.groups.length ? st.groups : [{ gid: 'main', key: 'main', name: d.mainName }] };
    }
}

// KV 的一筆報名 → 後台的一筆（不留身分證末三碼：playerId 只取卡號）
export function signupRow(key, m, members, names, d) {
    const owner = members[m.userId];
    const own = m.via !== 'proxy';
    const card = m.playerId ? d.cardOf(m.playerId) : own && !m.rawName && owner ? d.cardOf(owner.playerId) : null;
    const label = m.label || (own && !m.rawName && owner ? owner.label : '');
    return { k: key, day: key.split(':')[1], at: Date.parse(m.at) || Date.now(), uid: m.userId, who: owner ? d.shortName(owner.label) : names[m.userId] || null, wcard: owner ? d.cardOf(owner.playerId) : null,
        card, name: label ? d.shortName(label) : m.rawName || m.displayName || names[m.userId] || 'LINE 用戶', raw: m.rawName || null, via: m.via, src: m.src || (/_ai(?:[_-]|$)/.test(String(m.id)) ? 'ai' : null) };
}
// 通知只留卡號和名字（playerId 後面的身分證末三碼不存）
export function slimNotice(n, d) {
    if (!n) return null;
    const p = id => [d.cardOf(id), String(id).slice(7).replace(/\d+$/, '')];
    const slots = {};
    for (const [t, ids] of Object.entries(n.slots || {})) if (ids && ids.length) slots[t] = ids.map(p);
    return { slots, head: (n.head || []).map(p), mh: (n.multiHead || []).map(d.cardOf), manual: n.manual ? 1 : undefined, at: n.manual ? n.at : undefined, courts: n.courts };
}

// 跟 worker.js 的 loadSignups 同一個規則：同一個人只算一筆，本人自己 +1 的優先
function dedupe(rows, members, d) {
    const out = [], idx = new Map();
    for (const r0 of rows) {
        const r = { ...r0 };
        if (!r.card && !r.raw && r.via !== 'proxy' && members[r.uid]) { r.card = d.cardOf(members[r.uid].playerId); r.name = d.shortName(members[r.uid].label); }
        const k = r.card ? 'p:' + r.card : r.raw ? 'n:' + r.uid + ':' + r.raw : 'u:' + r.uid;
        if (!idx.has(k)) { idx.set(k, out.length); out.push(r); continue; }
        const old = out[idx.get(k)];
        if (old.via === 'proxy' && r.via !== 'proxy') out[idx.get(k)] = { ...r, at: old.at };
    }
    return out;
}
// 沒配對的人在網頁上用的代號：不把 LINE 的 userId 送到瀏覽器
export function uidKey(uid) {
    let a = 0xdeadbeef, b = 0x41c6ce57;
    for (const ch of String(uid)) { const c = ch.charCodeAt(0); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); }
    return 'u' + (a >>> 0).toString(36) + (b >>> 0).toString(36);
}

// 每一團現在的名單、配對、記點（讀 KV，不寫）
async function groupInfo(env, d, g, withTimes = false) {
    const genv = g.gid === 'main' ? env : d.clubEnv(env, { gid: g.gid, code: g.key, name: g.name });
    const sc = await d.buildScope(env, genv);
    return await d.inScope(sc, async () => {
        const [players, members, unknown, ignored, bans] = await Promise.all([d.loadPlayers(env, genv), d.kvGetJson(genv, 'line_members', {}), d.kvGetJson(genv, 'line_unknown', {}), d.kvGetJson(genv, 'line_ignored', {}), d.kvGetJson(genv, 'ban_records', [])]);
        const gone = g.gid === 'main' ? await d.kvGetJson(env, 'line_elsewhere', {}) : {}; // LINE 說不在丹尼斯群組的人，規則在 groupUserIds
        // 還沒生通知就記住的時間（預排的快取要跟著換）
        const today = dayOf(Date.now()), pre = {};
        for (const day of [today, shiftDay(today, 1)]) pre[day] = await d.kvGetJson(genv, 'line_pretime:' + day, {});
        const c = sc.cfg;
        // 搶場打勾：今天誰搶到哪個時段（開關關掉後已經有的勾也照樣顯示）
        const grab = d.grabs ? await d.grabs(env, genv, g.gid, today) : {};
        // 借卡約場：今天群組打了「韋伶 換卡 裕生」的（只有今天，名單那格寫用誰的卡）
        const swap = await d.kvGetJson(genv, 'line_swap:' + today, {}).catch(() => ({}));
        const byCard = new Map(players.map(p => [d.cardOf(p.id), p]));
        return { ...g, pre, grab, swap: swap || {}, grabOn: c.grabTick === true, short: c.shortCall === true, dupSay: c.dupSay !== false, style: ['card', 'both'].includes(c.noticeStyle) ? c.noticeStyle : 'text', banDays: c.banDays, name: g.gid === 'main' ? g.name : c.groupName || g.name, players, byCard, members, bans, headSlot: c.headCardSlot, times: withTimes ? await d.loadTimes() : null,
            unknown: Object.keys(unknown).filter(u => !members[u] && !ignored[u] && !gone[u]).map(u => ({ key: uidKey(u), name: unknown[u] })) };
    });
}
const labelIn = (gi, card, fallback, d) => { const p = card && gi && gi.byCard.get(card); return p ? d.shortName(p.label) : fallback || card || '？'; };

const named = (d, nick) => { for (const f of ['moves', 'put', 'off']) for (const m of d[f] || []) if (nick[m.c]) m.n = nick[m.c]; return d; };
function evOut(e, st, nick) {
    const g = st.groups.find(x => x.gid === e.gid);
    return { id: e.id, at: e.at, g: g ? g.key : e.gid === 'dm' ? 'dm' : 'other', act: e.act, tday: e.tday, src: e.src, who: e.who, wcard: e.wcard, name: e.name, card: e.card, self: !!(e.uid && !e.who), d: e.d ? named(JSON.parse(e.d), nick) : null };
}

// 一團一天：誰報名、排在哪、誰沒排到
function dayView(gi, day, rows, d, cardDays = new Map(), plan = null) {
    const list = dedupe(rows.su.filter(r => r.gid === gi.gid && r.day === day), gi.members, d);
    const n = rows.nt.find(r => r.gid === gi.gid && r.day === day);
    const real = n && n.j ? JSON.parse(n.j) : null;
    // 還沒生通知：照現在報名預排的（只給後台看，沒存）
    const j = real || (plan ? slimNotice(plan.notice, d) : null), isPlan = !real && !!j;
    if (isPlan) cardDays = new Map(); // 預排的不算撞卡
    const signed = new Set(list.map(r => r.card).filter(Boolean));
    const own = new Set(list.filter(r => r.via !== 'proxy').map(r => r.card).filter(Boolean));
    const banned = c => gi.bans.some(b => d.cardOf(b.playerId) === c && b.availDate > day && b.banDate !== day);
    const isHead = c => { const p = gi.byCard.get(c); return !!(p && p.headCard) && !own.has(c); };
    const pin = new Set(isPlan && plan.pin ? plan.pin : []);
    const slots = [], placed = new Map();
    if (j) {
        const all = {};
        if (j.head.length) all[gi.headSlot] = j.head.map(([c, nm]) => ({ c, n: labelIn(gi, c, nm, d), h: 1 }));
        for (const [t, ps] of Object.entries(j.slots)) all[t] = [...(all[t] || []), ...ps.map(([c, nm]) => ({ c, n: labelIn(gi, c, nm, d), h: j.mh.includes(c) || isHead(c) ? 1 : 0, pin: pin.has(c) ? 1 : undefined }))];
        // 今天群組借卡約場的：那格寫「用○○的卡」（卡號、名字，不給末三碼）
        const sw = !isPlan && day === dayOf(Date.now()) ? gi.swap || {} : {};
        for (const t of Object.keys(all)) for (const p of all[t]) { const w = sw[p.c]; if (w && w.id) { const bc = d.cardOf(w.id); p.w = { c: bc, n: labelIn(gi, bc, String(w.id).slice(7).replace(/\d+$/, ''), d) }; } }
        for (const t of Object.keys(all).sort()) {
            for (const p of all[t]) { placed.set(p.c, t); if (!p.h && !signed.has(p.c)) p.x = 1; if (!cardDays.has(day + p.c)) cardDays.set(day + p.c, new Set()); cardDays.get(day + p.c).add(gi.key); }
            // 搶場打勾：今天的名單才有；一個時段兩位一面，好幾面各自打勾
            const gl = !isPlan && day === dayOf(Date.now()) && gi.grab ? gi.grab[t] || [] : [], need = Math.max(1, Math.floor(all[t].length / 2));
            // 名單寫好幾面（「A B」）：第幾面沒說場地的算第幾個字母。開了搶場打勾的團不算（韋伶 12-29：貼名單時寫的場地只是想約哪一面，真的搶到才寫）
            const cl = gi.grabOn ? [] : String((j.courts || {})[t] || '').toUpperCase().match(/[A-Z]/g) || [];
            const gc = [...new Set(gl.map((x, i) => x.court || cl[i] || '').filter(Boolean))];
            // 時間下面只寫搶到哪一面（韋伶 12-27「用打勾表示搶到 不要再標後面誰搶到 會很亂」）：「D」「A、B」「A，差一面」；誰按的看時間軸
            const gn = gl.map((x, i) => x.court || cl[i] || '').filter(Boolean);
            const gline = (gn.length ? [...new Set(gn)].join('、') : '搶到') + (gl.length && gl.length < need ? '，差' + (['', '一', '兩', '三', '四', '五'][need - gl.length] || need - gl.length) + '面' : '');
            slots.push({ t, court: gc.length ? gc.join('、') : cl.join('、'), p: all[t], ...(gl.length ? { g: { by: gl.map(x => x.by), n: gl.length, need, line: gline } } : {}) });
        }
    }
    return {
        n: list.length, noGame: !!(n && n.ng), noticeAt: real ? n.at || null : null, manual: !!(j && j.manual), slots, plan: isPlan ? 1 : 0,
        list: list.map(r => ({ key: r.card || uidKey(r.uid), name: r.card ? labelIn(gi, r.card, r.name, d) : r.name, at: r.at, by: r.via === 'proxy' ? r.who || '網站' : null, src: r.src, via: r.via, pair: r.card ? 1 : 0, id: r.card ? undefined : r.k.split(':').slice(2).join(':'), t: placed.get(r.card), pin: pin.has(r.card) && placed.has(r.card) ? 1 : undefined,
            out: j && !placed.has(r.card) ? (!r.card ? (r.raw ? '名單上沒有這個名字' : '還沒配對') : banned(r.card) ? '卡片禁用中' : isHead(r.card) ? '別人幫人頭卡報的' : j.manual && j.at && r.at && r.at <= j.at ? '貼的名單上沒有' : '再約一場') : null })), // 生過通知後 +1 的球經會自動排進去，排不進去的就是再約一場；貼名單前就報名、名單上沒有的另外標
    };
}

// 有人報名、還沒生通知、不是不成團的日子：照現在報名預排一次給後台看（worker.js 的 plan，整個 KV 只讀）。
// 同樣的報名 2 分鐘內不重算（每次算要讀一次報名清單）；算不出來或太慢就照舊顯示「還沒有生通知」
const planCache = new Map();
async function withPlan(env, d, gi, day, tmr, rows, x) {
    if (x.slots.length || !x.n || x.noGame || !d.plan) return x;
    const sig = JSON.stringify([x.list.map(r => [r.key, r.at]), gi.bans.length, gi.players.length, (gi.pre || {})[day] || {}]), k = gi.key + '|' + day;
    let c = planCache.get(k);
    if (!c || c.sig !== sig || Date.now() - c.at > 120e3) {
        let v = null;
        try { v = await Promise.race([d.plan(env, gi.key, tmr), new Promise(r => setTimeout(() => r(null), 8000))]); } catch (e) { v = null; }
        c = { sig, at: Date.now(), v };
        planCache.set(k, c);
        if (planCache.size > 200) planCache.delete(planCache.keys().next().value);
    }
    if (!c.v) return x;
    try { return dayView(gi, day, rows, d, new Map(), c.v); } catch (e) { return x; }
}

const VIEWS = {
    async overview({ env, stub, d, st }) {
        const today = dayOf(Date.now()), tmr = shiftDay(today, 1);
        const live = st.groups.filter(g => !g.left);
        const [rows, infos, ai] = await Promise.all([stub.days(null, [today, tmr]), Promise.all(live.map(g => groupInfo(env, d, g))), d.kvGetJson(env, 'line_ai_chats', {})]);
        const mainGid = await env.BALL_KV.get('line_main_group');
        const cardDays = new Map(); // 同一張卡同一天在兩團都排了
        const out = await Promise.all(infos.map(async gi => {
            const days = {};
            for (const day of [today, tmr]) days[day] = await withPlan(env, d, gi, day, day === tmr, rows, dayView(gi, day, rows, d, cardDays));
            const last = rows.last.find(x => x.gid === gi.gid);
            return { key: gi.key, name: gi.name, links: d.linksOf(gi.key), ai: !!ai[gi.gid === 'main' ? mainGid : gi.gid], short: gi.short, unpaired: gi.unknown.length, last: last ? last.at : null, players: gi.players.length, days };
        }));
        const dup = [...cardDays].filter(([, s]) => s.size > 1).map(([k, s]) => ({ day: k.slice(0, 10), card: k.slice(10), g: [...s], name: labelIn(infos.find(gi => gi.byCard.has(k.slice(10))), k.slice(10), '', d) }));
        return { now: Date.now(), today, tmr, need: 4, groups: out, left: st.groups.filter(g => g.left).map(g => ({ key: g.key, name: g.name, at: Date.parse(g.left) })), dup, born: st.born, synced: st.synced, stale: !!st.stale };
    },
    // 管理一團：名單、還沒報名的人、可以改的時段
    async manage({ env, stub, d, st, q }) {
        const today = dayOf(Date.now()), tmr = shiftDay(today, 1);
        const base = { now: Date.now(), today, tmr, need: 4, groups: st.groups.map(x => ({ key: x.key, name: x.name })) };
        const g = st.groups.find(x => !x.left && x.key === q.get('g'));
        if (!g) return { ...base, group: null };
        const [rows, gi, ai, mainGid] = await Promise.all([stub.days(null, [today, tmr]), groupInfo(env, d, g, true), d.kvGetJson(env, 'line_ai_chats', {}), env.BALL_KV.get('line_main_group')]);
        const ban = new Map(gi.bans.filter(b => b.availDate > today).map(b => [d.cardOf(b.playerId), b.availDate]));
        return { ...base, group: { key: g.key, name: gi.name, line: g.line && g.line !== gi.name ? g.line : undefined, ai: !!ai[g.gid === 'main' ? mainGid : g.gid], short: gi.short, dupSay: gi.dupSay, grab: gi.grabOn, style: gi.style, unpaired: gi.unknown.length, times: gi.times, bd: gi.banDays,
            bans: [...new Map(gi.bans.filter(b => b.availDate > today).sort((a, b) => (a.availDate < b.availDate ? -1 : 1)).map(b => [d.cardOf(b.playerId), b])).entries()].map(([c, b]) => ({ c, n: labelIn(gi, c, d.shortName(b.playerLabel || ''), d), from: b.banDate, to: b.availDate, auto: b.source === 'notice' ? 1 : 0 })), days: { [today]: await withPlan(env, d, gi, today, false, rows, dayView(gi, today, rows, d)), [tmr]: await withPlan(env, d, gi, tmr, true, rows, dayView(gi, tmr, rows, d)) },
            players: gi.players.map(p => ({ c: d.cardOf(p.id), n: d.shortName(p.label), q: [p.label, (p.nicks || []).join(' '), String(p.id).slice(7).replace(/\d+$/, '')].join(' '), h: p.headCard ? 1 : 0, b: ban.get(d.cardOf(p.id)) })) } };
    },
    // 所有開關：每一團一列
    async switches({ env, d, st }) {
        const live = st.groups.filter(g => !g.left);
        const [infos, ai, mainGid, main] = await Promise.all([Promise.all(live.map(g => groupInfo(env, d, g))), d.kvGetJson(env, 'line_ai_chats', {}), env.BALL_KV.get('line_main_group'), d.kvGetJson(env, 'group_config', null)]);
        return { now: Date.now(), groups: st.groups.map(x => ({ key: x.key, name: x.name })), dupPush: !(main && main.dupPush === false), dm: Object.keys(ai).filter(k => ai[k] && /^U/.test(k)).length,
            list: infos.map(gi => ({ key: gi.key, name: gi.name, ai: !!ai[gi.gid === 'main' ? mainGid : gi.gid], short: gi.short, dupSay: gi.dupSay, grab: gi.grabOn, style: gi.style })) };
    },
    // 一團的名單：名字、綽號、卡號。末三碼不送到瀏覽器
    async roster({ env, d, st, q }) {
        const base = { now: Date.now(), groups: st.groups.map(x => ({ key: x.key, name: x.name })) };
        const g = st.groups.find(x => !x.left && x.key === q.get('g'));
        if (!g) return { ...base, group: null };
        const genv = g.gid === 'main' ? env : d.clubEnv(env, { gid: g.gid, code: g.key, name: g.name });
        return await d.inScope(await d.buildScope(env, genv), async () => {
            const [players, own, extra] = [await d.loadPlayers(env, genv), g.gid === 'main' ? [] : await d.kvGetJson(genv, 'roster', []), await d.kvGetJson(genv, 'line_extra_players', [])];
            const rows = new Map([...extra, ...own].map(p => [d.cardOf(p.id), p]));
            return { ...base, group: { key: g.key, name: g.name }, list: players.map(p => { const c = d.cardOf(p.id), r = rows.get(c), k = d.nickList(r && r.nick); return { c, l: p.label, f: String(p.id).slice(7).replace(/\d+$/, ''), k, kf: r && !r.nickOnly ? [] : (p.nicks || []).filter(x => !k.includes(x)), h: p.headCard ? 1 : 0, e: r && !r.nickOnly ? 1 : 0 }; }) };
        });
    },
    // 哪些貼圖算 +1：各團自己一份；再加上最近傳過、哪一團都沒設定的
    async stickers({ env, d, st, stub }) {
        const live = st.groups.filter(g => !g.left), map = new Map(), id = (p, s) => p + '/' + s;
        const of = (p, s) => map.get(id(p, s)) || map.set(id(p, s), { p, s, n: {}, seen: [] }).get(id(p, s));
        const lists = await Promise.all(live.map(g => d.kvGetJson(env, (g.gid === 'main' ? '' : 'g:' + g.gid + ':') + 'line_stickers', [])));
        live.forEach((g, i) => { for (const x of lists[i]) if (x && x.stickerId) { const o = of(String(x.packageId || ''), String(x.stickerId)); o.n[g.key] = x.count || 1; if (x.text) o.t = String(x.text).slice(0, 30); } });
        const set = [...map.keys()];
        for (const x of await stub.stickersSeen()) { const g = live.find(y => y.gid === x.gid); if (g && !set.includes(id(x.p, x.s))) of(x.p, x.s).seen.push(g.key); }
        const all = [...map.values()];
        return { now: Date.now(), groups: st.groups.map(x => ({ key: x.key, name: x.name })), live: live.map(g => ({ key: g.key, name: g.name })), on: all.filter(x => !x.seen.length), seen: all.filter(x => x.seen.length).slice(0, 12) };
    },
    // 預覽生通知：只算給韋伶看，不存、不記點。韋伶 12-27：跟群組真的生出來的一字不差（含身分證末三碼，她要看名單有沒有填）；
    // 只在這個要登入的回應裡，不存進時間軸、紀錄（回應本來就 no-store）
    async preview({ env, d, q }) {
        const tmr = q.get('day') === shiftDay(dayOf(Date.now()), 1);
        const r = await d.preview(env, q.get('g'), tmr);
        return { now: Date.now(), found: !!r, notice: r ? r.notice : '', notes: r ? r.notes : '', style: r ? r.style : 'text', card: r ? r.card : null };
    },
    // 一團的 LINE 配對：帳號用代號，不把 LINE 的 userId 送到瀏覽器
    async pair({ env, d, st, q }) {
        const base = { now: Date.now(), groups: st.groups.map(x => ({ key: x.key, name: x.name })) };
        const g = st.groups.find(x => !x.left && x.key === q.get('g'));
        if (!g) return { ...base, group: null };
        const genv = g.gid === 'main' ? env : d.clubEnv(env, { gid: g.gid, code: g.key, name: g.name });
        return await d.inScope(await d.buildScope(env, genv), async () => {
            const players = await d.loadPlayers(env, genv), list = await d.lineMembers(genv);
            const pic = u => /^https:\/\/[\w.-]+\.line-scdn\.net\/[\w./-]+$/.test(u || '') ? u : null;
            const used = new Set(list.filter(m => m.playerId).map(m => d.cardOf(m.playerId)));
            return { ...base, group: { key: g.key, name: g.name }, players: players.map(p => ({ c: d.cardOf(p.id), n: d.shortName(p.label), u: used.has(d.cardOf(p.id)) ? 1 : 0 })),
                list: list.map(m => ({ key: uidKey(m.key), line: m.lineName, pic: pic(m.pictureUrl), c: m.playerId ? d.cardOf(m.playerId) : null, s: m.status, auto: m.auto ? 1 : 0, away: m.away ? 1 : 0 })) };
        });
    },
    async dmai({ env, d, st }) {
        const list = await d.dmPeople(env);
        return { now: Date.now(), groups: st.groups.map(x => ({ key: x.key, name: x.name })), list: list.map(({ uid, ...p }) => p).sort((a, b) => b.on - a.on || (a.name < b.name ? -1 : 1)) };
    },
    async memory({ env, d, st }) {
        const list = await d.memory(env);
        return { now: Date.now(), groups: st.groups.map(x => ({ key: x.key, name: x.name })), list: list.map(e => ({ id: e.id, where: e.where, kind: e.kind, text: e.text, raw: e.raw, at: Date.parse(e.at) || null })) };
    },
    async timeline({ stub, st, q }) {
        const day = /^\d{4}-\d{2}-\d{2}$/.test(q.get('day') || '') ? q.get('day') : dayOf(Date.now());
        const g = st.groups.find(x => x.key === q.get('g')), nick = await stub.names();
        return { now: Date.now(), day, all: await stub.evCount(day, g && g.gid), undo: await stub.undoList(), born: st.born, groups: st.groups.map(x => ({ key: x.key, name: x.name })), days: await stub.evDays(), ev: (await stub.timeline({ gid: g && g.gid, day })).map(e => evOut(e, st, nick)) };
    },
    async people({ env, stub, d, st }) {
        const { list } = await peopleData(env, stub, d, st);
        return { now: Date.now(), born: st.born, groups: st.groups.map(x => ({ key: x.key, name: x.name })), people: list.map(({ uid, detail, ...p }) => p) };
    },
    async person({ env, stub, d, st, q }) {
        const { list, infos } = await peopleData(env, stub, d, st);
        const p = list.find(x => x.key === q.get('key'));
        if (!p) return { missing: true };
        const nick = await stub.names();
        const ev = (await stub.personEvents(p.card, p.uid)).map(e => evOut(e, st, nick));
        const bans = infos.flatMap(gi => gi.bans.filter(b => p.card && d.cardOf(b.playerId) === p.card).map(b => ({ g: gi.key, ban: b.banDate, avail: b.availDate, auto: b.source === 'notice' }))).sort((a, b) => a.ban < b.ban ? 1 : -1).slice(0, 12);
        const { uid, ...pub } = p;
        return { now: Date.now(), born: st.born, groups: st.groups.map(x => ({ key: x.key, name: x.name })), person: pub, bans, ev };
    },
    async ai({ env, stub, d, st }) {
        const now = Date.now(), from = shiftDay(utcDay(now), -29);
        const r = await stub.aiRows(from);
        const old = {}; // 上線前（和今天）的總數：KV 只留 3 天，沒有分模型
        for (let i = 0; i < 4; i++) { const u = shiftDay(utcDay(now), -i); const x = await d.kvGetJson(env, 'line_ai_usage:' + u, null); if (x) old[u] = { calls: x.calls, neu: x.neurons, stopped: x.stopped || null }; }
        const keyOf = gid => gid === 'dm' ? 'dm' : (st.groups.find(x => x.gid === gid) || { key: 'other' }).key;
        return { now, born: st.born, today: utcDay(now), free: d.aiFree, stop: d.aiStop, models: r.models, rows: r.rows.map(x => ({ ...x, gid: undefined, g: keyOf(x.gid) })), people: r.people.map(x => ({ uday: x.uday, key: uidKey(x.uid), who: x.who || 'LINE 用戶', n: x.n, neu: x.neu })), total: old, groups: st.groups.map(x => ({ key: x.key, name: x.name })) };
    },
    // 備份的後半：時間軸和 AI 用量的紀錄（不在 KV 裡）
    async backup({ stub, q }) {
        const rows = await stub.dump(q.get('t'), q.get('after'));
        return { rows, more: rows.length === 1000 };
    },
    async system({ env, stub, d, st }) {
        const s = await stub.system(), main = await d.kvGetJson(env, 'group_config', null);
        const infos = await Promise.all(st.groups.filter(g => !g.left).map(g => groupInfo(env, d, g)));
        const roster = d.rosterState ? await d.rosterState(env).catch(() => null) : null;
        const keyOf = gid => gid === 'web' || gid === 'dm' ? gid : (st.groups.find(x => x.gid === gid) || { key: 'other' }).key;
        return { now: Date.now(), today: utcDay(Date.now()), dupPush: !(main && main.dupPush === false), backup: s.backup, roster, born: s.born, synced: s.synced, stale: !!st.stale, limits: { w: 1000, d: 1000, l: 1000, r: 100000 },
            kvu: s.kvu.map(x => ({ uday: x.uday, g: keyOf(x.gid), r: x.r, w: x.w, d: x.d, l: x.l })), err: s.err.map(e => ({ at: e.at, place: e.place, msg: e.msg, g: e.gid ? keyOf(e.gid) : null })),
            unpaired: infos.map(gi => ({ key: gi.key, name: gi.name, list: gi.unknown.map(u => u.name) })), groups: st.groups.map(x => ({ key: x.key, name: x.name })) };
    },
};

// 每個人：卡號就是同一個人（同一張卡在好幾團會合在一起）；沒配對的用 LINE 帳號
async function peopleData(env, stub, d, st) {
    const today = dayOf(Date.now());
    const infos = await Promise.all(st.groups.filter(g => !g.left).map(g => groupInfo(env, d, g)));
    const infoOf = new Map(infos.map(gi => [gi.gid, gi]));
    const [rows, nts] = await Promise.all([stub.people(), stub.notices()]);
    const map = new Map();
    const get = (card, uid, name) => {
        const key = card || uidKey(uid);
        if (!map.has(key)) map.set(key, { key, card: card || null, uid: card ? null : uid, name, groups: new Set(), d: new Map(), proxy: 0, slots: {}, head: false, paired: false, ban: null });
        return map.get(key);
    };
    for (const gi of infos) {
        const linked = new Set(Object.values(gi.members).map(m => d.cardOf(m.playerId)));
        for (const pl of gi.players) {
            const p = get(d.cardOf(pl.id), null, pl.label);
            p.groups.add(gi.key);
            if (pl.headCard) p.head = true;
            if (linked.has(p.card)) p.paired = true;
        }
        for (const b of gi.bans) if (b.availDate > today) { const p = map.get(d.cardOf(b.playerId)); if (p && (!p.ban || p.ban < b.availDate)) p.ban = b.availDate; }
    }
    for (const r of rows) {
        const gi = infoOf.get(r.gid);
        const m = gi && gi.members[r.uid];
        let card = r.card;
        if (!card && !r.raw && r.via !== 'proxy' && m) card = d.cardOf(m.playerId);
        const g = st.groups.find(x => x.gid === r.gid);
        if (r.via === 'proxy' && r.src !== 'schedule' && m) { const by = map.get(d.cardOf(m.playerId)); if (by && by.card !== card) by.proxy++; }
        if (r.raw && !card) continue; // 名單上沒有的名字
        const p = get(card, r.uid, r.name);
        if (g) p.groups.add(g.key);
        const k = (g ? g.key : 'other') + '|' + r.day;
        const x = p.d.get(k) || { live: 0, gone: 0 };
        if (r.gone) x.gone = Math.max(x.gone, r.gone); else x.live++;
        p.d.set(k, x);
    }
    for (const n of nts) {
        if (n.day > today || n.ng) continue;
        const j = JSON.parse(n.j);
        for (const [t, ps] of Object.entries(j.slots)) for (const [c] of ps) {
            const p = map.get(c);
            if (!p || j.mh.includes(c)) continue;
            const g = st.groups.find(x => x.gid === n.gid);
            const x = p.d.get((g ? g.key : 'other') + '|' + n.day);
            if (x && x.live) p.slots[t] = (p.slots[t] || 0) + 1;
        }
    }
    const list = [...map.values()].map(p => {
        const per = {};
        let cancel = 0, late = 0, last = null;
        for (const [k, x] of p.d) {
            const [g, day] = k.split('|');
            per[g] = per[g] || { up: 0, cancel: 0 };
            per[g].up++;
            if (!x.live) { per[g].cancel++; cancel++; if (dayOf(x.gone) >= day) late++; }
            if (x.live && (!last || day > last)) last = day;
        }
        const top = Object.entries(p.slots).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))[0];
        return { key: p.key, card: p.card, uid: p.uid, name: p.name, groups: [...p.groups], up: p.d.size, cancel, late, proxy: p.proxy, last, top: top ? top[0] : null, slots: p.slots, per, ban: p.ban, head: p.head, paired: p.card ? p.paired : false };
    }).sort((a, b) => b.up - a.up || (a.name < b.name ? -1 : 1));
    return { list, infos };
}
