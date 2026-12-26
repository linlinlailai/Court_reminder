// 把後台下載的備份檔，換成 wrangler 可以一次寫回 KV 的檔案。只在自己的電腦上轉檔，不會連線。
// 用法：node tools/restore_backup.mjs 備份.json kv-bulk.json [只要這一團的代碼或 main]
// 接著照 CLAUDE.md「備份和還原」的步驟做。輸入和輸出檔都有卡號，不要放進 git。
import fs from 'node:fs';
const [, , from, to, only] = process.argv;
if (!from || !to) { console.error('用法：node tools/restore_backup.mjs 備份.json kv-bulk.json [代碼或 main]'); process.exit(1); }
const b = JSON.parse(fs.readFileSync(from, 'utf8'));
if (b.format !== 'qiujing-backup' || b.version !== 1) { console.error('這不是球經的備份檔，或版本不認得'); process.exit(1); }
if (b.kv.length !== b.count) { console.error(`檔案不完整：應該有 ${b.count} 筆，只有 ${b.kv.length} 筆`); process.exit(1); }
const g = only && b.groups.find(x => x.key === only);
if (only && !g) { console.error('備份裡沒有這一團：' + only); process.exit(1); }
const mine = k => !only || (only === 'main' ? !/^(g:|club:|club_gid:)/.test(k) : k.startsWith(`g:${g.gid}:`) || k === 'club:' + g.key || k === 'club_gid:' + g.gid || k === 'line_ai_mem:c:' + g.gid);
const now = Date.now() / 1000;
const out = b.kv.filter(x => mine(x.k) && !(x.exp && x.exp < now + 120)).map(x => ({ key: x.k, value: x.v, ...(x.m ? { metadata: x.m } : {}), ...(x.exp ? { expiration: x.exp } : {}) }));
fs.writeFileSync(to, JSON.stringify(out));
console.log(`備份時間 ${b.at}，寫出 ${out.length} 筆（檔案裡 ${b.kv.length} 筆，過期的不寫）。KV 免費一天只能寫 1,000 筆，跟球經共用。`);
