# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

A badminton club (羽球社) management web app for 台元健身中心 (Taiyuan Fitness Center). It helps players coordinate court reservations, track memberships, manage expenses, and analyze participation frequency.

## Architecture

This project has no build system. There are only two meaningful files:

- **`index.html`** — The entire frontend: a single-page app with embedded CSS + vanilla JS, organized into 7 emoji tabs.
- **`worker.js`** — A Cloudflare Worker providing the backend API + KV storage.

The Worker is deployed separately via the Cloudflare dashboard (copy-paste into the web editor). The frontend is served directly from GitHub Pages or as a static file.

## Deployment

- **Worker URL:** `https://gym-query.linlinlailai.workers.dev`
- **Worker deployment:** `wrangler.toml` (name `gym-query`, `main = "worker.js"`, the `BALL_KV` binding, `keep_vars`, observability) is for Cloudflare Workers Builds: once the repo is connected in the dashboard, every push to `main` that touches `worker.js` / `wrangler.toml` deploys automatically (`npx wrangler deploy`). Secrets live only in Cloudflare and survive deploys. Keep `wrangler.toml` in step with the dashboard settings. Fallback: paste `worker.js` into the Cloudflare web editor and click Deploy.
- **KV binding:** The Worker requires a KV namespace bound as `BALL_KV`.
- **LINE secrets (LINE 秘書 bot):** Secrets `LINE_CHANNEL_SECRET` and `LINE_CHANNEL_ACCESS_TOKEN` (from LINE Developers). The webhook URL is `https://gym-query.linlinlailai.workers.dev/line-webhook`. Setup steps for Lynn are in `LINE_BOT_SETUP.md`.
- **Secret:** The Worker requires a Secret named `CLUB_PASSWORD` (Settings → Variables and Secrets, type **Secret**, not KV). Its value is the correct answer to the frontend's verification question — never write the answer into the code or docs (the repo is public).
- **Deploy order when an API/auth contract changes:** set secrets → deploy `worker.js` → push `index.html`. If the frontend goes live first, CORS preflight rejects the new header and every write fails.

## Write Authentication

All writes (POST/PUT/DELETE, except `/login`, which is the gym member login, and `/line-webhook`, which is verified by LINE's `X-Line-Signature` HMAC instead) go through `checkClubPassword()` in `worker.js`: the `X-Club-Password` header must equal `encodeURIComponent(env.CLUB_PASSWORD)` (URI-encoded because headers can't carry Chinese). Missing/wrong → `401 { authRequired: true }`; secret not set → `500`. GET requests are open.

On the frontend, **every write must use `apiWrite(path, options)`, not raw `fetch`.** It attaches the header, and on a missing/wrong answer it asks the multiple-choice question `CLUB_QUESTION` ("團主是誰？") with options `CLUB_CHOICES` (via `askText({ choices })`), retries, and stores the accepted answer in `localStorage` (`clubPassword`). If the user cancels, it returns a `{ success: false }` Response so callers' existing error handling still works. Only 6 options means this deters casual edits, not a determined attacker.

`askText({ title, message, placeholder, type, isError, choices })` is the shared modal (`#askOverlay`): a text input normally, or a grid of option buttons when `choices` is given. Resolves to the string, or `null` on cancel.

## Frontend Structure (index.html)

Seven tabs (🛒 買球記帳 was merged into 💰 分帳計算; 🔗 LINE 配對 was added for the LINE bot):

| Tab | Function | Description |
|-----|----------|-------------|
| 📋 通知產生器 | `createTimeButtons()` / `createPlayerButtons()` | Generate LINE messages for court bookings |
| 🔍 會員快速查詢 | `initMembershipTab()` | Look up gym membership expiry via CAPTCHA login |
| 🏸 戰術板 | `initTacticalBoard()` | Drag-drop player positions on court diagram (has fullscreen mode) |
| 🏆 計分板 | `initScoreboard()` | In-game point tracking (has fullscreen mode) |
| 💰 分帳計算 | `initSplitCalcTab()` / `initBallInventory()` | Two sub-tabs (see below) |
| 📒 公帳紀錄 | `initPublicAccountTab()` | Club fund ledger: income/expense records + running balance |
| 🔗 LINE 配對 | `loadLinePairs()` / `renderLinePairs()` | 連連看: each LINE account the bot has seen (avatar from LINE, cached by the Worker) or pre-paired by name → a player `<select>`; saves on change via `POST /line-members/pair`; bulk paste via `POST /line-members/import`; lists players with no LINE pairing. Reading `GET /line-members` also needs the club password, so it's called through `apiWrite()` |

The page always opens on 📋 通知產生器 — the last-used tab is intentionally **not** remembered.

### Mobile layout (≤768px)

- **Tab bar:** a sticky 4-column grid (7 tabs = 4 + 3) (`.tab-icon` emoji above `.tab-label`). After scrolling down past ~160px, `initCompactTabs()` adds `.compact`, shrinking it to a single thin row of emoji only; it expands again near the top (<40px). The two thresholds are deliberately different to avoid flicker.
- **Time slot buttons:** all six sit in one row (6-column grid).

### Fullscreen mode (戰術板 & 計分板)

Both tabs share one implementation: `setFullscreen(el, open)` toggles `.fullscreen` on the element and `fs-open` on `<body>`. Wrappers are `toggleTacticalFullscreen()` (also re-places dots via `recalculatePlayerPositions()`) and `toggleScoreboardFullscreen()` (also holds a screen Wake Lock). `initFullscreen()` blocks `touchmove` inside `.fullscreen` (needed on iOS Safari) and closes on Esc. Each fullscreen element contains its own `.fs-close-btn` (✕).

Tactical board dots/shuttlecock use `touch-action: none` and an enlarged `::after` hit area so dragging doesn't scroll the page. In fullscreen, `.formation-bar` is exempt from the `touchmove` block so it can scroll sideways.

Tactical fullscreen layout: `#tacticalControls` becomes an absolutely positioned top bar sharing the row with ✕ (icon-only — button text lives in `.tc-label`, hidden in fullscreen); only the formation bar sits below the court. The court height is `100dvh - 140px` (minus safe areas); if you add rows above/below the court in fullscreen, adjust that number. While drawing in fullscreen, 🔄 重置 is hidden to make room for the color swatches.

### 🏸 戰術板 — 箭頭與站位

- **Positions** (`currentPositions`) and **arrows** (`arrows = [{ x1, y1, x2, y2, color }]`) are both stored as **percentages** of the court, so they survive resizing/fullscreen. `recalculatePlayerPositions()` re-places dots and calls `renderArrows()`, which redraws the `#arrowLayer` SVG in pixel coordinates.
- **Drawing:** `toggleDrawMode()` turns on drawing (`.drawing` on the court). `initArrowDrawing()` handles mouse/touch; a press on a dot or the shuttlecock still drags it instead of drawing, and lines under 15px are discarded as accidental taps.
- **Colors:** `ARROW_COLORS` (yellow / red / white / blue); the swatches (`#arrowColors`, built by `renderArrowColors()`) only show while drawing (`.drawing` on `#tacticalControls`). New arrows take the current `arrowColor`; arrows without `color` (older saved formations) render yellow. `renderArrows()` creates one SVG `<marker>` per color in use so arrowheads match their line.
- **Formations:** `PRESET_FORMATIONS` are built in (預設 / 進攻・前後站 / 防守・左右站). User-saved ones (positions + arrows) live in `localStorage` under `tacticalFormations`, so they are per-device, not shared. `renderFormationBar()` builds chips with DOM APIs (`textContent`), so user-typed names are never injected as HTML.

### 📋 通知產生器 — 時段與球員

- `const times = [...]` — time slot buttons (currently 18:00–20:30, every 30 min). The generated message sorts slots with `Object.keys(...).sort()`, so keep the `HH:MM` format.
- Players with `bench: true` in `players` are rendered into the collapsible 🪑 板凳 block instead of the main list. `headCard: true` wins over `bench`: a head card always sits in the 👤 人頭卡 block. Moving a player between the main list and the bench = toggling this flag.

### 📋 通知產生器 — 🚫 禁用卡號紀錄

A collapsible block inside the notification tab (`initBanBlock()`) records players whose gym card is temporarily banned (ban date + date the card becomes usable again, computed in local time). Banned players still appear in the notification generator's player list but are flagged with a red warning. Records are stored in the backend via `/ban-records`. Each record has 改日期 (`editBanDate()`): it moves the ban date and keeps the same gap to the usable date, implemented as POST the new record then DELETE the old one, so no Worker change is needed. `askText()` takes an optional `value` to prefill the input.

**人頭卡 auto-ban:** players with `headCard: true` in `players` (grouped in their own 👤 人頭卡 block, `#headCardButtons`, between the main list and the bench, and shown with a 👤 prefix) are cards that are always 記點 on any day they are scheduled. When 📋 複製文字 or 💬 分享到 LINE is pressed, `autoBanHeadCards()` adds a ban record (today → today + 8, same rule as manual add) for every head card in today's `assignments` that isn't already actively banned, skipping head cards whose holder +1'd themselves on LINE (`selfSignedCards()`: sign-ups with `via !== 'proxy'`) and doing nothing at all when today is marked 不成團 (`refreshNoGame()` reads `noGame` from `GET /line-notice`). The 🙅 今天不成團 button in the 👤 人頭卡 title (`toggleNoGame()`, hidden if the Worker doesn't return `noGame`) calls `POST /line-nogame`. In `shareToLine()` the ban requests are started before `window.open` (which must not come after an `await`, or mobile browsers block it).

### 💰 分帳計算 Sub-tabs

| Sub-tab | Content |
|---------|---------|
| **2026/03 舊分帳模式** | 🛒 買球記帳 (purchase records) + 球員頻率分級 (drag-drop tiers) + 🧮 分帳計算機 (tier-based cost splitting) |
| **新分帳模式 📦球的分配與庫存** (default) | 📦 進貨與分配 (purchase + player distribution with buyer) + 🏠 庫存狀態 (per-player progress bars) + 📈 用球趨勢 (Chart.js line chart) |

**Key constants at top of `<script>`:**
```js
const WORKER_URL = 'https://gym-query.linlinlailai.workers.dev';
const players = [...]; // 34 players: { id: "<card no><name><suffix>", label: "<中文名> <English name>", nick?: "綽號,綽號", bench?: true }
```

## Backend API (worker.js)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/captcha` | Proxy gym CAPTCHA image + return session cookie |
| POST | `/login` | Authenticate with gym, return membership expiry date |
| GET | `/test` | Debug endpoint for the gym CAPTCHA fetch |
| GET | `/ball-purchases` | Fetch all purchase records from KV |
| POST | `/ball-purchases` | Add a new purchase record |
| DELETE | `/ball-purchases/:id` | Delete a purchase record |
| GET | `/frequency-tiers` | Fetch tier assignments (S/A/B/C/unassigned) |
| POST | `/frequency-tiers` | Save tier assignments |
| GET | `/payment-status` | Fetch split-calc payment status per player |
| POST | `/payment-status` | Save split-calc payment status |
| GET | `/ball-inventory` | Fetch all purchase + inventory log data |
| POST | `/ball-inventory/purchase` | Add a purchase with player distributions |
| PUT | `/ball-inventory/purchase/:id` | Edit an existing purchase record |
| DELETE | `/ball-inventory/purchase/:id` | Delete a purchase record |
| POST | `/ball-inventory/update-stock` | Update a player's remaining tube count |
| GET | `/public-account` | Fetch club fund ledger records |
| POST | `/public-account` | Add an income/expense record |
| DELETE | `/public-account/:id` | Delete a ledger record |
| GET | `/ban-records` | Fetch banned-card records |
| POST | `/ban-records` | Add a record (`playerId`, `playerLabel`, `banDate`, `availDate`) |
| DELETE | `/ban-records/:id` | Delete a banned-card record |
| POST | `/line-webhook` | LINE Messaging API webhook: `記點 <名字或卡號> [M/D]`, `取消記點 <名字或卡號>` (`禁用 <名字>` / `取消禁用 <名字>` are aliases; a bare `禁用` still lists bans), `禁用名單` (also `看禁用` etc.; lists active bans grouped by usable date with short names via `shortName()`) (ban records; names resolved by `resolveTargets()` / `findPlayersByName()` against label words + full name from the id, then by tone-insensitive Mandarin pronunciation using `pinyin.txt` (served from GitHub Pages, generated with pinyin-pro; a sound match is stated in the reply), ambiguous names get a reply listing the candidates); `+1` / `++` / `<名字>也+1` / openers like `打球嗎` / registered stickers (sign-ups; each +1 / -1 gets a short confirmation reply via `signupConfirm()` / `minusConfirm()`, picked at random from the `CUTE_*` phrase lists (always with the name and place/count) with the person's place or the count left, except an opener like `打球嗎` from someone already signed up; openers are `OPENER_RE`: `打球嗎`, `今天有人要打嗎`, `有沒有人要打`, `打不打`), `-1` / `我-1` (own, incl. sign-ups others made for the sender like `韋伶+1`, but not ones the sender made for others; a +1 / -1 / +N whose prefix is only filler words like `我今天可能也可以` counts as the sender's own, `SELF_FILLER_RE` / `SELF_MINUS_FILLER_RE`, instead of a proxy for someone named 「我今天」), `晚到+1` / `7點後+1` (`LATE_PREFIX_RE`) and a remark after +1/-1 (`+1 會晚到`, `+1!!`, `+1+1`, `-1 抱歉`; question tails excluded) are the sender's own, with a `CUTE_LATE` line when lateness is mentioned; `算我一個` / `加我` / `我要打` (`NATURAL_PLUS_RE`) are +1 and `我今天不打了` / `今天請假` (`NATURAL_MINUS_RE`) are -1 only if the sender is signed up (else silent); `冠勳 宇溢 +1` / `我跟Roger+1` sign up several people (`proxyMany()`), and a message of several `…+1`/`…-1` parts split by `，` is handled part by part; an unknown proxy name gets the 找不到 reply only if it looks like a name (≤4 CJK chars or Latin ≤12), else silence; `謝謝球經` / `球經早安` / `@可愛球經 謝謝` get `cuteThanks()`; confirmation lines go through `tidy()` (no space between two CJK chars); `<名字>-1` (removes all of that player's sign-ups for the day, `removePlayerSignups()`), `+2` / `+3` / `我+2` (signs up the sender and stores `line_plus_pending:<userId>` for 15 min; that user's next short message without +/- is read as names by `handlePlusNames()`: matches are proxy sign-ups, names not on the site are reported, one all-miss message gets a reminder and a second one cancels it, `算了` cancels), `報名名單` / `打球名單` / `名單` / `誰要打` / `幾個人了` (`LIST_SIGNUPS_RE`); `今天有成團嗎` / `有沒有成團` (`GAME_ON_Q_RE`, checked first) gets a direct answer from `gameOnAnswer()`: 不成團 if marked, else 成團 at 4+ sign-ups or how many are still missing; a single `明天` in a +1 / -1 / opener / proxy message (`明天+1`, `我明天也+1`, `宇溢明天+1`, `明天打球嗎`, `明天-1`) applies it to tomorrow's sign-ups instead (days still roll over at midnight Taipei time); `我是 <名字或卡號>` (self-bind, only if the card is unbound); admin `LINE名字=球員名字` lines (`adminPairLines()`, bulk, by DM) bind a LINE display name to a player now if that name has posted, else store it in `line_pending_names` so `autoBindOrRemember()` binds it on that person's first message; `誰還沒對應` lists unknown posters, and that list is also appended to the admin's DM replies and to 生通知/報名名單 replies she triggers; the bot never asks people in the group; `生通知` from anyone (`buildNotice()`: 18:30 = two usable head cards, reusing ones already banned today, else least-recently-banned first, and bans them — but not while today has no sign-ups at all (it lists them and says to run 生通知 again after someone +1s); if fewer than two head cards are usable, the earliest +1s not already placed elsewhere fill 18:30 (`slots['18:30']`, shown together with `head`); then today's matched sign-ups (nobody is auto-included) in pairs from 19:00; only head cards the bot itself saved in today's `head` are reused, other head cards banned today count as used; replies with the notice + a notes message); anyone can reply `算+1` / `算開團` (same effect) / `算+2`…`算+5` / `取消貼圖` to a sticker to register or unregister it (`line_stickers` entries may carry `count`; a count>1 sticker acts like typing `+N` via `startPlusN()`); admin-only `重新生通知` rebuilds from scratch. A head card whose holder +1s themselves (not a proxy `名字也+1`) plays normally: placed from 19:00, never in the 18:30 pair, and today's ban on it is removed (`unbanSelfHead()` right away, and `buildNotice()`). `今天不成團` / `流團` / `人數不夠` etc. (`isNoGameMessage()`, questions and `我今天不打` excluded) → `setNoGame()` removes today's head-card bans and stops 生通知 from banning; `恢復成團` undoes it. A message that parses as a whole schedule (`parseScheduleText()`: ≥2 `HH:MM` headers, optionally followed by a court letter like `18:30 B` / `20:00A`, and ≥2 lines that are each one card number or one exact player name; text before the first header is ignored, any other line makes it not a schedule) is adopted by `adoptSchedule()` from anyone: it replaces today's `line_notice` with `{ slots, courts, head: [], manual: true, at }`, counts everyone listed except head cards as signed up (`signupFromSchedule()`: a proxy sign-up with `src: 'schedule'` for anyone not already signed up, so their own `-1` / `名字-1` still cancels it; a later posted list drops earlier `src: 'schedule'` sign-ups of people no longer listed), bans listed head cards and removes today's non-`記點`-command bans of head cards no longer listed (不成團 and self-+1 still apply), and stays silent unless a line's card isn't on the site or a listed card is still banned from an earlier day. After that, `生通知` (`buildFromManual()`) keeps the posted list and only adds people who +1'd after it was posted; `重新生通知` rebuilds from scratch. A person already placed in today's notice who says the time doesn't work (`這時間我不行`, `要更晚`, `來不及`) or names a slot (`7:30可以`, `改20:00`) is moved by `maybeReschedule()` and the bot replies with the updated notice; anyone can move someone else with `<名字> 改 20:00` / `把富翔換到7:30` / `顯德 7:30 可以` (`maybeProxyReschedule()`, `PROXY_RESCHED_RE`, checked first; `8點` / `7點半` are normalized by `normalizeClock()`, and time-first `20:00 Roger` / `7點半 冠勳 友志` (`TIME_FIRST_RE`) works only when every name resolves; a person not yet in the notice is placed into that slot; refuses today's 18:30 head card); both go through `moveInNotice()`: a slot holds up to `MAX_PER_SLOT` = 4 (two courts) via explicit moves, a target with 4 swaps with a non-pinned person there, `refillSlots()` evens out odd slots (1 or 3) and announces 4-person slots, and 生通知 places new sign-ups into a 3-person slot first (`openSlot()`); the moved person is added to `state.pinned` (kept by 生通知), and `refillSlots()` pulls non-pinned people forward into slots left with one person (preferring to merge two single slots), then warns about slots still with one; one message may hold several moves split by `，` / newline, and a segment may name several people (`冠勳 友志 改 20:00`): all moves run with `refill = false`, then one `refillSlots()`, and the reply lists the final before/after diff; from 14:00 Taipei time (courts are booked by phone then) `callGymReminder()` adds a reminder to call the gym one hour before the earlier of the two slots. Webhook work runs in `ctx.waitUntil()` after an immediate 200, because LINE drops the connection after ~2 s and Cloudflare then cancels the request (the reply would never be sent). An @可愛球經 mention is stripped and the rest handled as usual; if nothing matches, the bot replies with a random `CUTE_HELLO` line plus a hint; how-to questions like `怎麼報名` / `要怎麼取消` / `名單怎麼看` (`howToAnswer()`: `HOWTO_SHAPE_RE` must match the whole short question, then `HOWTO_FAQ` picks a one-line answer) get a short tip; `功能` / `說明` etc. (`HELP_RE`, with or without the mention) gets `HELP_TEXT`, which must be kept up to date when commands change. Messages no rule handled may go to Workers AI (`aiFallback()`, binding `AI` in `wrangler.toml`, model `AI_MODEL`) only in chats the admin enabled with `開啟AI` (`maybeToggleAi()`, KV `line_ai_chats`, `關閉AI` disables): the model returns a JSON intent that `intentToCommand()` turns into one of the existing text commands (+1, -1, `名字 +1`, `名字-1`, 名單, 生通知, `名字 改 HH:MM`), which is run through `handleLineEventCore()` and the reply is prefixed `🤖 我理解成「…」`; AI can't 記點 or change anything else. In AI-enabled chats, an @mention or a message containing 球經 that no rule or intent handled gets a short in-character answer from `aiChat()` (`AI_CHAT_PROMPT` + `aiContext()`: today's sign-ups, tomorrow's, the notice's slots, active bans, the asker's name, the admin's name (the AI must never say 團長/團主), live AI usage when the admin asks about 用量/額度/撐多久 (others are told only the admin can see it), and for weather words a Zhubei forecast from Open-Meteo via `weatherSummary()`; it may answer general questions but must not invent data). A message starting with 球經 / 可愛球經 counts as a mention (prefix stripped); other chats keep `CUTE_HELLO`. Every model call goes through `aiRun()`, which adds the response's `usage` (neurons, tokens) to KV `line_ai_usage:<UTC date>`; admin-only `AI用量` / `AI額度` replies with today's calls and neurons against the free 10,000/day (`aiUsageText()`). Only replies, never pushes |
| GET | `/line-members` | **Needs `X-Club-Password` even though it's a GET** (LINE names + avatars + pairings) → `{ members: [{ key, lineName, pictureUrl, playerId, label, status: bound\|unknown\|pending\|ignored }] }`; `key` is the LINE userId, or `name:<lowercased LINE name>` for a pre-pairing |
| POST | `/line-members/pair` | `{ key, playerId }` — `playerId` a player id, `'__none'` = not a player (ignored), `''` = unpair |
| POST | `/line-members/import` | `{ text }` — bulk `LINE名字=名字` lines (same as the admin DM), returns the bot's result text |
| GET | `/extra-players` | Players the bot added on its own (`{ players: [{ id, label }] }`); the site's `loadExtraPlayers()` appends them to `players` (bench) at load |
| GET | `/line-notice?date=YYYY-MM-DD` | The bot's saved placements for that day (`{ notice: { slots, head } \| null, noGame }`) |
| POST | `/line-nogame` | `{ noGame: true\|false }` — mark today 不成團 (removes today's head-card ban records) or undo it (re-bans the notice's 18:30 head cards); same as the bot's `setNoGame()` |
| GET | `/line-signups?date=YYYY-MM-DD` | Today's LINE sign-ups for the site (no LINE userIds returned) |
| POST | `/line-signups/bind` | `{ date, id, playerId }` — pair a sign-up with a player; for a self sign-up this also binds that LINE user permanently |
| DELETE | `/line-signups/:date/:id` | Remove a sign-up (and its duplicates) |

**Per-group data:** in the webhook loop, `envForEvent()` hands `handleLineEvent()` an env whose `BALL_KV` is wrapped by `scopedKV()`: keys matching `SCOPED_KEY_RE` (sign-ups + journal, notice, nogame, plus_pending, `ban_records`, stickers, extra players, eng_pending) get a `g:<groupId>:` prefix in any group other than the main one, and `dm:<userId>:` in a DM from someone not in `line_members`. The main group (KV `line_main_group`) is picked by `mainGroupId()` the first time a group whose LINE name contains 丹尼斯 posts or the bot joins it (member count is not used; after that only the stored group ID counts) (if LINE's API can't be reached it is treated as main but not saved), or by the admin's `設為主群組` (`maybeMainGroupCommand()`, also `主群組` to check). Bindings, names, avatars, AI switches/usage and the site's endpoints stay unscoped, so the site only ever sees the main group. Local tests must set `line_main_group` to their group id.

**KV keys:**
- `ball_purchases` — array of purchase objects
- `frequency_tiers` — object with S/A/B/C/unassigned arrays
- `payment_status` — object mapping player name → paid boolean
- `ball_inventory` — `{ purchases: [...], inventoryLogs: [...] }` for ball distribution & stock tracking
- `public_account` — array of club fund ledger records
- `ban_records` — array of `{ id, playerId, playerLabel, banDate, availDate, source? }`. Matching is by card number = first 7 chars of `playerId` (the bot stores only the card if it can't load the player list). `source: 'line'` marks records the bot added. `POST /ban-records` skips a duplicate (same card, same `banDate`).

- `line_members` — `{ userId: { playerId, label } }` LINE user → player binding. Bot admins = users bound to a card in `ADMIN_CARDS` (worker.js).
- `line_names` — `{ userId: displayName }` cache from the LINE group-member profile API.
- `line_pending_names` — `{ displayNameLower: { card, lineName } }` pairings waiting for that person's first message.
- `line_unknown` — `{ userId: displayName }` people who posted but aren't bound.
- `line_ignored` — `{ userId: true }` marked 不是球員: not listed as unknown, their +1s are ignored.
- `line_pics` — `{ userId: pictureUrl }` LINE avatars; with `line_names` refreshed at most weekly per user (`line_prof_seen:<userId>`, TTL 7 days). Avatars are never committed to the (public) repo.
- `line_stickers` — `[{ packageId, stickerId }]` stickers that count as +1.
- `line_msg:<messageId>` — one key per received message (TTL 3 days), so reply-based commands can look up the quoted message's author/sticker.
- `line_plus_pending:<userId>` — `{ need, date, at, warned? }` after a `+2`/`+3`, waiting for that person to type the names (TTL 15 min).
- `line_extra_players` — `[{ id, label, at }]` players the bot added from a posted schedule line whose card isn't on the site (`addPlayersFromLines()` in `adoptSchedule()`: label = given name, i.e. the full Chinese name minus its first character). Loaded into `EXTRA_PLAYERS` at the start of `/line*` requests and merged by `withExtraPlayers()` into `loadSitePlayers()` / `loadSiteData()`; cards already in `index.html` win. `line_eng_pending` — `[{ card, short, full, at }]` new players whose English name the bot asked the admin for; `maybeSetEnglishName()` takes the admin's bare English reply (`Adam`, stop words like OK excluded), `杰凱英文名Adam`, or `沒有`.
- `line_ai_chats` — `{ groupId or userId: true }` chats where the admin turned on the AI fallback.
- `line_ai_recent:<chatId>` — last 8 text lines `[{ id, n, t, at }]` of an AI-enabled chat (TTL 1 day; `rememberRecentChat()` writes it once per text message, only in AI-enabled chats). `aiChatContext()` gives `aiChat()` these lines (last 12 h) plus the quoted message: `line_msg:<id>` now also keeps the message `text` (≤200 chars), so a reply like 「這句話什麼意思」 on someone's message is answered about that message.
- `line_ai_chime:<chatId>` — `{ day, count, last }` for `aiChimeIn()`: in AI-enabled chats a message that doesn't call 球經 but looks like a question (`CHIME_Q_RE`, 4–80 chars, not quoting or @-ing someone else) may get an uninvited AI answer (`aiChat(..., { uninvited: true })` adds `CHIME_RULE`; the model outputs `SKIP` to stay quiet), at most once per 10 min; a quote-reply to a message with no `line_msg:` record (people's messages are always stored, so it is most likely 球經's own) counts as talking to 球經 and skips the question filter (`CHIME_TO_BOT_RULE`, at most once a minute); 20 a day per chat in total; written only when it actually speaks.
- `line_ai_usage:<UTC date>` — `{ calls, neurons, tokens }` the bot's own Workers AI use that day (TTL 3 days); the free allowance resets at 00:00 UTC = 08:00 Taipei.
- `line_nogame:<date>` — set when today is 不成團 (TTL 3 days): no head card is auto-banned that day.
- `line_notice:<date>` — `{ slots: { 'HH:MM': [playerId] }, head: [playerId] }` today's placements; `生通知` keeps them and only fills in new sign-ups. With `manual: true` (a schedule someone posted in the group) all slots incl. 18:30 are in `slots`, `courts` holds court letters, `at` is when it was posted.
- `line_signup:<date>:<id>` — one key per sign-up (TTL 14 days), data in KV **metadata** so `list({prefix})` returns it without extra reads; one key per entry avoids lost writes when many people +1 at once. Read with `loadSignups()`, which sorts by time and de-duplicates per player. KV `list()` can lag up to ~60 s after a put/delete, so `saveSignup()` / `deleteSignupKeys()` also record changes in `line_signup_journal:<date>` (`{ added: {key: meta} (kept 5 min), removed: [key] }`), which `loadSignups()` merges in; always delete sign-ups through `deleteSignupKeys()`.

Time + court replies like `730a` / `6:30 b` are booking reports, not sign-ups, and are ignored.

On the site, the 🙋 今天 LINE 報名 panel (`renderSignups()`) sits at the top of 👥 選擇參與者 and is hidden if the Worker lacks `/line-signups`. `autoArrange()` places each matched sign-up into the generator once (tracked in `autoPlaced`, saved with the generator state, so a player she removes by hand isn't re-added): the slot from the bot's notice (`GET /line-notice`) if it has one, else the earliest slot from 19:00 with fewer than two people; 18:30 gets the notice's head cards or two unbanned head cards, least recently banned first (`headAutoDone`, once a day). When the notice is `manual` and its `at` differs from `manualAppliedAt` (saved with the generator state), the site replaces its whole arrangement with the posted list, carries the court letters into the message (`slotCourts`), and only auto-adds sign-ups made after `at`. A head card whose holder +1'd themselves is placed like a normal player (moved out of 18:30 if it was there, and another head card fills in). ↺ 照報名重排 (`rearrangeFromSignups()`) clears and re-runs it. Tapping a matched name clicks that player's button; unmatched entries are shown as a note only (pairing happens in the bot). `POST /line-signups/bind` still exists but the site no longer calls it. Player buttons of signed-up players get `.signed-up` (🙋).

The bot reads the player list (incl. `headCard`) and `const times` by fetching the live `index.html` from GitHub Pages and regex-parsing `const players = [...]` (`id: "...", label: "..."`, then optional fields such as `nick: "奧斯卡"`, comma-separated nicknames the bot also accepts as names), so keep that shape when editing the array.

When adding a new endpoint, also add it to the `endpoints` list in the fallback response at the end of the router in `worker.js`. New write endpoints are protected automatically by `checkClubPassword()`; call them from the frontend with `apiWrite()`.

**Other badminton groups (clubs) on the same bot:** when 可愛球經 is added to a LINE group (join event) and that group isn't the main group (by stored ID; if none is stored yet, `mainGroupId()` decides by the 丹尼斯 name and stores that ID; if LINE can't be reached it is treated as main and no club is opened), `clubOnJoin()` registers it as a club automatically, named after the LINE group: `club:<code>` = `{ gid, name, at }` and `club_gid:<gid>` = code (code = 10 random chars from `newClubCode()`), and the join greeting includes the club's site link `<siteUrl>?g=<code>` and setup link `setup.html?g=<code>`. Anyone in a non-main group can also type `開新團 <名字>` (`maybeClubCommand()`) for a group the bot was already in. The setup link never changes: while the club has no password, `passwordOk()` returns `'setup'` for anyone with the code (so the first person to open it sets the password); after that it needs the club password (or `CLUB_PASSWORD`). `這團的連結`, and any plain ask for a link (`CLUB_LINKS_RE` + `CLUB_LINKS_WORD_RE`: `設定頁`, `給我設定頁連結`, `網站在哪`, `連結`, with or without the @mention) (anyone in the club, `clubLinksText()`) repeats the links; the club 網站說明 topic shows them too. In the main group the same asks reply with the site link, but a bare word (`網站`, `連結`, `設定頁`, `MAIN_LINKS_BARE_RE`) stays silent unless the bot is @-mentioned. `normalizeBotMention()` (first thing in the webhook loop) rewrites the bot's @mention, whose LINE name is `可愛球經 💛`, to `@可愛球經 ` using the mention's index/length, so the emoji never breaks the rules after it. In a DM, the super admin (card in `DEFAULT_GROUP_CONFIG.adminCards`, checked against the unscoped `line_members` by `isSuperAdmin()`) can type `球團列表` (`clubListText()`: every club, password set or not, AI on/off, site and setup links), `開啟AI <團名>` / `關閉AI <團名>` (`findClubByName()`), and `重設密碼 <團名>` (removes `pwHash`, so the club sets a new one from its setup page). In a club with no `organizerName`, the "有問題找〇〇" line is left out (`askLine()`). Club-facing pages and replies never mention 丹尼斯 or other clubs. For a club, `clubEnv()` wraps `BALL_KV` so **every** key except the shared caches in `CLUB_GLOBAL_KEY_RE` (LINE names/avatars, `line_msg:`, AI switches/usage, the club registry, `line_main_group`) gets the `g:<gid>:` prefix: roster, pairing (`line_members`, unknown/pending/ignored), config, ledger, purchases, bans, sign-ups, extra players. In the webhook, `envForEvent()` checks `findClubByGroup()` before the main-group check, and `autoBindOrRemember()` / `unknownNoteForAdmin()` run on the club env.

Per-scope settings use `AsyncLocalStorage` (`scopeStore`, needs `compatibility_flags = ["nodejs_compat"]` in `wrangler.toml`): `buildScope()` makes `{ cfg, club, roster, extras, raw }` and each webhook event / HTTP request runs inside `inScope()`. Code reads settings through `cfg()` (bot name, admin cards, venue phone, booking time, court order, slots, head/first slot, ban days, site URL) and `scope().club`; the main group's `cfg()` is `DEFAULT_GROUP_CONFIG` (this group's values) merged with KV `group_config` if one exists, so with no KV entry it behaves exactly as before. `loadSitePlayers()` / `loadSiteData()` return the club's KV `roster` (+ its extra players) for a club, else parse `index.html`. `helpText()`, `joinGreeting()`, `noticeHeader()`, `adminName()` and the AI chat prompt follow the club's settings; `localizeExamples()` swaps this group's member names in help/how-to examples for generic ones in a club. `botName` and `siteUrl` are shared and can't be changed per club.

HTTP: a request with `?g=<code>` (unknown code → 404) runs in that club's scope. Writes (and `GET /line-members`) accept `CLUB_PASSWORD` (the admin manages every club) or the club's own password (`club_info.pwHash` = SHA-256 of `<code>:<password>`, set via `POST /club-password`), see `passwordOk()`. `GET /group-config` (public fields; `adminCards` only when authed; returns `club`, `name`, `hasPassword`, `authed`, `master`), `POST /group-config` and `GET/POST /roster` work only for clubs (the main group's roster stays in `index.html`).

Site: `index.html?g=<code>` sets `CLUB_CODE`, prefixes every `localStorage` key with `club:<code>:` (so two clubs on one device don't mix), appends `g=<code>` to every `fetch` to `WORKER_URL`, empties the inline `players`, and `loadGroupSetup()` fills `players` from `/roster`, applies the club's settings (times, `GROUP.*` rules, title) and replaces `CLUB_QUESTION`/`CLUB_CHOICES` (empty choices = a password input). `setup.html?g=<code>` is the club organizer's page: password (none while the club has none; the club's, or `CLUB_PASSWORD`), club settings, roster (one by one, bulk lines, or a pasted old booking notice of `CK12345王小明123` lines), the members' site link, and the club password.

Clubs have no organizer of their own: in a club `isAdmin()` is true only for the super admin (Lynn), so AI on/off, AI usage, English-name answers etc. are hers, while `重新生通知` and `這團的連結` work for everyone in the club; `adminName()` returns 球經的管理員 there (never her name, since she may not be in the group), and `helperName()` (`organizerName`, else 負責設定的人) is who replies tell people to ask; `organizerName` also fills the help text's "有問題找〇〇". Club passwords default to a multiple-choice question: `setup.html` step 5 prefills 團主是誰？, offers the roster's names as chips to add as choices, and the password is the choice picked in 正確答案 (2–30 chars); clearing the choices switches to a typed password. It saves `clubQuestion` / `clubChoices` together with the password.

Many head cards (clubs only): `cfg().headCount` (default 2), `cfg().headPerSlot` (default 2, 1–4) and a per-day override `line_heads:<date>` = `{ count, start, per }` set by a group message that `parseHeadsCommand()` reads loosely: it must mention 人頭, not be a question, 記點 or a +/- message, and may give a count (`8個人頭`, `人頭8張`, `十個人頭`), a start time (`從19:00開始`, `7點半`; times before 12:00 read as evening by `eveningSlot()`) and a per-slot number (`一個時段排3個`, `每個時段3張`, `3個一個時段`), in any order; parts left out keep today's earlier override, else the setup page's values (`maybeHeadsCommand()`; `取消人頭` clears it and removes today's bot bans on those cards). If no rule matches but the message mentions 人頭 plus a number or a verb, `aiHeads()` asks Workers AI (`AI_HEADS_PROMPT`, always on in clubs, no `開啟AI` needed, counted by `aiRun()`) for `{ about, count, start, per, reset }`; the result is checked and run like a typed command, with the reply prefixed `🤖 我理解成「…」` (`headsCanon()`). `今天不用人頭` = count 0 for today; `今天幾個人頭？` / `人頭怎麼排` answers with `headsStatusText()`. `cfg().headAuto` (setup checkbox 每天自動排人頭卡, default true): when false, `headPlan()` returns count 0 unless today has an override, so no head cards are scheduled until someone asks; the site's `GROUP.headPick2` (true only for headAuto with 2 cards × 2 per slot) stops it picking two head cards on its own. In clubs the bot explains itself: `clubJoinGreeting()` (join message, says to type 功能), `clubHelpReply()` (checked in `handleLineCommand()` before 記點 parsing and again before `HELP_RE`): `CLUB_MENU_RE` (功能 / 說明 / 你會做什麼 / 咒語 … ) → `clubMenuText()`, a short menu that points to topic words; `CLUB_TOPICS` (報名說明 / 排名單說明 / 人頭卡說明 / 記點說明 / 禁用要幾天 / 網站說明 / AI說明 …) → `clubTopicText()`; `CLUB_ALL_RE` (全部功能) → the full `helpText()`, whose 【人頭卡】 section comes from `headsHelp()` (follows headAuto and the counts). The main group uses the same short menu and topic help (Lynn's pick 1–3 on 12-23), with main-group versions of the 人頭卡 / 網站 / AI topics; there `howToAnswer()`'s one-line tips (怎麼報名 etc.) still win, and the 網站 topic needs an explicit word like 網站說明, so a bare 網站 or 密碼 stays silent. When `headPlan()` returns a plan (override, headAuto off, or headCount ≠ 2, or headPerSlot ≠ 2), `buildNotice()` hands off to `buildMultiHeadNotice()`: head cards (today's earlier `multiHead`/`head` reused first, then least-recently-banned) go into `slots` from `start`, `per` per slot, are listed in the notice's `multiHead` and `pinned`, and are banned under the same rules as the 2-card path (not before anyone +1s, not on 不成團); cards dropped by a smaller count are unbanned (`unbanTodayNotice()`). Sign-ups then fill open slots from `firstPlayerSlot` via `openSlot()`. `setNoGame(false)` re-bans `multiHead` too, and the site's `autoArrange()` places `notice.multiHead` at their notice slots instead of picking two head cards. With headCount 2, headPerSlot 2 and no override the original code path runs unchanged. Ban days are 8 for every group: `normalizeGroupConfig()` always resets `banDays` to `DEFAULT_GROUP_CONFIG.banDays`, and the setup page has no field for it.

## Frequency Tier Logic

Players are sorted into tiers by annual attendance, each tier carrying a share weight used to proportionally divide annual court costs:

| Tier | Frequency | Default Shares |
|------|-----------|----------------|
| S | 100+/year | 10 |
| A | 50–100/year | 6 |
| B | 20–50/year | 3 |
| C | ≤20/year | 1 |

Share weights are adjustable via range sliders; costs auto-recalculate on any change.

## Editing Notes

- `index.html` is committed with **CRLF** line endings. Scripts that rewrite the file (e.g. Python, or Git Bash `sed -i`) must preserve CRLF, otherwise the whole file shows up as changed in the diff.
- `worker.js` can be unit-tested locally with Node: copy it to a `.mjs` file, `import worker from ...`, and call `worker.fetch(new Request(...), env)` with a mock `env` (`CLUB_PASSWORD` + a `Map`-backed `BALL_KV`).
- No test suite exists. To check the mobile layout, serve the folder (`python -m http.server`) and view it at phone width; headless Edge/Chrome can't shrink the window below ~500px, so wrap the page in a 375px-wide `<iframe>` when taking screenshots.

## Archive Files

`index_old.html`, `index_old20260216.html`, `index_simple_20250718.html`, and `old.html` are historical snapshots — do not modify them.
