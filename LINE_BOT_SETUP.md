# LINE 秘書設定步驟

> 8 張人頭卡不需要 bot：網站在你按「複製文字」或「分享到 LINE」時就會自動記點。bot 是給其他人臨時被記點時用的。

群組裡打「記點 卡號」，bot 就把那張卡寫進網站的 🚫 禁用卡號紀錄（今天禁用，第 8 天可再用，和網站手動新增同一規則），並在群組回一句確認。

## 群組指令

| 打這個 | bot 會做什麼 |
|---|---|
| `記點 CK17678` | 今天起禁用，回「已記點：顯德 Jerry（CK17678），12/30（週三） 可再用」 |
| `記點 CK17678 CK17658` | 一次記多張 |
| `記點 CK17678 12/21` | 指定禁用日期 |
| `取消記點 CK17678` | 刪掉這張卡還在禁用中的紀錄（記錯時用） |
| `禁用名單` | 列出目前禁用中的卡 |
| `+1`、`++`、`我也+1` | 自己報名今天（bot 不回話，網站「🙋 今天 LINE 報名」會出現） |
| `Will 也+1`、`德謙+1` | 幫網站名單裡的那個人報名 |
| `-1` | 取消自己今天的報名 |
| 登記過的貼圖 | 算 +1 |
| `報名名單` | 列出今天報名的人 |

**團主專用：** 先私訊 bot 打 `我是 CK17671` 綁定自己。

私訊 bot 打 `生通知`，它會回兩則：第一則是可以直接轉貼到群組的「麻煩14:00幫忙一起搶場地…」通知，第二則是說明。規則：
- 18:30 排兩張可用的人頭卡，挑最久沒用過的，並且當下就幫它們記點（今天再打一次會沿用同兩張，不會重複記）
- 你自己排第一個，接著是今天 +1 的人照報名順序，兩個一組排 19:00、19:30、20:00…
- 還沒對應的人、禁用中的人不會排進去，第二則會列出來
之後在群組長按某張貼圖按「回覆」，打 `算+1`，以後這張貼圖就算報名；打 `取消貼圖` 就取消。

**誰是誰：** 第一次 +1 的人，網站上會顯示他的 LINE 名字「還沒對應」，你選一次是誰按「配對」，之後 bot 就認得。`730a`、`6:30 b` 這種搶到場地的回報不算報名。

其他訊息 bot 都不回，也不會存起來。打錯卡號（網站名單裡沒有）會回「找不到」，不會記。已經在禁用中的卡再記一次，只會回它幾號可再用。

## 一、申請 LINE 官方帳號（免費）

1. 打開 LINE Official Account Manager（https://manager.line.biz），用你的 LINE 登入。
2. 建立一個新的官方帳號，名稱隨意（例如「羽球秘書」），方案用免費的「輕用量」就好。bot 只用「回覆」，回覆不算訊息額度。

## 二、開啟 Messaging API

3. 在官方帳號後台：右上「設定」→ 左邊「Messaging API」→「啟用 Messaging API」，選一個 Provider（沒有就新建一個，名字隨意）。
4. 同一個後台：「設定」→「帳號設定」→「功能切換」裡，把「加入群組或多人聊天室」改成「接受邀請」。
5. 「設定」→「回應設定」：
   - 「Webhook」打開
   - 「自動回應訊息」關掉
   - 「加入好友的歡迎訊息」可以關掉

## 三、拿兩把鑰匙，放進 Cloudflare（不要貼到聊天裡）

6. 打開 LINE Developers（https://developers.line.biz/console/），點剛剛的 Provider → 你的官方帳號 channel。
7. 「Basic settings」分頁最下面有 **Channel secret**，複製。
8. 「Messaging API」分頁最下面 **Channel access token (long-lived)** 按「Issue」，複製。
9. 到 Cloudflare → Workers → `gym-query` → Settings → Variables and Secrets → Add，類型選 **Secret**（不是 Text），新增兩個：
   - 名稱 `LINE_CHANNEL_SECRET`，值貼第 7 步的
   - 名稱 `LINE_CHANNEL_ACCESS_TOKEN`，值貼第 8 步的

## 四、更新 Worker 程式

10. 打開 GitHub 上這個分支的 `worker.js`，全部複製，貼進 Cloudflare 的 `gym-query` 編輯器，按 Deploy。（原本網站的功能都不受影響。）

## 五、接上 Webhook

11. 回到 LINE Developers →「Messaging API」分頁 → Webhook settings：
    - Webhook URL 填 `https://gym-query.linlinlailai.workers.dev/line-webhook`，按 Update
    - 按「Verify」，看到 Success 就對了
    - 「Use webhook」打開
12. 同一頁往下確認「Allow bot to join group chats」是 Enabled（如果是 Disabled，點旁邊的 Edit 會跳回第 4 步的地方）。

## 六、拉進群組、測試

13. 用手機掃「Messaging API」分頁上的 QR code 加 bot 好友，再把它邀進球友群組。群組裡大家會看到 bot 加入。
14. 先在群組打 `禁用名單` 測試，有回覆就是通了。
15. 想試記點可以挑一張卡打 `記點 卡號`，到網站 🚫 禁用卡號紀錄 看有沒有出現（會有綠色「LINE」小標籤），再打 `取消記點 卡號` 刪掉。

## 有問題時

- Verify 失敗：多半是第 9 步的 Secret 名稱打錯、類型選成 Text，或第 10 步還沒 Deploy。
- 群組打字 bot 都沒反應：檢查第 5 步「Webhook」有沒有開、第 11 步「Use webhook」有沒有開。
- 回覆裡只有卡號、沒有名字：代表 Worker 讀不到網站的球員名單，記點照樣有效，網站也會正確標紅。
