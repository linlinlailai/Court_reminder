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
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#ffc7d6">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#54294a">
<style nonce="__NONCE__">
:root{color-scheme:light dark;
--bg:light-dark(#fff1f3,#231826);--card:light-dark(#ffffff,#33253a);--ink:light-dark(#3f2138,#fbeef4);--dim:light-dark(#755a6d,#c7afc0);--line:light-dark(#f3dbe2,#4c3954);--soft:light-dark(#fde7ec,#43314b);
--top:light-dark(#ffc7d6,#54294a);--top2:light-dark(#ffb3c8,#6b355e);--ont:light-dark(#4a1c38,#ffeaf2);--ont2:light-dark(#6d3a57,#eec3d6);
--main:light-dark(#c22d63,#ff9dbd);--main2:light-dark(#97194a,#d86d92);--onm:light-dark(#ffffff,#3b0f27);
--mint:light-dark(#c4ecd9,#235746);--mint2:light-dark(#a5dfc4,#1a4536);--onmint:light-dark(#173f30,#eafff5);--net:light-dark(#ffffff,#8fd0b5);
--butter:#ffe48f;--track:light-dark(#fbd9e2,#4f3a58);
--good:light-dark(#17704a,#84e0b3);--goodb:light-dark(#d9f5e6,#1f4a3b);--bad:light-dark(#b3203f,#ffa3b1);--badb:light-dark(#ffe0e4,#5c2336);--warn:light-dark(#855000,#ffd27a);--warnb:light-dark(#ffefc2,#574018);
--s1:light-dark(#dd4a7f,#e0568a);--s2:light-dark(#2f7fd6,#3d8be0);--s3:light-dark(#e39a00,#c98a0c);--s4:light-dark(#7d5be0,#9079ea);--s5:light-dark(#12977f,#1aa08a);--s6:light-dark(#ec6f25,#dd6a2a);--s7:light-dark(#4a5fb0,#6c84d8);--s0:light-dark(#b9a6b1,#79667a)}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
html{-webkit-text-size-adjust:100%;background:var(--bg)}
body{overflow-wrap:break-word;margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 ui-rounded,"SF Pro Rounded",system-ui,-apple-system,"PingFang TC","Noto Sans TC","Microsoft JhengHei",sans-serif;overflow-x:clip}
/* 登入後整頁不捲，只有中間的 #sc 捲，分頁列是最下面一格。別改回 position:fixed：iPhone 在 App 內建瀏覽器收起鍵盤後，fixed 會卡在鍵盤的高度 */
html:has(#app:not([hidden])){background:var(--card)}
body:has(#app:not([hidden])){height:100vh;height:100dvh;overflow:hidden;display:flex;flex-direction:column}
#app{flex:1;min-height:0;position:relative;display:flex;flex-direction:column}
#sc{flex:1;min-height:0;overflow-x:hidden;overflow-y:auto;overscroll-behavior-y:contain}
#v{padding-bottom:24px}
button,input,select{font:inherit;color:inherit}
button{cursor:pointer}
:focus-visible{outline:3px solid var(--s2);outline-offset:2px}
.w{max-width:880px;margin:0 auto;padding:0 16px}
.top{flex:none;background:var(--top);padding-top:env(safe-area-inset-top,0px)}
.bar{display:flex;align-items:center;gap:8px;font-size:14px;color:var(--ont2);min-height:56px}
.bar b{font-size:16px;color:var(--ont);margin-right:auto}
.bar button{background:var(--card);border:0;color:var(--ink);border-radius:22px;min-height:44px;padding:0 16px;font-size:15px;font-weight:700}
.bar #bk{margin:0 auto 0 -4px;padding:0 14px 0 12px;white-space:nowrap}
.bar button:active{background:var(--top2)}
header{background:var(--top);color:var(--ont);border-radius:0 0 34px 34px}
header .w{display:grid;grid-template-columns:minmax(0,1fr) 112px;align-items:end;gap:6px;min-height:126px}
header .tx{align-self:center;padding:4px 0 22px}
#mas{height:120px;margin-bottom:-12px}#mas,#lm{cursor:pointer;touch-action:manipulation;-webkit-tap-highlight-color:transparent;-webkit-user-select:none;user-select:none}#lm{width:176px;margin:0 auto}#v{position:relative;z-index:1}
#mas svg{width:112px;height:132px;display:block;margin-top:-2px}
h1{font-size:clamp(25px,7vw,38px);line-height:1.2;margin:0 0 6px;font-weight:800;text-wrap:balance;word-break:keep-all;overflow-wrap:anywhere}
header p{margin:0;color:var(--ont2);font-size:15px;line-height:1.45}
h1,h2,.m,#v .b>div span:first-child{min-width:0;overflow-wrap:anywhere;white-space:normal}
h2{font-size:20px;line-height:1.3;margin:0 0 8px;font-weight:800}
h3{font-size:16px;margin:20px 0 6px}
.card{background:var(--card);border-radius:26px;padding:18px 16px;margin:14px 0}
.card>:last-child{margin-bottom:0}
.card>.row:first-child,.card>.pr:first-child,.card>.mr:first-child{padding-top:0}
.seg{display:flex;background:var(--track);border-radius:26px;padding:4px;margin:18px 0 4px}
.seg button{flex:1;border:0;background:none;border-radius:22px;min-height:44px;color:var(--dim);font-weight:700}
.seg button[aria-pressed=true]{background:var(--card);color:var(--ink);box-shadow:0 2px 0 var(--line)}
nav{flex:none;position:relative;background:var(--card);border-radius:26px 26px 0 0;box-shadow:0 -2px 0 var(--line);padding-bottom:env(safe-area-inset-bottom,0px);z-index:5}
nav div{max-width:880px;margin:0 auto;display:grid;grid-template-columns:repeat(5,1fr);padding:0 6px}
nav a{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:1px;min-height:68px;font-size:13px;color:var(--dim);text-decoration:none}
nav a svg{width:52px;height:32px;padding:4px 14px;border-radius:16px;fill:none;stroke:currentColor;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}
nav a[aria-current]{color:var(--ink);font-weight:800}
nav a[aria-current] svg{background:var(--top);color:var(--ont)}
.gh{display:grid;grid-template-columns:92px minmax(0,1fr);align-items:center;gap:4px 14px;margin-bottom:14px}
.gh h2{margin:0 0 6px;font-size:21px}
.ring{position:relative;display:block}
.ring svg{display:block;width:100%;height:auto}
.ring span{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;font-size:13px;color:var(--dim);line-height:1.15;text-align:center}
.ring b{font-size:30px;line-height:1;color:var(--ink);font-weight:800}
.st{display:inline-flex;align-items:center;gap:5px;font-weight:800;font-size:15px;border-radius:16px;padding:4px 12px 4px 8px;background:var(--soft);color:var(--dim)}
.st svg,.k svg,.sl time small svg{width:16px;height:16px;flex:none;fill:none;stroke:currentColor;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.st.ok,.k.ok{color:var(--good);background:var(--goodb)}.st.no,.k.no{color:var(--bad);background:var(--badb)}.st.mid,.k.mid{color:var(--warn);background:var(--warnb)}
.court{background:var(--mint);color:var(--onmint);padding:8px;border-radius:20px}
.court div.in{border:2px solid var(--net);border-radius:14px;overflow:hidden}
.sl{display:grid;grid-template-columns:66px 1fr;border-top:2px solid var(--net)}
.sl:first-child{border-top:0}
.sl time{padding:12px 0 8px 10px;font-weight:800;font-variant-numeric:tabular-nums;background:var(--mint2)}
.sl time small{display:block;font-weight:600;font-size:13px}
.sl time small.g{display:flex;align-items:flex-start;gap:3px;font-weight:800;font-size:14px;line-height:1.3;padding-right:4px}
.sl time small.g svg{width:15px;height:15px;margin-top:2px}
.ot{display:flex;align-items:center;gap:8px;margin-top:10px;font-weight:700}.ot select{flex:1;min-height:44px;font:inherit;border-radius:12px;padding:0 10px;border:2px solid var(--line);background:var(--card);color:var(--ink)}
.sl time small.gm{font-size:13px;font-weight:700;white-space:nowrap}
.sl .ps{display:grid;grid-template-columns:1fr 1fr;border-left:2px solid var(--net);gap:4px;padding:4px}
.sl a{color:var(--ink);background:var(--card);border-radius:12px;text-decoration:none;padding:9px 10px;min-height:44px;overflow-wrap:anywhere;font-weight:600;line-height:1.35}
.sl a small{display:block;font-size:13px;font-weight:600;color:var(--warn);line-height:1.3}
.sl a.x{text-decoration:line-through;color:var(--dim);background:none;border:2px dashed var(--net);padding:7px 8px}
.sl a.x small{display:inline-block;width:100%;color:inherit}
.empty{background:var(--soft);border-radius:18px;padding:14px 16px;color:var(--dim);margin:10px 0}
.nap{display:flex;align-items:center;gap:12px}
.nap svg{width:58px;height:66px;flex:none}
.alert{background:var(--badb);color:var(--ink);border-radius:18px;padding:12px 14px;margin:14px 0;font-size:15px}
.alert b{color:var(--bad)}
details{border-top:2px dotted var(--line);margin-top:10px}
summary{min-height:48px;display:flex;align-items:center;cursor:pointer;font-weight:700;list-style:none}
summary::-webkit-details-marker{display:none}
summary::after{content:"";width:9px;height:9px;border-right:3px solid var(--main);border-bottom:3px solid var(--main);border-radius:2px;transform:rotate(45deg);margin:0 6px 4px auto}
details[open] summary::after{transform:rotate(-135deg);margin-bottom:-4px}
.row{display:flex;gap:10px;align-items:center;padding:10px 0;border-top:2px dotted var(--line);color:inherit;text-decoration:none;min-height:48px}
.row:first-child,h2+.row{border-top:0}
.row time{flex:none;width:46px;color:var(--dim);font-variant-numeric:tabular-nums;font-size:14px}
.row .m{flex:1;overflow-wrap:anywhere}
.fm label{display:block;margin-top:12px;font-weight:700}.fm input,.fm select{width:100%;min-height:48px;margin-top:4px;border:2px solid var(--line);border-radius:18px;background:var(--card);color:inherit;padding:0 14px;font-size:16px;font-weight:400}.fm small{display:block;font-weight:400;color:var(--dim);font-size:14px}
.row small,.sub{color:var(--dim);font-size:14px}
.sub{margin:10px 0}
.row .e{flex:none;max-width:38%;text-align:right;font-size:14px;color:var(--dim)}
.out{color:var(--warn);font-weight:700}
.av{flex:none;width:42px;height:42px;border-radius:21px;background:var(--soft);display:flex;align-items:center;justify-content:center;font-weight:800;color:var(--ink)}
.av.t{background:var(--butter);color:#4d3500}
.pb{display:block;height:10px;border-radius:5px;background:var(--track);margin-top:5px;overflow:hidden}
.pb i{display:block;height:100%;border-radius:5px;background:var(--s1)}
.f{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:18px 0 6px}
.f .all{grid-column:1/-1}
.f select,.f input,.login input,.pr select{width:100%;min-height:48px;border:2px solid var(--line);border-radius:18px;background:var(--card);padding:0 14px;font-size:16px}
.dayn{display:grid;grid-template-columns:48px 1fr 48px;gap:8px}
.dayn button{min-height:48px;border:0;border-radius:24px;background:var(--card);font-weight:800;font-size:20px;box-shadow:0 3px 0 var(--line)}
.dayn button:disabled{opacity:.45}
.btn{min-height:46px;padding:0 18px;border:0;border-radius:23px;background:var(--soft);font-weight:700;box-shadow:0 3px 0 var(--track)}
.btn:active{transform:translateY(3px);box-shadow:none}
.k{display:inline-flex;align-items:center;gap:4px;font-weight:800;font-size:14px;border-radius:13px;padding:2px 10px 2px 7px;background:var(--soft);margin-right:2px;white-space:nowrap}
.tag{font-size:13px;color:var(--dim);white-space:nowrap}
.hero{display:grid;grid-template-columns:148px minmax(0,1fr);gap:16px;align-items:center}
.hero .ring b{font-size:36px}
.hero p{margin:0 0 8px}
.hero p b{display:block;font-size:26px;line-height:1.15}
.hero p.sub{margin:0}
.dial{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:14px 0 4px;text-align:center}
.dial .ring b{font-size:18px}
.dial strong{display:block;margin-top:4px;font-size:15px}
.dial small{display:block;font-size:13px;color:var(--dim);line-height:1.35;font-variant-numeric:tabular-nums}
.plot{position:relative;padding-left:46px;margin-top:14px}
.plot>hr{position:absolute;left:46px;right:0;border:0;border-top:1px solid var(--line);margin:0}
.plot>span{position:absolute;left:0;width:40px;text-align:right;transform:translateY(-50%);font-size:13px;color:var(--dim);font-variant-numeric:tabular-nums}
.plot>hr.lim{border-top:2px dashed var(--dim);z-index:1;pointer-events:none}
.plot>em{position:absolute;right:0;font-style:normal;font-size:13px;color:var(--dim);background:var(--card);padding:0 4px;transform:translateY(-100%);line-height:1.3;border-radius:6px}
.cols{position:relative;display:flex;align-items:flex-end;gap:3px;height:176px;border-bottom:2px solid var(--line)}
.cols button{flex:1;height:100%;border:0;background:none;padding:0;display:flex;flex-direction:column-reverse;gap:2px;border-radius:8px 8px 0 0}
.cols button i{display:block;width:100%;max-width:20px;margin:0 auto;min-height:3px;border-radius:3px}
.cols button i:last-child{border-radius:8px 8px 3px 3px}
.cols button[aria-pressed=true]{background:var(--soft)}
.cols.h{height:104px}
.xl{display:flex;gap:3px;font-size:13px;color:var(--dim);margin-top:4px}
.xl span{flex:1;display:flex;justify-content:center;white-space:nowrap;overflow:visible}
.xl span:last-child{justify-content:flex-end}
.lg{display:flex;flex-wrap:wrap;gap:4px 16px;font-size:14px;margin:12px 0}
.lg i,.sw{display:inline-block;width:13px;height:13px;border-radius:7px;margin-right:6px;vertical-align:-1px}
.read{font-size:14px;min-height:22px;margin:10px 0 0;background:var(--soft);border-radius:14px;padding:8px 12px}
.b{padding:7px 0}
.b div{display:flex;justify-content:space-between;gap:10px;font-size:15px}
.b div span:last-child{flex:none;color:var(--dim);font-variant-numeric:tabular-nums;white-space:nowrap;font-size:14px}
.b .pb{height:12px;border-radius:6px}.b .pb i{border-radius:6px}
.nums{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:18px 0 14px}
.nums div{background:var(--card);border-radius:20px;padding:12px 6px;text-align:center}
.nums b{display:block;font-size:25px;line-height:1.15;font-weight:800}
.nums span{font-size:14px;color:var(--dim)}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px;font-variant-numeric:tabular-nums}
th,td{text-align:right;padding:8px 6px;border-bottom:1px solid var(--line);white-space:nowrap}
th:first-child,td:first-child{text-align:left;white-space:normal;overflow-wrap:anywhere}
th{color:var(--dim);font-weight:700}
.mt th:first-child,.mt td:first-child{min-width:8.5em}
.login{min-height:100vh;min-height:100dvh;background:var(--top);color:var(--ont);padding:max(36px,8vh) 24px 24px}
.login>*{max-width:380px;margin-left:auto;margin-right:auto}
.login svg{display:block;width:176px;height:200px;margin:0 auto -14px;position:relative}
.login .box{background:var(--card);color:var(--ink);border-radius:30px;padding:26px 20px 14px}
.login h1{text-align:center;font-size:30px}
.login label{display:block;font-weight:700;margin:14px 0 6px}
.login .btn{width:100%;margin-top:14px;min-height:52px}
.ver{margin:0;text-align:center;font-size:13px;color:var(--dim)}
.msg{color:var(--bad);min-height:24px;margin:10px 0}
dialog{border:0;border-radius:28px;padding:22px 20px;width:min(420px,calc(100vw - 32px));background:var(--card);color:var(--ink)}
dialog::backdrop{background:#2a1022a6}
dialog h2{margin:0 0 6px}
dialog p{margin:0 0 4px;white-space:pre-line;overflow-wrap:anywhere}
dialog textarea{width:100%;min-height:92px;border:2px solid var(--line);border-radius:18px;background:var(--card);color:inherit;padding:10px 14px;font:inherit;font-size:16px;margin-top:8px}
.act{display:flex;gap:10px;margin-top:14px}
.act .btn{flex:1;min-height:50px}
.btn.go{background:var(--main);color:var(--onm);box-shadow:0 3px 0 var(--main2)}
.btn.del{background:var(--bad);color:var(--card);box-shadow:0 3px 0 var(--badb)}
.btn:disabled{opacity:.5}
.btn.go:active,.btn.del:active{box-shadow:none}
.ts{display:grid;grid-template-columns:repeat(3,1fr);gap:10px 8px;margin-top:12px}
.lk{display:flex;align-items:center;justify-content:space-between;min-height:50px;padding:0 16px;margin-top:12px;border-radius:25px;background:var(--soft);color:inherit;text-decoration:none;font-weight:700}
.lk::after{content:"";width:9px;height:9px;border-right:3px solid var(--main);border-top:3px solid var(--main);border-radius:2px;transform:rotate(45deg);margin-right:3px;flex:none}
.lk.go{background:var(--main);color:var(--onm);box-shadow:0 3px 0 var(--main2)}.lk.y{background:var(--butter);color:#4d3500;box-shadow:0 3px 0 #e0bd55;margin:14px 0}
.lk.go::after,.lk.y::after{border-color:currentColor}
.lk:active{transform:translateY(3px);box-shadow:none}
.ln{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:10px 8px;margin-top:12px}
.ln a{display:flex;align-items:center;gap:8px;min-height:48px;padding:0 16px;border-radius:24px;background:var(--soft);box-shadow:0 3px 0 var(--track);color:inherit;text-decoration:none;font-weight:700}
.ln a:active{transform:translateY(3px);box-shadow:none}
.ln a svg{width:18px;height:18px;margin-left:auto;flex:none;fill:none;stroke:var(--main);stroke-width:2.6;stroke-linecap:round;stroke-linejoin:round}
.ln .btn{min-height:48px}
dialog .nt.sel{-webkit-user-select:all;user-select:all}
.tri{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.tri button{display:flex;flex-direction:column;align-items:center;gap:7px;border:0;border-radius:20px;background:var(--soft);padding:12px 4px 10px;font-weight:700;font-size:15px;line-height:1.3}
.tri button i{width:60px;height:36px;border-radius:18px;background:var(--s0);position:relative}
.tri button i::after{content:"";position:absolute;left:4px;top:4px;width:28px;height:28px;border-radius:14px;background:#fff}
.tri button[aria-checked=true] i{background:var(--main)}.tri button[aria-checked=true] i::after{left:28px}
.tri small{font-size:14px;color:var(--dim)}.tri button[aria-checked=true] small{color:var(--main);font-weight:800}
.mr{display:flex;align-items:center;gap:8px;padding:10px 0;border-top:2px dotted var(--line)}
.mr:first-child{border-top:0}
.mr .m{flex:1;overflow-wrap:anywhere}
.mr small{color:var(--dim);font-size:14px;display:block}
.mr .btn{flex:none;min-height:44px;padding:0 13px;font-size:15px}
.tg{flex:none;width:60px;height:36px;border:0;border-radius:18px;background:var(--s0);position:relative;padding:0}
.tg::before{content:"";position:absolute;inset:-6px}
.tg::after{content:"";position:absolute;left:4px;top:4px;width:28px;height:28px;border-radius:14px;background:#fff}
.tg[aria-checked=true]{background:var(--main)}
.tg[aria-checked=true]::after{left:28px}
.ch{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}
.ch button{border:2px solid var(--line);border-radius:23px;background:var(--card);min-height:46px;padding:0 14px;font-weight:600}
.ch button small{color:var(--dim);font-size:13px;margin-left:4px}
.ch button[aria-pressed=true]{background:var(--main);border-color:var(--main);color:var(--onm)}
.ch button[aria-pressed=true] small{color:inherit}
dialog .nt.fxw{background:#8cabd9;white-space:normal;display:flex;justify-content:center;padding:14px 10px}
dialog .nt{font-size:15px;line-height:1.5;white-space:pre-line;overflow-wrap:anywhere;max-height:48vh;overflow:auto;background:var(--soft);border-radius:18px;padding:12px 14px;margin-top:10px}
.pr{display:grid;grid-template-columns:44px 1fr;gap:6px 12px;align-items:center;padding:12px 0;border-top:2px dotted var(--line)}
.pr:first-child{border-top:0}
.pr .pic{width:44px;height:44px;border-radius:22px;background:var(--soft);display:flex;align-items:center;justify-content:center;font-weight:800;overflow:hidden}
.pr .pic img{width:100%;height:100%;object-fit:cover}
.cu{align-items:center}.cu .row{flex:1;min-width:0;border:0}
.sk{display:grid;grid-template-columns:96px 1fr;gap:12px;align-items:center;padding:14px 0;border-top:2px dotted var(--line)}
.sk:first-child{border-top:0}
.si{width:96px;min-height:96px;border-radius:20px;background:var(--soft);display:flex;align-items:center;justify-content:center;text-align:center;overflow:hidden}
.si img{width:88px;height:88px;object-fit:contain}
.sg{display:grid;gap:6px;min-width:0}
.sg label{display:grid;grid-template-columns:1fr 96px;gap:8px;align-items:center;min-width:0}
.sg label span{min-width:0;overflow-wrap:anywhere;font-weight:700}
.sg select{width:100%;min-height:46px;border:2px solid var(--line);border-radius:18px;background:var(--card);padding:0 10px;font-size:16px}
.sb{display:block;width:120px;height:120px;object-fit:contain;margin:0 auto 8px}
.pr select,.pr .btn{grid-column:2}
.pr .btn{justify-self:start}
.stick{position:sticky;bottom:0;padding:8px 0 10px;background:var(--card);z-index:3}
.stick .btn{width:100%;min-height:50px}
#toast{position:absolute;left:12px;right:12px;bottom:calc(80px + env(safe-area-inset-bottom,0px));z-index:7;max-width:560px;margin:0 auto;background:var(--ink);color:var(--bg);border-radius:24px;padding:6px 8px 6px 18px;display:flex;align-items:center;gap:8px;white-space:pre-line;font-size:15px}
#toast span{flex:1;padding:6px 0;overflow-wrap:anywhere}
#toast #tu{background:var(--bg);color:var(--ink);border-radius:22px;padding:0 16px}
#toast button{border:0;background:none;min-width:44px;min-height:44px;font-weight:800;color:inherit}
.demo{background:var(--butter);color:#4d3500;text-align:center;font-size:14px;font-weight:700;padding:7px 12px}
[hidden]{display:none!important}
@media(max-width:350px){.gh{grid-template-columns:78px minmax(0,1fr)}.hero{grid-template-columns:116px minmax(0,1fr)}.dial{grid-template-columns:repeat(2,minmax(0,1fr))}.dial .ring{max-width:96px;margin:0 auto}}
@media(min-width:700px){.f{grid-template-columns:1fr 1fr 1fr}.nums{grid-template-columns:repeat(6,minmax(0,1fr))}.dial .ring{max-width:110px;margin:0 auto}}
.bob{animation:bob 9s ease-in-out .5s infinite;transform-origin:50% 100%}.bob .ey{animation:wink 5.5s step-end infinite}.bob .eb{animation:lid 5.5s step-end infinite}.still .bob,.still .bob *{animation-play-state:paused}@keyframes bob{0%, 32%, 64%, 90%, 100%{transform:translateY(0) rotate(0) scale(1, 1)}8%, 40%{transform:translateY(-4px) rotate(-6deg) scale(1, 1)}24%, 56%{transform:translateY(-4px) rotate(6deg) scale(1, 1)}16%, 48%{transform:translateY(1px) rotate(0) scale(1.02, .97)}71%{transform:translateY(0) rotate(0) scale(1.08, .88)}78%{transform:translateY(-17px) rotate(0) scale(.96, 1.06)}85%{transform:translateY(0) rotate(0) scale(1.06, .92)}} @keyframes wink{0%, 100%{opacity:1}40%, 90%{opacity:0}48%, 98%{opacity:1}} @keyframes lid{0%, 100%{opacity:0}40%, 90%{opacity:1}48%, 98%{opacity:0}}
</style>
</head>
<body>
<div id="demo" class="demo" hidden>預覽：名字、數字都是假資料</div>
<div id="login" class="login" hidden>
<div id="lm" aria-hidden="true"></div>
<form id="loginForm" class="box"><h1>球經後台</h1><label for="pw">後台密碼</label><input id="pw" type="password" autocomplete="current-password" required>
<button class="btn go" type="submit">進入</button><p class="msg" id="loginMsg" role="alert"></p><p class="ver">版本 __VER__</p></form>
</div>
<div id="app" hidden>
<div class="top"><div class="w bar"><button id="bk" type="button" hidden></button><b id="nm">球經後台</b><span id="at"></span><button id="re" type="button">更新</button></div></div>
<div id="sc">
<header><div class="w"><div class="tx"><h1 id="t"></h1><p id="s"></p></div><div id="mas" aria-hidden="true"></div></div></header>
<main class="w" id="v"></main>
</div>
<nav aria-label="分頁"><div>
<a href="#groups"><svg viewBox="0 0 24 24"><path d="M4 3h16v18H4zM4 12h16M12 3v6M12 15v6M4 9h16M4 15h16"/></svg>球團</a>
<a href="#timeline"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></svg>時間軸</a>
<a href="#people"><svg viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21c1-5 4-7 8-7s7 2 8 7"/></svg>個人</a>
<a href="#ai"><svg viewBox="0 0 24 24"><path d="M5 20V11M12 20V4M19 20v-6"/></svg>AI</a>
<a href="#system"><svg viewBox="0 0 24 24"><path d="M3 12h4l3-7 4 14 3-7h4"/></svg>系統</a>
</div></nav>
<div id="toast" role="status" hidden><span id="tm"></span><button id="tu" type="button" hidden>復原</button><button id="tx" type="button">好</button></div>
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
// 這一頁的版本。資料帶回來的版本不一樣，就是上線了新版：手上沒事時自己重新載入，留在同一頁
const VER = '__VER__';
let newer = '';
const busy = () => $('dlg').open || st.pick.length > 0 || (document.activeElement && /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName));
const box = (k, v) => { try { if (v === undefined) return sessionStorage.getItem(k); if (v === null) sessionStorage.removeItem(k); else sessionStorage.setItem(k, v); } catch (e) {} return null; };
function seen(v) { if (!demo && v && v !== VER) { newer = v; swap(); } }
function swap(moved) {
    const [v, at] = String(box('qjv') || '').split(' ');
    if (!newer || busy() || (v === newer && Date.now() - at < 300e3)) return false; // 同一版五分鐘內只試一次，免得一直重新載入
    box('qjv', newer + ' ' + Date.now()); box('qjs', moved ? null : JSON.stringify({ hash: location.hash, st, y: $('sc').scrollTop })); // moved：正要換頁，舊頁的篩選不用帶過去
    location.reload();
    return true;
}

async function api(name, q, fresh) {
    if (demo) return demo(name, q || {});
    const p = new URLSearchParams(q || {});
    if (fresh) p.set('fresh', '1');
    const r = await fetch('/admin/api/' + name + '?' + p, { cache: 'no-store', credentials: 'same-origin' });
    const j = await r.json().catch(() => ({}));
    if (r.status === 401) { showLogin(); return null; }
    seen(j.v);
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
function toast(t, id, what) { $('tm').textContent = t || ''; $('toast').hidden = !t; $('tu').hidden = !id; $('tu').onclick = () => undo(id, what); }
// 復原剛剛改的那一步。後來有人動過同一份資料，伺服器會說不行
const undo = (id, t) => ask({ title: '復原這一步？', body: t, yes: '復原', no: '不用', run: () => post({ act: 'undo', id }) });
// 改完：其他頁留著的資料都算舊的，這一頁重新讀
async function changed(t, id, what) { toast(t, id, what); for (const s of snaps.values()) s.old = true; await load(false, true); }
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
        dl.close(); await changed(r.text, r.undo, r.undoText); swap();
    };
    if (!dl.open) dl.showModal();
}
function showLogin() { toast(''); snaps.clear(); data = null; $('v').innerHTML = ''; $('app').hidden = true; $('login').hidden = false; $('lm').innerHTML = '<div class="bob">' + mascot('happy', 'racket') + '</div>'; $('pw').focus(); }
// 球經的小角色：一顆原創的羽球小學妹（羽毛是頭髮、球頭是臉）。mood：happy 開心、wait 等人、nap 睡著、oops 糟糕、work 做事
const mascot = (mood, prop) => {
    const o = '#6d3556', fe = (a, c) => '<path transform="rotate(' + a + ' 60 78)" d="M52 74C46 50 47 24 60 11c13 13 14 39 8 63z" fill="' + c + '" stroke="' + o + '" stroke-width="2.4" stroke-linejoin="round"/><path transform="rotate(' + a + ' 60 78)" d="M60 24v44" stroke="#e9b9ca" stroke-width="2" stroke-linecap="round"/>';
    const eye = { happy: '<path d="M43 91q5-7 10 0M67 91q5-7 10 0"/>', nap: '<path d="M43 89q5 5 10 0M67 89q5 5 10 0"/>', oops: '<path d="M44 86l8 4-8 4M76 86l-8 4 8 4"/>' }[mood] || '<g fill="' + o + '" stroke="none"><ellipse cx="48" cy="90" rx="4" ry="5"/><ellipse cx="72" cy="90" rx="4" ry="5"/></g><g fill="#fff" stroke="none"><circle cx="' + (mood === 'wait' ? 50 : 49.5) + '" cy="88" r="1.6"/><circle cx="' + (mood === 'wait' ? 74 : 73.5) + '" cy="88" r="1.6"/></g>';
    const mouth = { happy: '<path d="M54 96q6 9 12 0z" fill="#d9466f"/>', nap: '<circle cx="60" cy="99" r="2.4" fill="#d9466f"/>', oops: '<path d="M55 101q5-6 10 0"/>', wait: '<path d="M57 99q3-3 6 0"/>' }[mood] || '<path d="M55 97q5 5 10 0"/>';
    const thing = {
        list: '<g transform="rotate(9 98 104)"><rect x="86" y="88" width="25" height="32" rx="5" fill="#ffe48f"/><path d="M93 88h11" stroke-width="6"/><path d="M91 99l2 2 4-4M101 99h5M91 109l2 2 4-4M101 109h5" stroke-width="2"/></g>',
        flag: '<path d="M99 120V78"/><path d="M99 78c8-5 11 4 19-1v17c-8 5-11-4-19 1z" fill="#8fdcb8"/>',
        racket: '<path d="M96 122l4-22" stroke-width="4"/><ellipse cx="103" cy="84" rx="12" ry="16" transform="rotate(10 103 84)" fill="#fff"/><path d="M97 74l-3 19M104 71l-4 27M110 74l-4 21M93 80l21 4M92 88l21 4" stroke-width="1.3" stroke="#d77d9d"/>',
        zz: '<path d="M94 64h9l-9 10h9M108 48h7l-7 8h7" stroke-width="2.6"/>',
    }[prop] || '';
    return '<svg viewBox="0 0 120 140" fill="none" stroke="' + o + '" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">' +
        fe(-44, '#ffeef3') + fe(44, '#ffd3e0') + fe(-23, '#fff7f9') + fe(23, '#ffe1ea') + fe(0, '#ffffff') +
        '<path d="M50 124v8M70 124v8" stroke-width="5"/><path d="M34 106q-10 3-13 11" stroke-width="5"/>' + (thing && prop !== 'zz' ? '<path d="M86 106q8 1 11 5" stroke-width="5"/>' : '<path d="M86 106q10 3 13 11" stroke-width="5"/>') +
        '<path d="M28 82c0-9 6-14 14-14h36c8 0 14 5 14 14v12c0 19-14 32-32 32S28 113 28 94z" fill="#fff3d6"/><path d="M89 84c1 20-10 36-30 39 21 3 33-11 33-29 0-5-1-8-3-10z" fill="#f7dcae" stroke="none"/><path d="M28 82c0-9 6-14 14-14h36c8 0 14 5 14 14v12c0 19-14 32-32 32S28 113 28 94z"/>' +
        '<path d="M33 66h54a5 5 0 0 1 0 11H33a5 5 0 0 1 0-11z" fill="#ee6a94"/><g fill="#ffd0de"><path d="M82 71l-10-8c-3 5-3 11 0 16zM82 71l10-8c3 5 3 11 0 16z"/><circle cx="82" cy="71" r="4" fill="#ee6a94"/></g>' +
        '<g fill="#ffb1c4" stroke="none"><ellipse cx="40" cy="99" rx="5.5" ry="3.6"/><ellipse cx="80" cy="99" rx="5.5" ry="3.6"/></g>' + (mood === 'nap' || mood === 'oops' ? eye : '<g class="ey">' + eye + '</g><path class="eb" d="M43 90h10M67 90h10" opacity="0"/>') + mouth + thing + '</svg>';
};
const ICON = { ok: '<path d="M4 12l5 6L20 6"/>', no: '<path d="M6 6l12 12M18 6L6 18"/>', mid: '<path d="M12 6v6l4 3M12 3a9 9 0 1 0 .1 0"/>', plus: '<path d="M12 5v14M5 12h14"/>', minus: '<path d="M5 12h14"/>', move: '<path d="M4 9h15l-4-4M20 15H5l4 4"/>', list: '<path d="M8 6h12M8 12h12M8 18h12M4 6h.1M4 12h.1M4 18h.1"/>', dot: '<path d="M12 7v6M12 17h.1"/>', set: '<path d="M4 8h9M19 8h1M4 16h1M11 16h9M16 5v6M8 13v6"/>', nap: '<path d="M6 6h12L6 18h12"/>', open: '<path d="M13 5h6v6M19 5l-9 9M10 6H6v12h12v-4"/>' };
const ico = k => '<svg viewBox="0 0 24 24" aria-hidden="true">' + (ICON[k] || ICON.dot) + '</svg>';
// 進度環：一整圈是 100%。cut 切成幾格（成團用），tick 是要標的位置（0 到 1）
const ring = (v, big, small, o) => {
    const c = Object.assign({ color: 'var(--s1)', cut: 0, tick: 0, w: 11 }, o), R = 50 - c.w / 2 - 1, L = 1000, f = Math.max(0, Math.min(1, v));
    const arc = (from, len, col) => len <= 0 ? '' : '<circle cx="50" cy="50" r="' + R + '" fill="none" stroke="' + col + '" stroke-width="' + c.w + '" stroke-linecap="round" pathLength="' + L + '" stroke-dasharray="' + len + ' ' + (L - len) + '" stroke-dashoffset="' + -from + '" transform="rotate(-90 50 50)"/>';
    const cap = c.w / (2 * Math.PI * R) * L; let s = '';
    if (c.cut) { const seg = L / c.cut, len = seg - cap - 18; for (let i = 0; i < c.cut; i++) s += arc(i * seg + cap / 2 + 9, len, i < Math.round(f * c.cut) ? c.color : 'var(--track)'); }
    else { s = '<circle cx="50" cy="50" r="' + R + '" fill="none" stroke="var(--track)" stroke-width="' + c.w + '"/>' + (f ? arc(0, f >= 0.995 ? L : Math.max(1, f * L - cap / 2), c.color) : ''); }
    if (c.tick) { const a = c.tick * 2 * Math.PI, p = r => (50 + r * Math.sin(a)).toFixed(1) + ' ' + (50 - r * Math.cos(a)).toFixed(1); s += '<path d="M' + p(R - c.w / 2 - 2) + 'L' + p(R + c.w / 2 + 1) + '" stroke="var(--ink)" stroke-width="2.4" stroke-linecap="round"/>'; }
    return '<span class="ring"><svg viewBox="0 0 100 100" aria-hidden="true">' + s + '</svg><span><b>' + h(big) + '</b>' + (small ? h(small) : '') + '</span></span>';
};
let face = '';
function head(t, s, mood, prop) {
    $('t').textContent = String(t).replace(/(\d) /g, '$1\u00a0'); $('s').textContent = s || '';
    const k = (mood || 'work') + (prop || ''); if (k !== face) { face = k; $('mas').innerHTML = '<div class="bob">' + mascot(mood || 'work', prop) + '</div>'; }
}
// 複製：iPhone 要在點下去的當下做。瀏覽器不讓用就換舊方法，再不行就把連結顯示出來給人長按
function copyOld(t) {
    const a = document.createElement('textarea'); a.value = t; a.readOnly = true; a.style.cssText = 'position:fixed;top:0;left:0;opacity:0;font-size:16px';
    document.body.append(a); a.focus({ preventScroll: true }); a.select(); a.setSelectionRange(0, t.length);
    let ok = false; try { ok = document.execCommand('copy'); } catch (e) {}
    a.remove(); return ok;
}
async function copy(t, nm, note) {
    let ok = false;
    try { await navigator.clipboard.writeText(t); ok = true; } catch (e) { ok = copyOld(t); }
    if (ok) toast(nm + '複製好了' + (note ? '，' + note : ''));
    else ask({ title: nm, body: '這個瀏覽器不讓我直接複製，長按下面的連結再選「拷貝」。', html: '<div class="nt sel">' + h(t) + '</div>', no: '好' });
}
// 一團的網站和設定頁：開新分頁，後台留著
const linkRows = (g, i) => '<div class="ln">' + [['site', '打開網站'], ['setup', '打開設定頁']].filter(x => g.links && g.links[x[0]]).map(x => '<a href="' + h(g.links[x[0]]) + '" target="_blank" rel="noopener noreferrer" aria-label="' + h(g.name) + '，' + x[1] + '，開新分頁">' + x[1] + ico('open') + '</a><button class="btn" type="button" data-cp="' + i + '" data-k="' + x[0] + '" aria-label="複製' + h(g.name) + (x[0] === 'site' ? '的網站' : '的設定頁') + '連結">複製</button>').join('') + '</div>';
const nap = t => '<div class="empty nap">' + mascot('nap') + '<span>' + t + '</span></div>';
// 每個 h2 和它下面的東西收進同一張圓角卡片
const undoWord = m => m.s === 'ignored' ? '改回沒配對' : '取消配對';
// 預覽頁用的假貼圖
const skDemo = s => 'data:image/svg+xml,' + encodeURIComponent(mascot(['happy', 'work', 'wait', 'nap'][s % 4], ['racket', 'flag', 'zz', 'list'][s % 4]).replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"'));
function cards() {
    let box = null;
    for (const n of [...$('v').childNodes]) {
        if (n.nodeName === 'H2') { box = document.createElement('section'); box.className = 'card'; n.before(box); }
        else if (n.nodeName === 'SECTION' || (n.classList && (n.classList.contains('seg') || n.classList.contains('lo')))) { box = null; continue; }
        if (box) box.append(n);
    }
}
const person = (key, name, extra) => '<a class="' + (extra || '') + '" href="#p-' + h(key) + '">' + h(name) + '</a>';
const bars = (rows, max, color) => rows.length ? rows.map(r => '<div class="b"><div><span>' + h(r[0]) + '</span><span>' + h(r[2]) + '</span></div><span class="pb"><i style="width:' + (max ? Math.max(2, r[1] / max * 100) : 0) + '%;background:' + (r[3] || color || 'var(--s1)') + '"></i></span></div>').join('') : '<p class="empty">還沒有紀錄</p>';
const seg = (id, items, cur) => '<div class="seg" role="group" id="' + id + '">' + items.map((x, i) => '<button type="button" data-i="' + i + '" aria-pressed="' + (i === cur) + '">' + h(x) + '</button>').join('') + '</div>';
const sw = (id, nm, on, what) => '<div class="mr"><span class="m"><b>' + h(nm) + '</b><small>' + h(what) + '</small></span><button class="tg" type="button" role="switch" id="' + id + '" aria-label="' + h(nm) + '" aria-checked="' + on + '"></button></div>';
const onSeg = (id, fn) => $(id).querySelectorAll('button').forEach(b => { b.onclick = () => fn(Number(b.dataset.i)); });

// 備份：先拿 KV 的，再一段一段拿時間軸的紀錄，組成一個檔案。存檔要另外按一次，iPhone 才肯開分享視窗
function backup() {
    ask({ title: '做一份備份？', body: '檔案裡有大家的卡號、身分證末三碼和 LINE 帳號，存在自己的地方就好，不要傳到群組。\n不含密碼和聊天內容。', yes: '開始', no: '先不要', run: async () => {
        const r = await post({ act: 'backup' });
        if (!r) return null;
        if (!r.ok) return r;
        const f = r.data;
        try {
            f.records = {};
            for (const t of ['ev', 'su', 'nt', 'ai']) {
                f.records[t] = [];
                for (let after = 0, more = true; more;) {
                    const p = await api('backup', { t, after });
                    if (!p) return null;
                    for (const x of p.rows) { after = x._r; delete x._r; f.records[t].push(x); }
                    more = p.more;
                }
            }
        } catch (e) { return { ok: false, text: '時間軸的紀錄沒有拿完，再按一次「開始」' }; }
        const d = new Date(Date.parse(f.at)), nm = '球經備份-' + dOf(d.getTime()) + '-' + hm(d.getTime()).replace(':', '') + '.json';
        const file = new File([JSON.stringify(f)], nm, { type: 'application/json' }), kb = Math.max(1, Math.round(file.size / 1024));
        ask({ title: '備份好了，把它存起來', body: nm + '\n' + num(f.count) + ' 筆資料、' + num(f.records.ev.length) + ' 筆時間軸，' + num(kb) + ' KB。\n這次用掉 ' + r.lists + ' 次「列清單」，一天有 1,000 次。', yes: '存檔', no: '不存', run: () => save(file) });
        return null;
    } });
}
async function save(file) {
    if (demo) return { ok: true, text: '這是預覽，不會真的存檔。上線後會問你要存到哪' };
    if (matchMedia('(pointer: coarse)').matches && navigator.canShare && navigator.canShare({ files: [file] })) {
        try { await navigator.share({ files: [file] }); return { ok: true, text: '備份交給你選的地方存了' }; }
        catch (e) { if (e && e.name === 'AbortError') return { ok: false, text: '還沒存。再按「存檔」，選「儲存到檔案」' }; }
    }
    const a = document.createElement('a'), u = URL.createObjectURL(file);
    a.href = u; a.download = file.name; document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 60e3);
    return { ok: true, text: '開始下載了，去瀏覽器的「下載項目」看看有沒有這個檔' };
}
// 通知做成卡片時（LINE 的 Flex），在後台畫出差不多的樣子：只認球經用到的 box／text／separator／button
// FLEXHTML-START
function flexHtml(n) {
    const SZ = { xxs: 10, xs: 11, sm: 13, md: 15, lg: 18, xl: 21 }, GAP = { none: 0, xs: 2, sm: 4, md: 8, lg: 12, xl: 16 };
    const px = v => (v == null ? '' : /^\d+px$/.test(v) ? v : (GAP[v] != null ? GAP[v] + 'px' : ''));
    const col = v => (/^#[0-9A-Fa-f]{6}$/.test(v || '') ? v : '');
    const node = (x, dir) => {
        if (!x) return '';
        const fl = (/^\d+px$/.test(x.width || '') ? 'width:' + x.width + ';flex:0 0 auto;min-width:0;' : x.flex === 0 ? 'flex:0 0 auto;' : x.flex != null ? 'flex:' + Number(x.flex) + ' 1 0;min-width:0;' : (dir === 'row' ? 'flex:1 1 0;min-width:0;' : ''));
        if (x.type === 'text') return '<div' + (x.action && x.action.type === 'postback' ? ' data-pb="' + h(x.action.data || '') + '" role="button" tabindex="0"' : '') + ' style="' + fl + (x.flex === 0 ? 'flex:0 0 auto;' : '') + (x.decoration === 'underline' ? 'text-decoration:underline;' : '') + (x.wrap === false ? 'white-space:nowrap;' : '') + (x.action ? 'cursor:pointer;' : '') + (px(x.margin) ? 'margin-top:' + px(x.margin) + ';' : '') + 'font-size:' + (SZ[x.size] || 15) + 'px;line-height:1.35;color:' + (col(x.color) || '#111111') + ';' + (x.weight === 'bold' ? 'font-weight:700;' : '') + (x.align === 'end' ? 'text-align:right;' : x.align === 'center' ? 'text-align:center;' : '') + (x.wrap === false ? 'white-space:nowrap' : 'overflow-wrap:anywhere;white-space:pre-wrap') + '">' + (Array.isArray(x.contents) && x.contents.length ? x.contents.map(s => '<span style="' + (s.weight === 'bold' ? 'font-weight:700;' : '') + (col(s.color) ? 'color:' + s.color + ';' : '') + (SZ[s.size] ? 'font-size:' + SZ[s.size] + 'px;' : '') + '">' + h(s.text) + '</span>').join('') : h(x.text)) + '</div>';
        if (x.type === 'separator') return '<div style="border-top:1px solid ' + (col(x.color) || '#dddddd') + ';margin:' + (px(x.margin) || '4px') + ' 0"></div>';
        if (x.type === 'button') { const lk = x.style === 'link', sec = x.style === 'secondary', pb = x.action && x.action.type === 'postback' ? ' data-pb="' + h(x.action.data || '') + '" role="button" tabindex="0"' : ''; return '<div' + pb + ' style="' + fl + (lk ? 'color:' + (col(x.color) || '#42659a') + ';font-weight:500;' : 'background:' + (sec ? '#dddddd' : col(x.color) || '#06c755') + ';color:' + (sec ? '#111111' : '#ffffff') + ';font-weight:600;') + 'border-radius:10px;text-align:center;font-size:15px;padding:' + (x.height === 'sm' ? '7px 8px' : '9px 8px') + ';margin-top:' + (px(x.margin) || '0px') + (pb ? ';cursor:pointer' : '') + '">' + h((x.action || {}).label || '') + '</div>'; }
        if (x.type === 'box') {
            const d = x.layout === 'horizontal' ? 'row' : 'column', pb = x.action && x.action.type === 'postback' ? ' data-pb="' + h(x.action.data || '') + '" role="button" tabindex="0" aria-label="' + h(x.action.label || '') + '"' : '';
            const pad = (x.paddingAll ? 'padding:' + px(x.paddingAll) + ';' : '') + [['paddingTop', 'top'], ['paddingBottom', 'bottom'], ['paddingStart', 'left'], ['paddingEnd', 'right']].map(([k, c]) => (x[k] ? 'padding-' + c + ':' + px(x[k]) + ';' : '')).join('');
            return '<div' + pb + ' style="display:flex;flex-direction:' + d + ';' + fl + (px(x.margin) ? 'margin-top:' + px(x.margin) + ';' : '') + 'gap:' + (px(x.spacing) || '0px') + ';' + (col(x.backgroundColor) ? 'background:' + x.backgroundColor + ';' : '') + (x.cornerRadius ? 'border-radius:' + px(x.cornerRadius) + ';' : '') + (col(x.borderColor) && /^\d+px$/.test(x.borderWidth || '') ? 'border:' + x.borderWidth + ' solid ' + x.borderColor + ';' : '') + pad + (x.justifyContent === 'center' ? 'justify-content:center;' : '') + (/^(flex-start|center|flex-end)$/.test(x.alignItems || '') ? 'align-items:' + x.alignItems + ';' : '') + (pb ? 'cursor:pointer;' : '') + '">' + (x.contents || []).map(y => node(y, d)).join('') + '</div>';
        }
        return '';
    };
    const st = n.styles || {}, part = k => (n[k] ? '<div style="background:' + (col((st[k] || {}).backgroundColor) || '#ffffff') + '">' + node(n[k], 'column') + '</div>' : '');
    return '<div class="fx" style="width:100%;max-width:360px;border-radius:16px;overflow:hidden;background:#ffffff;box-shadow:0 1px 3px rgba(0,0,0,.18);font-family:-apple-system,system-ui,sans-serif;text-align:left">' + part('header') + part('body') + part('footer') + '</div>';
}
// FLEXHTML-END
const STYLE_WORD = { text: '文字', card: '表格卡片', both: '卡片加文字' };
// 每個開關要問的話，管理一團、所有開關、系統頁共用
const FLIP = {
    ai: g => ask({ title: (g.ai ? '關掉' : '打開') + g.name + '的 AI？', body: g.ai ? '關掉後，球經只認固定的說法，也不聊天。' : '打開後，看不懂的話會請 AI 幫忙，也會聊天，會用到每天的 AI 額度。', yes: g.ai ? '關掉' : '打開', run: () => post({ act: 'ai', g: g.key, on: !g.ai }) }),
    short: g => ask({ title: (g.short ? '關掉' : '打開') + g.name + '的喊缺人？', body: g.short ? '關掉後，差一位時球經不會喊。' : '報名 3 人時喊缺一就成團；5、7 人這種單數時，喊再一位可以湊滿一個時段。別人幫人頭卡報的不算人，不成團的日子不喊。', yes: g.short ? '關掉' : '打開', run: () => post({ act: 'short', g: g.key, on: !g.short }) }),
    dup: g => ask({ title: (g.dupSay ? '關掉' : '打開') + g.name + '的撞卡提醒？', body: g.dupSay ? '關掉後，同一張卡在別團也排了，球經不會在這個群組說。要不要私訊你，在「所有開關」另外切。' : '打開後，同一張卡今天在別團也排了，球經會在這個群組說一聲，不會說是哪一團。', yes: g.dupSay ? '關掉' : '打開', run: () => post({ act: 'dupsay', g: g.key, on: !g.dupSay }) }),
    grab: g => ask({ title: (g.grab ? '關掉' : '打開') + g.name + '的搶場打勾？', body: g.grab ? '關掉後，通知卡片不放場地按鈕，打「730a」照舊不回。已經打的勾還留在這裡看得到。' : '打開後，通知卡片每個時段下面有 A B C D 按鈕，搶到哪一面就按哪一面，或直接打「700d」，效果一樣，球經在群組回最新的打勾狀況。只算今天的名單，不會報名、記點或改排人。', yes: g.grab ? '關掉' : '打開', run: () => post({ act: 'grab', g: g.key, on: !g.grab }) }),
    style: g => {
        ask({ title: g.name + '的通知要長怎樣？', body: '生通知、生明天通知、重新生通知、改時間後回的整份通知都照這個。+1、-1 的簡短回覆還是文字。\n卡片上的字在 LINE 裡不能長按複製，要貼卡號的話選「卡片加文字」。', html: '<div class="ts">' + ['text', 'card', 'both'].map(v => '<button class="btn' + (v === g.style ? ' go' : '') + '" type="button" data-v="' + v + '"' + (v === g.style ? ' disabled' : '') + '>' + STYLE_WORD[v] + '</button>').join('') + '</div>', no: '不改' });
        $('dx').querySelectorAll('[data-v]').forEach(b => { b.onclick = async () => {
            const bs = $('dx').querySelectorAll('button'); bs.forEach(y => { y.disabled = true; });
            const p = await post({ act: 'nstyle', g: g.key, v: b.dataset.v });
            if (!p) return;
            if (!p.ok) { bs.forEach(y => { y.disabled = y.dataset.v === g.style; }); $('dm').textContent = p.text; return; }
            $('dlg').close(); await changed(p.text, p.undo, p.undoText);
        }; });
    },
    push: d => ask({ title: d.dupPush ? '撞卡時不要私訊你？' : '撞卡時私訊你？', body: d.dupPush ? '關掉後，要自己在球團頁看，或私訊球經「重複的卡」。' : '會用到 LINE 官方帳號每月的免費則數。', yes: d.dupPush ? '關掉' : '打開', run: () => post({ act: 'duppush', on: !d.dupPush }) }),
};
const VIEW = {
    groups: {
        load: () => ['overview'],
        draw() {
            const d = data, day = st.day ? d.tmr : d.today, word = st.day ? '明天' : '今天';
            const tot = d.groups.reduce((s, g) => s + g.days[day].n, 0);
            const on = d.groups.filter(g => !g.days[day].noGame && g.days[day].n >= d.need);
            head(tot ? word + ' ' + tot + ' 人報名，' + (on.length ? on.length + ' 團成團' : '還沒有團成團') : word + '還沒有人報名', mdw(day) + '，' + d.groups.length + ' 個球團', on.length ? 'happy' : tot ? 'wait' : 'nap', on.length ? 'racket' : tot ? 'flag' : 'zz');
            let o = seg('sd', ['今天 ' + md(d.today), '明天 ' + md(d.tmr)], st.day);
            o += '<a class="lk y" href="#switches">所有球團的開關</a><a class="lk y" href="#stickers">哪些貼圖算 +1</a>';
            for (const x of d.dup.filter(x => x.day === day)) o += '<p class="alert"><b>同一張卡排了兩團：</b>' + h(x.name) + '（' + h(x.card) + '），在' + x.g.map(k => h(gname(k))).join('和') + '</p>';
            if (d.stale) o += '<p class="alert">這次沒能跟球經的資料對帳，數字可能少了剛剛的變動。</p>';
            for (const g of d.groups) {
                const x = g.days[day], miss = x.list.filter(r => r.out);
                const s = x.noGame ? ['no', '不成團'] : x.n >= d.need ? ['ok', '成團'] : x.n ? ['mid', '還差 ' + (d.need - x.n) + ' 人'] : ['', '還沒有人'];
                o += '<section class="g card"><div class="gh">' + ring(x.n / d.need, x.n, '人', { cut: d.need, color: x.noGame ? 'var(--s0)' : x.n >= d.need ? 'var(--s5)' : 'var(--s1)' }) + '<div><h2>' + h(g.name) + '</h2><span class="st ' + s[0] + '">' + ico(s[0] || 'nap') + s[1] + '</span></div></div>';
                if (x.slots.length) {
                    o += '<div class="court"><div class="in">' + x.slots.map(sl => '<div class="sl"><time>' + h(sl.t) + (sl.court && !sl.g ? '<small>場地 ' + h(sl.court) + '</small>' : '') + (sl.g ? '<small class="g" aria-label="搶到 ' + h(sl.g.line) + '">' + ico('ok') + '<span>' + h(sl.g.line.split('，')[0]) + '</span></small>' + (sl.g.line.includes('，') ? '<small class="gm">' + h(sl.g.line.split('，').slice(1).join('，')) + '</small>' : '') : '') + '</time><div class="ps">' +
                        sl.p.map(p => '<a href="#p-' + h(p.c) + '"' + (p.x ? ' class="x"' : '') + '>' + h(p.n) + (p.h ? '<small>' + (x.plan ? '人頭卡，還沒記點' : '人頭卡') + '</small>' : p.x ? '<small>已經取消</small>' : p.pin ? '<small>說好這個時間</small>' : '') + (p.w ? '<small>用' + h(p.w.n) + '的卡 ' + h(p.w.c) + '</small>' : '') + '</a>').join('') + '</div></div>').join('') + '</div></div>' +
                        (x.plan ? '<p class="sub"><span class="st mid">' + ico('mid') + '預排，還沒生通知</span> 照現在報名的人排給你看，還沒存。群組打「生' + (st.day ? '明天' : '') + '通知」才會存下來' + (st.day ? '' : '，人頭卡也才會記點') + '。' + (x.slots.some(sl => sl.p.some(p => p.pin)) ? '標「說好這個時間」的人是還沒生通知就改過時間的，生通知時照這個時間排。' : '') + '</p>'
                            : '<p class="sub">' + (x.manual ? '有人貼的名單' : '生通知排的') + (x.noticeAt ? '，' + hm(x.noticeAt) + ' 更新' : '') + '，之後有人 +1 或取消，球經會直接排進來。</p>');
                } else if (x.n) o += '<p class="empty">還沒有生通知，所以還沒排時段。</p>';
                else o += nap(x.noGame ? '這天休息，下次再打。' : '等第一個人喊 +1。');
                const over = miss.filter(r => r.out === '再約一場'), notIn = miss.filter(r => r.out !== '再約一場');
                if (over.length && x.slots.length) o += '<p><span class="out">再約一場：</span>' + over.map(r => h(r.name)).join('、') + '</p>';
                if (notIn.length && x.slots.length) o += '<p><span class="out">沒排到：</span>' + notIn.map(r => h(r.name) + '（' + h(r.out) + '）').join('、') + '</p>';
                if (x.n) o += '<details><summary>報名順序，誰幾點喊的</summary><div>' + x.list.map(r => '<a class="row" href="#p-' + h(r.key) + '"><time>' + hm(r.at) + '</time><span class="m">' + h(r.name) + (r.by ? ' <small>' + h(r.by) + (r.src === 'schedule' ? ' 貼名單' : ' 幫報') + '</small>' : r.via === 'sticker' ? ' <small>貼圖</small>' : r.via === 'emoji' ? ' <small>表情貼</small>' : '') + '</span>' + (dOf(r.at) !== day ? '<span class="e">' + md(dOf(r.at)) + ' 喊的</span>' : '') + '</a>').join('') + '</div></details>';
                o += '<p class="sub">AI ' + (g.ai ? '開著' : '關著') + '，喊缺人' + (g.short ? '開著' : '關著') + '，名單 ' + g.players + ' 人' + (g.unpaired ? '，' + g.unpaired + ' 個 LINE 帳號還沒配對' : '') + (g.last ? '，最後動作 ' + (dOf(g.last) === d.today ? '' : md(dOf(g.last)) + ' ') + hm(g.last) : '') + '</p>' + linkRows(g, d.groups.indexOf(g)) + '<a class="lk go" href="#m-' + h(g.key) + '">改名單、開關功能</a></section>';
            }
            if (d.left.length) o += '<h2>已經離開的群組</h2>' + d.left.map(g => '<div class="row"><span class="m">' + h(g.name) + '</span><span class="e">' + md(dOf(g.at)) + ' 離開，連結打不開</span></div>').join('');
            $('v').innerHTML = o;
            onSeg('sd', i => { st.day = i; draw(); });
            $('v').querySelectorAll('[data-cp]').forEach(b => { const g = d.groups[Number(b.dataset.cp)], k = b.dataset.k; b.onclick = () => copy(g.links[k], g.name + (k === 'site' ? '的網站連結' : '的設定頁連結'), k === 'setup' ? '拿到的人都能改這團的名單和規則' : ''); });
        },
    },
    manage: {
        load: () => ['manage', { g: st.mg }],
        draw() {
            const d = data, g = d.group;
            if (!g) { head('找不到這個球團', '', 'oops'); $('v').innerHTML = '<p class="empty">球經可能已經不在那個群組了。</p>'; return; }
            const day = st.day ? d.tmr : d.today, word = st.day ? '明天' : '今天', x = g.days[day];
            const on = new Set(x.list.map(r => r.key)), heads = new Set(), lent = new Map(); x.slots.forEach(s => s.p.forEach(p => { if (p.h) heads.add(p.c); if (p.w) lent.set(p.c, p.w); }));
            const free = g.players.filter(p => !on.has(p.c));
            st.pick = st.pick.filter(c => free.some(p => p.c === c));
            head(g.name, word + ' ' + mdw(day) + '，' + x.n + ' 人報名', 'work', 'list');
            let o = seg('sd', ['今天 ' + md(d.today), '明天 ' + md(d.tmr)], st.day);
            if (x.noGame) o += '<p class="alert">' + word + '已經說不成團了，改名單不會恢復成團。</p>';
            o += '<h2>已經報名的</h2>' + (x.list.length ? '<div>' + x.list.map((r, i) => '<div class="mr"><span class="m"><b>' + h(r.name) + '</b><small>' + (r.t ? h(r.t) + (x.plan ? (r.pin ? '（說好這個時間）' : '（預排）') : '') : x.slots.length ? h(r.out || '還沒排時段') : hm(r.at) + ' 報名') + (heads.has(r.key) ? '，人頭卡' : '') + (lent.has(r.key) ? '，用' + h(lent.get(r.key).n) + '的卡 ' + h(lent.get(r.key).c) : '') + '</small></span>' +
                (x.slots.length && r.pair && !heads.has(r.key) ? '<button class="btn" type="button" data-mv="' + i + '">改時間</button>' : '') + '<button class="btn" type="button" data-off="' + i + '">取消</button></div>').join('') + '</div>' : nap(word + '還沒有人報名。'));
            o += '<p class="sub">' + (x.plan ? '還沒生通知：上面的時段是照現在報名預排的，還沒存。群組打「生' + (st.day ? '明天' : '') + '通知」才會存下來。現在改時間會先記住，生通知時照這個時間排，不記點、群組也看不到。' : x.slots.length ? '生過通知了：之後有人 +1 或取消（在群組、私訊或這裡），球經會直接排進這份名單，不用再打一次。' : '還沒生通知，所以還不能改時間。') + '</p>';
            o += '<button class="btn" type="button" id="mp" style="width:100%">預覽' + word + '的生通知</button>';
            o += '<h2>幫人報名</h2>' + (free.length ? '<p class="sub">點名字，可以一次選好幾位。</p><div class="f" style="margin-top:8px"><input class="all" id="mq" type="search" placeholder="找名字或卡號" aria-label="找名字或卡號" value="' + h(st.mq) + '"></div><div class="ch" id="mc"></div><div class="stick" id="ms"><button class="btn go" type="button" id="mu"></button></div>' : '<p class="empty">' + (g.players.length ? '名單上的人都報名了。' : '這一團還沒有球員名單，先到那一團的設定頁加球員。') + '</p>');
            o += '<h2>記點</h2>' + (g.bans.length ? '<div>' + g.bans.map((b, i) => '<div class="mr"><span class="m"><b>' + h(b.n) + '</b><small>' + md(b.from) + ' 記的' + (b.auto ? '（自動）' : '') + '，' + md(b.to) + ' 可再用</small></span><button class="btn" type="button" data-ub="' + i + '" aria-label="取消 ' + h(b.n) + ' 的記點">取消記點</button></div>').join('') + '</div>' : '<p class="empty">現在沒有人的卡在禁用。</p>') +
                (g.players.length ? '<button class="btn" type="button" id="bn" style="width:100%;margin-top:12px">幫人記點</button>' : '');
            if (!st.day) o += '<h2>今天成不成團</h2><p class="sub">' + (x.noGame ? '現在標成不成團，人頭卡今天不記點。' : '人不夠就標不成團，人頭卡今天就不記點。') + '</p><button class="btn' + (x.noGame ? ' go' : '') + '" type="button" id="ng" style="width:100%">' + (x.noGame ? '恢復成團' : '今天不成團') + '</button>';
            o += '<a class="lk" href="#l-' + h(g.key) + '">LINE 配對' + (g.unpaired ? '，' + g.unpaired + ' 個還沒配' : '') + '</a>';
            o += '<a class="lk" href="#r-' + h(g.key) + '">球員名單：加人、改綽號、改卡號</a>';
            o += '<h2>這一團的開關</h2><div>' + sw('ma', 'AI 小幫手', g.ai, '看不懂的話會請 AI 幫忙，也會聊天') + sw('mh', '喊缺人', g.short, '有人 +1 或取消後差一位，球經就在回覆裡喊，例如「缺一就成團」') + sw('mz', '撞卡提醒', g.dupSay, '同一張卡今天在別團也排了，就在這個群組說一聲') + sw('mg', '搶場打勾', g.grab, '通知卡片每個時段下面有 A B C D 按鈕，搶到哪一面按哪一面，或直接打「700d」，球經回最新的打勾狀況') +
                '<div class="mr"><span class="m"><b>通知的樣子</b><small>' + (g.style === 'text' ? '文字，跟以前一樣' : g.style === 'card' ? '表格卡片（卡號不能長按複製）' : '表格卡片，再附一則文字') + '</small></span><button class="btn" type="button" id="mn">' + STYLE_WORD[g.style || 'text'] + '</button></div></div>' +
                '<p class="sub">在這裡改的不會在群組發訊息。</p>';
            if (g.line) o += '<h2>球團名字</h2><p>LINE 群組現在叫「' + h(g.line) + '」，這裡用的是「' + h(g.name) + '」，所以不會自動換。</p><button class="btn" type="button" id="ln" style="width:100%">改用 LINE 的名字</button>';
            $('v').innerHTML = o;
            if ($('ln')) $('ln').onclick = () => ask({ title: '名字換成「' + g.line + '」？', body: '後台、這團的網站和設定頁都會換，連結不變。以後 LINE 改名也會跟著換。', yes: '換', no: '先不要', run: () => post({ act: 'linename', g: g.key }) });
            onSeg('sd', i => { st.day = i; st.pick = []; draw(); });
            const each = (a, fn) => $('v').querySelectorAll('[data-' + a + ']').forEach(b => { b.onclick = () => fn(x.list[Number(b.dataset[a])]); });
            each('off', r => ask({ title: '取消 ' + r.name + ' ' + word + '的報名？', body: g.name + '，' + mdw(day) + (r.t && !x.plan ? '\n球經也會把他從排好的名單拿掉，空出來的位置照生通知的規則補人。' : ''), yes: '取消報名', no: '留著', del: true, run: () => post({ act: 'off', g: g.key, day, card: r.pair ? r.key : undefined, id: r.id }) }));
            each('mv', r => {
                // 群組剛有人動過這天的名單：伺服器說要等幾秒（wait），等完自己再送一次，最多三次
                const send = async (to, dry) => {
                    let p = null;
                    for (let k = 0; k < 4; k++) {
                        p = await post({ act: 'move', g: g.key, day, card: r.key, to, dry });
                        if (!p || p.ok || !p.wait || k === 3 || !$('dlg').open) return p;
                        for (let n = p.wait; n > 0; n--) { if (!$('dlg').open) return null; $('dm').textContent = '群組剛剛有人動過這天的名單，' + n + ' 秒後我自己再試一次'; await new Promise(z => setTimeout(z, 1000)); }
                        $('dm').textContent = '';
                    }
                    return p;
                };
                ask({ title: r.name + ' 改到幾點？', body: g.name + '，' + mdw(day) + (r.t ? (x.plan ? '，預排在 ' : '，現在排 ') + r.t : '') + (x.plan ? '\n還沒生通知，球經會先記住這個時間，生通知時照這個排。' : ''), html: '<div class="ts">' + [...new Set([...g.times, ...(x.slots || []).map(y => y.t)])].sort().map(t => '<button class="btn" type="button" data-t="' + h(t) + '"' + (t === r.t ? ' disabled' : '') + '>' + h(t) + '</button>').join('') + '</div>' +
                    // 設定頁沒有的時段也可以指定（韋伶 12-27「不管有沒有在設定頁設定該時段 有人指定就要過去」），只多這一天
                    '<label class="ot">別的時間<select id="mvo"><option value="">選一個</option>' + Array.from({ length: 36 }, (_, i) => String(6 + (i >> 1)).padStart(2, '0') + (i % 2 ? ':30' : ':00')).filter(t => !g.times.includes(t) && !(x.slots || []).some(y => y.t === t)).map(t => '<option value="' + t + '">' + t + '</option>').join('') + '</select></label>', no: '不改' });
                const pick = async to => {
                    const bs = $('dx').querySelectorAll('button,select'); bs.forEach(y => { y.disabled = true; }); $('dm').textContent = '';
                    const p = await send(to, true);
                    if (!p || !$('dlg').open) return;
                    if (!p.ok) { bs.forEach(y => { y.disabled = y.dataset.t === r.t; }); $('dm').textContent = p.text; return; }
                    ask({ title: x.plan ? '這樣記住可以嗎？' : '這樣改可以嗎？', body: p.text, yes: x.plan ? '確定記住' : '確定改', no: '不改', run: () => send(to, false) });
                };
                if ($('mvo')) $('mvo').onchange = e => { if (e.target.value) pick(e.target.value); };
                $('dx').querySelectorAll('[data-t]').forEach(b => { b.onclick = () => pick(b.dataset.t); });
            });
            $('v').querySelectorAll('[data-ub]').forEach(e => { const b = g.bans[Number(e.dataset.ub)]; e.onclick = () => ask({ title: '取消 ' + b.n + ' 的記點？', body: g.name + '，' + md(b.from) + ' 記的。取消後這張卡馬上可以再排。', yes: '取消記點', no: '留著', run: () => post({ act: 'unban', g: g.key, card: b.c }) }); });
            if ($('bn')) $('bn').onclick = () => {
                const ok = g.players.filter(p => !g.bans.some(b => b.c === p.c));
                ask({ title: '幫誰記點？', body: g.name + '，記點那天起 ' + g.bd + ' 天後可再用。', html: '<div class="fm"><label>誰的卡<select id="bw"><option value="">選一個人</option>' + ok.map(p => '<option value="' + h(p.c) + '">' + h(p.n) + (p.h ? '（人頭卡）' : '') + '</option>').join('') + '</select></label><label>哪一天<input id="bd" type="date" value="' + d.today + '" max="' + d.today + '"></label></div>', yes: '記點', no: '先不要', run: () => $('bw').value ? post({ act: 'ban', g: g.key, card: $('bw').value, day: $('bd').value }) : Promise.resolve({ ok: false, text: '先選一個人' }) });
            };
            if ($('ng')) $('ng').onclick = () => ask({ title: x.noGame ? '今天恢復成團？' : '今天不成團？', body: g.name + '，' + mdw(day) + (x.noGame ? '\n排好的人頭卡會重新記點。' : '\n人頭卡今天的記點會取消，之後生通知也不會記。報名的人都留著。') + '\n群組不會收到訊息。', yes: x.noGame ? '恢復成團' : '不成團', no: '先不要', run: () => post({ act: 'nogame', g: g.key, day, on: !x.noGame }) });
            $('ma').onclick = () => FLIP.ai(g); $('mh').onclick = () => FLIP.short(g); $('mz').onclick = () => FLIP.dup(g); $('mg').onclick = () => FLIP.grab(g); $('mn').onclick = () => FLIP.style({ ...g, style: g.style || 'text' });
            $('mp').onclick = async () => {
                const b = $('mp'); b.disabled = true;
                let r = null, err = '';
                try { r = await api('preview', { g: g.key, day }); } catch (e) { err = e.message; }
                b.disabled = false;
                if (!r && !err) return;
                const card = r && r.card ? '<div class="nt fxw" tabindex="0">' + flexHtml(r.card) + '</div>' : '';
                const text = r && r.notice ? '<div class="nt" tabindex="0">' + h(r.notice) + (r.notes && !(r.card && r.style === 'card') ? '\n\n' + h(r.notes) : '') + '</div>' : '';
                ask({ title: word + '生通知會這樣排', body: err || '只是預覽，沒存、沒記點，群組看不到。' + (r && r.card ? (r.style === 'card' ? '這團選了表格卡片。' : '這團選了卡片加文字，會送兩則。') : ''), html: r && r.style === 'card' && card ? card : card + text, no: '好' });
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
    roster: {
        load: () => ['roster', { g: st.mg }],
        draw() {
            const d = data, g = d.group;
            if (!g) { head('找不到這個球團', '', 'oops'); $('v').innerHTML = '<p class="empty">球經可能已經不在那個群組了。</p>'; return; }
            head(d.list.length ? '名單上有 ' + d.list.length + ' 個人' : '名單還是空的', g.name, d.list.length ? 'happy' : 'wait', 'list');
            const fixed = d.list.some(p => !p.e), short = p => p.l.split(' ')[0];
            $('v').innerHTML = '<button class="btn go" type="button" id="ra" style="width:100%">加新球友</button>' +
                (d.list.length ? '<div class="f" style="margin:14px 0"><input class="all" id="mq" type="search" placeholder="找名字、綽號或卡號" aria-label="找名字、綽號或卡號" value="' + h(st.mq) + '"></div>' : '') +
                (fixed ? '<p class="sub">標「只能加綽號」的人寫在網站程式裡，名字和卡號要改的話跟我說。</p>' : '') + '<div class="card" id="rl"></div>';
            const fm = l => '<div class="fm">' + l.map(x => '<label>' + x[1] + (x[3] ? '<small>' + x[3] + '</small>' : '') + '<input id="' + x[0] + '" type="text" autocomplete="off" autocapitalize="' + (x[4] || 'off') + '" spellcheck="false" maxlength="' + (x[5] || 40) + '" value="' + h(x[2] || '') + '"></label>').join('') + '</div>', val = k => $(k).value.trim();
            const rows = () => {
                const q = st.mq.trim().toLowerCase(), l = d.list.filter(p => !q || [p.l, p.f, p.c].concat(p.k, p.kf).join(' ').toLowerCase().includes(q));
                $('rl').innerHTML = l.map(p => '<div class="mr"><span class="m"><b>' + h(p.l) + '</b>' + (p.h ? ' <small class="tag">人頭卡</small>' : '') + '<small>' + h(p.c) + ' ' + h(p.f) + (p.kf.concat(p.k).length ? '<br>綽號：' + h(p.kf.concat(p.k).join('、')) : '') + (p.e ? '' : '<br>只能加綽號') + '</small></span><button class="btn" type="button" data-c="' + h(p.c) + '" aria-label="改 ' + h(p.l) + '">改</button></div>').join('') || '<p class="empty">' + (d.list.length ? '找不到這個人。' : '按上面的「加新球友」，或到設定頁一次貼一整份。') + '</p>';
                $('rl').querySelectorAll('[data-c]').forEach(b => { b.onclick = () => edit(d.list.find(p => p.c === b.dataset.c)); });
            };
            const edit = p => {
                const nick = ['fk', '綽號', p.k.join('、'), '群組打綽號也認得，用逗號分開' + (p.kf.length ? '。「' + h(p.kf.join('、')) + '」本來就認得，不用再寫' : ''), '', 80];
                ask({ title: '改 ' + short(p), html: fm(p.e ? [['fn', '顯示的名字', p.l, '中文名字，空一格再接英文名，例如「佳佳 Ann」'], nick, ['fc', '卡號', p.c, '', 'characters', 7]] : [nick]), yes: '儲存', no: '不改', run: async () => {
                    const b = { act: 'player', g: g.key, card: p.c, name: p.e ? val('fn') : p.l, nick: val('fk'), to: p.e ? val('fc').toUpperCase() : p.c }, L = [];
                    if (b.to !== p.c) L.push('卡號 ' + p.c + ' 改成 ' + b.to);
                    if (b.name !== p.l) L.push('名字「' + p.l + '」改成「' + b.name + '」');
                    if (!L.length) return post(b);
                    ask({ title: '這樣改可以嗎？', body: L.join('\n') + '\n報名、排好的名單、記點、LINE 配對和以前的紀錄都會一起換，只改這一團。這一步不能按「復原」，改錯要再改一次。', yes: '確定改', no: '不改', run: () => post(b) });
                    return null;
                } });
            };
            rows();
            if ($('mq')) $('mq').oninput = e => { st.mq = e.target.value; rows(); };
            $('ra').onclick = () => ask({ title: '加新球友', body: g.name, html: fm([['fc', '卡號', '', '例如 CK55677', 'characters', 7], ['ff', '全名', '', '例如 朋佳佳'], ['fn', '群組裡叫的名字', '', '不填就用全名去掉姓。有英文名就空一格寫後面'], ['f3', '身分證末三碼', '', '沒有就留空白', '', 3]]), yes: '加進名單', no: '先不要', run: () => post({ act: 'addplayer', g: g.key, card: val('fc').toUpperCase(), full: val('ff'), name: val('fn'), last3: val('f3') }) });
        },
    },
    pair: {
        load: () => ['pair', { g: st.mg }],
        draw() {
            const d = data, g = d.group;
            if (!g) { head('找不到這個球團', '', 'oops'); $('v').innerHTML = '<p class="empty">球經可能已經不在那個群組了。</p>'; return; }
            const wait = d.list.filter(m => m.s === 'unknown'), away = d.list.filter(m => m.s !== 'unknown' && m.away), rest = d.list.filter(m => m.s !== 'unknown' && !m.away), nm = c => (d.players.find(p => p.c === c) || { n: c }).n;
            head(wait.length ? '還有 ' + wait.length + ' 個帳號沒配對' : away.length ? '有 ' + away.length + ' 個人不在群組' : '大家都配對好了', g.name + ' 的 LINE 配對', wait.length || away.length ? 'wait' : 'happy', 'flag');
            const row = m => '<div class="pr"><span class="pic">' + (m.pic ? '<img src="' + h(m.pic) + '" alt="" loading="lazy">' : h([...m.line][0] || '？')) + '</span><span class="m"><b>' + h(m.line) + '</b>' + (m.auto ? ' <small class="tag">球經自己配的</small>' : m.s === 'pending' ? ' <small class="tag">等這個人第一次說話</small>' : '') + '</span>' +
                '<select data-k="' + h(m.key) + '" aria-label="' + h(m.line) + ' 是誰">' + (m.s === 'unknown' ? '<option value="">選這是誰</option>' : m.c && !d.players.some(p => p.c === m.c) ? '<option value="" selected>這張卡不在名單上</option>' : '') + d.players.map(p => '<option value="' + h(p.c) + '"' + (p.c === m.c ? ' selected' : '') + '>' + h(p.n) + (p.u && p.c !== m.c ? '（已配對）' : '') + '</option>').join('') + '<option value="__none"' + (m.s === 'ignored' ? ' selected' : '') + '>不是球員</option></select>' + (m.s === 'unknown' ? '' : '<button class="btn" type="button" data-un="' + h(m.key) + '">' + undoWord(m) + '</button>') + '</div>';
            $('v').innerHTML = (wait.length ? '<div class="card">' + wait.map(row).join('') + '</div>' : away.length ? '' : '<p class="card">說過話的人都配好了。沒在群組說過話的人，LINE 不讓球經看到。</p>') +
                (away.length ? '<h2>不在群組的 ' + away.length + ' 個</h2><p class="sub">LINE 說這些人不在這個群組。不用配的話按「取消配對」，別人照樣能幫忙 +1。</p><div>' + away.map(row).join('') + '</div>' : '') +
                (rest.length ? (away.length ? '<h2>其他的</h2>' : '') + '<div class="card"><details style="border:0;margin:0"><summary>配好的 ' + rest.length + ' 個，要改點這裡</summary><div>' + rest.map(row).join('') + '</div></details></div>' : '');
            $('v').querySelectorAll('select[data-k]').forEach(s => {
                const m = d.list.find(x => x.key === s.dataset.k), was = s.value;
                s.onchange = () => {
                    const to = s.value, p = d.players.find(x => x.c === to), other = p && p.u && d.list.find(x => x.c === to && x.key !== m.key);
                    s.value = was;
                    if (!to) return;
                    ask({ title: p ? '「' + m.line + '」是 ' + p.n + '？' : '「' + m.line + '」不是球員？', body: other ? p.n + ' 現在配的是「' + other.line + '」，改了之後那個帳號會變成沒配對。' : p ? '以後這個帳號 +1，就算 ' + p.n + ' 報名。' : '這個帳號 +1 不會算。', yes: p ? '對，配起來' : '不是球員', no: '先不要', run: () => post({ act: 'pair', g: g.key, key: m.key, to }) });
                };
            });
            $('v').querySelectorAll('[data-un]').forEach(b => {
                const m = d.list.find(x => x.key === b.dataset.un), w = undoWord(m);
                b.onclick = () => ask({ title: w === '取消配對' ? '取消「' + m.line + '」的配對？' : '把「' + m.line + '」改回沒配對？', body: (m.away ? '這個帳號不在群組，之後會從這頁消失。' : m.s === 'pending' ? '這個名字會從這頁拿掉。' : '這個帳號會回到「沒配對」那一區，可以再選是誰。') + (m.c ? '別人照樣能幫 ' + nm(m.c) + ' +1。' : ''), yes: w, no: '先不要', run: () => post({ act: 'pair', g: g.key, key: m.key, to: '' }) });
            });
        },
    },
    switches: {
        load: () => ['switches'],
        draw() {
            const d = data;
            head('所有開關', '點一下會先問你，最慢一分鐘後生效', 'happy', 'flag');
            const T = [['ai', 'AI 小幫手', g => g.ai], ['short', '喊缺人', g => g.short], ['dup', '撞卡提醒', g => g.dupSay], ['grab', '搶場打勾', g => g.grab]];
            $('v').innerHTML = d.list.map((g, i) => '<h2>' + h(g.name) + '</h2><div class="tri">' + T.map(t => '<button type="button" role="switch" data-i="' + i + '" data-f="' + t[0] + '" aria-label="' + h(g.name) + '，' + t[1] + '" aria-checked="' + t[2](g) + '">' + t[1] + '<i></i><small>' + (t[2](g) ? '開著' : '關著') + '</small></button>').join('') + '</div><div class="mr"><span class="m"><b>通知的樣子</b></span><button class="btn sm" type="button" data-ns="' + i + '">' + STYLE_WORD[g.style || 'text'] + '</button></div>').join('') +
                '<h2>私訊</h2><div>' + sw('dp', '撞卡時私訊我', d.dupPush, '同一張卡同一天排在兩團，球經私訊你是哪幾團') + '</div><a class="lk" href="#dmai">個人私訊 AI，' + (d.dm ? d.dm + ' 個人開著' : '都關著') + '</a>' +
                '<h2>貼圖</h2><a class="lk" href="#stickers">哪些貼圖算 +1</a>' +
                '<h2>這些是做什麼的</h2><p><b>AI 小幫手：</b>看不懂的話會請 AI 幫忙，也會聊天。</p><p><b>喊缺人：</b>有人 +1 或取消後差一位，球經就在回覆裡喊。</p><p><b>撞卡提醒：</b>同一張卡今天在別團也排了，就在那個群組說一聲。</p><p><b>搶場打勾：</b>通知卡片每個時段下面有 A B C D 按鈕，搶到哪一面就按哪一面，或直接打「700d」，效果一樣。球經回哪些時段搶到了、還差哪些；搶到的時段只打勾，不寫誰搶到，誰按的看時間軸。</p><p><b>通知的樣子：</b>生通知要送文字、表格卡片，還是卡片加文字。卡片上的字不能長按複製。</p>';
            $('v').querySelectorAll('[data-f]').forEach(b => { b.onclick = () => FLIP[b.dataset.f](d.list[Number(b.dataset.i)]); });
            $('v').querySelectorAll('[data-ns]').forEach(b => { const g = d.list[Number(b.dataset.ns)]; b.onclick = () => FLIP.style({ ...g, style: g.style || 'text' }); });
            $('dp').onclick = () => FLIP.push(d);
        },
    },
    stickers: {
        load: () => ['stickers'],
        draw() {
            const d = data, all = d.on.concat(d.seen);
            head(d.on.length ? d.on.length + ' 個貼圖、表情貼算報名' : '還沒有貼圖算報名', '傳這些貼圖或表情貼就等於打 +1，每一團分開設', d.on.length ? 'happy' : 'wait', 'flag');
            // 表情貼：packageId 是 emoji:<productId>；只有替代字的（Android 內建）沒有圖，寫替代字
            const emo = x => /^emoji/.test(x.p), pic = x => demo ? skDemo(Number(x.s) || 0) : /^emoji:/.test(x.p) ? 'https://stickershop.line-scdn.net/sticonshop/v1/sticon/' + x.p.slice(6) + '/iPhone/' + x.s + '.png' : x.p === 'emoji-text' ? '' : 'https://stickershop.line-scdn.net/stickershop/v1/sticker/' + x.s + '/android/sticker.png';
            const card = (x, i) => '<div class="sk"><span class="si">' + (pic(x) ? '<img src="' + h(pic(x)) + '" alt="' + (emo(x) ? '表情貼' : '貼圖') + '" loading="lazy"><small hidden>圖片載不出來<br>' + (emo(x) ? '表情貼 ' + h(x.t || x.s) : '編號 ' + h(x.s)) + '</small>' : '<small>表情貼<br>' + h(x.s) + '</small>') + '</span><div class="sg">' + (emo(x) ? '<small>表情貼</small>' : '') +
                (x.seen.length ? '<small>' + x.seen.map(k => h(gname(k))).join('、') + ' 傳過</small>' : '') +
                d.live.map(g => '<label><span>' + h(g.name) + '</span><select data-i="' + i + '" data-g="' + h(g.key) + '">' + ['不算', '+1', '+2', '+3', '+4', '+5'].map((t, n) => '<option value="' + n + '"' + (n === (x.n[g.key] || 0) ? ' selected' : '') + '>' + t + '</option>').join('') + '</select></label>').join('') + '</div></div>';
            $('v').innerHTML = (d.on.length ? '<div class="card">' + d.on.map((x, i) => card(x, i)).join('') + '</div>' : '') +
                (d.seen.length ? '<h2>最近傳過，還沒設定的</h2><p class="sub">選 +1 就開始算。只記哪一張貼圖、哪一團傳過，不記是誰。</p><div>' + d.seen.map((x, i) => card(x, d.on.length + i)).join('') + '</div>' : '') +
                '<h2>想加新的貼圖</h2><p>先在群組傳一次那張貼圖，再回來按「更新」，就會出現在這頁。</p><p>也可以在群組長按那張貼圖，按「回覆」，打「算+1」。不要了就回覆「取消貼圖」。</p><p>表情貼也一樣：整則只有那個表情貼才算。用 Android 傳的內建表情貼，LINE 不給編號，請用 iPhone 傳一次再設。</p>';
            // 圖片載不出來就換成編號，不影響設定
            $('v').querySelectorAll('.si img').forEach(m => { const bad = () => { m.hidden = true; m.nextElementSibling.hidden = false; }; m.onerror = bad; if (m.complete && !m.naturalWidth) bad(); });
            $('v').querySelectorAll('.sk select').forEach(s => {
                const x = all[Number(s.dataset.i)], g = d.live.find(y => y.key === s.dataset.g), was = s.value;
                s.onchange = () => {
                    const n = Number(s.value);
                    s.value = was;
                    const im0 = s.closest('.sk').querySelector('img'), kw = emo(x) ? '這個表情貼' : '這張貼圖';
                    ask({ title: n ? kw + '在' + g.name + '算 +' + n + '？' : kw + '在' + g.name + '不算報名？', html: im0 ? '<img class="sb" alt="" src="' + h(im0.src) + '">' : '<p>' + h(x.s) + '</p>',
                        body: !n ? '以後在這團傳這張，球經不會當成報名。已經報名的不會取消。' : n === 1 ? '以後在這團傳這張，就等於打 +1。之前傳過的不會補報名。' : '以後在這團傳這張，就等於打 +' + n + '，球經會問另外 ' + (n - 1) + ' 位是誰。之前傳過的不會補報名。',
                        yes: n ? '對，算 +' + n : '不算', no: '先不要', run: () => post({ act: 'sticker', g: g.key, p: x.p, s: x.s, n }) });
                    const im = $('dx').querySelector('img'); if (im) { im.onerror = () => { im.hidden = true; }; }
                };
            });
        },
    },
    dmai: {
        load: () => ['dmai'],
        draw() {
            const d = data;
            head(d.list.filter(p => p.on).length + ' 個人開了私訊 AI', '開了的人私訊球經，看不懂的話會請 AI 幫忙，也會陪聊', 'happy');
            $('v').innerHTML = '<div class="f"><input class="all" id="aq" type="search" placeholder="找名字" aria-label="找名字" value="' + h(st.aq) + '"></div><div id="al" class="card"></div><p class="sub">只列得出在群組說過話、或私訊過球經的人。每個人都用同一份每天的 AI 額度。</p>';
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
            head(d.list.length ? '球經記住 ' + d.list.length + ' 件事' : '球經沒有記住任何事', '聊天時會照這些回，不影響報名和排名單', d.list.length ? 'work' : 'nap', d.list.length ? 'list' : 'zz');
            $('v').innerHTML = (d.list.length ? [...by].map(x => '<h2>' + h(x[0]) + '</h2><div>' + x[1].map(e => { const i = d.list.indexOf(e); return '<div class="mr"><span class="m">' + h(e.text) + '<small>' + (e.kind === 'note' ? '備註' : '叫法') + (e.at ? '，' + md(dOf(e.at)) + ' 教的' : '') + '</small></span><button class="btn" type="button" data-e="' + i + '">改</button><button class="btn" type="button" data-x="' + i + '">刪</button></div>'; }).join('') + '</div>').join('') : '') +
                '<p class="sub lo">要教新的，私訊球經「記住：…」或「以後叫我…」。</p>';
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
            head((d.day === today ? '今天' : mdw(d.day)) + '有 ' + d.ev.length + ' 個動作', '報名 ' + c(KINDS.up) + '，取消 ' + c(KINDS.off) + '，改時間 ' + c(KINDS.move), d.ev.length ? 'work' : 'nap', d.ev.length ? 'list' : 'zz');
            const days = d.days.map(x => x.day);
            let o = '<div class="f"><div class="dayn all"><button type="button" id="dp" aria-label="前一天">‹</button><input type="date" id="dd" aria-label="日期" value="' + h(d.day) + '" max="' + today + '"><button type="button" id="dn" aria-label="後一天"' + (d.day >= today ? ' disabled' : '') + '>›</button></div>' +
                '<select id="fg" aria-label="球團"><option value="">全部球團</option>' + d.groups.map(g => '<option value="' + h(g.key) + '"' + (g.key === st.tl.g ? ' selected' : '') + '>' + h(g.name) + '</option>').join('') + '</select>' +
                '<select id="fk" aria-label="動作">' + [['', '全部動作'], ['up', '報名'], ['off', '取消'], ['move', '改時間'], ['notice', '生通知、貼名單'], ['ban', '記點'], ['game', '成團、清空'], ['set', '改設定']].map(x => '<option value="' + x[0] + '"' + (x[0] === st.tl.kind ? ' selected' : '') + '>' + x[1] + '</option>').join('') + '</select></div>';
            if (d.day === today && (d.undo || []).length) o += '<h2>剛剛在後台改的</h2><p class="sub">10 分鐘內可以復原。</p><div>' + d.undo.map((u, i) => '<div class="mr"><span class="m">' + h(u.t) + '<small>' + hm(u.at) + (u.g ? '，' + h(gname(u.g)) : '') + (u.stale ? '，後來有人動過，不能復原' : '') + '</small></span>' + (u.stale ? '' : '<button class="btn" type="button" data-u="' + i + '">復原</button>') + '</div>').join('') + '</div>';
            if (dOf(d.born) >= d.day) o += '<p class="sub">後台 ' + md(dOf(d.born)) + ' ' + hm(d.born) + ' 才開始記。更早的只看得到還留著的報名，取消、改時間那些查不到。</p>';
            // 幾點最熱鬧：每小時的報名和取消
            const hr = Array.from({ length: 24 }, () => [0, 0]); for (const e of d.ev) { const i = KINDS.up.includes(e.act) ? 0 : KINDS.off.includes(e.act) ? 1 : -1; if (i >= 0) hr[tp(e.at).getUTCHours()][i]++; }
            const hs = hr.map((x, i) => x[0] + x[1] ? i : -1).filter(i => i >= 0), h0 = Math.min(8, ...hs), hours = Array.from({ length: 24 - h0 }, (_, i) => h0 + i), hm1 = Math.max(0, ...hr.map(x => x[0] + x[1]));
            const tell = i => two(i) + ' 點：報名 ' + hr[i][0] + '，取消 ' + hr[i][1];
            if (hm1) { const pk = hr.findIndex(x => x[0] + x[1] === hm1), top = hm1 < 4 ? 4 : Math.ceil(hm1 / 2) * 2;
                o += '<h2>' + (hr.filter(x => x[0] + x[1] === hm1).length === 1 && hm1 > 1 ? pk + ' 點最熱鬧' : '大家幾點喊的') + '</h2><div class="plot"><hr style="top:0"><hr style="top:52px"><span style="top:0">' + top + '</span><span style="top:52px">' + top / 2 + '</span><span style="top:104px">0</span><div class="cols h" id="hc">' + hours.map(i => '<button type="button" data-i="' + i + '" aria-pressed="false" aria-label="' + tell(i) + '">' + (hr[i][0] ? '<i style="height:' + hr[i][0] / top * 100 + '%;background:var(--s2)"></i>' : '') + (hr[i][1] ? '<i style="height:' + hr[i][1] / top * 100 + '%;background:var(--s6)"></i>' : '') + '</button>').join('') + '</div><div class="xl">' + hours.map(i => '<span>' + (i % 4 === 0 ? i + '點' : '') + '</span>').join('') + '</div></div><div class="lg"><span><i style="background:var(--s2)"></i>報名</span><span><i style="background:var(--s6)"></i>取消</span></div><p class="read" id="hd" aria-live="polite">' + tell(pk) + '</p>'; }
            const cut = st.tl.cut && ev.length, gn = st.tl.g ? gname(st.tl.g) : '所有球團';
            o += ev.length ? '<h2>一個一個看</h2><button class="btn" type="button" id="ct" aria-pressed="' + !!cut + '">' + (cut ? '好了' : '刪紀錄') + '</button>' +
                (cut ? '<p class="sub">只是不顯示，不會取消報名，也不會動到名單和記點。刪了救不回來。</p>' + (st.tl.kind ? '' : '<button class="btn" type="button" id="ca" style="width:100%;margin-bottom:8px">刪掉' + h(gn) + ' ' + md(d.day) + ' 全部 ' + d.all.n + ' 筆</button>') : '') +
                '<div>' + ev.map((e, i) => cut ? '<div class="mr cu">' + evRow(e, true) + '<button class="btn" type="button" data-cut="' + i + '">刪掉</button></div>' : evRow(e, true)).join('') + '</div>' : '<p class="empty">這天沒有' + (st.tl.kind || st.tl.g ? '符合的' : '') + '紀錄。' + (days.length ? '有紀錄的日子：' + days.slice(0, 6).map(md).join('、') : '') + '</p>';
            $('v').innerHTML = o;
            if ($('hc')) $('hc').querySelectorAll('button').forEach(b => { b.onclick = b.onmouseenter = () => { $('hd').textContent = tell(Number(b.dataset.i)); $('hc').querySelectorAll('button').forEach(y => y.setAttribute('aria-pressed', y === b)); }; });
            $('v').querySelectorAll('[data-u]').forEach(b => { const u = d.undo[Number(b.dataset.u)]; b.onclick = () => undo(u.id, u.t); });
            if ($('ct')) $('ct').onclick = () => { st.tl.cut = !st.tl.cut; const y = $('sc').scrollTop; draw(); $('sc').scrollTop = y; };
            const gone = '時間軸和個人頁會看不到，報名、名單、記點和人數都不變。刪了救不回來，也不能復原。';
            if ($('ca')) $('ca').onclick = () => ask({ title: '刪掉' + gn + ' ' + md(d.day) + ' 的 ' + d.all.n + ' 筆紀錄？', body: (st.tl.g ? '' : '現在選的是全部球團，每一團這天的都會刪，連私訊和改設定的也刪。') + gone, yes: '刪掉 ' + d.all.n + ' 筆', no: '先不要', del: 1, run: () => post({ act: 'evdel', day: d.day, g: st.tl.g || undefined, max: d.all.max }) });
            $('v').querySelectorAll('[data-cut]').forEach(b => { const e = ev[Number(b.dataset.cut)], t = b.previousElementSibling; b.onclick = () => ask({ title: '刪掉這筆紀錄？', body: hm(e.at) + ' ' + t.querySelector('.m').innerText.replace(/\s+/g, ' ').trim() + '。' + gone, yes: '刪掉', no: '先不要', del: 1, run: () => post({ act: 'evdel', id: e.id }) }); });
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
            head(act.length + ' 個人報名過', '名單上共 ' + d.people.filter(p => p.card).length + ' 張卡，取消次數從 ' + md(dOf(d.born)) + ' 開始算', 'happy', 'racket');
            $('v').innerHTML = '<div class="f"><input class="all" id="pq" type="search" placeholder="找名字或卡號" aria-label="找名字或卡號" value="' + h(st.q) + '">' +
                '<select id="pg" aria-label="球團"><option value="">全部球團</option>' + d.groups.map(g => '<option value="' + h(g.key) + '"' + (g.key === st.pg ? ' selected' : '') + '>' + h(g.name) + '</option>').join('') + '</select>' +
                '<select id="ps" aria-label="排序">' + [['up', '報名最多'], ['cancel', '取消最多'], ['last', '最近有打'], ['ban', '禁用中']].map(x => '<option value="' + x[0] + '"' + (x[0] === st.sort ? ' selected' : '') + '>' + x[1] + '</option>').join('') + '</select></div><div id="pl" class="card"></div>';
            const list = () => {
                const q = st.q.trim().toLowerCase();
                let r = d.people.filter(p => (!q || p.name.toLowerCase().includes(q) || (p.card || '').toLowerCase().includes(q)) && (!st.pg || p.groups.includes(st.pg)));
                if (st.sort === 'ban') r = r.filter(p => p.ban).sort((a, b) => a.ban < b.ban ? 1 : -1);
                else if (st.sort === 'last') r = r.filter(p => p.last).sort((a, b) => a.last < b.last ? 1 : -1);
                else r = r.slice().sort((a, b) => b[st.sort] - a[st.sort] || b.up - a.up);
                const key = st.sort === 'cancel' ? 'cancel' : 'up', mx = Math.max(1, ...r.map(p => p[key]));
                $('pl').innerHTML = r.length ? r.map((p, i) => '<a class="row" href="#p-' + h(p.key) + '">' + (key === st.sort && i < 3 && p[key] && !q ? '<span class="av t" aria-label="第 ' + (i + 1) + ' 名">' + (i + 1) + '</span>' : '<span class="av" aria-hidden="true">' + h([...p.name][0] || '？') + '</span>') + '<span class="m"><b>' + h(p.name) + '</b> <small>' + (p.card ? h(p.card) : '還沒配對') + (p.head ? '，人頭卡' : '') + '</small><br><small>' + p.groups.map(k => h(gname(k))).join('、') + (p.ban ? '，<span class="out">禁用中，' + md(p.ban) + ' 可再用</span>' : '') + '</small><span class="pb"><i style="width:' + p[key] / mx * 100 + '%' + (key === 'cancel' ? ';background:var(--s6)' : '') + '"></i></span></span><span class="e">報名 ' + p.up + '<br>取消 ' + p.cancel + '</span></a>').join('') : '<p class="empty">找不到符合的人。</p>';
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
            if (!p) { head('找不到這個人', '', 'oops'); $('v').innerHTML = '<p class="empty">可能是連結舊了，從「個人」再找一次。</p>'; return; }
            head(p.name, [p.card || '還沒配對到名單', p.head ? '人頭卡' : '', p.ban ? '禁用中，' + mdw(p.ban) + '可再用' : '', p.card && !p.paired ? 'LINE 還沒配對' : ''].filter(Boolean).join('，'), p.ban ? 'wait' : p.up ? 'happy' : 'nap', p.up && !p.ban ? 'racket' : '');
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
            head(t.stopped ? '今天的 AI 已經自動停了' : '今天用了 ' + (t.neu / d.free * 100).toFixed(t.neu && t.neu < d.free * 0.1 ? 1 : 0) + '% 的免費額度', '每天早上 8 點重算，到 ' + num(d.stop) + ' 會自動停', t.stopped ? 'nap' : t.neu >= d.stop * 0.8 ? 'oops' : 'happy', t.stopped ? 'zz' : '');
            const color = m => { const i = d.models.indexOf(m); return i < 0 || i > 6 ? 'var(--s0)' : 'var(--s' + (i + 1) + ')'; };
            const short = m => String(m).split('/').pop();
            let o = '<div class="card"><div class="hero">' + ring(t.neu / d.free, (t.neu / d.free * 100).toFixed(t.neu && t.neu < d.free * 0.1 ? 1 : 0) + '%', '用掉了', { tick: d.stop / d.free, color: t.neu >= d.stop * 0.8 ? 'var(--bad)' : 'var(--s1)' }) + '<div><p><b>' + num(t.neu) + '</b><span class="sub">免費額度 ' + num(d.free) + '</span></p><p><b>' + num(t.calls) + ' 次</b><span class="sub">今天請 AI 幫忙</span></p><p class="sub">短線是自動停的地方</p></div></div><p class="sub">數字的單位是 neurons，Cloudflare 用它算 AI 用量。</p><a class="lk" href="#memory">球經記住的叫法和備註</a><a class="lk" href="#dmai">個人私訊 AI 的開關</a></div>';
            // 每天分模型
            const days = []; for (let i = 13; i >= 0; i--) days.push(add(d.today, -i));
            const by = days.map(u => { const m = {}; let s = 0; for (const r of d.rows) if (r.uday === u) { m[r.model] = (m[r.model] || 0) + r.neu; s += r.neu; } const all = d.total[u] ? d.total[u].neu : 0; const rest = all - s > 1 ? all - s : 0; return { u, m, rest, sum: s + rest }; });
            const mx = Math.max(1, ...by.map(x => x.sum));
            const rest = by.some(x => x.rest), top = [500, 1000, 2000, 5000, 10000].find(v => v >= mx) || Math.ceil(mx / 10000) * 10000, H = 176, yy = v => (1 - v / top) * H;
            o += '<h2>最近 14 天，分模型</h2><div class="plot" style="margin-top:22px">' + [top, top / 2].map(v => '<hr style="top:' + yy(v) + 'px"><span style="top:' + yy(v) + 'px">' + num(v) + '</span>').join('') + '<span style="top:' + H + 'px">0</span>' + (top >= d.stop ? '<hr class="lim" style="top:' + yy(d.stop) + 'px"><em style="top:' + (yy(d.stop) - 2) + 'px">' + num(d.stop) + ' 自動停</em>' : '') + '<div class="cols" id="cols">' + by.map((x, i) => '<button type="button" data-i="' + i + '" aria-pressed="' + (i === st.col) + '" aria-label="' + md(x.u) + '，' + num(x.sum) + ' neurons">' + d.models.filter(m => x.m[m]).map(m => '<i style="height:' + x.m[m] / top * 100 + '%;background:' + color(m) + '"></i>').join('') + (x.rest ? '<i style="height:' + x.rest / top * 100 + '%;background:var(--s0)"></i>' : '') + '</button>').join('') + '</div>' +
                '<div class="xl">' + by.map((x, i) => '<span>' + (i % 4 === 1 ? md(x.u) : '') + '</span>').join('') + '</div></div>' +
                '<div class="lg">' + d.models.map(m => '<span><i style="background:' + color(m) + '"></i>' + h(short(m)) + '</span>').join('') + (rest ? '<span><i style="background:var(--s0)"></i>後台上線前，沒分模型</span>' : '') + '</div><p class="read" id="read" aria-live="polite">點一天看細項。最高的一天是 ' + num(mx) + ' neurons。</p>';
            o += seg('sa', ['今天', '7 天', '30 天'], st.ai);
            const rows = d.rows.filter(inR);
            const sum = (list, f) => { const m = new Map(); for (const r of list) { const k = f(r), x = m.get(k) || { n: 0, neu: 0, tin: 0, tout: 0, bad: 0 }; x.n += r.n; x.neu += r.neu; x.tin += r.tin || 0; x.tout += r.tout || 0; x.bad += r.bad || 0; m.set(k, x); } return [...m].sort((a, b) => b[1].neu - a[1].neu); };
            const list = (title, s, nm, col) => { const mm = Math.max(0, ...s.map(x => x[1].neu)); return '<h2>' + title + '</h2>' + bars(s.map(x => [nm(x[0], x[1]), x[1].neu, num(x[1].neu) + '，' + num(x[1].n) + ' 次']), mm, col); };
            const ms = sum(rows, r => r.model);
            o += '<h2>哪個模型</h2>' + (ms.length ? bars(ms.map(x => [short(x[0]), x[1].neu, num(x[1].neu) + '，' + num(x[1].n) + ' 次', color(x[0])]), Math.max(...ms.map(x => x[1].neu))) + '<details><summary>看細項</summary><div class="scroll"><table class="mt"><thead><tr><th>模型</th><th>次數</th><th>讀進 token</th><th>寫出 token</th><th>neurons</th></tr></thead><tbody>' + ms.map(x => '<tr><td><i class="sw" style="background:' + color(x[0]) + '"></i>' + h(short(x[0])) + (x[1].bad ? ' <span class="out">失敗 ' + x[1].bad + '</span>' : '') + '</td><td>' + num(x[1].n) + '</td><td>' + num(x[1].tin) + '</td><td>' + num(x[1].tout) + '</td><td>' + num(x[1].neu) + '</td></tr>').join('') + '</tbody></table></div></details>' : '<p class="empty">還沒有分模型的紀錄。</p>');
            o += list('用在哪', sum(rows, r => r.purpose), k => USES[k] || '其他', 'var(--s4)');
            o += list('哪一團', sum(rows, r => r.g), gname, 'var(--s5)');
            const pm = new Map(); for (const r of d.people.filter(inR)) { const x = pm.get(r.key) || { n: 0, neu: 0, who: r.who }; x.n += r.n; x.neu += r.neu; pm.set(r.key, x); }
            o += list('誰的訊息用到 AI', [...pm].sort((a, b) => b[1].neu - a[1].neu).slice(0, 15), (k, x) => x.who, 'var(--s7)');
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
            head(bad ? '最近一天出錯 ' + bad + ' 次' : top[1] >= 0.8 ? '資料庫額度快用完了' : '一切正常', '從 ' + md(dOf(d.born)) + ' ' + hm(d.born) + ' 開始記錄', bad || top[1] >= 0.8 ? 'oops' : 'happy');
            const nm = { w: '寫入', d: '刪除', l: '列清單', r: '讀取' };
            let o = '<h2>今天的資料庫額度</h2><p class="sub">Cloudflare 免費額度，早上 8 點重算。用完那一種，+1、生通知就可能失敗。只算後台上線後球經自己用的。</p>' +
                '<div class="dial">' + ['w', 'd', 'l', 'r'].map(f => { const p = t[f] / d.limits[f], pc = p * 100; return '<div>' + ring(p, (pc && pc < 1 ? '<1' : Math.round(pc)) + '%', '', { color: p >= 0.8 ? 'var(--bad)' : 'var(--s5)', w: 13 }) + '<strong>' + nm[f] + '</strong><small>' + num(t[f]) + '<br>/ ' + num(d.limits[f]) + '</small></div>'; }).join('') + '</div>';
            const kk = Object.entries(k).filter(x => x[1]).sort((a, b) => b[1] - a[1]);
            if (kk.length) o += '<h3>寫入是誰用的</h3>' + bars(kk.map(x => [gname(x[0]), x[1], num(x[1]) + ' 次']), kk[0][1], 'var(--s5)');
            const ds = [...new Set(d.kvu.map(x => x.uday))].sort().reverse();
            if (ds.length > 1) o += '<details><summary>最近幾天</summary><div class="scroll"><table><thead><tr><th>日期</th><th>寫入</th><th>刪除</th><th>列清單</th><th>讀取</th></tr></thead><tbody>' + ds.map(u => { const s = f => num(d.kvu.filter(x => x.uday === u).reduce((a, x) => a + x[f], 0)); return '<tr><td>' + mdw(u) + '</td><td>' + s('w') + '</td><td>' + s('d') + '</td><td>' + s('l') + '</td><td>' + s('r') + '</td></tr>'; }).join('') + '</tbody></table></div></details>';
            o += '<h2>備份</h2><p>全部球團的名單、報名、記點、分帳、設定、LINE 配對和 AI 記憶，存成一個檔案。</p><p class="sub">' + (d.backup ? '上次備份：' + mdw(dOf(d.backup)) + ' ' + hm(d.backup) : '還沒備份過。') + '</p><button class="btn go" type="button" id="bu" style="width:100%">做一份備份</button>';
            if (d.roster) o += '<h2>' + h(gname('main')) + '的名單</h2><p class="sub">' + rosterLine(d.roster) + '</p>';
            o += '<h2>私訊你的提醒</h2><div>' + sw('dp', '撞卡時私訊我', d.dupPush, '同一張卡同一天排在兩團，球經私訊你是哪幾團，一張卡一天一次') + '</div>';
            o += '<h2>還沒配對的 LINE 帳號</h2>' + (d.unpaired.some(g => g.list.length) ? d.unpaired.filter(g => g.list.length).map(g => '<a class="row" href="#l-' + h(g.key) + '"><span class="m"><b>' + h(g.name) + '</b><br>' + g.list.map(h).join('、') + '</span><span class="e">' + g.list.length + ' 個 ›</span></a>').join('') : '<p class="empty">大家都配對好了。</p>');
            o += '<h2>出錯紀錄</h2>' + (d.err.length ? d.err.map(e => '<div class="row"><time>' + hm(e.at) + '</time><span class="m">' + h(PLACE[e.place] || e.place) + (e.g ? ' <small>' + h(gname(e.g)) + '</small>' : '') + '<br><small>' + h(e.msg) + '</small></span><span class="e">' + md(dOf(e.at)) + '</span></div>').join('') : '<p class="empty">最近 30 天沒有出錯。</p>');
            o += '<h2>這個後台</h2><p class="sub">在這裡改的都會記在時間軸。不記聊天內容。報名和 AI 紀錄留一年，出錯紀錄留 30 天。' + (d.synced ? '上次跟球經對帳：' + md(dOf(d.synced)) + ' ' + hm(d.synced) + '。' : '') + '</p><p><button class="btn" type="button" id="lo">登出</button></p>';
            $('v').innerHTML = o;
            $('dp').onclick = () => FLIP.push(d);
            $('bu').onclick = backup;
            $('lo').onclick = async () => { if (demo) { showLogin(); return; } await fetch('/admin/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {}); showLogin(); };
        },
    },
};
const USES = { intent: '看懂 +1 之類的話', chat: '跟球經聊天', chime: '沒叫它、自己回的', heads: '看懂人頭卡怎麼排' };
// 名單在 Cloudflare 那份的狀況（worker.js 的 loadMainRoster）
function rosterLine(r) {
    const n = (r.n || 0) + ' 人', at = r.at ? '，' + md(dOf(r.at)) + ' ' + hm(r.at) + ' 複製的' : '';
    return { same: 'Cloudflare 那份有 ' + n + at + '，跟網站一模一樣。球經現在讀這份。', wrote: '剛從網站複製了 ' + n + '到 Cloudflare，一分鐘後按「更新」再看。',
        wait: r.why ? '還沒看到 Cloudflare 那份，球經先用網站的，' + n + '。剛複製的話要等一分鐘。' : '網站剛改過名單，球經先用網站的，' + n + '。Cloudflare 那份十幾分鐘內會自己更新。',
        'site-down': '網站現在讀不到，球經用 Cloudflare 那份，' + n + at + '。', 'site-odd': '網站的名單不完整或少了很多人，球經先用 Cloudflare 那份，' + n + at + '。',
        'odd-format': '網站的名單有球經看不懂的寫法，所以沒有複製。球經先用網站的。', nothing: '網站和 Cloudflare 的名單現在都讀不到，球經會認不得人。' }[r.state] || '現在看不出來，按「更新」再試一次。';
}
const PLACE = { roster: '球員名單', line: '處理 LINE 訊息', reply: '回覆 LINE', web: '網站', ai: 'AI', login: '後台登入', monitor: '後台紀錄' };
// 生通知那一則從收到訊息到送出回覆花幾秒（worker 記在 d.ms）
const took = x => (x && x.ms && x.ms.sent ? '，回覆花 ' + (x.ms.sent / 1000).toFixed(1) + ' 秒' : '');
const KINDS = { up: ['plus', 'proxy'], off: ['minus', 'pminus', 'gone'], move: ['move'], notice: ['notice', 'renotice', 'sched', 'grab', 'ungrab'], ban: ['ban', 'unban'], game: ['nogame', 'regame', 'clear', 'restore', 'addp'], set: ['set', 'backup'] };
const KI = { plus: 'plus', proxy: 'plus', minus: 'minus', pminus: 'minus', gone: 'minus', move: 'move', nogame: 'no', clear: 'no', regame: 'ok', restore: 'ok', ban: 'dot', unban: 'ok', addp: 'plus', set: 'set', grab: 'ok', ungrab: 'mid' };
function evRow(e, showG) {
    const x = e.d || {}, day = dOf(e.at), names = l => (l || []).map(v => typeof v === 'string' ? h(v) : h(v.n || v.c)).join('、');
    const w = e.who ? h(e.who) : e.src === 'web' ? '網站上有人' : 'LINE 用戶', me = e.name ? h(e.name) : '';
    const same = e.wcard && e.wcard === e.card;
    const mv = x.pre ? (x.put || []).map(m => h(m.n) + ' 說好 ' + h(m.to)).concat((x.moves || []).map(m => h(m.n) + ' 說好的時間 ' + h(m.from) + ' 改成 ' + h(m.to))).join('，') + '（還沒生通知，先記住）'
        : (x.moves || []).map(m => h(m.n) + ' ' + h(m.from) + ' 換到 ' + h(m.to)).concat((x.put || []).filter(m => e.act === 'move' && m.to).map(m => h(m.n) + ' 排進 ' + h(m.to))).join('，');
    const T = {
        plus: ['ok', '報名', me || w], proxy: ['ok', '報名', w + ' 幫 ' + me + ' 報'], minus: ['no', '取消', me || w], pminus: ['no', '取消', x.src === 'schedule' ? me + '，' + w + ' 貼的新名單沒有他' : w + ' 幫 ' + me + ' 取消'],
        gone: ['no', '取消', me + '，幾點取消的不確定'], move: ['mid', '改時間', w + '：' + mv], notice: ['', '生通知', w + '，排了 ' + x.n + ' 位' + (mv ? '。' + mv : '') + took(x)], renotice: ['', '重新生', w + '，重排 ' + x.n + ' 位' + took(x)],
        sched: ['', '貼名單', w + '，' + (x.n || (x.list || []).length) + ' 位'], nogame: ['no', '不成團', w + ' 說的'], regame: ['ok', '恢復成團', w + ' 說的'], clear: ['no', '清空', w + ' 清掉 ' + names(x.list)], restore: ['ok', '復原', w + ' 放回 ' + names(x.list)],
        ban: ['mid', '記點', names(x.list) + (x.list && x.list[0] && x.list[0].avail ? '，' + md(x.list[0].avail) + ' 可再用' : '') + (x.auto ? '（自動）' : '')], unban: ['', '取消記點', names(x.list)], addp: ['', '加球員', w + ' 加了 ' + me], set: ['', '改設定', w + ' ' + h(x.t)], grab: ['ok', '搶到場地', w + '：' + h(x.t)], ungrab: ['', '取消搶到', w + '：' + h(x.t)], backup: ['', '備份', w + ' 做了一份備份'],
    }[e.act] || ['', e.act, w];
    const tags = [e.tday && e.tday !== day ? (e.tday === add(day, 1) ? '打明天的' : '打 ' + md(e.tday) + ' 的') : '', x.via === 'sticker' ? '貼圖' : x.via === 'emoji' ? '表情貼' : '', x.src === 'ai' ? 'AI 看懂的' : '', e.src === 'dm' ? '私訊' : e.src === 'admin' ? '在後台改的' : ''].filter(Boolean).join('，');
    const key = e.card || e.wcard;
    return '<' + (showG && key ? 'a href="#p-' + h(key) + '"' : 'div') + ' class="row"><time>' + (showG ? hm(e.at) : md(day)) + '</time><span class="m"><span class="k ' + T[0] + '">' + ico(KI[e.act] || 'list') + h(T[1]) + '</span> ' + T[2] + (tags ? ' <small>' + tags + '</small>' : '') + '</span><span class="e">' + (showG ? h(gname(e.g)) : hm(e.at)) + '</span></' + (showG && key ? 'a' : 'div') + '>';
}

function draw() { const open = opened(); VIEW[st.tab].draw(); cards(); document.querySelectorAll('#v details').forEach((x, i) => { if (open[i]) x.open = true; }); }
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
        if (!data) { head('讀不到資料', '', 'oops'); $('v').innerHTML = '<p class="alert">' + h(e.message) + '。按「更新」再試一次。</p>'; }
    }
}
const PARENT = { person: 'people', switches: 'groups', stickers: 'groups', manage: 'groups', roster: 'groups', pair: 'groups', memory: 'ai', dmai: 'ai' }, UPTEXT = { person: '‹ 所有人', manage: '‹ 所有球團', switches: '‹ 所有球團', stickers: '‹ 所有球團', pair: '‹ 所有球團', roster: '‹ 所有球團', memory: '‹ AI', dmai: '‹ AI' };
const opened = () => [...document.querySelectorAll('#v details')].map(x => x.open);
function route() {
    if (cur >= 0 && data) snaps.set(cur, { st: JSON.parse(JSON.stringify(st)), y: $('sc').scrollTop, open: opened(), data });
    const hs = history.state, old = hs && Number.isInteger(hs.i);
    cur = old ? hs.i : jump !== null ? jump : cur + 1;
    jump = null;
    if (!old) { try { history.replaceState({ i: cur }, ''); } catch (e) {} for (const k of [...snaps.keys()]) if (k >= cur) snaps.delete(k); }
    let x = location.hash.slice(1);
    try { x = decodeURIComponent(x); } catch (e) {}
    const tab = x.startsWith('p-') ? 'person' : x.startsWith('m-') ? 'manage' : x.startsWith('l-') ? 'pair' : x.startsWith('r-') ? 'roster' : VIEW[x] && !['person', 'manage', 'pair', 'roster'].includes(x) ? x : 'groups';
    toast('');
    if ($('dlg').open) $('dlg').close();
    if (newer) { st.pick = []; if (swap(true)) return; }
    const back = old ? snaps.get(cur) : null;
    data = null; $('v').innerHTML = '';
    if (back) Object.assign(st, back.st);
    if (tab === 'person') st.key = x.slice(2);
    if ((tab === 'manage' || tab === 'pair' || tab === 'roster') && !back) { st.mg = x.slice(2); st.mq = ''; st.pick = []; }
    st.tab = tab;
    document.querySelectorAll('nav a').forEach(a => { if (a.hash === '#' + (PARENT[tab] || tab)) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
    // 前面沒有頁可以回：裡面的頁給上一層（「所有人」），五個分頁就不放返回鍵
    $('bk').textContent = cur ? '‹ 返回上一頁' : UPTEXT[tab] || '';
    $('bk').hidden = !cur && !PARENT[tab]; $('nm').hidden = !$('bk').hidden;
    if (!back) {
        $('sc').scrollTop = 0;
        let s = null; try { s = JSON.parse(box('qjs')); } catch (e) {} box('qjs', null);
        if (s && s.hash === location.hash) { Object.assign(st, s.st); load().then(() => $('sc').scrollTop = s.y); } else load();
        return;
    }
    seq++;
    data = back.data;
    draw();
    document.querySelectorAll('#v details').forEach((d, i) => { d.open = !!back.open[i]; });
    $('at').textContent = hm(data.now) + ' 的資料';
    $('sc').scrollTop = back.y;
    if (back.old || (!demo && Date.now() - data.now > 60e3)) load(false, true); // 超過一分鐘的、剛剛改過東西的才在背後更新
}
$('bk').onclick = () => { if (cur) history.back(); else { jump = 0; location.replace('#' + PARENT[st.tab]); } };
$('tx').onclick = () => toast('');
$('re').onclick = () => load(true);
$('loginForm').onsubmit = async e => {
    e.preventDefault();
    $('loginMsg').textContent = '';
    if (demo) { $('pw').value = ''; $('pw').blur(); load(); return; }
    try {
        const r = await fetch('/admin/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: $('pw').value }) });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) { $('loginMsg').textContent = j.error || '登入失敗，等一下再試'; return; }
        $('pw').value = ''; $('pw').blur(); // 先收鍵盤再換頁
        load();
    } catch (x) { $('loginMsg').textContent = '連不上，檢查一下網路'; }
};
for (const t of ['pointerdown', 'keydown']) addEventListener(t, () => { touched = Date.now(); }, true);
// 開著的時候每分鐘自己更新；切走，或半小時沒碰就停，不浪費額度
document.addEventListener('visibilitychange', () => { if (!demo && !document.hidden && data && !busy() && Date.now() - data.now > 30e3) load(false, true); });
setInterval(() => { if (!demo && !document.hidden && data && !busy() && Date.now() - touched < 30 * 60e3 && (st.tab === 'groups' || (st.tab === 'timeline' && data.day === dOf(Date.now())))) load(false, true); }, 60e3);
// 小學妹：點一下跳起來，連點就接著跳。平常的眨眼、晃、小跳是 CSS，捲走了就停。
// 韋伶 12-27：手機開著「減少動態效果」她也要會動，所以這裡不看那個設定（只有吉祥物；網站和設定頁是溫和版）
function liven(box) {
    let on = false, again = false;
    const jump = () => {
        if (!box.animate) return;
        if (on) { again = true; return; }
        on = true;
        const y = 26, s = .09, f = (t, a) => 'translateY(' + t + 'px) scale(' + (1 + a) + ', ' + (1 - a) + ')';
        const a = box.animate([{ transform: f(0, 0) }, { transform: f(0, s), offset: .16 }, { transform: f(-y, -s / 2), offset: .48 }, { transform: f(0, s * .8), offset: .8 }, { transform: f(0, 0) }], { duration: 620, easing: 'ease-in-out' });
        a.onfinish = a.oncancel = () => { on = false; if (again) { again = false; jump(); } };
    };
    box.addEventListener('click', jump);
    $('sc').addEventListener('scroll', () => box.classList.toggle('still', $('sc').scrollTop > 260), { passive: true });
}
liven($('mas')); liven($('lm'));
// 鍵盤收起來後，iPhone 有時讓整頁停在往上推的位置：沒在打字就推回去
const settle = () => setTimeout(() => { const a = document.activeElement; if (!$('app').hidden && scrollY && !(a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName))) scrollTo(0, 0); }, 80);
addEventListener('focusout', settle);
if (window.visualViewport) visualViewport.addEventListener('resize', settle);
// 再點一次正在看的分頁＝回最上面（整頁不捲了，點 iPhone 最上面的時間列沒有用）
document.querySelector('nav').addEventListener('click', e => { const a = e.target.closest('a'); if (a && a.hash === (location.hash || '#groups')) $('sc').scrollTo({ top: 0, behavior: 'smooth' }); });
if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
addEventListener('hashchange', route);
if (demo) { $('demo').hidden = false; if (window.QJ_DEMO.note) $('demo').textContent = window.QJ_DEMO.note; $('pw').placeholder = '預覽：隨便打一個字就能進'; }
route();
}
</script>
</body>
</html>`;
