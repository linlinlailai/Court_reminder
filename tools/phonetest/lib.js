// 量跑版：回傳一頁裡的問題
window.MEASURE=(win,opt={})=>{const d=win.document,vw=win.innerWidth,vh=win.innerHeight,out=[];const S=e=>win.getComputedStyle(e);
const name=e=>{let t=(e.innerText||e.value||e.placeholder||e.getAttribute('aria-label')||'').trim().replace(/\s+/g,' ').slice(0,18);const c=typeof e.className==='string'?e.className.trim().split(/\s+/).slice(0,2).join('.'):'';return e.tagName.toLowerCase()+(e.id?'#'+e.id:c?'.'+c:'')+'「'+t+'」'};
const se=d.scrollingElement;if(se.scrollWidth>vw+1)out.push(['PAGE-X',se.scrollWidth-vw]);const sc=d.getElementById('sc');if(sc&&sc.scrollWidth>sc.clientWidth+1)out.push(['SC-X',sc.scrollWidth-sc.clientWidth]);
const vis=e=>{if(!e.getClientRects().length)return false;const s=S(e);if(s.visibility==='hidden'||+s.opacity===0)return false;return !(e.checkVisibility&&!e.checkVisibility())};
const all=[...d.body.querySelectorAll('*')].filter(e=>!e.closest('svg')||e.tagName==='svg').filter(vis);
const scroller=e=>{for(let p=e.parentElement;p;p=p.parentElement){const o=S(p).overflowX;if((o==='auto'||o==='scroll')&&p!==d.body&&p.id!=='sc')return p;}return null};
const leaves=[];for(const e of all){const s=S(e),r=e.getBoundingClientRect();if(e.closest('#mas,#lm,.bob'))continue;
 if(s.position!=='absolute'&&r.width>0&&(r.right>vw+1||r.left<-1)&&!scroller(e))out.push(['OUT',name(e),Math.round(Math.max(r.right-vw,-r.left))]);
 const clip=/hidden|clip/.test(s.overflowX+s.overflowY);if(clip&&e.clientWidth&&e!==d.body&&e.id!=='sc'){if(e.scrollWidth>e.clientWidth+1)out.push(['CUT-X',name(e),e.scrollWidth-e.clientWidth]);if(e.scrollHeight>e.clientHeight+2&&!e.matches('.bub,.msg'))out.push(['CUT-Y',name(e),e.scrollHeight-e.clientHeight])}
 if((s.overflowX==='auto'||s.overflowX==='scroll')&&e.scrollWidth>e.clientWidth+1&&e.id!=='sc'&&!e.matches('.msg'))out.push(['SCROLL-X',name(e),e.scrollWidth-e.clientWidth]);
 const tn=[...e.childNodes].filter(n=>n.nodeType===3&&n.data.trim());
 if(tn.length&&!e.matches('.at')){const g=d.createRange();g.selectNodeContents(e);const rs=tn.flatMap(n=>{const q=d.createRange();q.selectNodeContents(n);return[...q.getClientRects()]}).filter(q=>q.width);
  const b=e.closest('button,a,.tag,.btn,label,th,td,.bub>div,.card')||e,br=b.getBoundingClientRect();for(const q of rs){if(q.right>br.right+1.5||q.left<br.left-1.5||(b.matches('button,.btn')&&(q.bottom>br.bottom+2||q.top<br.top-2))){out.push(['SPILL',name(b),Math.round(Math.max(q.right-br.right,br.left-q.left,q.bottom-br.bottom,br.top-q.top))]);break}}
  const lines=new Set(rs.map(q=>Math.round(q.top/4)));const tx=tn.map(n=>n.data.trim()).join('');const fs=parseFloat(s.fontSize);if(lines.size>=3&&r.width<fs*2.6&&tx.length>3)out.push(['SQUEEZE',name(e),Math.round(r.width)]);
  if(b.matches('button,.btn,.tag,.st,.k,[role=button]')&&lines.size>1&&tx.length<=6&&tn.length===1)out.push(['WRAP-SHORT',name(b),lines.size]);
  for(const q of rs)leaves.push([e,q])}
 if(e.matches('button,a[href],input,select,textarea,[role=button],[data-act],summary')&&!e.matches('[type=checkbox],[type=radio],[type=range]')){const m=Math.min(r.width,r.height);if(m<(opt.tap||32)&&m>0)out.push(['TINY',name(e),Math.round(r.width)+'x'+Math.round(r.height)])}
 if(e.matches('select')&&e.selectedOptions[0]){const c=d.createElement('canvas').getContext('2d');c.font=s.font;const w=c.measureText(e.selectedOptions[0].text).width,room=r.width-parseFloat(s.paddingLeft)-parseFloat(s.paddingRight)-4;if(w>room+1)out.push(['SEL-CUT',name(e)+e.selectedOptions[0].text.slice(0,12),Math.round(w-room)])}
 if(e.matches('input:not([type=checkbox]):not([type=radio]):not([type=range]),textarea')){const t=e.value||e.placeholder;if(t&&e.tagName==='INPUT'){const c=d.createElement('canvas').getContext('2d');c.font=s.font;const w=c.measureText(t).width,extra=e.type==='date'?24:0,room=r.width-parseFloat(s.paddingLeft)-parseFloat(s.paddingRight)-4;if(w+extra>room+1)out.push(['IN-CUT',name(e),Math.round(w+extra-room)])}}
}
for(let i=0;i<leaves.length;i++)for(let j=i+1;j<leaves.length&&j<i+60;j++){const[a,p]=leaves[i],[b,q]=leaves[j];if(a===b||a.contains(b)||b.contains(a))continue;const x=Math.min(p.right,q.right)-Math.max(p.left,q.left),y=Math.min(p.bottom,q.bottom)-Math.max(p.top,q.top);if(x>3&&y>6){const fx=e=>{for(let z=e;z;z=z.parentElement){if(/fixed|sticky/.test(S(z).position))return z}return null};if(fx(a)!==fx(b))continue;out.push(['OVERLAP',name(a)+'×'+name(b),Math.round(x)+'x'+Math.round(y)])}}
return out};
window.ZOOM=(win,k)=>{if(k===1)return;const L=[...win.document.querySelectorAll('body,body *')].filter(e=>!e.closest('svg'));const f=L.map(e=>parseFloat(win.getComputedStyle(e).fontSize));L.forEach((e,i)=>{if(!e.dataset.z){e.dataset.z=1;e.style.fontSize=f[i]*k+'px'}})};
const W=ms=>new Promise(r=>setTimeout(r,ms));window.W=W;
window.STATES={
site:{gen:async w=>{w.showTab('generator')},
 genopen:async w=>{w.showTab('generator');w.toggleBench();w.toggleBanBlock()},
 genend:async w=>{w.showTab('generator');w.toggleBench();w.toggleBanBlock();w.showSuccessMessage('已複製！人頭卡「阿一」記點了，1/5 可以再用');await W(200);w.scrollTo(0,1e6)},
 member:async w=>{w.showTab('membership');const s=w.document.getElementById('memberSelect');s.selectedIndex=4;w.onPlayerSelect();await w.loadCaptcha();await W(500);w.document.getElementById('captchaInput').value='aB3x';w.document.getElementById('memberBirthday').value='15';w.document.getElementById('memberPhone').value='168';w.queryMembership();await W(500)},
 tac:async w=>{w.showTab('tactical');await W(300)},tacdraw:async w=>{w.showTab('tactical');w.toggleDrawMode();await W(300)},
 tacfs:async w=>{w.showTab('tactical');w.toggleTacticalFullscreen(true);await W(300)},tacfsdraw:async w=>{w.showTab('tactical');w.toggleTacticalFullscreen(true);w.toggleDrawMode();await W(300)},
 score:async w=>{w.showTab('scoreboard');for(let i=0;i<20;i++)w.increaseScore('a');for(let i=0;i<20;i++)w.increaseScore('b');w.increaseScore('a')},
 scorewin:async w=>{w.showTab('scoreboard');for(let i=0;i<21;i++)w.increaseScore('b');for(let i=0;i<10;i++)w.increaseScore('a')},
 scorefs:async w=>{w.showTab('scoreboard');for(let i=0;i<20;i++)w.increaseScore('a');for(let i=0;i<19;i++)w.increaseScore('b');w.toggleScoreboardFullscreen(true)},
 split:async w=>{w.showTab('splitcalc');await W(700)},
 splitopen:async w=>{w.showTab('splitcalc');await W(700);w.toggleDistGrid();w.startEditPurchase('i1');w.document.querySelectorAll('#bi-dist-grid input[type=checkbox]').forEach((c,i)=>i<4&&c.click());await W(200)},
 stock:async w=>{w.showTab('splitcalc');await W(700);w.openBiUpdateDialog('阿華 Alexander',3,8);await W(200)},
 old:async w=>{w.showTab('splitcalc');w.showSplitSubTab('old-split');await W(800)},
 ledger:async w=>{w.showTab('publicaccount');await W(700)},ledgerin:async w=>{w.showTab('publicaccount');await W(700);w.document.getElementById('pa-description').focus()},
 pair:async w=>{w.showTab('linepair');await W(900)},
 ask:async w=>{w.askText({title:'團主是誰？',message:'改資料前先答對一題，這支手機答過一次就不會再問',choices:['小明','美美','大雄','阿華','佳佳','Christopher']});await W(200)},
 say:async w=>{w.eval("sure('要把「阿華 Alexander」今天的報名拿掉嗎？\\n拿掉後他要再打一次 +1 才會回來。','拿掉',true)");await W(200)}},
setup:{all:async w=>{await W(700)},bulk:async w=>{await W(700);w.document.getElementById('toggleBulkBtn').click();w.document.getElementById('bulkText').value='XJ12345 王小明 小明 000\n亂打的一行';w.document.getElementById('bulkAddBtn').click();w.document.getElementById('addPlayerBtn').click();await W(200)}},
admin:Object.fromEntries(['groups','timeline','people','ai','system','switches','stickers','dmai','memory','p-CK20002'].map(k=>[k,async w=>{w.location.hash=k;await W(500);w.document.querySelectorAll('details').forEach(x=>x.open=true)}]).concat(['m-','r-','l-'].map(k=>[k,async w=>{w.location.hash=k+'main';await W(500);w.document.querySelectorAll('details').forEach(x=>x.open=true)}]),[['dlg',async w=>{w.location.hash='system';await W(500);w.location.hash='m-main';await W(500);[...w.document.querySelectorAll('button,a')].find(b=>/預覽/.test(b.textContent)&&b.closest('#v')).click();await W(700)}]]))};
window.OPEN=async(box,src,wd,ht,st,o={})=>{const f=document.createElement('iframe');f.style.cssText='border:0;flex:none;background:#fff;width:'+wd+'px;height:'+ht+'px';const kind=src.replace(/^.*\//,'').replace(/\.html.*/,'');f.src=src;f.setAttribute('aria-hidden','true');f.tabIndex=-1;box.append(f);await new Promise(r=>f.onload=r);const w=f.contentWindow;{const z=w.document.createElement('style');z.textContent='::-webkit-scrollbar{width:0!important;height:0!important}';w.document.head.append(z)}await W(kind==='cards'?50:900);if(o.dark)w.postMessage({qjDark:true},'*'),w.document.documentElement.dataset.theme='dark';if(o.old){const s=w.document.createElement('style');s.textContent=o.old;w.document.head.append(s)}
 if(w.ready)await w.ready;const fn=(STATES[kind]||{})[st];if(fn)try{await fn(w)}catch(e){f.err=String(e)}ZOOM(w,o.fs||1);await W(120);if(o.y)(w.document.getElementById('sc')||w).scrollTo(0,o.y==='end'?1e6:o.y);return f};
