// 照 LINE 文件的規則畫 Flex 卡片（字級照 LINE 模擬器的 px）
window.FX=(m,o={})=>{const SZ={xxs:11,xs:13,sm:14,md:16,lg:19,xl:22,xxl:29},SP={none:0,xs:2,sm:4,md:8,lg:12,xl:16,xxl:20},BW={nano:120,micro:160,deca:220,hecto:241,kilo:260,mega:300,giga:o.giga||500};
const px=v=>v==null?null:/^[\d.]+(px|%)$/.test(v)?v:SP[v]!=null?SP[v]+'px':null, E=(t,c)=>{const e=document.createElement('div');if(c)e.className=c;return e};
const fs=(s,sc)=>{const b=SZ[s]||(/^\d+px$/.test(s||'')?parseFloat(s):16);return b*(sc?o.scale||1:1)};
function node(x,row,gap){const e=E();const s=e.style;s.minWidth=0;s.boxSizing='border-box';e.dataset.t=x.type;
 const fl=x.width&&row?0:x.flex!=null?x.flex:row?1:null; if(fl===0)s.flex=o.shrink0?'0 1 auto':'none';else if(fl!=null)s.flex=row?fl+' 1 0':'none';
 const g=x.margin!=null?px(x.margin):gap; if(g&&e)s[row?'marginLeft':'marginTop']=g; e._g=1;
 if(x.width)s.width=px(x.width);if(x.height&&x.type==='box')s.height=px(x.height);
 if(x.action){e.dataset.act=x.action.label||x.action.type}
 if(x.offsetStart){s.position='relative';s.left=px(x.offsetStart)}
 if(x.type==='text'){s.fontSize=fs(x.size,x.scaling)+'px';s.lineHeight=o.lh||'1.4';s.color=x.color||'#111';if(x.weight==='bold')s.fontWeight=700;if(x.align)s.textAlign=x.align;if(x.decoration==='underline')s.textDecoration='underline';
  if(x.wrap){s.whiteSpace='pre-wrap';s.overflowWrap='anywhere'}else{s.whiteSpace='nowrap';s.overflow='hidden';s.textOverflow='ellipsis';e.dataset.nowrap=1;if(x.adjustMode)e.dataset.fit=1}
  if(x.contents)for(const c of x.contents){const p=document.createElement('span');p.textContent=c.text;if(c.weight==='bold')p.style.fontWeight=700;if(c.color)p.style.color=c.color;e.append(p)}else e.textContent=x.text}
 else if(x.type==='button'){s.height=x.height==='sm'?'40px':'52px';s.borderRadius='8px';s.display='flex';s.alignItems='center';s.justifyContent='center';s.padding='0 16px';const st=x.style||'link';s.background=st==='link'?'transparent':x.color||(st==='primary'?'#17c950':'#dcdfe5');s.color=st==='link'?x.color||'#42659a':st==='primary'?'#fff':'#111';
  const p=E();p.style.cssText='white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;font-size:'+(16*(x.scaling?o.scale||1:1))+'px';p.dataset.nowrap=1;p.dataset.btn=1;if(x.adjustMode)p.dataset.fit=1;p.textContent=x.action.label;e.append(p)}
 else if(x.type==='image'){const w=px(x.size)||'100px',[a,b]=(x.aspectRatio||'1:1').split(':');s.width=w;s.aspectRatio=a+'/'+b;s.background='url(help-mascot.png) center/contain no-repeat'}
 else if(x.type==='separator'){s.borderTop='1px solid '+(x.color||'#d4d6da')}
 else if(x.type==='box'){const r=x.layout!=='vertical';s.display='flex';s.flexDirection=r?'row':'column';s.overflow='hidden';if(x.backgroundColor)s.background=x.backgroundColor;if(x.cornerRadius)s.borderRadius=px(x.cornerRadius);if(x.paddingAll)s.padding=px(x.paddingAll);for(const[k,c]of[['paddingTop','paddingTop'],['paddingBottom','paddingBottom'],['paddingStart','paddingLeft'],['paddingEnd','paddingRight']])if(x[k])s[c]=px(x[k]);if(x.justifyContent)s.justifyContent=x.justifyContent;if(x.alignItems)s.alignItems=x.alignItems;
  (x.contents||[]).forEach((c,i)=>e.append(node(c,r,i?px(x.spacing):null)))}
 return e}
const bub=b=>{const w=E();w.className='bub';w.style.cssText='width:'+(b.size==='giga'?o.giga||344:Math.min(BW[b.size||'mega'],o.kilo||999))+'px;background:#fff;border-radius:17px;overflow:hidden;flex:none;display:flex;flex-direction:column;box-shadow:0 1px 2px #0003';for(const k of['header','body','footer'])if(b[k]){const c=node(b[k],false);const st=(b.styles||{})[k];if(st&&st.backgroundColor)c.style.background=st.backgroundColor;if(k==='body')c.style.flex='1 0 auto';if(!b[k].paddingAll)c.style.padding=k==='footer'?'10px':'20px';w.append(c)}return w};
const c=m.contents||m;const box=E();box.className='msg';box.style.cssText='display:flex;gap:10px;align-items:stretch;overflow-x:auto';(c.type==='carousel'?c.contents:[c]).forEach(b=>box.append(bub(b)));
box.fit=()=>{if(o.fit!==false)box.querySelectorAll('[data-fit]').forEach(e=>{let f=parseFloat(e.style.fontSize);while(e.scrollWidth>e.clientWidth&&f>6){f-=.5;e.style.fontSize=f+'px'}})};
return box};
