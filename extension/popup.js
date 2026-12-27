const de=(navigator.language||'en').toLowerCase().startsWith('de');
const L=de?{cap:'Live-Traffic · Mbit/s',dir:'direkt',pin:'Gepinnt: ',
 fast:'Bisher schnellster · Mbit/s — ',search:'Suche…',live:'Live-Traffic ',
 rand:'Zufälliger Exit (kein Pin)',run:'Suche läuft…',
 off:'offline – torspeed --serve starten',probe:'Probe ',
 dm:'Tor-Daemon',vs:'Vergleichen',nr:' (nicht bereit)',
 bt:'Browser über Tor',vp:'Systemproxy → Tor',
 nt:'Kein Tor-Daemon erreichbar – Seiten laden nicht',
 hunt:'Schnellsten Exit suchen',stop:'Stoppen & Besten behalten',
 unpin:'Exit-Pin lösen',cancel:'Abbrechen (Pin lösen)',meas:'Messen',
 other:'Eine andere Erweiterung steuert den Proxy',err:'Fehler',eip:'Exit-IP ',
 bl:'Im Hintergrund weiter optimieren',
 nd:'Kein Tor-Daemon erreichbar – Tor-Fenster öffnen?',
 po:'In eigenes Fenster ausklinken',
 pinTop:'Immer im Vordergrund halten',
 unpinTop:'Vordergrund-Pin lösen',
 maxT:'max möglich · Tor · Mbit/s',maxD:'max möglich · direkt · Mbit/s',
 auto:'auto'}:
{cap:'live traffic · Mbit/s',dir:'direct',pin:'Pinned: ',
 fast:'fastest so far · Mbit/s — ',search:'searching…',live:'live traffic ',
 rand:'Random exit (not pinned)',run:'Hunting…',
 off:'offline – run torspeed --serve',probe:'Probe ',
 dm:'Tor daemon',vs:'Compare',nr:' (not ready)',
 bt:'Route browser via Tor',vp:'System proxy → Tor',
 nt:"No Tor daemon reachable – pages won't load",
 hunt:'Find fastest exit',stop:'Stop & keep best',
 unpin:'Unpin exit',cancel:'Cancel (unpin)',meas:'Measure',
 other:'Another extension controls the proxy',err:'Error',eip:'exit IP ',
 bl:'Keep improving in background',
 nd:'no Tor daemon reachable – open a Tor window?',
 po:'Pop out into own window',
 pinTop:'Keep always on top',
 unpinTop:'Unpin from top',
 maxT:'max possible · Tor · Mbit/s',maxD:'max possible · direct · Mbit/s',
 auto:'auto'};
const $=i=>document.getElementById(i);
const SV=$('sv'),S=$('s'),LV=$('lv'),R=$('r'),T=$('st'),LG=$('lg'),H=$('h'),
 Q=$('p'),TC=$('tc'),VC=$('vc'),BC=$('bc'),NB=$('n'),MB=$('m'),DS=$('ds'),
 VS=$('vs'),MC=$('mc'),MW=$('mw'),AU=$('au'),EIP=$('eip'),PO=$('po'),
 PIN=$('pin');
const API='http://127.0.0.1:8765';
document.documentElement.lang=de?'de':'en';
$('cap').textContent=L.cap;$('tl').textContent=L.bt;$('vl').textContent=L.vp;
$('dl').textContent=L.dm;$('bl').textContent=L.bl;VS.textContent=L.vs;
MB.textContent=L.meas;AU.textContent=L.auto;
// the icon-only toggle/controls need accessible names – the visible text
// sits outside the <label>, so screen readers would otherwise read nothing
MC.setAttribute('aria-label',L.cap);
$('ds').setAttribute('aria-label',L.dm);
TC.setAttribute('aria-label',L.bt);VC.setAttribute('aria-label',L.vp);
BC.setAttribute('aria-label',L.bl);
PO.title=L.po;PO.setAttribute('aria-label',L.po);
// three contexts: the action popup (transient), the detached window (?win=1)
// and the picture-in-picture overlay (about:blank - popup.html never runs there
// otherwise). popout spawns the detached window; the pin lifts it into an
// always-on-top document-PiP window. PiP cannot be opened from the action
// popup itself, so the pin only appears once detached.
const isPip=location.protocol=='about:',isDetached=!isPip&&location.search.indexOf('win=1')>=0;
if(isDetached||isPip){
 // resizable contexts (never the action popup - viewport units would be
 // circular there because Chromium measures the popup around the content):
 // the panel flows with the window and the big number scales along
 document.body.classList.add('win');
 PO.style.display='none';PIN.style.display='block';
 PIN.title=isPip?L.unpinTop:L.pinTop;PIN.setAttribute('aria-label',PIN.title);
 PIN.classList.toggle('on',isPip);}
PO.onclick=()=>{try{
 chrome.windows.getCurrent(bw=>{
  // the action popup visually hangs off the toolbar's top right - the
  // detached window should appear where the user was just looking
  const left=Math.max(0,bw.left+bw.width-300),top=bw.top+80;
  const h=Math.min(600,Math.round(document.body.getBoundingClientRect().height)+40);
  chrome.windows.create({url:chrome.runtime.getURL('popup.html')+'?win=1',
   type:'popup',width:266,height:h,left,top,focused:true});
  window.close();});}catch(e){}};
// exact-fit sizing for the detached window. viewport metrics are truthful
// in normal windows, so the frame (outer minus inner) can be measured and
// the window calibrated onto the content. re-fits when the content height
// changes but stops permanently once the user resizes manually - a size
// we did not apply ourselves means the window now belongs to the user.
// hoisted so the pin flow can force a calibration before the PiP clones
// this window's geometry
let refit=()=>{};
if(isDetached){
 let userSized=false,appliedW=0,appliedH=0;
 refit=()=>{try{
  if(userSized)return;
  // skip in corrupted environments: inner can never exceed outer really
  if(innerWidth>outerWidth||innerHeight>outerHeight)return;
  if(appliedW&&(Math.abs(outerWidth-appliedW)>4||Math.abs(outerHeight-appliedH)>4)){
   userSized=true;return;}
  const dw=outerWidth-innerWidth,dh=outerHeight-innerHeight;
  const nw=250+dw,nh=Math.ceil(document.body.getBoundingClientRect().height)+dh;
  if(Math.abs(outerWidth-nw)>2||Math.abs(outerHeight-nh)>2){
   resizeTo(nw,nh);appliedW=nw;appliedH=nh;}
 }catch(e){}};
 refit();setTimeout(refit,900);setTimeout(refit,2600);setInterval(refit,5000);}
// pin: re-host this very page in an always-on-top PiP window. The PiP context
// has no extension APIs of its own, so a shim delegating to this window's
// real chrome object is injected before popup.js boots there; this window
// minimizes instead of closing to keep that bridge (and the browser-proxy
// toggle) alive, and restores when the overlay closes.
PIN.onclick=async()=>{
 if(isPip){window.close();return;}
 try{
  // the PiP's size comes from these hints (positioning is Chromium's
  // alone - bottom right at first, then the last manual position while
  // this opener lives), and programmatic resize inside a PiP requires a
  // user gesture, so it can never fix its own size up afterwards.
  // calibrate first and give the window manager a beat to apply it
  refit();
  await new Promise(r=>setTimeout(r,150));
  const pip=await documentPictureInPicture.requestWindow(
   {width:innerWidth,height:innerHeight});
  for(const el of document.querySelectorAll('style'))
   pip.document.head.appendChild(el.cloneNode(true));
  // a vertical scrollbar (new content rows, e.g. warnings) would eat
  // 15 px of the fixed width - hide it, the content is meant to fit
  pip.document.documentElement.style.scrollbarWidth='none';
  pip.document.title=document.title;
  pip.document.documentElement.lang=document.documentElement.lang;
  pip.document.body.innerHTML=document.body.innerHTML;
  pip.chrome=pip.chrome||{};
  if(!pip.chrome.storage)pip.chrome.storage={local:{
   get:(d,cb)=>{try{chrome.storage.local.get(d,cb);}catch(e){try{cb({});}catch(_){}}},
   set:(o,cb)=>{try{chrome.storage.local.set(o,cb||(()=>{}));}catch(e){}}}};
  if(!pip.chrome.runtime)pip.chrome.runtime={
   sendMessage:(o,cb)=>{try{chrome.runtime.sendMessage(o,r=>{
    pip.chrome.runtime.lastError=chrome.runtime.lastError;
    try{cb&&cb(r);}catch(_){}});}catch(e){}},
   getURL:u=>chrome.runtime.getURL(u),lastError:null};
  const s=pip.document.createElement('script');
  s.src=chrome.runtime.getURL('popup.js');
  pip.document.head.appendChild(s);
  chrome.windows.getCurrent(w=>chrome.windows.update(w.id,{state:'minimized'}));
  pip.addEventListener('pagehide',()=>{try{
   chrome.windows.getCurrent(w=>chrome.windows.update(w.id,
    {state:'normal',focused:true}));
   // the overlay shares state instead of syncing it back: re-read whatever
   // the user changed in there - display mode, routing toggles, daemon state
   try{chrome.storage.local.get({dispMode:'auto'},r=>{
    if(r&&['auto','live','max'].includes(r.dispMode)&&r.dispMode!=dispMode){
     dispMode=r.dispMode;renderBig();}});}catch(e){}
   poll();msg({sync:1},applyProxy);}catch(e){}});
 }catch(e){}};
let hunting=false,dkey='',noTor=false,lastS=null,progAt=0,
 live='–',huntBest={v:0,n:''},liveProbe={v:0,n:''},
 shownV=0,anim=0,lastGen=-1,ver='',
 liveNum=0,lastBwAt=0,dispMode='auto';
// Display mode state machine: 'auto' (default – live while traffic flows,
// otherwise the possible maximum), or manual 'live'/'max' once the user
// flips the toggle. Every finished measurement (mbps event) re-enters auto.
const saveMode=()=>{try{chrome.storage.local.set({dispMode});}catch(e){}};
try{chrome.storage.local.get({dispMode:'auto'},r=>{
 if(r&&['auto','live','max'].includes(r.dispMode)){dispMode=r.dispMode;
  renderBig();}});}catch(e){}
// While a hunt runs, the big number behaves like a speedometer needle:
// a faster probe pushes it up instantly, then it glides back down to
// the true mean – the settled value is the one that gets pinned.
const truth=()=>Math.max(huntBest.v,liveProbe.v);
const truthName=()=>liveProbe.v>huntBest.v?liveProbe.n:huntBest.n;
// Traffic counts as flowing when the averaged BW samples are meaningful
// and fresh – covers both Tor's per-second events and a dead daemon.
const liveActive=()=>lastBwAt&&Date.now()-lastBwAt<4000&&liveNum>=0.2;
// "max possible" is route-dependent: a Tor-routed tab is bounded by the
// measured Tor value, a direct tab by the no-Tor baseline. Fall back to
// whichever measurement exists when the matching one is missing.
const maxInfo=()=>{
 const tor=(()=>{if(!lastS)return 0;
  const bN=(lastS.best_at||0)>=(lastS.last_at||0);
  return (bN?lastS.best_mbps:lastS.last_mbps)||0;})();
 const dir=lastS?(lastS.direct_mbps||0):0,routed=TC.checked||VC.checked;
 let v=routed?tor:dir,kind=routed?'tor':'dir';
 if(!v){v=routed?dir:tor;kind=routed?'dir':'tor';}
 return{v,kind};};
const autoKind=()=>liveActive()||!maxInfo().v?'live':'max';
// Shrink the big number instead of overflowing (3+ digit direct baselines).
// the base size comes from css (fixed in the popup, vw-scaled in resizable
// windows) - reset the inline style first so resizing re-fits instead of
// sticking to a shrink applied once
const fitBig=()=>{
 S.style.fontSize='';
 let fs=parseFloat(getComputedStyle(S).fontSize);
 while(fs>22&&S.scrollWidth>S.clientWidth+1){fs-=2;S.style.fontSize=fs+'px';}};
if(isDetached||isPip)addEventListener('resize',fitBig);
const vis=(el,txt)=>{el.textContent=txt||'';el.style.display=txt?'':'none';};
const renderBig=()=>{
 if(!hunting){if(anim)cancelAnimationFrame(anim);anim=0;shownV=0;
  S.classList.remove('hunt');
  const kind=dispMode=='auto'?autoKind():dispMode,m=maxInfo();
  if(kind=='max'){
   SV.textContent=m.v?(m.v<100?m.v.toFixed(1):String(Math.round(m.v))):'–';
   $('cap').textContent=m.kind=='tor'?L.maxT:L.maxD;
  }else{
   SV.textContent=lastBwAt&&Date.now()-lastBwAt<4000?live:'–';
   $('cap').textContent=L.cap;}
  MC.checked=kind=='max';
  MW.classList.toggle('auto',dispMode=='auto');
  AU.classList.toggle('rset',dispMode!='auto');
  AU.title=dispMode=='auto'?'':
   (de?'zurück zum Auto-Modus':'back to auto');
  LV.style.display='none';fitBig();return;}
 // green only while a running probe beats the leading settled score
 S.classList.toggle('hunt',liveProbe.v>huntBest.v);
 SV.textContent=shownV?shownV.toFixed(1):'–';
 $('cap').textContent=shownV?L.fast+truthName():L.search;
 LV.textContent=L.live+live+' Mbit/s';LV.style.display='';fitBig();};
const settle=()=>{anim=0;
 const t=truth();
 if(Math.abs(shownV-t)<=0.05){shownV=t;renderBig();return;}
 shownV+=(t-shownV)*0.15;renderBig();
 anim=requestAnimationFrame(settle);};
const push=()=>{
 const t=truth();
 if(t>shownV+0.04){shownV=t;pulse();}
 renderBig();
 if(!anim)anim=requestAnimationFrame(settle);};
const post=p=>fetch(API+'/api/'+p,{method:'POST'}).then(()=>poll())
 .catch(()=>{T.textContent=L.off});
H.onclick=()=>post(hunting?'stop':'hunt');
NB.onclick=()=>post(hunting?'abort':'unpin');
MB.onclick=()=>post('measure');
DS.onchange=()=>post('daemon?addr='+encodeURIComponent(DS.value));
VS.onclick=()=>post('compare');
// Flipping the mode toggle always leaves auto mode: the click itself is
// the manual choice (left = live, right = max possible).
MC.onchange=()=>{dispMode=MC.checked?'max':'live';saveMode();renderBig();};
// Manual mode would otherwise be a dead end whenever no measurement can
// finish (e.g. no Tor daemon) - the auto chip is the way back.
AU.onclick=()=>{if(dispMode!='auto'){dispMode='auto';saveMode();renderBig();}};
VC.onchange=()=>fetch(API+'/api/proxy?on='+(VC.checked?1:0),{method:'POST'})
 .then(r=>r.json()).then(d=>{VC.checked=d.proxy})
 .catch(()=>{T.textContent=L.err;VC.checked=!VC.checked});
BC.onchange=()=>fetch(API+'/api/boost?on='+(BC.checked?1:0),{method:'POST'})
 .then(r=>r.json()).then(d=>{BC.checked=d.boost_auto})
 .catch(()=>{T.textContent=L.err;BC.checked=!BC.checked});
// Browser routing lives in bg.js – the popup only sends messages.
const msg=(o,cb)=>{try{chrome.runtime.sendMessage(o,r=>{
 if(!chrome.runtime.lastError&&r)cb(r);});}catch(e){}};
const applyProxy=r=>{
 // ignore replies older than the newest intent change (stale sync races)
 if(r.gen!=null){if(r.gen<lastGen)return;lastGen=r.gen;}
 noTor=!!r.noTor;TC.checked=!!r.on;
 if(r.error)T.textContent=L.other;else renderStat();
 renderBig();};
TC.onchange=()=>msg({proxy:TC.checked},applyProxy);
let noDaemon=false;
function renderStat(){
 let t;
 if(noDaemon)t=L.nd;
 else if(TC.checked&&noTor)t=L.nt;
 else if(lastS&&lastS.pinned_exit)
  t=L.pin+(lastS.pinned_name||lastS.pinned_exit.slice(0,12)+'…');
 else t=L.rand;
 if(hunting)t=L.run+' '+t;
 T.classList.toggle('warn',noDaemon);
 T.textContent=t+(noDaemon?'':(ver?' · '+ver:''));}
const fmtRes=s=>{
 const bN=(s.best_at||0)>=(s.last_at||0);
 const v=bN?s.best_mbps:s.last_mbps,t=bN?s.best_at:s.last_at;
 const parts=[];
 if(v){let x='Tor '+v.toFixed(1);
  if(t){const m=Math.max(0,Math.round((Date.now()/1000-t)/60));
   x+=de?' (vor '+m+' Min)':' ('+m+' min ago)';}
  parts.push(x);}
 if(s.direct_mbps>0)parts.push(L.dir+' '+Math.round(s.direct_mbps)+' Mbit/s');
 return parts.length?parts.join(' · '):'';};
function poll(){fetch(API+'/api/status').then(r=>r.json()).then(s=>{
 lastS=s;ver=s.version||'';
 const dl=s.daemons||[],key=dl.map(x=>x.addr+(x.ready?1:0)).join();
 noDaemon=!dl.some(x=>x.ready);
 if(key!==dkey){dkey=key;DS.innerHTML='';
  dl.forEach(x=>{const o=document.createElement('option');
   o.value=x.addr;o.textContent=x.name+(x.ready?'':L.nr);DS.appendChild(o)});}
 dl.forEach(x=>{if(s.daemon&&s.daemon.indexOf(x.addr)>=0)DS.value=x.addr});
 VC.checked=!!s.proxy;
 BC.checked=!!s.boost_auto;
 hunting=!!s.hunting;
 // boost status in #p, but never over an active probe line
 if(Date.now()-progAt>2000)
  vis(Q,(s.boost&&!hunting)?
   'Boost: '+(s.boost_probes||0)+(de?' Tests':' probes')+' · '+
   (s.boost_switches||0)+' '+
   (de?'Wechsel':((s.boost_switches||0)==1?'switch':'switches')):'');
 huntBest={v:s.hunt_best_mbps||0,n:s.hunt_best_name||''};
 if(!hunting)liveProbe={v:0,n:''};
 renderBig();
 H.textContent=hunting?L.stop:L.hunt;
 H.className=hunting?'sec':'';
 NB.textContent=hunting?L.cancel:L.unpin;
 MB.disabled=hunting;
 vis(R,fmtRes(s));
 vis(EIP,s.exit_ip?L.eip+s.exit_ip+
  (s.exit_name?' ('+s.exit_name+')':''):'');
 renderStat();}).catch(()=>{T.textContent=L.off;vis(R,'');});}
const bws=[];
const pulse=()=>{S.classList.remove('pulse');void S.offsetWidth;
 S.classList.add('pulse');};
// "best" = leading candidate's mean; "prog" = the running probe's rate.
// Both feed the badge via the background worker so it stays current.
// staleness has no timer of its own - re-arm a one-shot render per event so
// the display flips back to "max" ~4s after traffic stops, not at next poll
let staleT=0;
try{const es=new EventSource(API+'/events');
es.onmessage=e=>{const d=JSON.parse(e.data);
 if(d.type=='bw'){bws.push(d.down);if(bws.length>3)bws.shift();
  lastBwAt=Date.now();
  liveNum=bws.reduce((a,b)=>a+b,0)/bws.length*8/1e6;
  live=liveNum.toFixed(1);renderBig();
  clearTimeout(staleT);staleT=setTimeout(renderBig,4100);}
 if(d.type=='best'){huntBest={v:d.v,n:d.name};push();
  msg({badge:d.v});}
 if(d.type=='prog'){liveProbe={v:d.v,n:d.name};progAt=Date.now();
  vis(Q,L.probe+(d.name?d.name+': ':'')+d.v.toFixed(1)+' Mbit/s');
  push();if(d.v>huntBest.v)msg({badge:d.v});}
 // a finished measurement re-enters auto mode – the fresh number is the
 // one worth seeing, the user can still flip back manually afterwards
 if(d.type=='mbps'){vis(Q,'');
  if(dispMode!='auto'){dispMode='auto';saveMode();}
  poll();msg({badge:d.v});}
 // last log line only; poll() never touches #lg
 if(d.type=='log'){vis(LG,d.msg.slice(0,120));poll();}};
es.onerror=()=>{};}catch(e){}
poll();msg({sync:1},applyProxy);setInterval(poll,5000);
