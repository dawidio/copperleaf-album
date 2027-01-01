const $=s=>document.querySelector(s);
const entry=$('#entry'),keyField=$('#key'),locked=$('#locked'),inside=$('#inside'),page=$('#page'),dlg=$('#viewer'),submit=$('#unlock'),message=$('#message');
const enc=new TextEncoder(),dec=new TextDecoder();
const bytes=s=>Uint8Array.from(atob(s),l=>l.charCodeAt(0));
const clean=s=>String(s).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,' ').trim();
let data=null,secret=null,byId,reader=null,episode=0,stamp=0,abort=new AbortController(),sleepTimer,noticeTimer;
let queue=[],index=0,position=0,tour=[],route={},pool=new Map(),pdfPool=new Map(),opening=false;
const $el=(tag,cls='',copy='')=>{
 const x=document.createElement(tag);if(cls)x.className=cls;if(copy!==''&&copy!=null)x.textContent=copy;return x;
};
const make=(tag,cls,...children)=>{const e=$el(tag,cls);e.append(...children.filter(Boolean));return e};
const btn=(text,handler,cls='')=>{const b=$el('button',cls,text);b.type='button';b.addEventListener('click',handler);return b};
const link=(label,url)=>{const a=$el('a','',label);if(/^https?:\/\//i.test(url)){a.href=url;a.target='_blank';a.rel='noreferrer noopener';a.referrerPolicy='no-referrer'}return a};
const tagline=t=>$el('div','tag with-rule',t), para=t=>$el('p','',t);
const top=()=>{window.scrollTo({top:0,behavior:'instant'});page.focus({preventScroll:true})};
function notice(msg){
 clearTimeout(noticeTimer);const n=$('#notice');n.textContent=msg;n.hidden=false;
 noticeTimer=setTimeout(()=>{n.hidden=true;n.textContent=''},5000)
}
const idleLimit=30*60*1000;
let idleDeadline=0;
function checkIdle(){
 if(!secret)return;
 const remaining=idleDeadline-Date.now();
 if(remaining<=0){lock(true);return}
 clearTimeout(sleepTimer);sleepTimer=setTimeout(checkIdle,remaining);
}
function touch(){
 if(!secret||document.hidden)return;
 if(idleDeadline&&Date.now()>=idleDeadline){lock(true);return}
 idleDeadline=Date.now()+idleLimit;checkIdle()
}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)checkIdle()});
window.addEventListener('focus',checkIdle);
for (const type of ['pointerdown','touchstart','keydown','scroll'])window.addEventListener(type,touch,{passive:true});
function showSecret(open){
 keyField.type=open?'text':'password'; const b=$('#show');
 b.textContent=open?'Hide':'Show';b.setAttribute('aria-pressed',String(open))
}
$('#show').onclick=()=>showSecret(keyField.type==='password');
keyField.oninput=()=>{message.textContent='';keyField.removeAttribute('aria-invalid')};
function clearUrls(map){
 for(const val of map.values())if(typeof val==='string')URL.revokeObjectURL(val);
 map.clear()
}
const cardsObserver=new IntersectionObserver(items=>{
 for(const item of items)if(item.isIntersecting){cardsObserver.unobserve(item.target);fill(item.target)}
},{rootMargin:'300px 0px'});
function scrubView(){
 ++stamp;cardsObserver.disconnect();dlg.close();dlg.replaceChildren();queue=[];page.replaceChildren();clearUrls(pool);
}
function lock(auto=false){
 idleDeadline=0;
 ++episode;opening=false;abort.abort();abort=new AbortController();clearTimeout(sleepTimer);
 scrubView();$('#paths').replaceChildren();clearUrls(pdfPool);data=null;secret=null;byId=null;reader=null;tour=[];position=0;route={};inside.hidden=true;locked.hidden=false;
 keyField.value='';showSecret(false);submit.disabled=false;submit.textContent='Open album';$('#notice').hidden=true;
 message.textContent=auto?'The album locked after 30 minutes. Enter the code to reopen it.':'';
 document.title='Our family album';window.scrollTo(0,0);
 try{history.replaceState(null,'',location.pathname)}catch{}
}
$('#lock').onclick=()=>{lock();keyField.focus({preventScroll:true})};
$('#up').onclick=top;
window.addEventListener('pagehide',()=>lock());
window.addEventListener('pageshow',e=>{if(e.persisted)lock()});
async function get(file,signal=abort.signal){
 const res=await fetch(file,{credentials:'omit',referrerPolicy:'no-referrer',cache:'no-store',signal});
 if(!res.ok)throw new Error('network');
 return new Uint8Array(await res.arrayBuffer())
}
async function decrypt(cipher,key,ref){
 if(cipher.length<29)throw new Error('incomplete');
 const alg={name:'AES-GCM',iv:cipher.subarray(0,12),additionalData:enc.encode(ref),tagLength:128};
 return new Uint8Array(await crypto.subtle.decrypt(alg,key,cipher.subarray(12)))
}
function checkFile(file){if(!/^[a-f0-9]{32}\.bin$/.test(file))throw new Error('name');return file}
async function resource(name){
 const token=episode, key=secret;
 const file=checkFile(data.resources[name]);const bytes=await get(file);
 const plain=await decrypt(bytes,key,file);
 if(token!==episode)throw Error('closed');
 return plain
}
entry.onsubmit=async event=>{
 event.preventDefault();if(opening||secret)return;
 if(!crypto.subtle){message.textContent='Open the secure link in a current web browser to read the album.';return}
 let code=keyField.value.toLowerCase().replace(/[\s-]+/g,'');
 if(!code){message.textContent='Enter the code shared with you.';return}
 opening=true;const id=++episode;submit.disabled=true;submit.textContent='Opening…';message.textContent='';showSecret(false);
 let part='edition';
 try{
  const spec=JSON.parse(dec.decode(await get('edition.json')));
  if(spec.version!==1||spec.iterations!==900000||bytes(spec.salt).length!==24||bytes(spec.envelope).length!==60)throw Error('format');
  checkFile(spec.manifest);
  const key=await crypto.subtle.importKey('raw',enc.encode(code),'PBKDF2',false,['deriveKey']);code='';
  const derived=await crypto.subtle.deriveKey({name:'PBKDF2',salt:bytes(spec.salt),hash:'SHA-256',iterations:spec.iterations},key,{name:'AES-GCM',length:256},false,['decrypt']);
  part='code';
  const material=await decrypt(bytes(spec.envelope),derived,'private-album/1/'+spec.manifest);
  part='connection';
  const current=await crypto.subtle.importKey('raw',material,{name:'AES-GCM'},false,['decrypt']);material.fill(0);
  if(id!==episode)return;
  const contents=JSON.parse(dec.decode(await decrypt(await get(spec.manifest),current,spec.manifest)));
  if(id!==episode)return;
  if(!contents.pics?.length||!contents.people||!contents.resources)throw Error('data');
  data=contents;secret=current;byId=new Map(data.pics.map(p=>[p.id,p]));
  keyField.value='';entry.reset();keyField.value='';locked.hidden=true;inside.hidden=false;
  idleDeadline=Date.now()+idleLimit;
  go({view:'home'},true);checkIdle()
 }catch(e){
  if(id!==episode)return;
  if(part==='code'&&e.name==='OperationError'){
   message.textContent='That code didn’t match. Check the words and numbers and try again.';keyField.value='';keyField.setAttribute('aria-invalid','true');keyField.focus()
  }else{
   if(secret)lock();
   message.textContent='The album didn’t load. Check your connection and try again.'
  }
 }finally{
  code='';if(id===episode){submit.disabled=false;submit.textContent='Open album';opening=false}
 }
};
async function getURL(file,pdf=false){
 const cache=pdf?pdfPool:pool,token=episode,v=stamp;
 if(cache.has(file))return cache.get(file);
 const part=pdf&&data.pdfUpdates?.[file];
 const promise=Promise.all(part?[resource(file),resource(part)]:[resource(file)]).then(parts=>{
  if(token!==episode||(!pdf&&v!==stamp))throw Error('closed');
  const url=URL.createObjectURL(new Blob(parts,{type:pdf?'application/pdf':'image/webp'}));cache.set(file,url);return url;
 }).catch(error=>{if(cache.get(file)===promise)cache.delete(file);throw error});
 cache.set(file,promise);return promise
}
async function fill(im){
 const name=im.dataset.asset;
 try{const u=await getURL(name);if(im.isConnected){im.src=u;im.alt=im.dataset.alt}}
 catch{
  if(!im.isConnected)return;
  im.alt='Photo unavailable. Select to try again.';
  if(im.closest('.viewer-media'))im.replaceWith(btn('Try loading again',()=>showPic(index),'outline'))
 }
}
function img(id,small=false,lazy=true){
 const target=byId.get(id);const im=$el('img');im.alt='';im.dataset.alt=target?.title||'Photograph';
 im.dataset.asset=id+(small?'.thumb.webp':'.webp');im.decoding='async';
 if(lazy)cardsObserver.observe(im);else queueMicrotask(()=>fill(im));
 return im
}
function art(id,cls='photobox',list=null,small=false){
 const b=btn('',()=>preview(id,list),cls);b.append(img(id,small));b.setAttribute('aria-label','Enlarge '+byId.get(id).title);return b
}
function preview(id,list){
 queue=list&&list.includes(id)?list:[id];index=queue.indexOf(id);showPic(index);
 if(!dlg.open)dlg.showModal();
 dlg.querySelector('.closeview')?.focus({preventScroll:true})
}
function temporaryPDF(label,name,cls='prime'){
 const b=btn(label,async()=>{
  if(!secret)return;const token=episode;b.disabled=true;b.textContent='Preparing…';
  try{
   const u=await getURL(name,true);
   if(token!==episode||!b.isConnected)return;
   const link=$el('a',cls==='textlink'?'textlink':'file-ready','Save PDF');
   link.href=u;link.download=name;link.rel='noreferrer noopener';
   const open=$el('a','textlink','View PDF');open.href=u;open.target='_blank';open.rel='noreferrer noopener';
   const wrap=make('div','actions',open,link);b.replaceWith(wrap);open.focus({preventScroll:true})
  }catch{if(!b.isConnected)return;b.disabled=false;b.textContent='Try the PDF again';notice('The PDF could not load. Check your connection.')}
 },cls);return b
}
function showPic(k){
 if(!queue.length)return;
 index=(k+queue.length)%queue.length;
 const current=byId.get(queue[index]);if(!current)return;
 const im=img(current.id,false,false);const media=make('div','viewer-media',im);
 const zoom=btn('Zoom in',()=>{const big=media.classList.toggle('zoom');zoom.textContent=big?'Fit image':'Zoom in';zoom.setAttribute('aria-pressed',String(big));if(big){media.scrollLeft=(media.scrollWidth-media.clientWidth)/2;media.scrollTop=(media.scrollHeight-media.clientHeight)/2}else media.scrollTo(0,0)});
 im.onclick=()=>zoom.click();
 const close=btn('Close',()=>dlg.close(),'closeview');
 const top=make('div','vtop',$el('strong','',queue.length>1?String(index+1)+' of '+queue.length:'Full image'),make('div','actions',zoom,close));
 const title=$el('h2','',current.title);title.id='photo-title';
 const desc=make('div','',title,para(current.note),photoNames(current.id));
 if(current.ref)desc.append(link('Open source',current.ref));
 if(current.pdf)desc.append(temporaryPDF('Source PDF',current.id+'.pdf','textlink'));
 const foot=make('div','vfooter',desc);
 if(queue.length>1)foot.append(make('div','actions',btn('Previous',()=>showPic(index-1)),btn('Next',()=>showPic(index+1))));
 const focus=dlg.contains(document.activeElement)?document.activeElement.textContent:'';
 dlg.replaceChildren(make('div','dialogbox',top,media,foot));
 if(dlg.open)([...dlg.querySelectorAll('button')].find(v=>v.textContent===focus)||close).focus({preventScroll:true});
 let touch;
 media.ontouchstart=e=>{touch=e.touches.length===1?e.touches[0]:null};
 media.ontouchmove=e=>{if(e.touches.length!==1)touch=null};
 media.ontouchend=e=>{
  if(!touch||media.classList.contains('zoom')||queue.length<2||e.changedTouches.length!==1)return;
  const dx=e.changedTouches[0].clientX-touch.clientX,dy=e.changedTouches[0].clientY-touch.clientY;
  if(Math.abs(dx)>56&&Math.abs(dx)>1.6*Math.abs(dy))showPic(index+(dx<0?1:-1))
 }
}
dlg.onclose=()=>{if(!dlg.open){dlg.replaceChildren();queue=[]}};
dlg.onkeydown=e=>{if(e.key==='ArrowLeft'||e.key==='ArrowRight'){e.preventDefault();showPic(index+(e.key==='ArrowLeft'?-1:1))}};
const pickSide=k=>data?.paths&&['p','m'].includes(k)&&data.paths[k]?k:'';
const sideNow=()=>data?.paths?.[route.side]||null;
const routePics=()=>sideNow()?sideNow().images.map(id=>byId.get(id)).filter(Boolean):data.pics;
const charts=()=>routePics().filter(p=>p.g==='tree').map(p=>p.id);
const routePages=()=>sideNow()?.pages||reader.map(p=>p.page);
const article=n=>sideNow()?.excerpts?.[n]||reader[n-1];
const inOrder=n=>!sideNow()||sideNow().pages.includes(n);
function inBranch(key){
 const side=sideNow();
 return Boolean(data.people[key])&&(!side||data.families.some(f=>side.households.includes(f[0])&&inHouse(f,key)));
}
function profilePhotos(key,kind='identified'){
 return Object.entries(data.photoIndex||{}).filter(([id,t])=>t[kind].includes(key)&&byId.has(id)&&(!sideNow()||sideNow().images.includes(id))).map(([id])=>id);
}
function photoBadge(key){
 const ids=profilePhotos(key);
 if(!ids.length)return null;
 const preferred=data.people[key]?.[4];
 const thumbnail=img(ids.includes(preferred)?preferred:ids[0],true);
 thumbnail.className='person-thumb';thumbnail.dataset.alt='';return thumbnail
}
function openPerson(key){
 const f=data.families.find(f=>inHouse(f,key)&&(!sideNow()||sideNow().households.includes(f[0])));
 if(f)go({view:'tree',id:f[0],person:key,showProfile:true});
}
function namedButton(key,withPhoto=true){
 const b=btn('',()=>openPerson(key),'person-link');
 const thumb=withPhoto&&photoBadge(key);
 if(thumb)b.append(thumb);
 b.append($el('span','',data.people[key][0]));return b
}
function photoNames(id,compact=false){
 const index=data.photoIndex?.[id];
 if(!index)return null;
 const block=$el('div','picture-names');
 for(const kind of ['identified','potential']){
  const keys=index[kind].filter(inBranch);
  if(!keys.length)continue;
  const row=make('div','who-row',$el('span','who-label',kind==='identified'?'Identified':'Possible'));
  for(const key of keys)row.append(namedButton(key,false));
  if(compact&&keys.length>3){
   const fold=make('details','who-more',make('summary','',kind==='identified'?keys.length+' people named':keys.length+' possible matches'),row);
   block.append(fold)
  }else block.append(row)
 }
 if(!compact&&index.note)block.append($el('p','caption',index.note));
 return block.childElementCount?block:null;
}
function photoIndexButton(){
 const b=btn('',()=>go({view:'portraits'}),'people-index');
 const faces=$el('span','index-preview'),seen=new Set();
 for(const id of data.profilePreviews||[]){
  if(!inBranch(id))continue;
  const thumb=photoBadge(id);
  if(!thumb||seen.has(thumb.dataset.asset))continue;
  faces.append(thumb);seen.add(thumb.dataset.asset);if(seen.size===3)break
 }
 b.append(faces,$el('span','','Photos by name'));
 if(route.view==='portraits')b.setAttribute('aria-current','page');
 return b
}
function photoDirectory(){
 const rows=personChoices().filter(row=>row.timeline?(!sideNow()||row.note.side===route.side):!row.note&&inBranch(row.key));
 const results=$el('div','portrait-list');
 const counter=$el('p','results');counter.setAttribute('role','status');
 const groups=rows.map(row=>{
  const yes=profilePhotos(row.key).length,maybe=profilePhotos(row.key,'potential').length;
  const src=data.portraitSources?.[row.key];
  const weight=src?0:yes?1:maybe?2:3;
  const label=src?'School portrait':yes?[yes+' identified',maybe?maybe+' possible':''].filter(Boolean).join(' · '):maybe?maybe+' possible':'No photo yet';
  return {...row,weight,photoLabel:label}
 });
 function update(value){
  route.q=value;
  const hits=clean(value)?matchNames(groups,value):groups;
  const sorted=[...hits].sort((a,b)=>a.weight-b.weight||a.label.localeCompare(b.label));
  results.replaceChildren();
  counter.textContent=sorted.length?sorted.length+(sorted.length===1?' name':' names'):'No matching name in this view. Try Both families.';
  for(const row of sorted){
   const b=btn('',()=>row.timeline?visitTimeline(row.key):openPerson(row.key),'portrait-choice');
   const thumb=photoBadge(row.key);
   if(thumb)b.append(thumb);
   b.append(make('span','portrait-label',$el('strong','',row.label),$el('small','',row.photoLabel)));
   results.append(b)
  }
 }
 const search=searchbar('Find someone in this view','First or last name',route.q||'',update);
 page.append(chapterHeadline(sideNow()?.heading||'Family album','Photos by name','Choose a name to see photographs and possible matches. Some pictures show a group. The caption explains who is identified.'),search,counter,results);
 update(route.q||'')
}
function personPictures(key){
 const panel=$el('section','profile-album');
 const external=data.portraitSources?.[key];
 const known=profilePhotos(key),possible=profilePhotos(key,'potential');
 if(external){
  const photo=link(external.label,external.url);photo.className='portrait-source';
  panel.append(make('div','portrait-lead',$el('h3','','School portrait'),photo,para(external.caption),link(external.credit,external.origin)));
 }
 if(!known.length&&!possible.length&&!external){
  panel.append($el('p','photo-empty','No photograph has been identified for this person yet.'))
 }
 for(const [title,ids] of [['Identified',known],['Possible matches',possible]]){
  if(!ids.length)continue;
  const grid=$el('div','profile-grid');
  panel.append($el('h3','',title+' · '+ids.length));
  if(title==='Possible matches')panel.append(para('These identifications still need confirmation.'));
  for(const id of ids){
   const b=art(id,'profile-tile',ids,true);
   b.append($el('span','',byId.get(id).title));grid.append(b)
  }
  panel.append(grid)
 }
 return panel;
}
function chapterNames(n,images){
 const keys=new Set(data.chapterPeople?.[n]||[]);
 for(const id of images)for(const key of data.photoIndex?.[id]?.identified||[])keys.add(key);
 const visible=[...keys].filter(inBranch);
 if(!visible.length)return null;
 const group=$el('div','chapter-people');
 group.setAttribute('role','group');
 group.setAttribute('aria-label','Related profiles');
 for(const key of visible)group.append(namedButton(key));
 return make('div','related-profiles',tagline('Related profiles'),group)
}
function paths(){
 const group=$('#paths');group.replaceChildren();
 if(!data.paths)return;
 const bar=make('div','switcher');
 bar.setAttribute('role','group');bar.setAttribute('aria-label','Choose a family');
 for(const [side,label] of [['','Both families'],...Object.entries(data.paths).map(([k,d])=>[k,d.label])]){
  const b=btn(label,()=>{if(side!==route.side)go({view:route.view,side})});
  b.setAttribute('aria-pressed',String(side===route.side));bar.append(b)
 }
 group.append(bar,photoIndexButton())
}
function go(where,first=false){
 if(!secret)return;
 const side=pickSide(first?location.hash.slice(1):where.side??route.side);
 where={...where,side};
 if(!first){tour[position]={...route,y:window.scrollY};position++;tour.length=position}
 tour[position]=where;
 try{history[first?'replaceState':'pushState']({p:position},'',location.pathname+(side?'#'+side:''))}catch{}
 render(where)
}
window.onpopstate=e=>{
 if(!secret)return;
 if(e.state?.p==null||!tour[e.state.p]){lock();return}
 tour[position]={...route,y:window.scrollY};position=e.state.p;render(tour[position])
};
document.querySelectorAll('[data-view]').forEach(b=>b.onclick=()=>go({view:b.dataset.view}));
function jump(n){go({view:'book',n})}
function family(id,person){go({view:'tree',id,person})}
function render(next){
 scrubView();route=next;paths();
 for(const b of document.querySelectorAll('nav button')){
  if(b.dataset.view===(route.view==='portraits'?'photos':route.view))b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')
 }
 if(route.view==='home')home();else if(route.view==='portraits')photoDirectory();else if(route.view==='tree')tree();else if(route.view==='photos')gallery();else book();
 top();
 if(next.timelineFocus!==undefined){
  const section=page.querySelector('.family-timeline');
  const target=Array.from(page.querySelectorAll('.time-event')).find(row=>row.dataset.event===next.timelineFocus)||section;
  delete next.timelineFocus;
  if(target){target.focus({preventScroll:true});target.scrollIntoView({block:'start'})}
 }else if(next.showProfile){
  delete next.showProfile;
  const card=page.querySelector('.sidecard');
  if(card){card.focus({preventScroll:true});card.scrollIntoView({block:'start'})}
 }else if(next.y)requestAnimationFrame(()=>scrollTo(0,next.y))
}
function chapterHeadline(label,title,description){
 return make('div','sectionhead',tagline(label),$el('h1','',title),para(description))
}
function home(){
 const side=sideNow(),open=data.opening,branch=side?.branch||data.families[0][0];
 const headline=$el('h1','',side?.heading||open?.subject||data.title);
 const main=make('div','',tagline(side?.sideTitle||open?.prefix||'The family collection'),headline,$el('p','lede',side?.intro||data.intro),
   make('div','actions',btn('Explore the tree',()=>family(branch),'prime'),btn('Browse photos',()=>go({view:'photos'}),'outline'),timelineButton()));
 const portraits=side?[side.opening]:open?.portraits||[[data.homePhoto,data.homeCaption,'The reunion',16]];
 const panel=$el('div',portraits.length===2?'portraits':'portrait');
 for(const [pic,caption,action,n] of portraits){
  panel.append(make('figure','',art(pic,'photobox',portraits.map(p=>p[0])),
   make('figcaption','',caption,btn(action,()=>jump(n),'textlink'),photoNames(pic,true))))
 }
 const search=personSearch();search.box.classList.add('name-home');
 page.append(search.box,make('div','hero history-home',main,panel));
 if(side||data.latest){
  const {image,heading,intro,action,page:target}=side?{image:side.chart,heading:side.label+' family tree',intro:side.households.length+' households. Follow the names on the chart, then visit each family for the records behind it.',action:'Read from the chart',page:side.page}:data.latest;
  const summary=make('div','',tagline('Generations'),$el('h2','',heading),para(intro),btn(action,()=>jump(target),'textlink'));
  const chart=art(image,'photobox',charts());
  page.append(make('section','strip newest',summary,chart))
 }
 const stories=$el('div','storygrid');
 for(const [pic,title,detail,p] of side?.stories||data.more){
  const b=btn('',()=>jump(p),'storycard');
  b.append(make('span','frame',img(pic,true)),$el('h3','',title),$el('span','muted',detail));stories.append(make('div','story-person',b,photoNames(pic,true)))
 }
 page.append(make('section','strip',tagline(side?.heading||'From both branches'),$el('h2','', 'Family stories'),stories));
 if(!side||side.images.includes(data.homePhoto)){
  const pair=[data.homePhoto,data.reunionImage];
  const reunion=make('div','',tagline('The family album'),$el('h2','','The 1957 reunion'),para(data.homeCaption),
   make('div','actions',btn('See the caption',()=>preview(data.reunionImage,pair),'textlink'),btn('Read the story',()=>jump(16),'textlink')));
  page.append(make('section','strip newest',reunion,art(data.homePhoto,'photobox',pair)));
  const quick=$el('div','quick'),sibs=data.families.find(f=>f[0]==='three')||data.families[1];
  for(const id of sibs[5]){
   const p=data.people[id];
   const b=btn('',()=>openPerson(id));const thumb=photoBadge(id);if(thumb)b.append(thumb);b.append($el('strong','',p[0]),$el('span','subtitle',p[1]));quick.append(b)
  }
  const text=make('div','',tagline('In her own words'),$el('h2','',data.featureTitle),para(data.featureText),btn('Read the airport story',()=>jump(79),'textlink'));
  page.append(make('section','strip feature',art(data.featurePicture,'thinpic'),text,quick))
 }
 page.append(make('div','strip',tagline('Keep a copy'),$el('h2','','For the family bookshelf'),documents()))
}
function field(label,choices,selected,callback){
 const s=$el('select');for(const [val,t] of choices)s.append(new Option(t,val));
 s.value=selected;s.onchange=()=>callback(s.value);
 return make('label','field',$el('span','',label),s)
}
function searchbar(label,placeholder,value,update){
 const f=$el('input');f.type='search';f.placeholder=placeholder;f.autocomplete='off';f.spellcheck=false;
 f.value=value||'';f.oninput=()=>update(f.value);
 return make('label','field',$el('span','',label),f)
}
const inHouse=(f,key)=>f[4].includes(key)||f[5].includes(key)||!!f[8]?.includes(key);
// Dated mentions can be searched without inserting a new person or parent link.
function visitTimeline(eventId=''){
 const t=data.timeline;
 go({view:'tree',side:route.side?t.side:'',id:t.branch,person:t.person,timelineFocus:eventId});
}
function timelineButton(){
 const t=data.timeline;
 if(!t||(sideNow()&&route.side!==t.side))return null;
 return btn(t.title,()=>visitTimeline(),'textlink timeline-link');
}
function appendTimeline(branch){
 const t=data.timeline;
 if(!t||branch!==t.branch||(sideNow()&&route.side!==t.side))return;
 const heading=$el('h2','',t.title);heading.id='timeline-heading';
 const list=$el('ol','time-list');
 const section=make('section','family-timeline',heading,para(t.intro),list);
 section.setAttribute('aria-labelledby',heading.id);section.tabIndex=-1;
 for(const event of t.entries){
  const when=$el('time','',String(event.year));when.dateTime=String(event.year);
  const copy=make('div','time-copy',$el('h3','',event.name||event.title),para(event.text));
  if(event.limits)copy.append($el('p','time-limit',event.limits));
  if(event.name)copy.append($el('p','photo-empty','No photograph has been identified for this person yet.'));
  const ref=event.page?reference('See the record',event.page):link(event.source,event.url);
  if(ref)copy.append(make('div','sources',ref));
  const row=make('li','time-event',when,copy);
  if(event.id){row.tabIndex=-1;row.dataset.event=event.id}
  list.append(row);
 }
 page.append(section);
}
function personChoices(){
 const lookup=data.nameSearch||{},side=sideNow();
 const entries=Object.entries(data.people).map(([key,p])=>{
  const homes=data.families.filter(h=>inHouse(h,key));
  const current=homes.filter(h=>!side||side.households.includes(h[0]));
  const home=current.find(h=>h[0]===route.id)||current[0]||homes[0];
  const label=p[7]||p[0], [display,...notes]=label.split(' · ');
  const names=[p[0],display,...notes.filter(s=>/^\p{Lu}\p{Ll}+$/u.test(s)),...(lookup.aliases?.[key]||[])];
  const shortName=clean(display).split(' ').length===1;
  const initials=clean(p[0]).split(' ');
  if(initials.length>2&&initials.every(x=>x.length>1)){
   const letters=initials.slice(0,-1).map(s=>s[0]).join('');
   names.push(letters+' '+initials.at(-1));
  }
  const firstDetail=p[1].split(' · ');
  if(firstDetail.length>1&&/^\p{Lu}\p{Ll}+$/u.test(firstDetail[0]))names.push(firstDetail[0]);
  return {key,label,shortName,detail:p[1],home:home?.[0],side:current.length?route.side:'',names};
 }).filter(x=>x.home);
 if(data.timeline){
  for(const event of data.timeline.entries.filter(e=>e.name)){
   const note={...event,side:data.timeline.side};
   entries.push({key:note.id,label:note.name,detail:data.timeline.title,names:[note.name],note,timeline:true});
  }
 }
 for(const note of lookup.notes||[]){
  entries.push({key:note.id,label:note.name,detail:'Family note',names:[note.name],note});
 }
 return entries;
}
function matchNames(rows,value){
 const q=clean(value);
 if(!q)return [];
 const parts=q.split(' ');
 const familyLabels=Object.values(data.paths||{}).map(side=>clean(side.label));
 const other=parts.filter(s=>!familyLabels.includes(s));
 const ranked=[];
 for(const row of rows){
  const names=row.names.map(clean);
  const words=names.join(' ').split(' ');
  if(!parts.every(part=>words.some(word=>word.startsWith(part)||(part.length>=3&&word.includes(part))))){
   // A shortened profile can suggest a given name without supplying an unrecorded surname.
   if(row.shortName&&parts.length===2&&other.length===1&&other[0].length>=2&&clean(row.label.split(' · ')[0]).startsWith(other[0])){
    ranked.push({row:{...row,partialName:true},rank:4})
   }
   continue
  }
  const rank=names.includes(q)?0:names.some(n=>n.startsWith(q))?1:parts.every(part=>words.some(word=>word.startsWith(part)))?2:3;
  ranked.push({row,rank});
 }
 const shortlist=ranked.some(hit=>hit.rank<3)?ranked.filter(hit=>hit.rank!==3):ranked;
 return shortlist.sort((a,b)=>a.rank-b.rank||a.row.label.localeCompare(b.row.label)).map(x=>x.row)
}
function personSearch(){
 const rows=personChoices();
 const box=make('section','namesearch');
 const field=searchbar('Search for a person','First name, last name or nickname','',update);
 const input=field.querySelector('input');
 input.maxLength=100;input.enterKeyHint='search';
 const remove=btn('Clear',()=>{input.value='';update('');input.focus()},'outline');
 const counter=$el('p','namecount');
 counter.id='name-status';counter.setAttribute('role','status');counter.setAttribute('aria-live','polite');
 input.setAttribute('aria-describedby',counter.id);
 const results=make('div','nameresults');
 results.id='name-results';input.setAttribute('aria-controls',results.id);
 const rail=make('div','namerow',field,remove);
 box.append(rail,counter,results);
 const tip=sideNow()?'Search both families. Matches from other branches show where they open.':'Search both families in any name order.';
 function showNote(item){
  input.value=item.label;route.nameQuery=item.label;remove.hidden=false;
  const card=make('article','namenote',tagline('Family note'),$el('h2','',item.label),para(item.note.text));
  card.tabIndex=-1;
  results.replaceChildren(card);counter.textContent='This name is waiting for a place in the tree.';
  card.focus({preventScroll:true});card.scrollIntoView({block:'nearest'});
 }
 function select(item){
  if(item.timeline){visitTimeline(item.key);return}
  if(item.note){showNote(item);return}
  go({view:'tree',id:item.home,person:item.key,side:item.side,showProfile:true});
 }
 function update(value){
  route.nameQuery=value;
  const empty=!value.trim();
  remove.hidden=empty;results.replaceChildren();counter.textContent=tip;
  if(empty)return;
  const hits=matchNames(rows,value);
  counter.textContent=hits.length?(hits.length===1?'1 match':hits.length+' matches')+' across both families.':'No match in either family. Try a shorter name or another spelling.';
  for(const item of hits){
   const control=btn('',()=>select(item),'namechoice');
   const hint=item.timeline?item.detail+' · '+item.note.year+(route.side&&route.side!==item.note.side?' · Opens '+data.paths[item.note.side].label:''):item.note?'Family note · relationship open':(item.partialName?'Given name only · ':'')+item.detail+(item.side!==route.side?' · Opens Both families':'');
   if(data.photoIndex){
    const thumb=photoBadge(item.key);if(thumb)control.append(thumb);
   }
   control.append($el('strong','',item.label),$el('span','',hint));results.append(control)
  }
  results.scrollTop=0;
 }
 box.onkeydown=e=>{
  if(e.isComposing)return;
  if(e.key==='Escape'){e.preventDefault();remove.click();return}
  const buttons=Array.from(results.querySelectorAll('button')),i=buttons.indexOf(e.target);
  if(!buttons.length)return;
  if(e.key==='Enter'&&e.target===input){
   e.preventDefault();if(buttons.length===1)buttons[0].click();else buttons[0].focus();
  }else if(e.key==='ArrowDown'&&(i>=0||e.target===input)){
   e.preventDefault();buttons[Math.min(i+1,buttons.length-1)].focus()
  }else if(e.key==='ArrowUp'&&i>=0){
   e.preventDefault();(i===0?input:buttons[i-1]).focus()
  }
 };
 input.value=route.nameQuery||'';update(input.value);
 return {box,rows,select};
}
function tree(){
 const side=sideNow();
 const fs=side?side.households.map(id=>data.families.find(f=>f[0]===id)):data.families;
 const ids=new Set(fs.flatMap(f=>[...f[4],...f[5],...(f[8]||[])]));
 const pe=side?Object.fromEntries([...ids].map(id=>[id,data.people[id]])):data.people;
 let branch=fs.find(a=>a[0]===route.id)||fs[0];
 let person=route.person||branch[6];
 const selector=field('Choose a branch',fs.map(f=>[f[0],f[1]]),branch[0],id=>family(id));
 const choices=Object.entries(pe).sort((a,b)=>a[1][0].localeCompare(b[1][0])).map(([id,p])=>[id,p[7]||p[0]+(p[0].startsWith('Christian ')?' · '+p[1]:'')]);
 const search=personSearch();
 const finder=field('Browse names',choices,person,id=>{
  const item=search.rows.find(row=>row.key===id);
  if(!item)return;
  if(item.note)finder.querySelector('select').value=person;
  search.select(item)
 });
 const notes=search.rows.filter(x=>x.note&&(!side||x.note.side===route.side));
 if(notes.length){
  const group=$el('optgroup');group.label=notes.every(x=>x.timeline)?data.timeline.title:'Family notes';
  for(const item of notes)group.append(new Option(item.label,item.key));
  finder.querySelector('select').append(group)
 }
 const intro=chapterHeadline(side?.heading||'People & connections','Family tree','Type a name or browse a branch. Relationships are described from David’s point of view.');
 page.append(intro,search.box,make('div','toolbar',selector,finder,btn(side?'Family chart':'Full chart',()=>preview(side?.chart||'Family-tree',charts()),'outline'),timelineButton()));
 const card=$el('article','sidecard');card.tabIndex=-1;
 function choose(id,user=false){
  person=id;route.person=id;route.id=branch[0];finder.querySelector('select').value=id;
  for(const button of diagram.querySelectorAll('[data-person]'))button.setAttribute('aria-pressed',String(button.dataset.person===id));
  const p=pe[id];card.replaceChildren(tagline(p[2]),$el('h2','',p[0]),$el('strong','',p[1]));
  card.append(personPictures(id),para(p[3]));
  if(p[4]&&!data.photoIndex?.[p[4]])card.append($el('h3','records-title','Related record'),art(p[4],'profile-pic'));
  card.append(btn('Read the evidence · p. '+p[5],()=>jump(p[5]),'textlink'));
  const other=p[6].filter(v=>v!==branch[0]&&fs.some(f=>f[0]===v));
  if(other.length){
   const rail=make('div','captionline',$el('span','tag','Related branches'));
   const nav=$el('div','sources');
   for(const option of other){
    const next=fs.find(r=>r[0]===option);
    const included=[...next[4],...next[5],...(next[8]||[])].includes(id);
    nav.append(btn(next[1],()=>family(option,included?id:undefined),'textlink'))
   }rail.append(nav);card.append(rail)
  }
  if(user&&!matchMedia('(max-width:780px)').matches){
   card.focus({preventScroll:true});card.scrollIntoView({block:'nearest'})
  }
  if((user||route.showProfile)&&matchMedia('(max-width:780px)').matches){
   const back=btn('Back to the branch',()=>{diagram.scrollIntoView({block:'start'});diagram.querySelector('[aria-pressed="true"]')?.focus({preventScroll:true})},'textlink');
   card.append(back);card.focus({preventScroll:true});card.scrollIntoView({block:'start'})
  }
 }
 function node(id){
  const p=pe[id];const b=btn('',()=>choose(id,true),'person');b.dataset.person=id;
  const thumb=photoBadge(id);if(thumb)b.append(thumb);
  b.append($el('strong','',p[0]),$el('small','',p[1]));return b
 }
 const diagram=$el('div','tree-drawing'),kind=branch[7];
 const label=t=>$el('div','rowlabel',t),line=cls=>$el('div','line '+cls);
 if(kind==='line'){
  diagram.classList.add('lineage');diagram.append(label('Following one possible line back'));
  branch[5].forEach((id,i)=>{if(i)diagram.append(line(i===1||i===7?'sus':''));diagram.append(node(id))});
  diagram.append($el('p','muted captionline','The dotted steps need special care. Open the chart for the sources at each generation.'));
 }else{
  const pair=kind==='couple';
  diagram.append(label(pair?'Spouses':branch[4].length===1?'Parent':'Parents'),make('div','nodes',...branch[4].map(node)));
  if(!pair){
   const c=kind==='memory'?'mem':kind==='inferred'||kind==='mixed'?'sus':'';
   diagram.append(line(c),$el('div','connector',({mixed:'Named and inferred links',memory:'Family account',inferred:'Inferred relationship',record:'Named in the records'})[kind]),line(c),make('div','nodes',...branch[5].map(node)))
  }
  if(branch[8])diagram.append(label(branch[9]||'Siblings'),make('div','nodes',...branch[8].map(node)));
 }
 const desc=make('div','branch',$el('h2','',branch[2]),$el('p','desc',branch[3]),diagram);
 const links=make('div','sources',btn('Family charts',()=>go({view:'photos',group:'tree'}),'textlink'),side?btn('Family chapters',()=>go({view:'book'}),'textlink'):btn('How to read the evidence',()=>jump(4),'textlink'));
 desc.append(links);page.append(make('section','treebody',desc,card));choose(person);
 appendTimeline(branch[0]);
}
function gallery(){
 const pictures=routePics(),groups=new Set(pictures.map(x=>x.g)),allowed=new Set(pictures.map(x=>x.id));
 const sections=[['featured','Family photographs'],['all','All photographs and records'],...Object.entries(data.groups).filter(([id])=>groups.has(id))];
 route.group=route.group||'featured';route.q=route.q||'';
 const list=$el('div','gallery'),count=$el('div','results');count.setAttribute('aria-live','polite');
 const more=btn('Show more',()=>{route.limit=(route.limit||24)+24;update(false)},'outline more');
 const choose=field('Collection',sections,route.group,v=>{route.group=v;route.q='';search.querySelector('input').value='';update()});
 const search=searchbar(sideNow()?'Search this family':'Search the whole collection','Name, place, year or record',route.q,val=>{
  route.q=val;route.group='all';choose.querySelector('select').value='all';update()
 });
 const reset=btn('Reset',()=>{route.group='featured';route.q='';choose.querySelector('select').value='featured';search.querySelector('input').value='';update()},'outline');
 const update=(fresh=true)=>{
  if(fresh){cardsObserver.disconnect();list.replaceChildren();route.limit=24}
  const terms=clean(route.q).split(' '),filter=route.group;
  const arr=filter==='featured'?data.featured.filter(k=>allowed.has(k)).map(k=>byId.get(k)):pictures.filter(x=>{
    const tags=data.photoIndex?.[x.id];
    const linked=tags?[...tags.identified,...tags.potential].filter(inBranch).flatMap(id=>[data.people[id][0],...(data.nameSearch?.aliases[id]||[])]):[];
    const hash=clean([x.id,x.title,x.note,data.groups[x.g],...linked].join(' '));
    return (x.g===filter||filter==='all')&&terms.every(w=>hash.includes(w))
  });
  const ids=arr.map(x=>x.id),limit=Math.min(route.limit||24,arr.length);
  count.textContent=arr.length?'Showing '+limit+' of '+arr.length+(arr.length===1?' item':' items'):'No matches. Try one surname, a year or a different spelling.';
  for(const p of arr.slice(list.childElementCount,limit)){
   const b=btn('',()=>preview(p.id,ids),'tile');
   b.setAttribute('aria-label',p.title+' · '+(p.note.toLowerCase().startsWith('unverified')?'Unverified lead':data.groups[p.g]));
   b.append(make('span','frame',img(p.id,true)),$el('strong','',p.title),$el('span','subtitle',p.note.toLowerCase().startsWith('unverified')?'Unverified lead':data.groups[p.g]));list.append(make('div','tile-with-names',b,photoNames(p.id,true)))
  }
  more.hidden=limit>=arr.length;
  if(!fresh&&limit)list.children[Math.max(0,limit-(limit%24||24))]?.querySelector('.tile')?.focus({preventScroll:true})
 };
 page.append(chapterHeadline(sideNow()?.heading||'Photographs & original records','The picture collection','Open a photograph for a closer look, its caption and the source. The full collection includes page scans, close-ups and comparison records.'),make('div','toolbar',choose,search,reset),count,list,more);
 update(false)
}
function documents(){
 const docs=$el('div','docgrid');
 const side=sideNow();
 const defs=side?[[side.chart,side.heading,side.pages.length+' pages · Original page references retained',side.pdf]]:[['Family-tree','The family tree',data.pics.filter(p=>p.g==='tree').length+' printable charts','Family-tree.pdf'],[data.homePhoto,'The complete album',(data.pageCount?data.pageCount+' pages of photographs':'Photographs')+', sources and notes','Family-tree-and-album.pdf']];
 for(const [pic,label,detail,file] of defs){
  const size=data.docSizes?.[file];
  const card=make('div','doc',img(pic,true),make('div','',$el('h3','',label),$el('p','muted',detail),temporaryPDF('Prepare PDF'+(size?' · '+size:''),file)));
  docs.append(card)
 }
 return make('div','downloads',docs,$el('p','muted','PDFs saved from this page open without a code. Keep them private.'))
}
function reference(label,url){
 if(typeof url!=='number')return link(label,url);
 if(!inOrder(url))return null;
 return btn(label+' · p. '+url,()=>jump(url),'textlink')
}
function refs(arr){
 const items=arr.map(([label,url])=>reference(label,url)).filter(Boolean);
 return items.length?make('div','sources',...items):null
}
function pageNav(n){
 const order=routePages(),i=order.indexOf(n);
 const back=btn('Previous',()=>jump(order[i-1]));back.disabled=i<1;
 const forward=btn('Next',()=>jump(order[i+1]));forward.disabled=i===order.length-1;
 return make('div','pagebar',btn('All chapters',()=>go({view:'book'}),'textlink'),make('div','pair',back,forward))
}
function showPage(n){
 const side=sideNow(),folio=side?side.label+' · '+(side.pages.indexOf(n)+1)+' of '+side.pages.length+' · Full album p. '+n:'Album · Page '+n+' of '+reader.length;
 const part=article(n),source=make('article','reader',pageNav(n),tagline(folio),$el('h1','',part.title));
 const images=part.body.filter(q=>q[0]==='pic').map(q=>q[1]);
 const people=chapterNames(n,images);if(people)source.append(people);
 for(const [type,a,b] of part.body){
  if(type==='row'){
   const dl=$el('dl');
   for(const [head,description,sources] of a){
    if(head)dl.append($el('dt','',head));
    const dd=$el('dd','',description);
    const links=refs(sources);if(links)dd.append(links);
    dl.append(dd)
   }
   source.append(dl);
  }else if(type==='jump'){
   const destination=reference(a[0],a[1]);if(destination)source.append(make('div','sources jump',destination))
  }else if(type==='pic'){
   source.append(art(a,'photobox',images));
   const tags=photoNames(a,true);if(tags)source.append(tags)
  }else{
   source.append($el(type==='sub'?'h2':'p',type==='caption'?'caption':'',a));
   const links=refs(b);if(links)source.append(links)
  }
 }
 if(n===1)source.append(make('div','sources',btn('Explore individual relatives',()=>family(data.families[0][0]))));
 source.append(pageNav(n));page.replaceChildren(source)
}
async function book(){
 const current=stamp;
 if(!reader){
  page.append($el('p','muted','Opening the research notes…'));
  try{const book=JSON.parse(dec.decode(await resource('book')));if(current!==stamp)return;reader=book}
  catch{if(current===stamp)page.replaceChildren(para('The notes didn’t load. Please try again.'),btn('Try again',()=>render(route),'outline'));return}
  page.replaceChildren()
 }
 const side=sideNow();
 if(route.n&&inOrder(route.n)&&reader[route.n-1]){showPage(route.n);return}
 const grid=$el('div','contents'),count=$el('p','results');
 const update=()=>{
  const query=clean(route.q||'');const terms=query.split(' ');
  const results=routePages().map(article).filter(p=>{
   if(/^\d+$/.test(query))return p.page===Number(query);
   const text=clean(p.title+' '+JSON.stringify(p.body));return terms.every(k=>text.includes(k))
  });
  grid.replaceChildren();
  count.textContent=results.length?results.length+(results.length===1?' page':' pages'):'No matches. Try another name or the printed page number.';
  for(const row of results){
   const b=btn('',()=>jump(row.page));b.append($el('span','number',String(row.page).padStart(2,'0')),$el('span','',row.title));grid.append(b)
  }
 };
 const search=searchbar('Find a chapter','Person, place or page number',route.q,q=>{route.q=q;update()});
 const routes=side?.highlights||[['Grandparents',data.latest?.page||99],...(data.paths?[['The four siblings',129],['Sweden',131],['Collected writings',133]]:[]),['Close family',87],['The three siblings',78],['Occupations',5],['The reunion',16],['Military service',117],['A church founder?',125],['Evidence',108],['Research log',119]];
 const highlights=make('div','btray',...routes.filter(([,n])=>reader[n-1]).map(([s,n])=>btn(s,()=>jump(n))));
 page.append(chapterHeadline(side?.heading||'The research album','Read the family history',side?'The chapters follow this side of the family. Numbers refer to the full album.':'Read the chapters here or save the printable edition for later. Page numbers match the album.'),documents(),make('div','toolbar',search),highlights,count,grid);update()
}

