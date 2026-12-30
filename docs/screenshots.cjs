const {chromium} = require('playwright');
const fs = require('node:fs');
const path = require('node:path');

// All endpoints are fulfilled in memory. No collector, log files or external requests.
const now = Date.parse('2026-12-29T14:30:00+09:00') / 1000;
const names = ['DemoSync','CloudNotes','BlueBrowser','OrbitChat','StudioPlayer','PixelEditor','Weather','DailyBackup','BookReader','TaskBoard'];
const items = names.map((name,i)=>({
  name:name+'.exe', k:'sample'+i, pid:1000+100*i, path:'데모 앱 · '+name,
  born:now-3600, n:10-i, total:120-i*10, run:true, logs:32-i, recent:now-i,
  ml:{n:64-i,score:i?35-i*2:76,state:i?'학습 반영':'제외'},
  rate:[i?1024*i:49152,10240*(i+1)],bytes:[1048576*(10-i),2097152*(i+1)]
}));
const state = {now, items, connections:55, ips:18, learning:'작동 중',
  coverage:{audit:'live',sample:124},meter:{running:true,beat:true,lost:0,skipped:0,state:'모의 데이터'},
  trend:Array.from({length:60},(_,i)=>Math.round(37+i/4+6*Math.sin(i*.45)+3*Math.cos(i)))};
state.trend[59]=55;
const event = {t:now-60,score:76,reason:'다수 파일 읽기',signals:['읽기','TCP 연결'],
  v:[10,4,1,16,12,0,0],state:'제외',parts:{stat:80,river:72,iso:70}};
const activity = {ml:{n:64,excluded:3,waiting:1,event,
  recent:[18,22,35,47,28,19,23,34,21,16,30,45,19,29,32,76].map((score,i)=>({score,t:now-60*(16-i),reason:i===15?'다수 파일 읽기':''}))},
  log:[],facts:{'감사된 파일 읽기 후 연결':12,'특권 감사 후 연결':0,'열림 관측 후 연결':0}};
const events = Array.from({length:10},(_,i)=>({ip:'node-'+(i%4+1)+'.example',port:443,local:50000+i,
  first:now-10-3*i,last:now,active:true,up:12288*(i+1),down:16384*(i+1)}));
const alerts = {mode:'auto',threshold:50,total:1,unread:1,recent:[{
  id:1,k:items[0].k,stage:'경고',drill:true,name:items[0].name,ts:now-10,ip:events[0].ip,port:443,
  delay:3,score:75,cutoff:50,reason:'다수 파일 읽기',file:'데모 문서 묶음',
  basis:JSON.stringify({'파일 읽기 후 연결':10,'첫 IP':15,'5초 이내':10,'다수 파일 읽기':25,'행동 이상도':15}),
  report:'Qwen3 · 여러 파일을 읽은 프로그램의 백업·동기화 일정을 확인하세요.'}]};
(async()=>{
 const browser=await chromium.launch({channel:'chrome'});
 try{
  const p=await browser.newPage({viewport:{width:1400,height:940},timezoneId:'Asia/Seoul',deviceScaleFactor:1.25});
  await p.clock.setFixedTime(new Date(now*1000));
  await p.route('**/*',route=>{
    const u=new URL(route.request().url());
    if(u.hostname!=='demo.invalid')return route.abort();
    if(u.pathname==='/')return route.fulfill({contentType:'text/html',body:fs.readFileSync(path.join(__dirname,'../index.html'))});
    const data={'/state':state,'/activity':activity,'/events':events,'/alerts':alerts}[u.pathname];
    return data ? route.fulfill({json:data}) : route.abort();
  });
  await p.goto('https://demo.invalid/');
  await p.locator('#list .row').first().waitFor();
  await p.locator('#detailTabs button').nth(1).click();
  await p.locator('#events .ev').first().waitFor();
  await p.locator('h1').evaluate(e=>e.textContent='프로세스 모니터 · 모의 데이터');
  const shot=(el,file)=>el.screenshot({path:path.join(__dirname,file+'.png'),animations:'disabled',...(el===p?{fullPage:true}:{})});
  await shot(p,'dashboard');
  await p.locator('.tabs button').nth(4).click();
  await p.locator('#mlscore').filter({hasText:'76'}).waitFor();
  
  await p.locator('#mltime').evaluate(e=>e.prepend('모의 데이터 · '));
  await shot(p.locator('#panes'),'learning');
  await p.locator('#alertBtn').click();
  await shot(p.locator('#alertBox'),'review');
 } finally {await browser.close()}
})();
