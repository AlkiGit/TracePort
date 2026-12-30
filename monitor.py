import activity, alerts, behavior, traffic, research, socket, outbound
import os, sys, json, time, threading, sqlite3, ipaddress, secrets, subprocess, traceback
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlsplit,parse_qs
import urllib.request as http
import psutil

ROOT=Path(__file__).resolve().parent
DATA=Path(os.environ['LOCALAPPDATA'])/'TracePort'
DATA.mkdir(exist_ok=True)
DB=DATA/'events.sqlite'
HOST='127.0.0.1'
PORT=18743
URL=f'http://{HOST}:{PORT}'
TOKEN=secrets.token_hex(24)
METER_OFF=DATA/'meter.disabled'
meter_lock=threading.Lock()

def meter_running():
    return any((p.info['name'] or '').lower()=='tracemeter.exe'
               for p in psutil.process_iter(['name']))

def meter_state():
    enabled=not METER_OFF.exists()
    running=meter_running()
    if not enabled:
        return dict(enabled=False,running=running,state='종료 중' if running else '꺼짐')
    if not running:return dict(enabled=True,running=False,state='실행 안 됨')
    health=traffic.health()
    return dict(health if health.get('beat') or '오류' in health['state'] else {'state':'측정 응답 대기'},enabled=True,running=True)

def set_meter(mode):
    with meter_lock:
        try:
            if mode=='off':
                METER_OFF.touch()
                for _ in range(40):
                    if not meter_running():
                        traffic.status={'state':'꺼짐'}
                        return dict(ok=True)
                    time.sleep(.2)
                return dict(ok=False,error='TraceMeter 종료가 확인되지 않았습니다.')
            if not meter_running():
                subprocess.run([os.environ['SystemRoot']+r'\System32\WindowsPowerShell\v1.0\powershell.exe',
                                '-NoProfile','-File',str(ROOT/'Meter.ps1'),'-Collector',str(os.getpid())],
                               creationflags=subprocess.CREATE_NO_WINDOW,check=True,timeout=120)
            else:
                METER_OFF.unlink(missing_ok=True)
            for _ in range(50):
                if meter_state().get('beat'):return dict(ok=True)
                time.sleep(.2)
            return dict(ok=False,error='측정 시작을 확인하지 못했습니다. 관리자 승인을 확인하세요.')
        except (OSError,subprocess.SubprocessError):
            return dict(ok=False,error='측정 설정 변경 실패 · 관리자 승인과 실행 상태를 확인하세요.')
quit_event=threading.Event()
ai_lock=threading.Lock()
state={}
def connect():
    c=sqlite3.connect(DB,timeout=5)
    c.row_factory=sqlite3.Row
    return c
def rows(c,q,args=()):
    return [dict(r) for r in c.execute(q,args)]
def collect():
    global state
    c=connect()
    c.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS proc(k text primary key,pid integer,name text,path text,born integer,last integer);
    CREATE TABLE IF NOT EXISTS flow(id integer primary key,k text,ip text,port integer,local integer,first integer,last integer,active integer);
    CREATE INDEX IF NOT EXISTS byproc ON flow(k,id);
    CREATE INDEX IF NOT EXISTS bytime ON flow(last);
    UPDATE flow SET active=0 WHERE active=1;
    """)
    research.init(c)
    traffic.init(c)
    activity.init(c)
    outbound.init(c)
    traffic.start(connect,quit_event,DATA,lambda:state)
    alerts.init(c)
    behavior.start(connect,quit_event,DATA)
    alerts.start(connect,quit_event,analyze,DATA)
    def worker(fn):
        if fn==activity.sample:fn(connect(),DATA,quit_event,lambda:state)
        else:fn(connect(),DATA,quit_event)
    for fn in (activity.bridge,activity.sample):
        threading.Thread(target=worker,args=(fn,),daemon=True).start()
    live={}; trend=[]; last_clean=0; prev=set()
    while not quit_event.is_set():
        tick=time.monotonic()
        try:
            now=int(time.time())
            procs={}
            for p in psutil.process_iter(['name','exe','create_time']):
                born=p.info['create_time'] or 0
                k=f'{p.pid}-{int(born*1000)}'
                procs[p.pid]=(k,p.pid,p.info['name'] or 'Unknown',p.info['exe'] or '',int(born),now)
            current={}
            for s in psutil.net_connections('tcp'):
                if s.status!='ESTABLISHED' or not s.raddr: continue
                ip=ipaddress.ip_address(s.raddr.ip.split('%')[0])
                ip=getattr(ip,'ipv4_mapped',None) or ip
                if not ip.is_global or ip.is_multicast: continue
                pid=s.pid or 0
                k=procs.setdefault(pid,(f'{pid}-unknown',pid,'Unknown','',0,now))[0]
                key=(k,str(ip),s.raddr.port,s.laddr.port,s.laddr.ip)
                current[key]=live.get(key)
            keys={p[0] for p in procs.values()}
            links=list(outbound.parents(procs,keys-prev))
            with c:
                if now-last_clean>=3600:
                    outbound.cleanup(c,now-604800)
                    c.execute('delete from flow where last<?',(now-604800,))
                    c.execute('delete from act where ts<?',(now-604800,))
                    c.execute('delete from proc where last<? and k not in(select k from flow union select k from act union select k from traffic)',(now-604800,))
                c.executemany('insert or replace into proc values(?,?,?,?,?,?)',[p for p in procs.values() if p[0] not in prev or now//60!=state.get('now',0)//60])
                c.executemany('insert or ignore into lineage values(?,?,?)',links)
                for key,num in live.items():
                    if key not in current:c.execute('update flow set active=0 where id=?',(num,))
                for key,num in current.items():
                    if num is None:
                        current[key]=c.execute('insert into flow(k,ip,port,local,first,last,active) values(?,?,?,?,?,?,1)',(*key[:4],now,now)).lastrowid
                    else:c.execute('update flow set last=? where id=?',(now,num))
            if now-last_clean>=3600:last_clean=now
            prev=keys;live=current
            trend=(trend+[len(live)])[-60:]
            counts={r['k']:r for r in rows(c,'select k,count(*) total,sum(active) n,max(last) seen from flow group by k')}
            logs={r[0]:r[1:] for r in c.execute('select k,count(*),max(ts) from act group by k')}
            data=[]
            meter=meter_state()
            for r in rows(c,'select * from proc'):
                r['run']=r['k'] in keys
                r['ml']=behavior.brief(r['path'],r['k'])
                r['logs'],r['recent']=logs.get(r['k'],(0,0))
                r['bytes']=traffic.totals.get(r['k'])
                r['rate']=traffic.rates.get(r['k'],[0,0]) if meter.get('beat') else None
                r['query']=research.query(r['name'])
                if not r['bytes'] and not r['logs'] and not r['run'] and r['k'] not in counts:continue
                r.update(counts.get(r['k'],dict(total=0,n=0,seen=0)))
                data.append(r)
            state=dict(meter=meter,learning=behavior.health,coverage=activity.status,now=now,items=data,trend=trend,ips=len({k[1] for k in live}),connections=len(live))
        except Exception:
            with open(DATA/'error.log','a') as f:traceback.print_exc(file=f)
            state={**state,'error':True}
        quit_event.wait(max(.15,1-time.monotonic()+tick))
def history(k,limit=500,ip=''):
    with connect() as c:
        return rows(c,'''select flow.*,(select sum(up) from traffic where flowid=flow.id and k=flow.k) up,(select sum(down) from traffic where flowid=flow.id and k=flow.k) down,proc.name,proc.pid,proc.path from flow join proc using(k)
            where (?='' or flow.k=?) and instr(ip,?)>0 order by id desc limit ?''',(k,k,ip,limit))
def analyze(k,mode,incident=None):
    if not ai_lock.acquire(False):return {'busy':True,'msg':'이전 분석이 끝난 후 다시 시도하세요.'}
    try:
        events=history(k,100)
        with connect() as c: facts=activity.summary(c,k)
        from collections import Counter
        stats=dict(records=len(events),unique_ips=len({r['ip'] for r in events}),port_counts=Counter(r['port'] for r in events).most_common(8))
        options=dict(num_ctx=2048,num_predict=220,temperature=0)
        if mode=='cpu':options['num_gpu']=0
        prompt='한국어 보안 분석가. 다음은 동일 프로세스의 최신 활동 500건과 활동 후 60초 이내 처음 관측된 공인 TCP 연결 또는 기존 연결의 송신의 연관 통계다. 활성 토큰은 사용 증거가 아니고 파일 열림은 읽기 증거가 아니다. 시간 근접만으로 전송이나 유출을 단정하지 마라. 0건인 항목은 발생하지 않았다고 말하지 말고 관측 근거 없음으로 해석하라. 근거가 있는 의심 정황, 정상 가능성, 사용자가 확인할 점을 한국어 세 문장으로 요약하라. '+json.dumps([facts,stats],ensure_ascii=False)
        body=dict(model='qwen3:1.7b',prompt=prompt,think=False,stream=False,keep_alive=0,options=options)
        if incident:
            choices={'normal':'정상 동기화나 앱 동작과 구분할 근거가 부족합니다.','weak':'파일 읽기 또는 특권 사용 근거가 약합니다.','sensitive':'민감 파일 접근 필요성과 연결 대상을 확인하세요.','priv':'특권 사용 목적과 연결 대상을 확인하세요.','many':'여러 파일을 읽은 프로그램의 백업·동기화 일정을 확인하세요.'}
            reasons=' '.join(incident['근거'])
            for key,word in [('sensitive','민감 파일명'),('priv','특권'),('many','10개')]:
                if word not in reasons:choices.pop(key)
            body['prompt']='Classify a local Windows audit event. Pick the most relevant review action for this specific incident. Review if an audited sensitive file READ (민감 파일명 읽기), sensitive privilege use (특권 감사), or 10+ audited reads coincide with an unfamiliar IP or rapid connection. Mere handle observation (열림 관측) is weak. A connection alone cannot prove upload. Use normal for insufficient evidence. '+json.dumps([incident,choices],ensure_ascii=False)
            body['format']={'type':'object','properties':{'reason':{'type':'string','enum':list(choices)}},'required':['reason']}
        opener=http.build_opener(http.ProxyHandler({}))
        with opener.open('http://127.0.0.1:11434/api/generate',json.dumps(body).encode(),timeout=120) as res:
            ans=json.load(res)['response'].strip()
            if incident:
                picks=json.loads(ans)
                reason=picks['reason']
                verdict='review'
                if verdict not in ('review','hold'):raise ValueError()
                if reason in ('normal','weak') or not any(x in reasons for x in ('민감 파일명 읽기','특권','10개')):
                    verdict='hold'
                if verdict=='hold' and reason not in ('normal','weak'):reason='normal'
                return {'verdict':verdict,'msg':'Qwen3 · '+choices[reason]}
            return {'msg':ans or '응답이 비어 있습니다.'}
    except Exception:return {'msg':'Ollama 연결 또는 추론 실패 · Ollama 실행 및 qwen3:1.7b 설치를 확인하세요.'}
    finally:ai_lock.release()

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def reply(self,data,typ='application/json',status=200):
        if not isinstance(data,bytes):data=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type',typ+'; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-DNS-Prefetch-Control','off')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'")
        self.send_header('Cross-Origin-Resource-Policy','same-origin')
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        try:self.wfile.write(data)
        except OSError:pass
    def do_GET(self):
        u=urlsplit(self.path)
        if self.headers.get('Host')!=URL[7:] or self.headers.get('Sec-Fetch-Site') in ('cross-site','same-site'):return self.reply({},status=403)
        if u.path=='/':return self.reply((ROOT/'index.html').read_bytes().replace(b'__TOKEN__',TOKEN.encode()),'text/html')
        if self.headers.get('X-Trace')!=TOKEN:return self.reply({},status=403)
        q=parse_qs(u.query); k=q.get('k',[''])[0]
        if self.command=='POST' and self.headers.get('Origin')==URL:
            if u.path=='/meter':
                mode=q.get('mode',[''])[0]
                if mode not in ('on','off'):return self.reply({},status=400)
                return self.reply(set_meter(mode))
            if u.path=='/research' and k:
                with connect() as c:return self.reply(research.run(c,k,ai_lock))
            if u.path=='/alerts':
                with connect() as c:
                    mode=q.get('mode',[''])[0]
                    if mode in ('off','cpu','auto'):c.execute('update prefs set mode=? where id=1',(mode,))
                    t=q.get('threshold',[''])[0]
                    if t in ('30','40','50','60','70','80','90'):c.execute('update risk_settings set threshold=?',(int(t),))
                    if 'seen' in q:c.execute('update alerts set seen=1 where id<=?',(q['seen'][0],))
                    return self.reply(alerts.view(c,q))
            if u.path=='/ai' and k:return self.reply(analyze(k,q.get('mode',[''])[0]))
            if u.path=='/stop':
                self.reply({});quit_event.set()
                return threading.Thread(target=self.server.shutdown,daemon=True).start()
        if u.path=='/research-log':
            with connect() as c:return self.reply(research.records(c))
        if u.path=='/outbound':
            with connect() as c:return self.reply(outbound.view(c,q))
        if u.path=='/state':return self.reply(state)
        if u.path=='/alerts':
            with connect() as c:return self.reply(alerts.view(c,q))
        if u.path=='/activity' and k:
            with connect() as c:
                p=c.execute('select path from proc where k=?',(k,)).fetchone()
                return self.reply(dict(traffic=traffic.details(c,k),log=activity.timeline(c,k),facts=activity.summary(c,k),ml=behavior.details(p[0] if p else '',k)))
        if u.path=='/events':return self.reply(history(k,500,q.get('ip',[''])[0]))
        self.reply({},status=404)
    do_POST=do_GET
def browser():
    for root,rel in [('PROGRAMFILES','Google/Chrome/Application/chrome.exe'),('PROGRAMFILES(X86)','Microsoft/Edge/Application/msedge.exe')]:
        exe=Path(os.environ[root])/rel
        if exe.exists():
            subprocess.Popen([str(exe),'--app='+URL])
            return
    import webbrowser
    webbrowser.open(URL)
class ExclusiveServer(ThreadingHTTPServer):
    allow_reuse_address=False
    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        super().server_bind()

if __name__=='__main__':
    try:server=ExclusiveServer((HOST,PORT),Handler)
    except OSError:
        if '--open' in sys.argv:browser()
        sys.exit()
    threading.Thread(target=collect,daemon=True).start()
    if '--open' in sys.argv:browser()
    start_meter='--meter' in sys.argv and not METER_OFF.exists()
    if start_meter or '--audit' in sys.argv:
        args=[str(ROOT/'Meter.ps1')]
        if '--audit' in sys.argv:
            args=[str(ROOT/'Audit.ps1'),'-Collector',str(os.getpid())]
            if start_meter:args.append('-WithMeter')
        subprocess.Popen([os.environ['SystemRoot']+r'\System32\WindowsPowerShell\v1.0\powershell.exe','-NoProfile','-File',*args],creationflags=subprocess.CREATE_NO_WINDOW)
    server.serve_forever()

