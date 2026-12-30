import base64,json,os,subprocess,threading,time,traceback
from pathlib import Path
import activity, behavior
ROOT=Path(__file__).resolve().parent
def init(c):
    c.executescript("""
    create table if not exists alerts(id integer primary key,k text,name text,ts integer,reason text,ip text,port int,delay real,uid text,drill int,report text,notice text,seen int default 0,unique(uid));
    create index if not exists alertproc on alerts(k,ts);
    create table if not exists prefs(id integer primary key,mode text);
    insert or ignore into prefs values(1,'auto');
    """)
    migrate(c)
def mode(c):
    return c.execute('select mode from prefs where id=1').fetchone()[0]
def notify(title,body):
    data=base64.b64encode(json.dumps(dict(title=title,body=body)).encode())+b'\n'
    try:
        p=subprocess.run([os.environ['SystemRoot']+r'\System32\WindowsPowerShell\v1.0\powershell.exe','-NoProfile','-NonInteractive','-File',str(ROOT/'Notify.ps1')],input=data,timeout=12,creationflags=subprocess.CREATE_NO_WINDOW,capture_output=True)
        return {0:'Windows 알림 요청 완료',2:'Windows 알림 차단됨'}.get(p.returncode,'Windows 알림 오류')
    except Exception:return 'Windows 알림 오류'
def migrate(c):
    columns={r[1] for r in c.execute('pragma table_info(alerts)')}
    for field,decl in [('score','integer'),('cutoff','integer'),('stage',"text default '이전 기록'"),('basis','text'),('decision','text'),('attempts','integer default 0'),('retry','integer default 0')]:
        if field not in columns:c.execute('alter table alerts add column '+field+' '+decl)
    c.executescript("""
    create table if not exists risk_settings(id integer primary key,threshold integer);
    insert or ignore into risk_settings values(1,50);
    create index if not exists riskstage on alerts(stage,id);
    create index if not exists riskip on flow(ip,first);
    create index if not exists risklog on act(k,ts);
    """)
def threshold(c):
    return c.execute('select threshold from risk_settings where id=1').fetchone()[0]
def score_event(d,new,burst):
    file=d['file'] or ''
    sensitive=activity.sensitive(file)
    browser=Path(file).name.lower() in ('login data','cookies') and d['name'].lower() in ('chrome.exe','msedge.exe','brave.exe','firefox.exe')
    if d['source']=='4663' and '읽기' in d['detail']:
        if sensitive and not browser:reason,base='민감 파일명 읽기 후 연결',55
        else:reason,base='파일 읽기 후 연결',10
    elif d['source'] in ('4673','4674'):reason,base='민감 특권 감사 후 연결',45
    elif d['kind']=='열림 관측' and sensitive:
        reason,base='민감 파일명 열림 후 연결 (읽기 미확인)',10 if browser else 30
    else:return None
    points={reason:base}
    if new:points['보관 이력 내 실행 경로별 첫 IP']=15
    if d['first']-d['ts']<=5:points['5초 이내']=10
    if burst>=10:points['60초 내 서로 다른 파일 10개 이상 읽기']=25
    return reason,min(100,sum(points.values())),points
def detect(c,now):
    query="""select a.*,p.name,p.path,f.first,f.ip,f.port from act a join proc p on p.k=a.k
    join flow f on f.id=(select id from flow where k=a.k and first>a.ts and first<=a.ts+60 order by first limit 1)
    where a.ts>=? and (a.source in ('4663','4673','4674') or a.kind='열림 관측')
    and not exists(select 1 from alerts b where b.uid=a.uid) order by a.ts"""
    if c.execute("select 1 from sqlite_master where type='table' and name='traffic'").fetchone():
        # Reuse a measured transfer on an established socket even with no new connection.
        observed=list(c.execute("""select a.*,p.name,p.path,f.tx as first,f.ip,f.port,f.up as measured
            from act a join proc p on p.k=a.k join traffic f on f.id=(
              select id from traffic where k=a.k and existing=1 and external=1 and up>0
              and tx>a.ts and tx<=a.ts+60 order by tx limit 1)
            where a.ts>=? and (a.source in ('4663','4673','4674') or a.kind='열림 관측')
            and not exists(select 1 from alerts b where b.uid=a.uid) order by a.ts""",(now-180,)))
    else:observed=[]
    cutoff=threshold(c)
    cache={}
    batch=[]
    for d in observed+list(c.execute(query,(now-180,))):
        if not score_event(d,False,0):continue
        key=d['k'],d['ip'],d['first']
        if key not in cache:
            new=bool(d['path']) and not c.execute('select 1 from flow f join proc p using(k) where f.ip=? and f.first<? and p.path=? collate nocase limit 1',(d['ip'],d['first'],d['path'])).fetchone()
            burst=c.execute("select count(distinct file) from act where k=? and ts between ? and ? and source='4663' and detail like '%읽기%'",(d['k'],d['first']-60,d['first'])).fetchone()[0]
            cache[key]=new,burst
        reason,score,points=score_event(d,*cache[key])
        if 'measured' in d.keys():
            points['기존 TCP 연결 송신 관측']=0
            reason=reason.replace('후 연결','후 기존 연결 송신').replace('후 외부 연결','후 기존 연결 송신')
        profile=behavior.profiles.get(d['path'].casefold(),{})
        sample=profile.get('current',{}).get(d['k'],{})
        if (behavior.health=='작동 중' and (sample.get('score') or 0)>=60
                and 0<=d['first']-sample['t']<60):
            points['같은 활동 구간의 이상도 60 이상']=15
            score=min(100,score+15)
        stage='기준 미만' if score<cutoff else ('AI 꺼짐' if mode(c)=='off' else '분석 대기')
        batch.append((d['k'],d['name'],d['first'],reason,d['ip'],d['port'],round(d['first']-d['ts'],2),d['uid'],score,cutoff,stage,json.dumps(points,ensure_ascii=False)))
    with c:
        c.executemany('insert or ignore into alerts(k,name,ts,reason,ip,port,delay,uid,score,cutoff,stage,basis,drill) values(?,?,?,?,?,?,?,?,?,?,?,?,0)',batch)
        c.execute('delete from alerts where ts<?',(now-604800,))
def run_one(c,analyze):
    now=int(time.time())
    r=c.execute("select * from alerts where stage='분석 대기' and retry<=? order by score desc,id limit 1",(now,)).fetchone()
    if not r:return
    setting=mode(c)
    if setting=='off':
        with c:c.execute("update alerts set stage='AI 꺼짐' where stage='분석 대기'")
        return
    # Preserve every correlated event, group identical evidence for 10 minutes.
    prev=c.execute("""select * from alerts where k=? and ip=? and port=? and basis=? and ts between ? and ?
        and stage in ('경고','보류') order by id desc limit 1""",(r['k'],r['ip'],r['port'],r['basis'],r['ts']-600,r['ts'])).fetchone()
    if prev:
        with c:c.execute("update alerts set stage='중복 묶음',decision=?,report=? where id=?",(prev['decision'],f"#{prev['id']} 판정 재사용 · "+prev['report'],r['id']))
        return
    incident={'근거':list(json.loads(r['basis'])),'경과 초':r['delay'],'원격 포트':r['port']}
    result=analyze(r['k'],setting,incident)
    if result.get('busy'):return
    verdict=result.get('verdict')
    if verdict not in ('review','hold'):
        stage='분석 실패' if r['attempts']>=2 else '분석 대기'
        with c:c.execute('update alerts set stage=?,report=?,retry=?,attempts=attempts+1 where id=?',(stage,result['msg'],now+30,r['id']))
        return
    stage='경고' if verdict=='review' else '보류'
    if mode(c)=='off':stage='AI 꺼짐'
    with c:c.execute('update alerts set stage=?,report=?,decision=?,attempts=attempts+1 where id=?',(stage,result['msg'],verdict,r['id']))
    if stage=='경고':
        receipt=notify('TracePort · 위험 검토 필요',f"{r['name']} · {r['score']}점 · {r['reason']}\n{result['msg'][:95]} · 유출 미확정")
        with c:c.execute('update alerts set notice=? where id=?',(receipt,r['id']))


def start(connect,stop,analyze,folder):
    def work(scan):
        c=connect()
        while not stop.wait(3 if scan else 1):
            try:
                if scan:detect(c,int(time.time()))
                else:run_one(c,analyze)
            except Exception:
                with open(folder/'error.log','a') as f:traceback.print_exc(file=f)
                stop.wait(5)
    for scan in (True,False):threading.Thread(target=work,args=(scan,),daemon=True).start()
def view(c,q=None):
    q=q or {}
    filt=q.get('filter',['warn'])[0]
    where={'warn':"stage='경고'",'all':'1','ai':"stage in ('경고','보류','분석 대기','분석 실패')",'failed':"stage='분석 실패'"}.get(filt,"stage='경고'")
    offset=q.get('offset',['0'])[0]
    offset=int(offset) if offset.isdigit() and len(offset)<9 else 0
    return dict(mode=mode(c),threshold=threshold(c),
        unread=c.execute("select count(*) from alerts where stage='경고' and seen=0").fetchone()[0],
        failed=c.execute("select count(*) from alerts where stage='분석 실패'").fetchone()[0],
        total=c.execute('select count(*) from alerts where '+where).fetchone()[0],
        recent=[dict(r) for r in c.execute('select alerts.*,act.file,act.detail from alerts left join act using(uid) where '+where+' order by alerts.id desc limit 40 offset ?',(offset,))])
