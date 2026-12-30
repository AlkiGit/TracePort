import json, time, os, sqlite3, traceback, re
from pathlib import Path
import psutil, win32api, win32security as sec
from collections import Counter
status={'audit':'off','sample':0}
def init(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS act(uid text primary key,k text,ts real,kind text,detail text,file text,source text);
    CREATE INDEX IF NOT EXISTS acttime on act(ts);
    CREATE INDEX IF NOT EXISTS actkey on act(k,ts);
    CREATE INDEX IF NOT EXISTS flowstart on flow(k,first);
    CREATE INDEX IF NOT EXISTS procid on proc(pid,born);
    """)
def add(c,k,ts,kind,detail,file='',source='snapshot',uid=None):
    c.execute('insert or ignore into act values(?,?,?,?,?,?,?)',(uid or f'{k}:{ts}:{kind}:{file}',k,ts,kind,detail,file,source))
def ingest(c,r):
    ts=int(r['ts'])/1000
    pid=int(str(r['pid']),0)
    exe=str(r['exe'] or '')
    if not exe or not pid or not time.time()-604800<ts<time.time()+10:return
    row=c.execute("select k,path,last from proc where pid=? and born>0 and born<=? order by born desc limit 1",(pid,ts)).fetchone()
    if row and row[1].casefold()==exe.casefold() and row[2]>=ts-65 and int(row[0].split('-')[1])<=int(r['ts']):
        k=row[0]
    else:
        k=f"audit-{pid}-{int(r['rid'])}"
        c.execute('insert or ignore into proc values(?,?,?,?,?,?)',(k,pid,Path(exe).name,exe,0,int(ts)))
    event=int(r['id'])
    if event==4663:
        mask=int(str(r['mask']),0)
        detail=' · '.join(v for b,v in [(1,'읽기'),(2,'쓰기'),(4,'추가'),(65536,'삭제'),(262144,'권한 변경'),(524288,'소유권 변경')] if mask&b)
        if not detail:return
        kind='파일 감사'
    elif event in (4673,4674):
        kind='특권 감사'
        detail=' '.join(str(r['priv'] or '').split()) or '특권명 미기록'
    else:return
    add(c,k,ts,kind,detail,r['file'],str(event),f"{r['rid']}:{ts}")
def bridge(c,folder,stop):
    cursors={}
    while not stop.wait(1):
        try:
            for f in sorted(folder.glob('audit-*.jsonl'),key=lambda f:f.stat().st_mtime):
                age=time.time()-f.stat().st_mtime
                if age>604800:
                    f.unlink(missing_ok=True);continue
                if age>12 and f in cursors:continue
                offset=cursors.get(f,0)
                if f.stat().st_size<offset:offset=0
                with f.open('rb') as h,c:
                    h.seek(offset)
                    for line in h:
                        if not line.endswith(b'\n'):break
                        try:
                            r=json.loads(line)
                            if 'status' in r:
                                if age<12:
                                    if r['status']!='ended' or status['audit']!='error':status.update(audit=r['status'],beat=time.time())
                            else:ingest(c,r)
                        except (ValueError,KeyError,TypeError):status['skipped']=status.get('skipped',0)+1
                        offset+=len(line)
                cursors[f]=offset
            if status['audit'] in ('setup','live') and time.time()-status.get('beat',0)>12:status['audit']='stale'
        except Exception:
            status['audit']='error'
            with open(folder/'error.log','a') as f:traceback.print_exc(file=f)
def token(pid):
    handle=win32api.OpenProcess(0x1000,False,pid)
    try:
        tok=sec.OpenProcessToken(handle,8)
        try:
            level='관리자 토큰' if sec.GetTokenInformation(tok,sec.TokenElevation) else '일반 토큰'
            names=[sec.LookupPrivilegeName(None,luid) for luid,flags in sec.GetTokenInformation(tok,sec.TokenPrivileges) if flags&2]
            return level+' · 활성 '+(', '.join(sorted(names)) or '없음')
        finally:tok.Close()
    finally:handle.Close()
def sample(c,folder,stop,getstate):
    old={};tokens={};rotation=0;me=os.getpid()
    while not stop.wait(2):
        try:
            procs=[p for p in getstate().get('items',[]) if p['run'] and p['born'] and p['pid']!=me and p['path']]
            keys={p['k'] for p in procs}
            old={k:v for k,v in old.items() if k in keys}
            tokens={k:v for k,v in tokens.items() if k in keys}
            if not procs:continue
            batch=(procs+procs)[rotation:rotation+12]
            rotation=(rotation+12)%len(procs)
            for r in procs:
                if not r['n'] and r not in batch:continue
                if stop.is_set():return
                k=r['k'];pid=r['pid']
                try:
                    p=psutil.Process(pid)
                    if k!=f'{pid}-{int(p.create_time()*1000)}':continue
                    try:level=token(pid)
                    except Exception:level=''
                    files={x.path for x in p.open_files() if x.path and not x.path.casefold().startswith(str(folder).casefold())}
                    if not p.is_running():continue
                except (OSError,psutil.Error):continue
                ts=time.time()
                with c:
                    if level and level!=tokens.get(k):add(c,k,ts,'토큰 상태',level)
                    for path in files-old.get(k,set()):add(c,k,ts,'열림 관측','읽기·쓰기 여부 미확인',path)
                tokens[k]=level;old[k]=files
            status['sample']=len(old)
        except Exception:
            with open(folder/'error.log','a') as f:traceback.print_exc(file=f)
def sensitive(file):
    return bool(re.search(r'(?i)(?:^|[\\/])(?:\.env(?:\..*)?|id_(?:rsa|ed25519)|credentials|login data|cookies|.*\.(?:key|pem|pfx|kdbx|p12))$',file))
def timeline(c,k):
    has_net=c.execute("select 1 from sqlite_master where type='table' and name='traffic'").fetchone()
    result=[]
    for t in c.execute('select * from act where k=? order by ts desc limit 500',(k,)):
        d=dict(t)
        if d['kind']=='토큰 상태':result.append(d);continue
        ts=d['ts']
        row=c.execute('select ip,port,first from flow where k=? and first>? and first<=? order by first limit 1',(k,ts,ts+60)).fetchone()
        d['sensitive']=sensitive(d['file'])
        if has_net:
            tx=c.execute('select ip,port,tx,up from traffic where k=? and up>0 and existing=1 and external=1 and tx>? and tx<=? order by tx limit 1',(k,ts,ts+60)).fetchone()
            if tx:
                row=tx
                d['sent']=tx[3]
        if row:
            d.update(ip=row[0],port=row[1],delay=round(row[2]-ts,1))
        result.append(d)
    return result
def summary(c,k):
    events=timeline(c,k)
    types=Counter(d['kind'] for d in events)
    links=[d for d in events if 'ip' in d]
    reads=[d for d in links if d['source']=='4663' and '읽기' in d['detail']]
    priv=[d for d in links if d['kind']=='특권 감사']
    opens=[d for d in links if d['kind']=='열림 관측']
    strong=sum(d['sensitive'] for d in reads)
    weak=sum(d['sensitive'] for d in opens)
    facts={'감사된 파일 읽기 후 연결':len(reads),'그중 민감 파일명':strong,'특권 감사 후 연결':len(priv),'열림 관측 후 연결':len(opens),'그중 민감 파일명 추정':weak,'파일 감사 총계':types['파일 감사'],'특권 감사 총계':types['특권 감사']}
    facts['관련 포트']=sorted({d['port'] for d in links})[:8]
    facts['특권명']=sorted({v for d in priv for v in d['detail'].split() if re.fullmatch(r'Se[A-Za-z]+Privilege',v)})[:8]
    facts['기존 연결 송신과 근접한 활동']=sum('sent' in d for d in links)
    return facts

