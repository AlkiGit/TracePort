"""Read byte counters only. No packet bodies are captured."""
import os,time,json,ipaddress,threading,traceback
from collections import defaultdict

status={'state':'측정 꺼짐 · Meter.cmd 실행 필요'}
rates={}
totals={}
def init(c):
    c.executescript("""
    create table if not exists traffic(id integer primary key,k text,ts real,proto text,ip text,port int,local int,up int,down int,tx real,existing int,external int,flowid int);
    create index if not exists traffic_pid on traffic(k,ts);
    create index if not exists traffic_sent on traffic(k,tx) where up>0;
    create index if not exists traffic_time on traffic(ts);
    create index if not exists traffic_flow on traffic(flowid);
    """)
def store_batch(c,packet,procs,previous):
    global status,rates
    ts=packet['ts']/1000
    duration=1 if not previous else max(.1,ts-previous)
    current=defaultdict(lambda:[0,0])
    skipped=0;batch=[]
    for pid,proto,addr,port,local,up,down,start,end in packet['data']:
        ip=ipaddress.ip_address(addr.split('%')[0])
        ip=getattr(ip,'ipv4_mapped',None) or ip
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified:continue
        ipstr=str(ip)
        t=end/1000
        tx=start/1000 if start else None
        p=procs.get(pid)
        # Do not discard sends from short-lived or inaccessible processes.
        # Check the millisecond birth time when available, not just whole seconds.
        birth=p['k'].partition('-')[2] if p else ''
        if (not p or not p['born'] or p['born']>(tx or t)
                or (birth.isdigit() and int(birth)>(tx or t)*1000)):
            skipped+=1
            if not up or not ip.is_global:continue
            k='unknown:'+str(pid)
        else:k=p['k']
        flow=None;old=False
        if proto=='TCP' and not k.startswith('unknown:'):
            flow=c.execute('select id,first from flow where k=? and ip=? and port=? and local=? and first<=? and last>=? order by id desc limit 1',(k,ipstr,port,local,t+1,t-3)).fetchone()
            if tx:
                old=bool(flow and flow[1]+2<=tx)
                if not flow:
                    old=bool(c.execute("select 1 from traffic where k=? and proto='TCP' and ip=? and port=? and local=? and ts between ? and ? limit 1",(k,ipstr,port,local,tx-120,tx-2)).fetchone())
        batch.append((k,t,proto,ipstr,port,local,up,down,tx,int(old),int(ip.is_global),flow[0] if flow else None))
        current[k][0]+=up;current[k][1]+=down
    with c:
        c.executemany('insert into traffic(k,ts,proto,ip,port,local,up,down,tx,existing,external,flowid) values(?,?,?,?,?,?,?,?,?,?,?,?)',batch)
    for k,(a,b) in current.items():
        v=totals.setdefault(k,[0,0]);v[0]+=a;v[1]+=b
    rates={k:[round(a/duration),round(b/duration)] for k,(a,b) in current.items()}
    status=dict(state='측정 중',beat=ts,lost=packet['lost'],skipped=skipped)
    return ts
def health():
    if status.get('beat') and time.time()-status['beat']>6:return dict(state='측정 중단 · Meter.cmd 확인')
    return status
def details(c,k):
    return [dict(x) for x in c.execute('select ts,proto,ip,port,local,up,down,existing,external from traffic where k=? order by ts desc limit 60',(k,))]
def start(connect,stop,folder,getstate):
    def watch():
        global status,totals
        c=connect();offsets={};prev=0;clean=0;started=time.time()-3
        while not stop.wait(.45):
            try:
                if time.time()-clean>3600:
                    clean=time.time()
                    with c:
                        c.execute('delete from traffic where ts<?',(clean-604800,))
                        c.execute('delete from searches where ts<?',(clean-604800,))
                    totals={k:[a,b] for k,a,b in c.execute('select k,sum(up),sum(down) from traffic group by k')}
                    for f in folder.glob('meter-*.jsonl'):
                        if f.stat().st_mtime<clean-604800:f.unlink(missing_ok=True)
                s=getstate()
                if not s.get('items'):continue
                procs={p['pid']:p for p in s['items'] if p['run']}
                for f in sorted(folder.glob(f'meter-{os.getpid()}-*.jsonl'),key=lambda f:f.stat().st_mtime):
                    if f.stat().st_mtime<started:continue
                    with f.open('rb') as h:
                        pos=offsets.get(f,0)
                        if f.stat().st_size>=pos:h.seek(pos)
                        for line in h:
                            if not line.endswith(b'\n'):break
                            offsets[f]=h.tell()
                            msg=json.loads(line)
                            if 'error' in msg:status={'state':'측정 오류 · '+msg['error']};continue
                            if msg['ts']/1000>=started:prev=store_batch(c,msg,procs,prev)
            except Exception:
                status={'state':'측정 기록 오류'}
                with open(folder/'error.log','a') as f:traceback.print_exc(file=f)
                stop.wait(1)
    threading.Thread(target=watch,daemon=True).start()

