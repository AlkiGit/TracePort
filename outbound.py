"""Outbound ETW observations, process lineage and explicit application evidence."""
import time, json, os
import psutil

def init(c):
    c.executescript("""
    create table if not exists lineage(child text primary key,parent text,observed real);
    create index if not exists children on lineage(parent,child);
    create index if not exists reads_by_sender on act(k,ts) where source='4663' and detail like '%읽기%';
    create index if not exists outgoing on traffic(tx desc,id desc) where external=1 and up>0;
    create table if not exists sent_request(sid integer,host text,k text,ip text,local int,started real,finished real,query text,method text,bytes int,status text,primary key(sid,host));
    create index if not exists request_socket on sent_request(k,local,ip,started);
    """)

def cleanup(c,cutoff):
    c.execute('delete from sent_request where started<?',(cutoff,))
    c.execute('delete from lineage where observed<? and child not in (select k from proc)',(cutoff,))

def parents(procs,new):
    seen=time.time()
    for pid,(key,_,_,_,born,_) in procs.items():
        if key not in new or not born:continue
        try:
            obj=psutil.Process(pid)
            parent=procs.get(obj.ppid())
            if not parent or not parent[4] or parent[0]==key:continue
            birth=int(obj.create_time()*1000)
            if birth==int(key.split('-')[1]) and int(parent[0].split('-')[1])<birth:
                yield key,parent[0],seen
        except (psutil.Error,OSError,ValueError):continue

def receipt(c,sid,query,entry):
    # Only this instrumented broker knows the request plaintext. No TLS interception.
    if not entry.get('finished') or not entry.get('sent') or not entry.get('local'):return
    key=f"{os.getpid()}-{int(psutil.Process().create_time()*1000)}"
    with c:
        c.execute('insert or replace into sent_request values(?,?,?,?,?,?,?,?,?,?,?)',
          (sid,entry['step'],key,entry['ip'],entry['local'],entry['started'],entry['finished'],query,entry['method'],entry['sent'],entry['status']))

READ="a.source='4663' and a.detail like '%읽기%'"
WINDOW="a.ts>=t.tx-60 and a.ts<t.tx"
DIRECT=f"exists(select 1 from act a where a.k=t.k and {READ} and {WINDOW})"
CHILD=f"exists(select 1 from lineage l join act a on a.k=l.child where l.parent=t.k and {READ} and {WINDOW})"
# Only match a request to its own TCP socket during the send/response interval.
PROOF="""select r.rowid from sent_request r where r.k=t.k and r.local=t.local and r.ip=t.ip
 and t.proto='TCP' and t.port=443 and t.tx between r.started and r.finished
 and not exists(select 1 from traffic t2 where t2.k=t.k and t2.local=t.local and t2.ip=t.ip
 and t2.proto='TCP' and t2.port=443 and t2.tx between r.started and r.finished and t2.id<>t.id)
 limit 1"""
BASE=f"""select t.id,t.k,t.tx,t.proto,t.ip,t.port,t.local,t.up,t.existing,p.name,p.pid,p.path,
 ({PROOF}) as proof, {DIRECT} as direct, {CHILD} as child
 from traffic t left join proc p on t.k=p.k where t.external=1 and t.up>0 and t.tx is not null"""
def unpack(row):
    d=dict(row)
    if not d['pid'] and d['k'].startswith('unknown:'):d['pid']=int(d['k'].split(':')[1])
    d['level']='request' if d['proof'] else 'read' if d['direct'] else 'child' if d['child'] else 'unknown'
    return d

def view(c,q):
    def arg(key):return q.get(key,[''])[0].strip()[:160]
    def number(key):
        try:return max(0,min(2**63-1,int(arg(key))))
        except ValueError:return 0
    cutoff=time.time()-604800
    if number('id'):
        row=c.execute(BASE+' and t.id=? and t.tx>=?',(number('id'),cutoff)).fetchone()
        if not row:return {'missing':True}
        d=unpack(row)
        if d['proof']:
            r=c.execute('select host,method,query,bytes,status from sent_request where rowid=?',(d['proof'],)).fetchone()
            if r:d['request']=dict(r)
        d['reads']=[dict(x) for x in c.execute(f"""select a.ts,a.file,a.source,a.detail,p.name,p.pid,a.k=t.k as same
          from traffic t join act a on (a.k=t.k or a.k in (select child from lineage where parent=t.k))
          left join proc p on p.k=a.k where t.id=? and {WINDOW} and {READ}
          order by same desc,a.ts desc,a.uid limit 51 offset ?""",(d['id'],number('skip')))]
        d['more']=len(d['reads'])>50
        d['reads']=d['reads'][:50]
        d['context']=[dict(x) for x in c.execute("""select ts,kind,detail,file from act where k=? and ts>=? and ts<?
          and (source in ('4673','4674') or kind='열림 관측') order by ts desc limit 10""",(d['k'],d['tx']-60,d['tx']))]
        return d
    clauses=['t.tx>=?'];params=[cutoff]
    if arg('before'):
        try:
            stamp,key=arg('before').split(',')
            clauses.append('(t.tx,t.id)<(?,?)');params.extend((float(stamp),min(2**63-1,max(0,int(key)))))
        except ValueError:return {'items':[],'next':''}
    if arg('find'):
        clauses.append("""(instr(lower(p.name),lower(?)) or instr(lower(p.path),lower(?)) or cast(p.pid as text)=?
            or instr(lower(t.ip),lower(?)) or cast(t.port as text)=? or t.k='unknown:'||?)""")
        params.extend([arg('find')]*6)
    if arg('file'):
        clauses.append(f"""exists(select 1 from act a where (a.k=t.k or a.k in
         (select child from lineage where parent=t.k)) and {READ} and {WINDOW} and instr(lower(a.file),lower(?)))""")
        params.append(arg('file'))
    if arg('proto') in ('TCP','UDP'):
        clauses.append('t.proto=?');params.append(arg('proto'))
    mode=arg('level')
    if mode=='request':clauses.append('proof is not null')
    if mode=='read':clauses.append('direct=1 or child=1')
    if mode=='unknown':clauses.append('proof is null and direct=0 and child=0')
    if mode=='unassigned':clauses.append('p.k is null')
    if mode=='existing':clauses.append('t.existing=1')
    sql=BASE+''.join(' and ('+x+')' for x in clauses)+' order by t.tx desc,t.id desc limit 41'
    result=[unpack(r) for r in c.execute(sql,params)]
    return dict(items=result[:40],next=(str(result[39]['tx'])+','+str(result[39]['id'])) if len(result)>40 else '')
