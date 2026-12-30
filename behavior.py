"""Local, chronological learning from minute-sized activity samples."""
import sys, time, threading, math, traceback, json
from collections import defaultdict
import activity

profiles={}
health='준비 중'
NAMES=['TCP 연결','원격 IP','포트','열림','읽기','쓰기','특권']
WARM=12
WAIT=90
LIMIT=720

def load(folder):
    global HST,Forest
    sys.path.insert(0,str(folder/'packages'))
    from river.anomaly import HalfSpaceTrees as HST
    from sklearn.ensemble import IsolationForest as Forest

def windows(c,now):
    bins={}
    blocked={}
    since=(now-604800)//60*60
    def bucket(k,ts,path):
        key=(path.casefold(),k,int(ts)//60*60)
        if key not in bins:bins[key]=[0,set(),set(),set(),set(),set(),0,set()]
        return bins[key]
    for r in c.execute("""select b.k,b.ts,a.ts from alerts b left join act a using(uid)
      where b.stage!='기준 미만' or b.score>=50 or b.score>=b.cutoff"""):
        for t in r[1:]:
            if t:blocked[r[0],int(t)//60*60]='위험 심사 대상'
    for k,t,path,ip,port in c.execute("""select k,first,path,ip,port from flow join proc using(k)
      where first>=? and path!='' and born>0""",(since,)):
        b=bucket(k,t,path);b[0]+=1;b[1].add(ip);b[2].add(port)
    for k,t,path,src,kind,detail,f in c.execute("""select k,ts,path,source,kind,detail,file from act join proc using(k)
      where ts>=? and path!='' and born>0 and kind!='토큰 상태'""",(since,)):
        b=bucket(k,t,path)
        if src in ('4673','4674'):b[6]+=1;b[7].add('민감 특권')
        if f:
            if activity.sensitive(f):b[7].add('민감 파일명')
            # An open handle is not proof of I/O. Only 4663 records used rights.
            if src=='snapshot' and kind=='열림 관측':
                b[3].add(f)
            elif src=='4663':
                rights={w.strip() for w in detail.split('·')}
                if '읽기' in rights:b[4].add(f)
                if rights & {'쓰기','추가','삭제'}:b[5].add(f)
    groups=defaultdict(list)
    for (path,k,t),b in bins.items():
        if (k,t) in blocked:b[7].add(blocked[k,t])
        v=tuple(len(x) if isinstance(x,set) else x for x in b[:7])
        if v[4]>=10:b[7].add('다수 파일 읽기')
        if v[0]>=100 or v[1]>=40 or v[3]>=200 or v[5]>=100:b[7].add('대량 활동')
        if not b[7] and not any(v):continue
        groups[path].append((t,k,v,', '.join(sorted(b[7]))))
    return {p:sorted(a)[-LIMIT:] for p,a in groups.items()}

class Baseline:
    def __init__(self):
        self.samples=[];self.avg=[];self.var=[];self.cusum=[]
        self.forest=None;self.hst=None;self.history=[];self.excluded=0
    def score(self,v):
        x=[math.log1p(a) for a in v]
        features={i:min(1,a/5.5) for i,a in enumerate(x)}
        n=len(self.samples)
        if n<WARM:return x,features,None,{},[]
        z=self.deviation(x)
        changes=self.change(z)
        stat=min(100,round(max(max(z)*21,max(changes)*10)))
        river=round(100*self.hst.score_one(features))
        iso=None
        if self.forest is not None:
            raw=-self.forest.score_samples([x])[0]
            iso=max(0,min(100,round((raw-.45)*350)))
        score=round(.7*stat+.3*river if iso is None else .55*stat+.25*river+.20*iso)
        if max(z)>=4:score=max(score,75)
        signals=[NAMES[i] for i in sorted(range(len(z)),key=lambda j:-z[j]) if z[i]>=1.5]
        return x,features,score,dict(stat=stat,river=river,iso=iso),signals
    def deviation(self,x):
        # Snapshot counts vary with handle lifetime and sampling cadence.
        # Use a wider noise floor for them only, never for audited reads.
        return [max(0,(a-b)/math.sqrt((1.44 if i==3 else .16)+c))
                for i,(a,b,c) in enumerate(zip(x,self.avg,self.var))]
    def change(self,z):
        return [max(0,.85*p+min(3,q)-.65) for p,q in zip(self.cusum,z)]
    def visit(self,item,pending=False):
        t,k,v,reason=item
        x,features,score,parts,signals=self.score(v)
        if score is not None and score>=60:reason=reason or '평소 패턴 이탈'
        if 4<=len(self.samples)<WARM and any(a>b+2 for i,(a,b) in enumerate(zip(x,self.avg)) if i!=3):
            reason=reason or '초기 급증'
        if not pending:
            if reason:self.excluded+=1
            else:
                if not self.avg:self.avg=x[:];self.var=[0.]*len(x);self.cusum=self.var[:]
                if len(self.samples)>=WARM:
                    self.cusum=self.change(self.deviation(x))
                for i,a in enumerate(x):
                    diff=a-self.avg[i]
                    self.avg[i]+=.12*diff
                    self.var[i]=.88*(self.var[i]+.12*diff**2)
                if self.hst is None:self.hst=HST(n_trees=8,height=5,window_size=WARM,seed=42)
                self.hst.learn_one(features)
                self.samples.append(x)
                if len(self.samples)%32==0:
                    self.forest=Forest(n_estimators=24,max_samples=min(128,len(self.samples)),random_state=42,n_jobs=1).fit(self.samples[-256:])
            self.history.append(item)
        return dict(t=t,k=k,score=score,parts=parts,signals=signals,reason=reason,
                    state='제외' if reason else '판정 대기' if pending else '학습 반영',v=v)
def refresh(c,now,models):
    groups=windows(c,now)
    result={}
    for path,items in groups.items():
        ready=[a for a in items if a[0]+60+WAIT<=now]
        obj=models.get(path)
        # Rebuild from the retained log on late audit evidence or changed decisions.
        if obj is None or obj.history!=ready[:len(obj.history)]:
            obj=models[path]=Baseline();obj.latest={};obj.recent=[]
        for item in ready[len(obj.history):]:
            row=obj.visit(item)
            obj.latest[item[1]]=row
            obj.recent=(obj.recent+[row])[-16:]
        current=dict(obj.latest)
        for item in items[len(ready):]:
            current[item[1]]=obj.visit(item,True)
        result[path]=dict(n=len(obj.samples),excluded=obj.excluded,waiting=len(items)-len(ready),
                          current=current,recent=obj.recent,first=items[0][0])
    for key in set(models)-set(groups):del models[key]
    return result

def details(path,k):
    d=profiles.get(path.casefold())
    if not d:return {'n':0,'excluded':0,'waiting':0,'recent':[],'event':None}
    return dict(n=d['n'],excluded=d['excluded'],waiting=d['waiting'],recent=d['recent'],event=d['current'].get(k))
def brief(path,k):
    d=profiles.get(path.casefold())
    if not d:return None
    row=d['current'].get(k) or {}
    return dict(n=d['n'],score=row.get('score'),state=row.get('state','표본 대기'))
def start(connect,stop,folder):
    def run():
        global profiles,health
        models={};c=connect()
        while not stop.is_set():
            try:
                if 'HST' not in globals():load(folder)
                profiles=refresh(c,int(time.time()),models)
                health='작동 중'
            except Exception:
                health='오류 · 학습 중단'
                with open(folder/'error.log','a') as f:traceback.print_exc(file=f)
            stop.wait(15)
    threading.Thread(target=run,daemon=True).start()

