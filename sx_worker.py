"""Executed only inside the read-only networkless Linux sandbox."""
import sys,json,socket,logging
from types import SimpleNamespace
from lxml import html
from searx.engines import bing,duckduckgo
from searx.enginelib.traits import EngineTraits
assert all(name=='lo' for _,name in socket.if_nameindex())
req=json.load(sys.stdin)
q=req['q']
out={}
for name,mod,locale in [('bing',bing,'clear'),('ddg',duckduckgo,'wt-wt')]:
    mod.logger=logging.getLogger(name)
    mod.traits=EngineTraits(all_locale=locale)
    p=dict(searxng_locale='all',time_range=None,pageno=1,safesearch=1,headers={},cookies={},data={})
    mod.request(q,p)
    if 'pages' not in req:
        out[name]=[p['url'],p['data']]
        continue
    if name not in req['pages']:continue
    page=req['pages'][name]
    doc=html.fromstring(page)
    # Single page only. Never store search tokens for subsequent requests.
    for node in doc.xpath('//input[@name="vqd"]'):node.drop_tree()
    resp=SimpleNamespace(status_code=200,html=lambda:doc,search_params=p,text=page)
    rows=[]
    try:
        for item in mod.response(resp):
            get=item.get if isinstance(item,dict) else lambda key:getattr(item,key,'')
            if get('url') and get('title'):
                rows.append([str(get(x) or '')[:500] for x in ('url','title','content')])
            if len(rows)==12:break
    except Exception:pass
    out[name]=rows
print(json.dumps(out))

