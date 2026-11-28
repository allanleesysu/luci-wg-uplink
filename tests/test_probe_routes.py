#!/usr/bin/env python3
"""Direct-route preservation regressions; no host routing changes."""
import importlib.util, pathlib, tempfile, json
p=pathlib.Path(__file__).resolve().parents[1]/'root/usr/libexec/wg-uplink.py'
spec=importlib.util.spec_from_file_location('wgu',p);w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
rows=[
 {'dst':'default','gateway':'192.168.50.1','dev':'br-lan'},
 {'dst':'192.168.50.0/24','dev':'br-lan','protocol':'kernel','scope':'link','prefsrc':'192.168.50.2'},
 {'dst':'10.44.0.0/16','dev':'wg_example','protocol':'static','scope':'link'},
 {'dst':'10.44.20.0/24','dev':'wg_example','protocol':'kernel','scope':'link','prefsrc':'10.44.20.1'},
 {'dst':'203.0.113.0/24','dev':'wan2','protocol':'kernel','scope':'link'},
 {'dst':'192.168.30.0/24','dev':'br-lan','gateway':'192.168.50.254'},
 {'dst':'172.16.0.0/16','type':'unreachable','dev':'lo'},
]
out=w.probe_direct_routes(4,'br-lan',rows)
assert {r['dst'] for r in out}=={'192.168.50.0/24','10.44.0.0/16','10.44.20.0/24'}
assert next(r for r in out if r['dst']=='192.168.50.0/24')['src']=='192.168.50.2'
print('PASS: LAN and WG direct routes retained; defaults, foreign public and routed prefixes excluded')
dup=[{'dst':'192.168.50.0/24','dev':'other','metric':0},{'dst':'192.168.50.0/24','dev':'br-lan','metric':300}]
assert w.probe_direct_routes(4,'br-lan',dup)==[{'dst':'192.168.50.0/24','dev':'br-lan'}]
print('PASS: selected provider wins duplicate connected prefix')
v6=[{'dst':'2001:db8:1::/64','dev':'br-lan','protocol':'kernel'},{'dst':'fe80::/64','dev':'br-lan','protocol':'kernel'},{'dst':'fd00:1234::/64','dev':'other'},{'dst':'2001:db8::/64','dev':'wan2'},{'dst':'2001:db8:1::/64','type':'unreachable','dev':'lo'}]
assert {r['dst'] for r in w.probe_direct_routes(6,'br-lan',v6)}=={'2001:db8:1::/64','fe80::/64','fd00:1234::/64'}
print('PASS: IPv6 direct routes without scope field and private internal prefixes retained')
with tempfile.TemporaryDirectory() as t:
 owned=pathlib.Path(t)/'owned.json';owned.write_text(json.dumps({'owned':True,'direct_routes':[{'dst':'192.168.99.0/24','dev':'br-lan'}]}))
 calls=[]
 class Result:
  returncode=0;stdout='';stderr=''
 def command(args,**kw):
  args=list(map(str,args));calls.append(args);r=Result()
  if '-j' in args:r.stdout=json.dumps(rows)
  return r
 w.command=command
 assert w.install_probe_direct_routes(4,48017,{'device':'br-lan'},owned)
 assert ['ip','-4','route','del','table','48017','192.168.99.0/24','dev','br-lan'] in calls
 assert ['ip','-4','route','replace','table','48017','192.168.50.0/24','dev','br-lan','src','192.168.50.2'] in calls
 assert all(not ('flush' in a) for a in calls)
 assert json.loads(owned.read_text())['owned'] is True
 assert not w.install_probe_direct_routes(4,48017,{'device':'br-lan'},owned)
print('PASS: stale owned routes removed, LAN route installed, unrelated tables not flushed, unchanged state idempotent')
