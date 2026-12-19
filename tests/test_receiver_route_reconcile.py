"""Real kernel route reconciliation in a disposable namespace."""
import importlib.util,json,subprocess
from pathlib import Path
p=Path(__file__).resolve().parents[1]/"receiver/root/usr/libexec/wg-sticky-core.py"
spec=importlib.util.spec_from_file_location("core",p)
core=importlib.util.module_from_spec(spec);spec.loader.exec_module(core)
NS="wgs_reconcile_test"
def run(args,check=True):
 r=subprocess.run([str(x) for x in args],text=True,capture_output=True,timeout=8)
 if check and r.returncode:raise RuntimeError(r.stderr)
 return r
assert NS not in run(["ip","netns","list"]).stdout
class Runner:
 def __init__(self):self.writes=[]
 def command(self,args,check=False):
  if any(x in args for x in ("replace","del","flush")):self.writes.append(args)
  return run(["ip","netns","exec",NS]+args,check)
w=Runner()
try:
 run(["ip","netns","add",NS])
 w.command(["ip","link","set","lo","up"],True)
 w.command(["ip","link","add","dummy0","type","veth","peer","name","peer0"],True)
 w.command(["ip","link","set","dummy0","up"],True)
 for addr in ("192.0.2.2/24","192.0.2.3/24","2001:db8:1::2/64","2001:db8:1::3/64"):
  w.command(["ip","addr","add",addr,"dev","dummy0","nodad"],True)
 for af,source,source2,gw,gw2 in ((4,"192.0.2.2","192.0.2.3","192.0.2.1","192.0.2.4"),
                                (6,"2001:db8:1::2","2001:db8:1::3","2001:db8:1::1","2001:db8:1::4")):
  table=49000+af
  def rows():
   r=w.command(["ip","-j","-"+str(af),"route","show","table",table])
   return json.loads(r.stdout or "[]")
  def sync(path):return core.reconcile_routes(w,af,table,path,rows())
  path={"device":"dummy0","source":source,"gateway":gw}
  assert sync(path)
  assert len(rows())==3,rows()
  w.writes.clear()
  assert not sync(path) and not w.writes,w.writes
  # Source and gateway changes must converge without stale host routes.
  path.update(source=source2,gateway=gw2)
  assert sync(path)
  assert len(rows())==3 and any(r.get("prefsrc")==source2 for r in rows()),rows()
  w.writes.clear();assert not sync(path) and not w.writes
  # Kernel drift must be repaired even with identical desired state.
  w.command(["ip","-"+str(af),"route","del","table",table,"default","metric",10],True)
  assert sync(path) and any(r.get("prefsrc")==source2 for r in rows())
  w.command(["ip","-"+str(af),"route","del","unreachable","default","table",table,"metric",42760],True)
  assert sync(path) and any(r.get("type")=="unreachable" for r in rows())
  assert sync(None)
  assert len(rows())==1 and rows()[0].get("type")=="unreachable",rows()
  w.writes.clear();assert not sync(None) and not w.writes
  assert not any("flush" in a for a in w.writes)
  # Point-to-point paths have no gateway host route.
  path["gateway"]=""
  assert sync(path) and len(rows())==2
  w.writes.clear();assert not sync(path) and not w.writes
  print("PASS IPv"+str(af)+": unchanged tick emits no route writes; source/gateway change, drift repair, down/retired path guard, point-to-point")
finally:
 run(["ip","netns","del",NS],check=False)
