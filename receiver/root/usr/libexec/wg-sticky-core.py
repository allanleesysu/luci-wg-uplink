"""Optional receiver-only WireGuard sticky replies using per-flow conntrack marks."""
import json,re,ipaddress,hashlib,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import wg_sticky_marks as marks
MASK=marks.LEGACY_MASK  # Compatibility constant; runtime operations use configured masks.
TABLE="wg_uplink_receiver"
def overrides(settings,policies):
 out={}
 for p in policies:
  for role in ("preferred","fallback"):
   for af in (4,6):
    v=p.get(role+"_gateway"+str(af))
    if v:out[(p[role],af)]=v
 for item in settings.get("receiver_gateways",[]):
  role,gw=item.split("=",1);out[(role,ipaddress.ip_address(gw).version)]=gw
 return out
def discover(w,d):
 settings=d["settings"];allowed=settings.get("receiver_uplinks",[])
 if isinstance(allowed,str):allowed=[allowed]
 roles=[x["name"] for x in d["interfaces"] if x["proto"]!="wireguard" and x["name"]!="loopback" and (not allowed or x["name"] in allowed)]
 gw=overrides(settings,w.policies(d));bydevice={}
 for role in roles:
  paths=[w.resource(role,af,gw.get((role,af),""),d) for af in (4,6)]
  available=[p for p in paths if p["available"]]
  if not available:continue
  dev=available[0]["device"]
  if dev not in bydevice:bydevice[dev]={"role":role,"device":dev,"paths":paths}
 return list(bydevice.values())
def build_rules(uplinks,ports,states,slots=None,inbound=(),mark_mask=MASK):
 """Local-input learning only. Never accepts traffic or opens firewall ports."""
 mark_mask=marks.mask({"receiver_mark_mask":mark_mask})
 keep=0xffffffff ^ mark_mask
 lines=["add table inet "+TABLE,
  "add chain inet "+TABLE+" input { type filter hook input priority -140; policy accept; }",
  "add chain inet "+TABLE+" output { type route hook output priority -140; policy accept; }"]
 if not ports:return lines
 portset="{ "+", ".join(str(x) for x in sorted(set(ports)))+" }"
 # A locally managed outbound peer has an explicit path; it must not be
 # reclassified as a receiver-only connection after a conntrack timeout.
 seen=set()
 for state in states:
  if not state.get("initialized"):continue
  listen=state.get("listen_port")
  for path in state.get("paths",[]):
   for addr in path.get("ips",[]):
    key=(addr,path["port"],listen)
    if key in seen:continue
    seen.add(key);af=ipaddress.ip_address(addr).version;ip="ip6" if af==6 else "ip"
    lines.append("add rule inet "+TABLE+" input "+ip+" saddr "+addr+" udp sport "+str(path["port"])+" udp dport "+str(listen)+" return")
    lines.append("add rule inet "+TABLE+" output "+ip+" daddr "+addr+" udp dport "+str(path["port"])+" udp sport "+str(listen)+" return")
 for uplink in uplinks:
  mark=marks.encode(int(uplink["slot"]),mark_mask)
  for path in uplink["paths"]:
   if not path.get("available"):continue
   nf="ipv6" if path["af"]==6 else "ipv4"
   lines.append("add rule inet "+TABLE+" input meta nfproto "+nf+" iifname "+json.dumps(path["device"])+" udp dport "+portset+" ct direction original ct mark & "+hex(mark_mask)+" == 0 ct mark set (ct mark & "+hex(keep)+") | "+hex(mark))
 # A passive receiver must not initiate a fresh flow from an arbitrary local
 # address and make its remote peer roam. Replies to inbound flows remain valid.
 outbound_ports={s.get("listen_port") for s in states if s.get("initialized")}
 passive=sorted(set(ports)-outbound_ports)
 if passive:
  listeners="{ "+", ".join(str(x) for x in passive)+" }"
  lines.append("add rule inet "+TABLE+" output udp sport "+listeners+" ct direction original counter drop")
 # Mixed inbound/outbound listeners can guard known inbound peer tuples too.
 for peer in inbound:
  ip="ip6" if ipaddress.ip_address(peer["address"]).version==6 else "ip"
  lines.append("add rule inet "+TABLE+" output "+ip+" daddr "+peer["address"]+" udp sport "+str(peer["listen"])+" udp dport "+str(peer["port"])+" ct direction original counter drop")
 for slot in (slots if slots is not None else [u["slot"] for u in uplinks]):
  value=marks.encode(slot,mark_mask)
  lines.append("add rule inet "+TABLE+" output udp sport "+portset+" ct direction reply ct mark & "+hex(mark_mask)+" == "+hex(value)+" counter meta mark set (meta mark & "+hex(keep)+") | "+hex(value))
 return lines
def inbound_peers(w,d):
 inbound=[]
 listens={x.split()[0]:int(x.split()[1]) for x in w.command(["wg","show","all","listen-port"]).stdout.splitlines() if len(x.split())>1}
 for peer in d.get("peers",[]):
  if peer.get("endpoint_host") or peer.get("disabled"):continue
  endpoint=next((x.split()[1] for x in w.command(["wg","show",peer["interface"],"endpoints"]).stdout.splitlines() if len(x.split())>1 and x.split()[0]==peer["key"]),"")
  if not endpoint or endpoint=="(none)" or not listens.get(peer["interface"]):continue
  address=endpoint[1:].split("]:")[0] if endpoint.startswith("[") else endpoint.rsplit(":",1)[0]
  inbound.append({"address":str(ipaddress.ip_address(address)),"port":int(endpoint.rsplit(":",1)[1]),"listen":listens[peer["interface"]]})
 return inbound

def cleanup(w,owned):
 w.command(["nft","delete","table","inet",TABLE])
 for slot in owned.get("slots",[]):
  for af in (4,6):
   pref=200+slot;cache=w.RUN/"rules"/(str(af)+"-"+str(pref)+".json")
   if cache.exists():w.delrule(af,pref);cache.unlink()
   table=49000+slot*2+(af==6);cache=w.RUN/"receiver-tables"/(str(af)+"-"+str(table)+".json")
   if cache.exists():
    w.command(["ip","-"+str(af),"route","flush","table",table]);cache.unlink()
def route_matches(actual, desired):
 for key, value in desired.items():
  if key == "flags":
   if not set(value).issubset(actual.get("flags", [])):return False
  elif key == "type":
   if actual.get(key,"unicast") != value:return False
  elif key == "dst":
   got=actual.get(key)
   if got != value:
    try:
     if ipaddress.ip_network(got,strict=False) != ipaddress.ip_network(value,strict=False):return False
    except (ValueError,TypeError):return False
  elif actual.get(key) != value:return False
 return True

def reconcile_routes(w, af, table, path, rows):
 """Read actual state every tick; preserve guards and only mutate drifted routes."""
 changed=False
 guard={"type":"unreachable","dst":"default","metric":42760}
 if not any(route_matches(r,guard) for r in rows):
  w.command(["ip","-"+str(af),"route","replace","unreachable","default","table",table,"metric","42760"],check=True)
  changed=True
 wanted=[]
 if path:
  if path["gateway"]:
   dst=path["gateway"]+("/128" if af==6 else "/32")
   wanted.append(({"type":"unicast","dst":dst,"dev":path["device"]},
    [dst,"dev",path["device"],"scope","link"]))
  desired={"type":"unicast","dst":"default","dev":path["device"],"prefsrc":path["source"],"metric":10}
  args=["default"]
  if path["gateway"]:desired.update(gateway=path["gateway"],flags=["onlink"]);args += ["via",path["gateway"]]
  args += ["dev",path["device"],"src",path["source"]]
  if path["gateway"]:args += ["onlink"]
  wanted.append((desired,args+["metric","10"]))
 for desired,args in wanted:
  if not any(route_matches(r,desired) for r in rows):
   w.command(["ip","-"+str(af),"route","replace","table",table]+args,check=True)
   changed=True
 # Remove retired gateways/defaults only after replacement succeeded. Never
 # flush the table: its unreachable default must survive every transition.
 for row in rows:
  if row.get("type","unicast") != "unicast":continue
  if any(route_matches(row,desired) for desired,_ in wanted):continue
  # A replace has already overwritten a route sharing destination and metric.
  if any(route_matches(row,{k:desired[k] for k in ("type","dst","metric") if k in desired}) for desired,_ in wanted):continue
  args=["ip","-"+str(af),"route","del","table",table,row["dst"]]
  if row.get("gateway"):args += ["via",row["gateway"]]
  if row.get("dev"):args += ["dev",row["dev"]]
  if "metric" in row:args += ["metric",str(row["metric"])]
  w.command(args,check=True);changed=True
 return changed

def sync(w,d,states):
 settings=d["settings"];enabled=str(settings.get("receiver_enabled","0"))=="1"
 owned=w.readjson(w.RUN/"receiver-owned.json")
 if not enabled:
  if owned.get("active") or owned.get("slots"):
   cleanup(w,owned)
   retired=owned.get("retired_namespace") or {"mark_mask":owned.get("mark_mask",hex(MASK)),"slots":owned.get("slots",[]),"ports":owned.get("ports",w.readjson(w.RUN/"receiver.json").get("ports",[]))}
   w.atomic(w.RUN/"receiver-owned.json",{"active":False,"slots":[],"priorities":[],"mark_mask":owned.get("mark_mask",hex(MASK)),"retired_namespace":retired})
   if hasattr(w,"audit"):w.audit.emit("receiver",getattr(w,"action_trigger","change_settings"),{"type":"disable_receiver"},{"before":w.readjson(w.RUN/"receiver-intent.json"),"after":{"enabled":False}})
   w.atomic(w.RUN/"receiver-intent.json",{"enabled":False})
  out={"enabled":False,"active":False,"uplinks":[],"ports":[]}
  w.atomic(w.RUN/"receiver.json",out);return out
 mark_mask=marks.validate(w,d,owned)
 ports=[]
 for line in w.command(["wg","show","all","listen-port"]).stdout.splitlines():
  a=line.split()
  if len(a)>1 and int(a[1])>0:ports.append(int(a[1]))
 uplinks=discover(w,d)
 sources={}
 for u in uplinks:
  for p in u["paths"]:
   if not p["available"]:continue
   key=(p["af"],p["source"])
   if key in sources and sources[key]!=p["device"]:raise ValueError("Receiver upstreams share a source IP on different devices")
   sources[key]=p["device"]
 ids=w.readjson(w.RUN/"receiver-ids.json")
 for uplink in uplinks:
  role=uplink["role"]
  if role not in ids:
   slot=next((i for i in range(1,33) if i not in ids.values()),None)
   if slot is None:raise ValueError("Receiver sticky uplink slot limit reached")
   ids[role]=slot
  uplink["slot"]=ids[role]
 w.atomic(w.RUN/"receiver-ids.json",ids)
 w.atomic(w.RUN/"receiver-owned.json",{"active":owned.get("active",False),"slots":list(ids.values()),"priorities":[200+i for i in ids.values()],"mark_mask":hex(mark_mask),"ports":sorted(set(ports))})
 # Retired slots keep unreachable defaults while enabled, so stale flow
 # marks cannot fall through to another uplink or be reused in this boot.
 resources_changed=False
 for slot in ids.values():
  for af in (4,6):
   table=49000+slot*2+(af==6);pref=200+slot
   cache=w.RUN/"receiver-tables"/(str(af)+"-"+str(table)+".json")
   result=w.command(["ip","-j","-"+str(af),"route","show","table",table])
   if result.returncode and "FIB table does not exist" not in result.stderr:raise ValueError(result.stderr)
   rows=json.loads(result.stdout or "[]")
   present=bool(rows)
   if not present:resources_changed=True
   if not cache.exists():
    if present:raise ValueError("Receiver routing table is already used")
    w.atomic(cache,{"owned":True})
   path=next((p for u in uplinks if u["slot"]==slot for p in u["paths"] if p["af"]==af and p["available"]),None)
   resources_changed=reconcile_routes(w,af,table,path,rows) or resources_changed
   resources_changed=bool(w.rule(af,pref,["fwmark",hex(marks.encode(slot,mark_mask))+"/"+hex(mark_mask),"lookup",table],pref in owned.get("priorities",[]))) or resources_changed
 inbound=inbound_peers(w,d)
 rules=build_rules(uplinks,ports,states,list(ids.values()),inbound,mark_mask)
 desired=hashlib.sha256("\n".join(rules).encode()).hexdigest()
 cache=w.readjson(w.RUN/"receiver-nft.json")
 current=w.audit.nft_fingerprint(w.command,TABLE)
 nft_changed=cache.get("desired")!=desired or current is None or cache.get("actual")!=current
 if nft_changed:
  batch=(["delete table inet "+TABLE] if current is not None else [])+rules
  w.command(["nft","-c","-f","-"],stdin="\n".join(batch)+"\n",check=True)
  w.command(["nft","-f","-"],stdin="\n".join(batch)+"\n",check=True)
  w.atomic(w.RUN/"receiver-nft.json",{"desired":desired,"actual":w.audit.nft_fingerprint(w.command,TABLE)})
 intent={"enabled":True,"mark_mask":hex(mark_mask),"ports":sorted(set(ports)),"rules":desired,"slots":ids,
  "uplinks":[{"interface":u["role"],"paths":w.audit.paths_view(u["paths"])} for u in uplinks],
  "outbound_exclusions":states}
 before=w.readjson(w.RUN/"receiver-intent.json")
 if before!=intent or resources_changed or nft_changed:
  w.audit.emit("receiver",getattr(w,"action_trigger","interface_detail_update_observed"),{"type":"reconcile_receiver_routes_and_firewall"},{"before":before,"after":intent,"restored_missing_resources":resources_changed,"nftables_changed":nft_changed})
 w.atomic(w.RUN/"receiver-intent.json",intent)
 w.atomic(w.RUN/"receiver-owned.json",{"active":True,"slots":list(ids.values()),"priorities":[200+i for i in ids.values()],"mark_mask":hex(mark_mask),"ports":sorted(set(ports))})
 out={"enabled":True,"active":True,"uplinks":[{"interface":x["role"],"device":x["device"],"devices":{str(p["af"]):p["device"] for p in x["paths"] if p["available"]},"families":[p["af"] for p in x["paths"] if p["available"]]} for x in uplinks],"ports":ports,"mark_mask":hex(mark_mask)}
 w.atomic(w.RUN/"receiver.json",out);return out
