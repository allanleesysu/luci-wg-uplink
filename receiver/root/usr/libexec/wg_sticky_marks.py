"""Receiver mark encoding and read-only namespace validation."""
import json,re
LEGACY_MASK=0x3f000000
NEW_INSTALL_MASK=0x00fc0000
def number(value):
 try:
  if isinstance(value,bool) or not isinstance(value,(int,str)):raise ValueError()
  result=int(value,0) if isinstance(value,str) else int(value)
 except (TypeError,ValueError):raise ValueError("Receiver mark mask must be a 32-bit integer")
 if not 0<result<=0xffffffff:raise ValueError("Receiver mark mask must be a nonzero 32-bit integer")
 return result
def mask(settings):
 value=number(settings.get("receiver_mark_mask",hex(LEGACY_MASK)))
 if value.bit_count()<6:raise ValueError("Receiver mark mask needs at least six bits for 32 uplink slots")
 return value
def encode(slot,field):
 if not 1<=slot<=32:raise ValueError("Invalid receiver uplink slot")
 value=0
 for bit in range(32):
  if field & (1<<bit):
   if slot&1:value|=1<<bit
   slot>>=1
 return value
def decode(value,field):
 slot=0;out=0
 for bit in range(32):
  if field&(1<<bit):
   if value&(1<<bit):slot|=1<<out
   out+=1
 return slot
def owned_rule(w,row,af,owned):
 """Exclude only a recorded receiver rule whose live mark/table still match."""
 try:
  pref=int(row.get("priority",-1));slot=pref-200
  if pref not in owned.get("priorities",[]) or slot not in owned.get("slots",[]):return False
  cache=w.readjson(w.RUN/"rules"/(str(af)+"-"+str(pref)+".json"))
  old=number(owned.get("mark_mask",hex(LEGACY_MASK)))
  expected=["fwmark",hex(encode(slot,old))+"/"+hex(old),"lookup",str(49000+slot*2+(af==6))]
  selectors={"from","to","src","dst","iif","oif","iifname","oifname","ipproto","sport","dport","uidrange","not","goto","l3mdev","suppress_prefixlength","suppress_ifgroup","tun_id"}
  if any(k in row and row[k] not in ("all",None) for k in selectors):return False
  return cache.get("args")==expected and number(row.get("fwmark",0))==encode(slot,old) and number(row.get("fwmask","0xffffffff"))==old and int(row.get("table",-1))==int(expected[-1]) and row.get("action","to_tbl") in ("to_tbl","unicast")
 except (TypeError,ValueError):return False
def old_pins(w,namespace):
 field=number(namespace["mark_mask"])
 values={encode(int(slot),field) for slot in namespace.get("slots",[])}
 ports=set(namespace.get("ports",[]))
 if not values or not ports:return False
 for line in w.conntrack_text().splitlines():
  if not re.search(r"\budp\b",line):continue
  value=re.search(r"\bmark=(\d+)",line);port=re.search(r"\bdport=(\d+)",line)
  if value and port and int(port[1]) in ports and int(value[1])&field in values:return True
 return False
def validate(w,d,owned=None):
 field=mask(d["settings"]);owned=owned if owned is not None else w.readjson(w.RUN/"receiver-owned.json")
 old=number(owned.get("mark_mask",hex(LEGACY_MASK)))
 if (owned.get("active") or owned.get("slots")) and field!=old:
  raise ValueError("Disable receiver and wait for cleanup before changing the receiver mark mask")
 retired=owned.get("retired_namespace")
 if retired and field!=number(retired["mark_mask"]) and old_pins(w,retired):
  raise ValueError("Old receiver-marked UDP flows still exist; let them expire or remove only those sessions before changing the mark mask")
 for owner,value in d.get("foreign_mark_masks",{}).items():
  if value and field&number(value):raise ValueError("Receiver mark mask overlaps "+owner+" "+str(value))
 for line in w.command(["wg","show","all","fwmark"],check=True).stdout.splitlines():
  parts=line.split()
  if len(parts)>1 and parts[1]!="off" and int(parts[1],0)&field:
   raise ValueError("Receiver mark mask overlaps an existing WG socket mark")
 for af in (4,6):
  rows=json.loads(w.command(["ip","-j","-"+str(af),"rule","show"],check=True).stdout)
  if not isinstance(rows,list):raise ValueError("Cannot inspect live IPv"+str(af)+" routing rules")
  for row in rows:
   if owned_rule(w,row,af,owned):continue
   if row.get("priority") in owned.get("priorities",[]):
    raise ValueError("Receiver IPv"+str(af)+" rule "+str(row["priority"])+" no longer matches its ownership record")
   if "fwmark" not in row:continue
   other=number(row.get("fwmask","0xffffffff"))
   if field&other:raise ValueError("Receiver mark mask overlaps IPv"+str(af)+" rule "+str(row.get("priority","?"))+" mask "+hex(other))
 return field
