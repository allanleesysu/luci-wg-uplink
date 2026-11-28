"""Receiver namespace, migration and dual-stack regression tests; no live mutations."""
import copy,importlib.util,json,sys,tempfile,unittest
from pathlib import Path
base=Path(__file__).resolve().parents[1]
lib=base/"receiver/root/usr/libexec"
sys.path.insert(0,str(lib))
import wg_sticky_marks as marks
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
core=load("marks_core",lib/"wg-sticky-core.py")
rx=load("marks_runner",lib/"wg-sticky-receiver.py")
class Kernel:
 def __init__(self,root):
  self.RUN=Path(root);self.rules={4:[],6:[]};self.socket="wg0 off\n";self.calls=[];self.flows=""
 def readjson(self,p,default=None):
  try:return json.loads(p.read_text())
  except FileNotFoundError:return {} if default is None else default
 def command(self,argv,**kwargs):
  self.calls.append(argv)
  output=self.socket if argv[0]=="wg" else json.dumps(self.rules[int(argv[2][1:])])
  return type("R",(),{"returncode":0,"stdout":output})()
 def conntrack_text(self):return self.flows
class ReceiverMarks(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.k=Kernel(self.tmp.name)
  self.d={"settings":{"receiver_mark_mask":"0x00fc0000"},"foreign_mark_masks":{"mwan3":"0x3f00","wg_uplink":"0x800000ff"}}
 def reject(self,change,message):
  d=copy.deepcopy(self.d);change(d)
  with self.assertRaisesRegex(ValueError,message):marks.validate(self.k,d)
 def test_all_slots_roundtrip_sparse_and_legacy(self):
  for field in (marks.LEGACY_MASK,marks.NEW_INSTALL_MASK,0x05550000):
   for slot in range(1,33):
    value=marks.encode(slot,field)
    self.assertEqual(value&~field,0);self.assertEqual(marks.decode(value|0x80003f55,field),slot)
  self.assertEqual(marks.encode(32,marks.LEGACY_MASK),0x20000000)
 def test_legacy_configuration_is_not_silently_migrated(self):
  self.assertEqual(marks.mask({}),marks.LEGACY_MASK)
  self.assertIn("option mark_mask '0x00fc0000'",(base/"receiver/root/etc/config/wg_sticky").read_text())
 def test_invalid_masks(self):
  for value in ("0","-1","0x100000000","0x1f",True,1.2,None,"oops"):
   with self.subTest(value=value),self.assertRaises(ValueError):marks.mask({"receiver_mark_mask":value})
 def test_registered_namespaces(self):
  self.assertEqual(marks.validate(self.k,self.d),marks.NEW_INSTALL_MASK)
  self.reject(lambda d:d["settings"].update(receiver_mark_mask="0x3f00"),"mwan3")
  self.reject(lambda d:d["settings"].update(receiver_mark_mask="0x800000ff"),"wg_uplink")
 def test_foreign_rules_both_families(self):
  for af in (4,6):
   self.k.rules={4:[],6:[]};self.k.rules[af]=[{"priority":900,"fwmark":"0x10000000","fwmask":"0x30000000","table":18002}]
   self.assertEqual(marks.validate(self.k,self.d),marks.NEW_INSTALL_MASK)
   self.reject(lambda d:d["settings"].update(receiver_mark_mask="0x3f000000"),"IPv"+str(af)+" rule 900")
 def test_full_width_rule_and_socket_overlap(self):
  self.k.rules[4]=[{"priority":99,"fwmark":"0x40000","table":10}]
  with self.assertRaisesRegex(ValueError,"rule 99"):marks.validate(self.k,self.d)
  self.k.rules[4]=[];self.k.socket="wg0 0x40000\n"
  with self.assertRaisesRegex(ValueError,"WG socket"):marks.validate(self.k,self.d)
 def test_live_owned_rule_requires_exact_record(self):
  field=marks.NEW_INSTALL_MASK;value=marks.encode(1,field)
  owned={"active":True,"slots":[1],"priorities":[201],"mark_mask":hex(field)}
  cache=self.k.RUN/"rules/4-201.json";cache.parent.mkdir();cache.write_text(json.dumps({"args":["fwmark",hex(value)+"/"+hex(field),"lookup","49002"]}))
  row={"priority":201,"fwmark":hex(value),"fwmask":hex(field),"table":49002,"src":"all"}
  self.k.rules[4]=[row];self.assertEqual(marks.validate(self.k,self.d,owned),field)
  self.k.rules[4]=[{"priority":201,"fwmark":"0x200","fwmask":"0x3f00","table":123}]
  with self.assertRaisesRegex(ValueError,"rule 201"):marks.validate(self.k,self.d,owned)
  for key,value in (("table",123),("src","192.0.2.0/24"),("fwmask","0xffffffff")):
   self.k.rules[4]=[dict(row,**{key:value})]
   with self.assertRaisesRegex(ValueError,"rule 201"):marks.validate(self.k,self.d,owned)
 def test_active_migration_and_stale_original_udp_pins(self):
  with self.assertRaisesRegex(ValueError,"Disable receiver"):marks.validate(self.k,self.d,{"active":True,"mark_mask":hex(marks.LEGACY_MASK)})
  with self.assertRaisesRegex(ValueError,"Disable receiver"):marks.validate(self.k,self.d,{"active":False,"slots":[1],"mark_mask":hex(marks.LEGACY_MASK)})
  retired={"mark_mask":hex(marks.LEGACY_MASK),"slots":[1],"ports":[51820]}
  owned={"active":False,"retired_namespace":retired}
  self.k.flows="udp 17 100 src=192.0.2.2 dst=192.0.2.1 sport=45000 dport=51820 src=192.0.2.1 dst=192.0.2.2 sport=51820 dport=45000 mark=16777216"
  with self.assertRaisesRegex(ValueError,"Old receiver-marked UDP flows"):marks.validate(self.k,self.d,owned)
  self.k.flows=self.k.flows.replace("dport=51820","dport=12345",1)
  self.assertEqual(marks.validate(self.k,self.d,owned),marks.NEW_INSTALL_MASK)
 def test_disabled_cleanup_remembers_previous_namespace(self):
  field=marks.NEW_INSTALL_MASK;owned={"active":True,"slots":[1],"priorities":[201],"mark_mask":hex(field),"ports":[51820]}
  records={"receiver-owned.json":owned};writes={}
  class Owner:
   RUN=Path(self.tmp.name)
   def readjson(self,p,*args):return records.get(p.name,{})
   def atomic(self,p,data):writes[p.name]=data
   def command(self,*args,**kw):return type("R",(),{"returncode":0})()
  core.sync(Owner(),{"settings":{"receiver_enabled":"0"}},[])
  self.assertEqual(writes["receiver-owned.json"]["retired_namespace"],{"mark_mask":hex(field),"slots":[1],"ports":[51820]})
 def test_nft_and_status_use_same_custom_field_both_families(self):
  field=marks.NEW_INSTALL_MASK
  up=[{"slot":1,"paths":[{"available":True,"af":af,"device":"wan"+str(af)} for af in (4,6)]}]
  text="\n".join(core.build_rules(up,[51820],[],mark_mask=field))
  self.assertIn("meta nfproto ipv4",text);self.assertIn("meta nfproto ipv6",text)
  self.assertIn("ct mark & 0xfc0000",text);self.assertIn("(meta mark & 0xff03ffff) | 0x40000",text)
  for af,remote,local in [(4,"192.0.2.2","192.0.2.1"),(6,"2001:db8::2","2001:db8::1")]:
   rx.RUN=Path(self.tmp.name);(rx.RUN/"receiver-ids.json").write_text('{"wan":1}')
   (rx.RUN/"receiver.json").write_text(json.dumps({"active":True,"mark_mask":hex(field),"uplinks":[{"interface":"wan","device":"wan4","devices":{"4":"wan4","6":"wan6"}}]}))
   rx.conntrack_text=lambda:"udp 17 100 src="+remote+" dst="+local+" sport=45000 dport=51820 src="+local+" dst="+remote+" sport=51820 dport=45000 mark="+str(marks.encode(1,field)|0x200)
   endpoint=("["+remote+"]" if af==6 else remote)+":45000"
   rx.command=lambda a,**kw:type("R",(),{"stdout":"wg0 51820\n" if a[-1]=="listen-port" else "public "+endpoint+"\n"})()
   pin=rx.peer_pins({"peers":[{"interface":"wg0","key":"public","endpoint_host":""}]})[0]["peers"][0]
   self.assertTrue(pin["pinned"]);self.assertEqual(pin["family"],af);self.assertEqual(pin["uplink"],"wan");self.assertEqual(pin["device"],"wan"+str(af))
 def test_configure_roundtrip_and_preflight_before_write(self):
  rx.RUN=Path(self.tmp.name);rx.CONFIG=rx.RUN/"config";rx.LOCK=str(rx.RUN/"lock")
  current={"receiver_enabled":"0","receiver_uplinks":[],"receiver_gateways":[],"interval":10,"receiver_mark_mask":"0x3f000000"}
  d={"settings":current,"interfaces":[{"name":"wan","proto":"pppoe"}]}
  rx.inventory=lambda:d;rx.command=self.k.command;rx.readjson=self.k.readjson
  events=[];rx.audit.emit=lambda *a:events.append(a);rx.subprocess.Popen=lambda *a,**kw:None
  self.k.command=lambda *a,**kw:type("R",(),{"returncode":0,"stdout":"[]"})()
  rx.command=self.k.command
  rx.configure({"mark_mask":"0x00fc0000"})
  self.assertIn("option mark_mask '0xfc0000'",rx.CONFIG.read_text())
  self.assertEqual(events[-1][3]["changes"]["mark_mask"]["after"],"0xfc0000")
  current["receiver_mark_mask"]="0xfc0000"
  before=rx.CONFIG.read_text();self.k.rules[6]=[{"priority":900,"fwmark":"0x40000","fwmask":"0xfc0000","table":100}]
  # Enabling preflights both families before touching UCI or starting services.
  rx.command=Kernel.command.__get__(self.k,Kernel)
  with self.assertRaisesRegex(ValueError,"IPv6 rule 900"):rx.configure({"enabled":"1"})
  self.assertEqual(rx.CONFIG.read_text(),before)
if __name__=="__main__":unittest.main()
