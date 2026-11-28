"""Exercise custom receiver marks for IPv4/IPv6 inside a disposable network namespace."""
import ctypes,importlib.util,json,os,socket,subprocess,sys,threading
from pathlib import Path
base=Path(__file__).resolve().parents[1]/"receiver/root/usr/libexec"
sys.path.insert(0,str(base))
import wg_sticky_marks as marks
sp=importlib.util.spec_from_file_location("isolated_receiver_core",base/"wg-sticky-core.py")
core=importlib.util.module_from_spec(sp);sp.loader.exec_module(core)
def command(argv,stdin=None):
 p=subprocess.run(argv,input=stdin,text=True,capture_output=True,timeout=5)
 if p.returncode:raise RuntimeError(" ".join(argv)+": "+p.stderr.strip())
 return p.stdout
def main():
 if ctypes.CDLL(None,use_errno=True).unshare(0x40000000):raise SystemExit("Cannot create isolated network namespace")
 command(["ip","link","set","lo","up"])
 field=marks.NEW_INSTALL_MASK
 up=[{"slot":1,"paths":[{"available":True,"af":af,"device":"lo"} for af in (4,6)]}]
 command(["nft","-f","-"],"\n".join(core.build_rules(up,[51820],[],mark_mask=field))+"\n")
 for af,dest,source in [(socket.AF_INET,"127.0.0.1","127.0.0.2"),(socket.AF_INET6,"::1","::1")]:
  server=socket.socket(af,socket.SOCK_DGRAM);server.settimeout(3);server.bind((dest,51820))
  errors=[]
  def echo():
   try:
    data,peer=server.recvfrom(64);server.sendto(data,peer)
   except Exception as e:errors.append(e)
  t=threading.Thread(target=echo);t.start()
  with socket.socket(af,socket.SOCK_DGRAM) as client:
   client.settimeout(3);client.bind((source,0));client.sendto(b"receiver-marks",(dest,51820))
   assert client.recvfrom(64)[0]==b"receiver-marks"
  t.join(4);server.close();assert not errors,errors
  family="ipv6" if af==socket.AF_INET6 else "ipv4"
  flows=command(["conntrack","-L","-f",family,"-p","udp"])
  assert "mark="+str(marks.encode(1,field)) in flows,flows
  print("PASS",family,"actual incoming flow learns configured receiver field")
 rules=json.loads(command(["nft","-j","list","table","inet",core.TABLE]))["nftables"]
 counters=[x["counter"]["packets"] for item in rules if "rule" in item and item["rule"]["chain"]=="output" for x in item["rule"]["expr"] if "counter" in x]
 assert sum(counters)>=2,counters
 print("PASS both reply directions traverse the configured restore rule")
 print("PASS disposable namespace changes no production routing or firewall state")
if __name__=="__main__":main()
