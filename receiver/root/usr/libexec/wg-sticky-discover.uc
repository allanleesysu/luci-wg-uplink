'use strict';
import { cursor } from 'uci';
let c=cursor(),interfaces=[],peers=[];
c.foreach('network','interface',s=>{
 push(interfaces,{name:s['.name'],proto:s.proto||'',device:s.device||s.ifname||'',gateway:s.gateway||'',ip6gw:s.ip6gw||''});
 if(s.proto=='wireguard')c.foreach('network','wireguard_'+s['.name'],p=>{
  if(p.public_key)push(peers,{interface:s['.name'],key:p.public_key,description:p.description||p['.name'],
   endpoint_host:p.endpoint_host||'',endpoint_port:+(p.endpoint_port||51820)});
 });
});
let s=c.get_all('wg_sticky','main')||{};
print(sprintf('%J',{interfaces,peers,settings:{
 receiver_mark_mask:s.mark_mask||'0x3f000000',receiver_enabled:s.enabled||'0',receiver_uplinks:s.uplinks||[],receiver_gateways:s.gateways||[],interval:+(s.interval||10)
},foreign_mark_masks:{
 mwan3:c.get('mwan3','globals','mmx_mask')||null,
 wg_uplink:c.get('wg_uplink','main','socket_mark_mask')||(c.get_all('wg_uplink','main')?'0x800000ff':null)
}}));
