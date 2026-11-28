'use strict';
// A small DOM fixture exercises the LuCI view without a browser or router.
async function run(source,data) {
 class Node {
  constructor(tag,attrs,children) {
   this.tag=tag;this.attrs=attrs||{};this.children=[];this.style={};this.value=this.attrs.value||'';this.checked=false;
   if(tag==='textarea'&&typeof children==='string')this.value=children;
   this.appendChild(children);
  }
  appendChild(child) {
   if(child==null)return child;
   if(Array.isArray(child))child.forEach(x=>this.appendChild(x));else this.children.push(child);
   return child;
  }
  get firstChild(){return this.children[0];}
  removeChild(x){this.children.splice(this.children.indexOf(x),1);}
  addEventListener(name,fn){this.attrs[name]=fn;}
 }
 const E=(tag,attrs,children)=>new Node(tag,attrs,children);
 const walk=n=>n instanceof Node?[n].concat(n.children.flatMap(walk)):[];
 const text=n=>n instanceof Node?n.children.map(text).join(''):String(n||'');
 function assert(condition,message){if(!condition)throw Error(message);}
 let modal,request;
 const rpc={declare:spec=>(arg)=>{
  if(spec.method==='logs')return Promise.resolve({ok:true,entries:[{date:'2026-11-12',time:'01:00:00',timezone:'Asia/Singapore',utc_offset:'+08:00',scope:'uplink',trigger:'check_condition_met',action:{type:'switch_path',interface:'wg0'},data:{before:{role:'wan1'},after:{role:'wan3'},checks:{loss:0}}},{date:'2026-11-12',time:'00:59:00',timezone:'Asia/Singapore',utc_offset:'+08:00',scope:'receiver',trigger:'start_service',action:{type:'reconcile_receiver_routes_and_firewall'},data:{before:{},after:{enabled:true}}}]});
  if(spec.method==='save'){request=JSON.parse(arg);return Promise.resolve({ok:true});}
  return Promise.resolve(data);
 }};
 const ui={showModal:(title,items,cls)=>{modal=E('modal',{class:cls},items);},hideModal:()=>{},addNotification:()=>{}};
 const v=new Function('view','rpc','ui','poll','E','_','document',source)(
  {extend:x=>x},rpc,ui,{add:()=>{}},E,x=>x,{getElementById:id=>id==='wg-uplink-page'?{getBoundingClientRect:()=>({width:1240})}:null});
 const root=v.render(data);
 function button(tree,label){return walk(tree).find(x=>x.tag==='button'&&text(x)===label);}
 assert(button(root,'Receiver'),'Receiver tab missing');
 assert(button(root,'Show log'),'Title action log button missing');
 await button(root,'Show log').attrs.click();
 assert(text(modal).includes('Asia/Singapore')&&text(modal).includes('switch_path')&&text(modal).includes('receiver'),'Action log popup fields missing');
 assert(button(modal,'Refresh')&&button(modal,'Close'),'Action log popup controls missing');
 assert(modal.attrs.class==='wg-uplink-log'&&text(modal).includes('width: 1240px')&&text(modal).includes('max-width: calc(100vw - 2rem)'),'Action log width does not follow the page/viewport');
 const markFields=walk(root).filter(x=>x.tag==='div'&&x.attrs.class==='cbi-value');
 const baseField=markFields.find(x=>text(x.children[0])==='Generated socket mark base');
 const maskField=markFields.find(x=>text(x.children[0])==='Socket mark match mask');
 assert(baseField&&maskField,'Mark namespace controls missing');
 const baseInput=walk(baseField).find(x=>x.tag==='input'),maskInput=walk(maskField).find(x=>x.tag==='input');
 assert(baseInput.value===(data.settings.socket_mark_base||'0x80000000')&&maskInput.value===(data.settings.socket_mark_mask||'0x800000ff'),'Mark namespace values not rendered');
 await button(root,'Save settings').attrs.click();
 assert(request.action==='settings'&&request.socket_mark_base===baseInput.value&&request.socket_mark_mask===maskInput.value,'Mark namespace save not serialized');
 const config=walk(root).filter(x=>x.tag==='button'&&text(x)==='Configure');
 const eligible=data.interfaces.reduce((n,i)=>n+i.peers.filter(p=>p.eligible).length,0);
 assert(config.length===eligible,'Configure shown for an ineligible peer');
 assert(!/private_key|preshared_key/.test(JSON.stringify(data)),'Secret field in status');
 if(config.length) {
  config[0].attrs.click();
  const samples=walk(modal).filter(x=>x.tag==='div'&&x.attrs.class==='cbi-value'&&text(x.children[0])==='Pings per check')
   .map(x=>walk(x).find(n=>n.tag==='input'));
  assert(samples.length===2,'Ping sample fields missing from Failover/Recovery');
  const policy=data.interfaces.flatMap(i=>i.peers).find(p=>p.eligible).policy;
  assert(samples[0].value===String(policy.fo_ping_count||5)&&samples[1].value===String(policy.rec_ping_count||5),'Configured ping counts not rendered');
  const fallbackField=walk(modal).find(x=>x.tag==='div'&&x.attrs.class==='cbi-value'&&text(x.children[0])==='Fallback uplink');
  const fallbackSelect=walk(fallbackField).find(x=>x.tag==='select');
  assert(walk(fallbackSelect).some(x=>x.tag==='option'&&x.attrs.value===''&&text(x).includes('preferred uplink only')),'Single-uplink option missing');
  assert(fallbackSelect.value===String(policy.fallback||''),'Fallback selection changed while rendering');
  samples[0].value='7';samples[1].value='9';
  button(modal,'Save & Apply').attrs.click();
  await new Promise(r=>setTimeout(r,0));
  assert(request&&request.interface&&request.peer_key,'Outbound policy save not serialized');
  assert(request.fallback===String(policy.fallback||'')&&request.preferred_family===String(policy.preferred_family),'Uplink and family choices not preserved in save');
  assert(request.fo_ping_count==='7'&&request.rec_ping_count==='9','Separate ping counts not serialized');
 }
 if(data.receiver&&data.receiver.installed) {
  assert(button(root,'Configure receiver'),'Receiver configuration missing');
  const peers=data.receiver.interfaces.flatMap(i=>i.peers);
  assert(!peers.some(p=>p.pinned)||text(root).includes('Actively pinned'),'Active pin status missing');
  assert(!peers.some(p=>!p.inbound)||text(root).includes('Excluded: locally initiated'),'Outbound exclusion missing');
  button(root,'Configure receiver').attrs.click();
  const receiverField=walk(modal).find(x=>x.tag==='div'&&x.attrs.class==='cbi-value'&&text(x.children[0])==='Receiver mark mask');
  assert(receiverField,'Receiver mark mask control missing');
  const receiverMask=walk(receiverField).find(x=>x.tag==='input');
  assert(receiverMask.value===((data.receiver.settings||{}).mark_mask||'0x3f000000'),'Receiver mark mask not loaded');
  receiverMask.value='0x00fc0000';
  button(modal,'Save & Apply').attrs.click();
  await new Promise(r=>setTimeout(r,0));
  assert(request.action==='receiver'&&Array.isArray(request.uplinks)&&request.mark_mask==='0x00fc0000','Receiver save not serialized');
 }
 return {interfaces:data.interfaces.length,configurable:config.length,receiver:!!(data.receiver&&data.receiver.installed)};
}
if(typeof module!=='undefined')module.exports=run;
if(typeof require!=='undefined'&&require.main===module) {
 const fs=require('fs');
 run(fs.readFileSync(process.argv[2],'utf8'),JSON.parse(fs.readFileSync(process.argv[3],'utf8')))
  .then(x=>console.log('PASS LuCI render and save',x)).catch(e=>{console.error(e);process.exitCode=1;});
}
