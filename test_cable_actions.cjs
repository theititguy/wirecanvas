const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'app.js'),'utf8').replace('\nstart();','\n// startup suppressed in test');
function harness(mode){
 const els=new Map();const element=id=>{if(!els.has(id))els.set(id,{textContent:'',innerHTML:'',style:{},disabled:false,checked:false,focus(){},addEventListener(){},querySelectorAll(){return []}});return els.get(id)};
 const ctx=vm.createContext({document:{getElementById:element,querySelectorAll:()=>[],querySelector:()=>null},window:{NL_SESSION:{project:{id:9,permission:mode==='viewer'?'viewer':'owner'}}},confirm:()=>mode!=='cancel',console,setTimeout,clearTimeout,alert(){}});
 vm.runInContext(source,ctx);vm.runInContext(`c={nodes:[{id:'pc',name:'PC',ports:{p1:{pvid:20,mode:'access',tagged:[]}}},{id:'sw',name:'Switch',ports:{p2:{pvid:20,mode:'access',tagged:[]},p3:{pvid:70,mode:'trunk',tagged:[20]}}}],links:[{id:'ln1',a:'pc',a_port:'p1',b:'sw',b_port:'p2',enabled:true},{id:'ln2',a:'pc',a_port:'p4',b:'sw',b_port:'p3',enabled:true}],_revision:4};`,ctx);
 const calls=[],messages=[];ctx.api=async(p,obj)=>{calls.push([p,obj]);if(p==='session')return {project:{id:mode==='changed-project'?10:9}};if(p==='save'){if(mode==='conflict')throw Error('Conflitto revisione');return {revision:5}}};ctx.fetchConfig=async()=>{if(mode==='refresh-failed')throw Error('Refresh fallito')};ctx.toast=m=>messages.push(m);ctx.render=()=>{};
 return {ctx,calls,messages};
}
(async()=>{
 for(const mode of ['normal','viewer','conflict','changed-project','refresh-failed','cancel']){
  const {ctx,calls,messages}=harness(mode);const original=vm.runInContext('JSON.stringify(c.nodes)',ctx);
  await vm.runInContext("changeCable(0,'toggle')",ctx);
  const saved=['normal','refresh-failed','cancel'].includes(mode);
  assert.equal(vm.runInContext('c.links[0].enabled',ctx),!saved,mode);
  assert.equal(vm.runInContext('c.links[1].enabled',ctx),true,mode);
  assert.equal(vm.runInContext('c._revision',ctx),saved?5:4,mode);
  assert.equal(vm.runInContext('JSON.stringify(c.nodes)',ctx),original,mode);
  assert.equal(Boolean(ctx.window.nlBuilderBusy),false,mode);
  if(mode==='viewer'||mode==='changed-project')assert.ok(!calls.some(([p])=>p==='save'));
  if(mode==='refresh-failed')assert.ok(messages.some(m=>m.includes('Modifica salvata')));
 }
 const {ctx}=harness('normal');await vm.runInContext("changeCable(0,'toggle')",ctx);await vm.runInContext("changeCable(0,'toggle')",ctx);assert.equal(vm.runInContext('c.links[0].enabled',ctx),true);
 const original=vm.runInContext('JSON.stringify(c.nodes)',ctx);await vm.runInContext("changeCable(0,'delete')",ctx);assert.equal(vm.runInContext('c.links.length',ctx),1);assert.equal(vm.runInContext('c.links[0].id',ctx),'ln2');assert.equal(vm.runInContext('JSON.stringify(c.nodes)',ctx),original);
 const cancelled=harness('cancel');await vm.runInContext("changeCable(0,'delete')",cancelled.ctx);assert.equal(vm.runInContext('c.links.length',cancelled.ctx),2);assert.equal(cancelled.calls.length,0);
 console.log('PASS: cable toggle, reconnect, delete, cancel, preserved ports, unrelated cable, viewer, revision conflict, project change and refresh failure.');
})().catch(e=>{console.error(e);process.exitCode=1});
