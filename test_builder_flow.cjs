const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'app.js'),'utf8').replace('\nstart();','\n// startup suppressed in test');
function harness(){
 const elems=new Map();const elem=id=>{if(!elems.has(id))elems.set(id,{textContent:'',innerHTML:'',disabled:false,checked:id==='builder-ack',addEventListener(){},focus(){},scrollIntoView(){},setAttribute(){}});return elems.get(id)};
 const ctx=vm.createContext({document:{getElementById:elem,querySelectorAll:()=>[],querySelector:()=>null},window:{NL_SESSION:{project:{id:9,name:'Lab test',permission:'owner'}},scrollTo(){}},setTimeout,clearTimeout,alert(){},console});
 vm.runInContext(source,ctx);vm.runInContext("c={nodes:[],links:[],vlans:[],pools:[],rules:[],ssids:[],_revision:4};builderDraft=builderPreset('segmented');",ctx);
 return {ctx,elems};
}
(async()=>{
 const {ctx}=harness();
 for(let step=0;step<3;step++){vm.runInContext('builderStep='+step,ctx);const html=vm.runInContext('builderPage()',ctx);assert.ok(html.includes('builder-error'));assert.ok(!html.includes('undefined'));if(step===2)assert.ok(html.includes('id="builder-apply" class="primary" disabled'));}
 assert.ok(vm.runInContext('home()',ctx).includes('Il foglio è bianco'));
 vm.runInContext("c={...buildNetworkConfig(builderDraft),_revision:4}",ctx);assert.ok(vm.runInContext('home()',ctx).includes('Le reti del progetto'));
 for(const mode of ['success','snapshot-failure','revision-conflict','project-change','viewer','refresh-failure']){
  const {ctx,elems}=harness();const calls=[];
  ctx.api=async function(p,obj){calls.push(p);if(p==='session')return {project:{id:mode==='project-change'?10:9}};if(p==='config')return {_revision:mode==='revision-conflict'?5:4};if(p==='snapshot'&&mode==='snapshot-failure')throw Error('Snapshot non disponibile');if(p==='save')return {revision:5};return {}};
  ctx.fetchConfig=async()=>{if(mode==='refresh-failure')throw Error('Refresh fallito')};ctx.render=()=>{};ctx.toast=()=>{};
  if(mode==='viewer')ctx.window.NL_SESSION.project.permission='viewer';
  await vm.runInContext('builderApply()',ctx);
  assert.equal(Boolean(ctx.window.nlBuilderBusy),false,mode);
  const shouldSave=['success','refresh-failure'].includes(mode);
  assert.equal(calls.includes('save'),shouldSave,mode);
  if(shouldSave){assert.ok(calls.indexOf('snapshot')<calls.indexOf('save'));assert.equal(vm.runInContext('c._revision',ctx),5);assert.ok(vm.runInContext('builderResult.nodes',ctx)>0);}
  else{assert.equal(vm.runInContext('c._revision',ctx),4);if(mode!=='viewer')assert.ok(elems.get('builder-error').textContent);}
 }
 console.log('PASS: render all builder steps, empty/populated home, save ordering, snapshot failure, revision conflict, changed project, viewer and post-save refresh failure.');
})().catch(e=>{console.error(e);process.exitCode=1});
