// Run with Node.js. Frontend configuration compatibility tests; no browser needed.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'app.js'),'utf8');
const ctx=vm.createContext({});vm.runInContext(source.slice(source.indexOf('// v0.12: frontend-only guided builder.')),ctx);
const preset=key=>JSON.parse(JSON.stringify(ctx.builderPreset(key)));
const generate=d=>JSON.parse(JSON.stringify(ctx.buildNetworkConfig(d)));
const prepare=d=>JSON.parse(JSON.stringify(ctx.prepareNetworkImport(d)));
const configs={};
for(const key of ['simple','office','segmented']){
 const d=preset(key),before=JSON.stringify(d),config=generate(d);configs[key]=config;
 assert.equal(JSON.stringify(d),before,'Builder must not mutate its draft');
 for(const k of ['nodes','links','vlans','pools','rules','ssids'])assert.equal(new Set(config[k].map(x=>x.id)).size,config[k].length);
 for(const l of config.links){for(const side of ['a','b']){const n=config.nodes.find(n=>n.id===l[side]);assert.ok(n?.ports[l[side+'_port']]);}}
 assert.equal(config.pools.length,d.networks.length);
}
const offline=preset('segmented');Object.assign(offline,{dhcp:false,wan:false,isolated:false,switches:4});configs.offline=generate(offline);
assert.equal(configs.offline.pools.length,0);assert.ok(configs.offline.nodes.every(n=>n.ip!=='dhcp'));assert.ok(!configs.offline.nodes.some(n=>n.kind==='isp'));
assert.equal(configs.offline.rules.length,12);
const all=preset('segmented');all.isolated=false;configs.open=generate(all);
const max=preset('segmented');max.networks[1].clients=24;max.networks[2].clients=23;max.switches=4;configs.maximum=generate(max);
const duplicate=preset('office');duplicate.networks[1].id=101;assert.throws(()=>generate(duplicate),/ripetuta/);
const overlap=preset('office');overlap.networks[1].cidr=overlap.networks[0].cidr;assert.throws(()=>generate(overlap),/sovrapposta/);
for(const bad of ['8.8.8.0/24','172.16.1.5/24','10.234.56.0/16','172.16.999.0/24']){const d=preset('simple');d.networks[0].cidr=bad;assert.throws(()=>generate(d));}
const tooMany=preset('office');tooMany.networks.forEach(n=>{n.clients=24;n.servers=1});assert.throws(()=>generate(tooMany),/48/);
const nameOnly={nodes:[{name:'Switch Uffìcio'},{name:'PC Principale'},{id:'legacy-router',name:'Router principale'}],links:[{a:'Switch Uffìcio',b:'PC Principale'}],pools:[{server:'Router principale',relay:''}],ssids:[{ap:'Switch Uffìcio'}],forwards:[{target:'PC Principale'}]};
const imported=prepare(nameOnly);assert.equal(imported.generated,2);assert.equal(imported.data.nodes[0].id,'switch-ufficio');assert.equal(imported.data.nodes[2].id,'legacy-router');assert.deepEqual(imported.data.links[0],{a:'switch-ufficio',b:'pc-principale'});assert.equal(imported.data.pools[0].server,'legacy-router');assert.equal(imported.data.forwards[0].target,'pc-principale');assert.equal(nameOnly.nodes[0].id,undefined);
assert.deepEqual(prepare({nodes:[{id:'pc-1',name:'First'},{name:'PC 1'},{name:'PC 1'}]}).data.nodes.map(n=>n.id),['pc-1','pc-1-2','pc-1-3']);
assert.throws(()=>prepare({nodes:[{name:'PC'},{name:'PC'}],links:[{a:'PC',b:'PC'}]}),/ambiguo/);
assert.throws(()=>prepare({nodes:[{name:'pc'},{name:'pc'}],links:[{a:'pc',b:'pc'}]}),/ambiguo/);
assert.throws(()=>prepare({nodes:[{id:'a'},{id:'a'}]}),/duplicato/);
assert.throws(()=>prepare({nodes:[{}]}),/mancano/);
assert.throws(()=>prepare({nodes:[{name:'PC'}],links:[{a:'ghost',b:'PC'}]}),/non trovato/);
assert.equal(prepare({nodes:[{id:17,name:'Keep numeric'}],links:[{a:17,b:'Keep numeric'}]}).data.nodes[0].id,17);
// Every bundled scenario retains exact configuration when all IDs are present.
for(const file of fs.readdirSync(path.join(__dirname,'examples')).filter(x=>x.endsWith('.json')&&x!=='manifest.json')){
 const config=JSON.parse(fs.readFileSync(path.join(__dirname,'examples',file)));const result=prepare(config);assert.equal(result.generated,0,file);assert.deepEqual(result.data,config,file);
}
if(process.argv[2])fs.writeFileSync(process.argv[2],JSON.stringify(configs));
console.log('PASS: presets, limits, nonmutation, ID collisions, reference resolution, ambiguous references and bundled scenario imports.');
