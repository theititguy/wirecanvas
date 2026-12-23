const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const ctx=vm.createContext({c:{vlans:[{id:10,name:'Gestione'},{id:20,name:'Ufficio'}],links:[]}});
vm.runInContext(fs.readFileSync(path.join(__dirname,'link_wizard.js'),'utf8'),ctx);
const isp={kind:'isp',vlan:1,ports:{}},router={kind:'router',vlan:10,ports:{}},sw={kind:'switch',vlan:20,ports:{}};
for(const [a,b] of [[isp,router],[router,isp]]){const config=ctx.wizardDefaultTag(a,b,'fiber');assert.equal(config.pvid,10);assert.equal(config.mode,'access');assert.equal(config.tagged.length,0);}
assert.equal(ctx.wizardDefaultTag(router,sw,'copper').pvid,ctx.wizardDefaultTag(sw,router,'copper').pvid);
assert.equal(ctx.proposedPort(router,'fiber'),'sfp1');assert.equal(ctx.proposedPort(isp,'copper'),'wan1');
ctx.c.vlans=[{id:70,name:'Server'}];assert.equal(ctx.wizardDefaultTag(isp,router,'fiber').pvid,70);
ctx.c.vlans=[];assert.equal(ctx.wizardDefaultTag(isp,router,'fiber').pvid,undefined);
console.log('PASS: absent VLAN 1, symmetric WAN/trunk defaults, fiber naming and empty project.');
