import assert from "node:assert/strict";

await import("../webapp/classic-document.js");
const documentModel = globalThis.SimClassicDocument;
assert.equal(typeof documentModel?.activeNetwork, "function");

const v1 = {schemaVersion:1, modules:[{id:"host-a"}], links:[], settings:[]};
assert.equal(documentModel.isV2(v1), false);
assert.equal(documentModel.activeNetwork(v1), v1);
assert.equal(documentModel.nextFreeId("node", [{id:"node-1"},{id:"node-3"}]), "node-2");
assert.deepEqual(documentModel.moduleWithoutId({id:"host-a",nedType:"inet.Host"}),
  {nedType:"inet.Host"});
console.log("PASS v1 compatibility view and IDs");

const v2 = {
  schemaVersion:2,
  devices:[{id:"host-a",binding:{engine:"inet",nedType:"inet.Host",gateSizes:{ethg:1}}}],
  interfaces:[{id:"if-a",deviceId:"host-a",binding:{gate:"ethg",index:0}}],
  links:[{id:"cable-a",sourceInterfaceId:"if-a",destinationInterfaceId:"if-b",
    binding:{channelType:"inet.Eth100M"}}],
  inetOverrides:{settings:[]},
};
v2.interfaces.push({id:"if-b",deviceId:"host-b",binding:{gate:"ethg",index:0}});
assert.equal(documentModel.isV2(v2), true);
assert.deepEqual(documentModel.activeNetwork(v2), {
  modules:[{id:"host-a",engine:"inet",nedType:"inet.Host",gateSizes:{ethg:1}}],
  links:[{id:"cable-a",source:{moduleId:"host-a",gate:"ethg",index:0},
    destination:{moduleId:"host-b",gate:"ethg",index:0},channelType:"inet.Eth100M"}],
  settings:[],
});
assert.equal(documentModel.getV2Interface(v2,"host-a","ethg",0).id,"if-a");
const broken = structuredClone(v2);
broken.links[0].destinationInterfaceId = "missing";
assert.throws(()=>documentModel.activeNetwork(broken),/okänd interface-referens/);
console.log("PASS v2 read-only projection and reference checking");

function emptyV2() {
  return {schemaVersion:2,devices:[],interfaces:[],links:[],ipv4Addresses:[],vlans:[],
    staticRoutes:[],ospfInstances:[],faults:[],inetOverrides:{settings:[]}};
}
const editable = emptyV2();
editable.interfaces.push({id:"if-1",deviceId:"host-a",kind:"ethernet",
  adminState:"up",binding:{gate:"ethg",index:0}});
editable.interfaces.push({id:"if-9",deviceId:"other",kind:"ethernet",
  adminState:"up",binding:{gate:"ethg",index:0}});
documentModel.reconcileInterfaces(editable,"host-a",{ethg:2});
assert.deepEqual(editable.interfaces.filter(x=>x.deviceId==="host-a").map(x=>x.id),["if-1","if-2"]);
assert.equal(editable.interfaces.some(x=>x.id==="if-9"),true);
console.log("PASS deterministic gate expansion and port identity");

const linked = emptyV2();
linked.interfaces.push({id:"if-a",deviceId:"host-a",binding:{gate:"ethg",index:0}});
linked.links.push({id:"cable",sourceInterfaceId:"if-a",destinationInterfaceId:"if-b"});
assert.throws(()=>documentModel.reconcileInterfaces(linked,"host-a",{}),/används av nätverksfakta/);
const typed = emptyV2();
typed.interfaces.push({id:"if-a",deviceId:"host-a",binding:{gate:"ethg",index:0}});
typed.ipv4Addresses.push({interfaceId:"if-a"});
assert.throws(()=>documentModel.reconcileInterfaces(typed,"host-a",{}),/används av nätverksfakta/);
console.log("PASS linked and configured ports cannot be removed");

for (const gateSizes of [{"bad gate":1},{ethg:-1},{ethg:0.5},{ethg:8193}]) {
  assert.throws(()=>documentModel.reconcileInterfaces(emptyV2(),"host-a",gateSizes),
    /Gate-storlekar/);
}
console.log("PASS gate-size validation boundaries");
