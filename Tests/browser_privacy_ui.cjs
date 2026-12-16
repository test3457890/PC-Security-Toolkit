// Exercise the actual review page code with synthetic browser/DOM APIs.
// No real cookies, browser profile, website requests or storage.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const base = path.join(__dirname,"../Browser Privacy");
const read = name => fs.readFileSync(path.join(base,name),"utf8");
class Element {
  constructor(tag) { this.tag=tag; this.children=[]; this.textContent=""; this.value=""; this.disabled=false; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children=[...nodes]; }
  addEventListener(name,fn) { this[name]=fn; }
  querySelectorAll(tag) { return this.children.flatMap(c => typeof c==="object" ? [...(c.tag===tag?[c]:[]),...c.querySelectorAll(tag)] : []); }
}
const ids = new Map();
const byId = id => { if(!ids.has(id)) ids.set(id,new Element("div")); return ids.get(id); };
const document = {getElementById:byId,createElement:tag=>new Element(tag),createTextNode:String,
  querySelectorAll:tag=>[...ids.values()].flatMap(el=>el.querySelectorAll(tag))};
const store={}; let permission=false, permissionDecision=false, confirmDecision=true, calls=0, removed=0, alarm=null;
const tracker = {name:"_ga", domain:".google.com",storeId:"0",path:"/",secure:true,httpOnly:false,session:false,value:"PRIVATE_TRACKER"};
const auth={...tracker,name:"SID",httpOnly:true,value:"PRIVATE_AUTH"};
let cookies=[tracker,auth], ambiguous=false;
const event=()=>({addListener(fn){this.fn=fn;}});
const chrome={
 storage:{local:{async get(keys){return Object.fromEntries((Array.isArray(keys)?keys:[keys]).filter(k=>k in store).map(k=>[k,store[k]]));},
 async set(o){Object.assign(store,o);},async clear(){for(const k of Object.keys(store))delete store[k];}},onChanged:event()},
 permissions:{async request(){permission=permissionDecision;return permission;},async contains(){return permission;},async remove(){permission=false;return true;},onRemoved:event()},
 cookies:{async getAll(){calls++;return cookies;},async get(){return ambiguous?auth:tracker;},async remove(){removed++;cookies=cookies.filter(c=>c!==tracker);return {name:"_ga"};}},
 alarms:{async create(name,options){alarm={name,...options};},async get(){return alarm;},async clear(){alarm=null;},onAlarm:event()},
 action:{onClicked:event()},runtime:{onStartup:event(),onInstalled:event(),getURL:x=>x},tabs:{create(){}}
};
const context={document,chrome,URL,console,confirm:()=>confirmDecision};
vm.createContext(context);
vm.runInContext(read("rules.js"),context);
vm.runInContext(read("review.js"),context);
const button=(label)=>byId("rows").querySelectorAll("button").find(b=>b.textContent===label);
(async()=>{
 await new Promise(setImmediate);
 assert.equal(calls,0,"must not scan on load");
 await byId("scan").click();
 assert.equal(calls,0,"declined permission");
 permissionDecision=true;
 await byId("scan").click();
 assert.match(byId("counts").textContent,/1 review.*1 protected/);
 assert(!JSON.stringify([...ids.values()]).includes("PRIVATE_"));
 await button("Allow").click();
 assert.equal(store.allowlist.length,1);
 assert.match(byId("counts").textContent,/0 review.*1 allowed/);
 await byId("clear").click();
 assert.match(byId("counts").textContent,/1 review/);
 await button("Keep site").click();
 assert.equal(JSON.stringify(store.sites),JSON.stringify(["google.com"]));
 assert.match(byId("counts").textContent,/0 review.*1 allowed/);
 assert.equal(removed,0,"keeping a site never removes");
 byId("site").value="not a site";
 await byId("addSite").click();
 assert.equal(JSON.stringify(store.sites),JSON.stringify(["google.com"]),"invalid site rejected");
 const stop=byId("sites").querySelectorAll("button").find(b=>b.textContent==="Stop keeping");
 await stop.click();
 assert.equal(JSON.stringify(store.sites),JSON.stringify([]));
 assert.match(byId("counts").textContent,/1 review/);
 confirmDecision=false;
 await button("Remove").click();
 assert.equal(removed,0,"cancel does not mutate");
 confirmDecision=true; ambiguous=true;
 await button("Remove").click();
 assert.equal(removed,0,"ambiguous selection refused");
 ambiguous=false;
 await button("Remove").click();
 assert.equal(removed,1);
 assert.equal(cookies.length,1);
 assert.equal(cookies[0].name,"SID");
 cookies=[tracker,auth];
 byId("schedule").value="5";
 await byId("save").click();
 assert.equal(alarm,null,"unlisted interval refused");
 byId("schedule").value="43200";
 await byId("save").click();
 assert.equal(alarm.periodInMinutes,43200);
 assert.equal(removed,1);
 const background=vm.createContext({chrome,console,importScripts(){vm.runInContext(read("rules.js"),background);}});
 vm.runInContext(read("background.js"),background);
 await vm.runInContext("periodicScan()",background);
 assert.equal(store.lastPeriodic.counts.review,1);
 assert.equal(removed,1,"background never deletes");
 assert(!JSON.stringify(store).includes("PRIVATE_"));
 await byId("forget").click();
 assert.equal(permission,false);
 assert.equal(alarm,null);
 assert.deepEqual(store,{});
 console.log("Browser privacy UI and scheduled review fixtures passed");
})().catch(error=>{console.error(error);process.exitCode=1;});
