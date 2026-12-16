import * as A from '../live/worker.bundle.js'; import * as B from './build/new.mjs';
globalThis.caches={default:{match:async()=>undefined,put:async()=>{}}};
const mkEnv=()=>{const m=new Map([['alias','{"v":"h3","seq":737,"gate":{"seq":737}}'],['epoch:737:json','{"seq":737}'],['epoch:737:sig','x'.repeat(86)],['cas/manifests/'+'a'.repeat(64),'{}']]);
 return {HORUS:{get:async(k,o)=>{const v=m.get(k);if(v===undefined)return null;return o&&o.type==='arrayBuffer'?new TextEncoder().encode(v).buffer:v},put:async(k,v)=>m.set(k,v)},PREFIX_SALT:'s',HORUS_PUBLISH_TOKEN:'t'}};
const ctx={waitUntil(){}};
const reqs=[['GET','/'],['GET','/robots.txt'],['GET','/sitemap.xml'],['GET','/skills'],['GET','/skills/'],['GET','/skills.json'],['GET','/.well-known/horus.json'],['GET','/.well-known/horus.json.sig'],['GET','/.well-known/horus/737.json'],['GET','/.well-known/horus/737.json.sig'],['GET','/.well-known/horus/9.json'],['GET','/blok/studio'],['GET','/blok/studio/'],['GET','/blok/'],['GET','/blok/index.json'],['GET','/v1/manifests/'+'a'.repeat(64)],['HEAD','/v1/manifests/'+'a'.repeat(64)],['GET','/v1/manifests/'+'b'.repeat(64)],['GET','/v1/artifacts/'+'a'.repeat(64)],['PUT','/v1/manifests/'+'c'.repeat(64)],['DELETE','/v1/manifests/'+'a'.repeat(64)],['GET','/converge'],['POST','/api/horus/sighting'],['GET','/nope']];
let bad=0;
for(const [m,p] of reqs){const r=[];for(const W of [A,B]){const res=await W.default.fetch(new Request('https://horus.pathofphi.com'+p,{method:m}),mkEnv(),ctx);r.push(res.status+'|'+JSON.stringify([...res.headers])+'|'+(m==='HEAD'?'':await res.text()))}
 if(r[0]!==r[1]){bad++;console.log('DIFF',m,p,r[0].slice(0,120),'||',r[1].slice(0,120))}}
console.log('requests',reqs.length,'diffs',bad);
const sm=await (await A.default.fetch(new Request('https://horus.pathofphi.com/sitemap.xml'),mkEnv(),ctx)).text();
const paths=[...sm.matchAll(/<loc>https:\/\/horus\.pathofphi\.com([^<]+)<\/loc>/g)].map(x=>x[1]);let b2=0;
for(const p of paths){const t=[];for(const W of [A,B]){const res=await W.default.fetch(new Request('https://horus.pathofphi.com'+p),mkEnv(),ctx);t.push(res.status+(await res.text()))} if(t[0]!==t[1])b2++;}
console.log('sitemap paths',paths.length,'diffs',b2);
