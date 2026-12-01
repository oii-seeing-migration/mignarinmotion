'use strict';
const ROOT=new URL('./',self.location).pathname;
const BUILD_VERSION='e168a75c7bf2fbae7ade677c572cd2e7236828ed1c9940fcbf993ff42ff216da';
let runtime,key,config,loading,expires=0;
const idb=()=>new Promise((resolve,reject)=>{const r=indexedDB.open('mignar-review-key-v1',1);r.onupgradeneeded=()=>r.result.createObjectStore('keys');r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);});
async function stored(value){const db=await idb();try{return await new Promise((resolve,reject)=>{const tx=db.transaction('keys',value===undefined?'readonly':'readwrite'),store=tx.objectStore('keys'),r=value===undefined?store.get('active'):value===null?store.delete('active'):store.put(value,'active');r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);});}finally{db.close();}}
const bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function metadata(){if(!config)config=await(await fetch(ROOT+'config.json',{cache:'no-cache'})).json();return config;}
async function open(candidate){
 const c=await metadata(),cipher=await(await fetch(ROOT+c.file,{cache:'force-cache'})).arrayBuffer();
 const zipped=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(c.iv),additionalData:new TextEncoder().encode('mignar-pages-v1:'+ROOT)},candidate,cipher);
 const stream=new Blob([zipped]).stream().pipeThrough(new DecompressionStream('gzip'));
 const code=await new Response(stream).text();
 const loaded=new Function(code+';return MignarReview.default;')();
 if(typeof loaded.fetch!=='function')throw Error('Invalid review bundle');
 return loaded;
}
async function resume(){if(runtime&&expires>Date.now())return runtime;runtime=undefined;key=undefined;if(loading)return loading;loading=(async()=>{const c=await metadata(),saved=await stored();if(!saved||saved.version!==c.version||saved.until<Date.now())return null;try{key=saved.key;expires=saved.until;runtime=await open(key);return runtime;}catch{await stored(null);key=undefined;return null;}})();try{return await loading;}finally{loading=undefined;}}
self.addEventListener('install',e=>e.waitUntil(self.skipWaiting()));
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('message',e=>{e.waitUntil((async()=>{const port=e.ports[0];try{
 if(e.data?.type==='unlock'){
  const c=await metadata(),material=await crypto.subtle.importKey('raw',new TextEncoder().encode(String(e.data.username)+':'+String(e.data.password)),'PBKDF2',false,['deriveKey']);
  const candidate=await crypto.subtle.deriveKey({name:'PBKDF2',salt:bytes(c.salt),iterations:c.iterations,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['decrypt']);
  const loaded=await open(candidate);expires=Date.now()+8*60*60*1000;await stored({key:candidate,version:c.version,until:expires});key=candidate;runtime=loaded;port?.postMessage({ok:true});
 }else if(e.data?.type==='lock'){await stored(null);key=undefined;runtime=undefined;expires=0;port?.postMessage({ok:true});}
 else if(e.data?.type==='status'){port?.postMessage({ok:Boolean(await resume())});}
 }catch{port?.postMessage({ok:false,message:'Check the username and password and try again.'});}})());});
self.addEventListener('fetch',e=>{
 const u=new URL(e.request.url);if(u.origin!==self.location.origin)return;
 const inRoot=u.pathname.startsWith(ROOT),rootAsset=/^\/(?:_astro|fonts)\//.test(u.pathname);
 if(!inRoot&&!rootAsset)return;
 const publicFiles=['unlock.html','login.js','gate.css','gate-session.js','sw.js','config.json'];
 const tail=inRoot?u.pathname.slice(ROOT.length):'';
 if(publicFiles.includes(tail)||/^payload\.[a-f0-9]+\.bin$/.test(tail))return;
 e.respondWith((async()=>{
  const app=await resume();if(app)return app.fetch(e.request);
  if(e.request.mode==='navigate')return Response.redirect(new URL(ROOT+'unlock.html?return='+encodeURIComponent(u.pathname+u.search+u.hash),self.location.origin),302);
  if(e.clientId){const client=await self.clients.get(e.clientId);client?.postMessage({type:'review-locked'});}
  return Response.json({message:'Unlock the review to continue.'},{status:401,headers:{'Cache-Control':'no-store'}});
 })());
});
