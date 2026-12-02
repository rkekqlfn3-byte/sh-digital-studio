'use strict';
const base=new URL(self.registration.scope);
const catalogFile='86adf5523c2d84efbec863933d4dd91a3341262e.bin';
const appPath=base.pathname+'app/';
let vault=null;
let restoring=null;
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
async function decrypt(key,url){
  const response=await fetch(new URL('vault/'+url,base),{credentials:'omit',referrerPolicy:'no-referrer'});
  if(!response.ok)throw Error('asset unavailable');
  const data=new Uint8Array(await response.arrayBuffer());
  return crypto.subtle.decrypt({name:'AES-GCM',iv:data.slice(0,12)},key,data.slice(12));
}
async function unlock(encoded){
  if(typeof encoded!=='string'||!/^[\w-]{43}$/.test(encoded))throw Error();
  const raw=Uint8Array.from(atob(encoded.replace(/-/g,'+').replace(/_/g,'/')+'='),c=>c.charCodeAt(0));
  const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
  const index=JSON.parse(new TextDecoder().decode(await decrypt(key,catalogFile)));
  if(!Array.isArray(index)||!index.some(row=>row[0]==='index.html'))throw Error();
  vault={key,files:new Map(index.map(([path,name,type])=>[path,{name,type}]))};
}
function gate(client){
  if(!client)return false;
  const url=new URL(client.url);
  return url.origin===base.origin && [base.pathname,base.pathname+'index.html'].includes(url.pathname);
}
self.addEventListener('message',event=>{
  if(!gate(event.source)||!event.ports[0]||!event.data?.unlock)return;
  event.waitUntil(unlock(event.data.unlock).then(()=>event.ports[0].postMessage(true),()=>event.ports[0].postMessage(false)));
});
async function restore(){
  const clients=(await self.clients.matchAll({type:'window',includeUncontrolled:true})).filter(gate);
  await Promise.any(clients.map(client=>new Promise((resolve,reject)=>{
    const channel=new MessageChannel();
    const timer=setTimeout(()=>{channel.port1.close();reject(Error())},3500);
    channel.port1.onmessage=event=>{clearTimeout(timer);channel.port1.close();unlock(event.data).then(resolve,reject)};
    client.postMessage('restore',[channel.port2]);
  })));
}
async function serve(request,url){
  if(!vault){
    restoring??=restore().finally(()=>{restoring=null});
    try{await restoring}catch{return new Response('초대 링크에서 작업실을 열어 주세요.',{status:403,headers:{'Content-Type':'text/plain;charset=utf-8'}})}
  }
  let path;
  try{path=decodeURIComponent(url.pathname.slice(appPath.length))}catch{return new Response(null,{status:400})}
  if(!path||path.endsWith('/'))path+='index.html';
  const entry=vault.files.get(path);
  if(!entry)return new Response(null,{status:404});
  const data=await decrypt(vault.key,entry.name);
  const headers=new Headers({'Content-Type':entry.type,'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Accept-Ranges':'bytes'});
  const range=request.headers.get('Range');
  if(range){
    const m=/^bytes=(\d*)-(\d*)$/.exec(range);
    const size=data.byteLength;
    const start=m&&m[1]?Number(m[1]):m&&m[2]?Math.max(0,size-Number(m[2])):NaN;
    const end=m&&m[1]&&m[2]?Math.min(Number(m[2]),size-1):size-1;
    if(!Number.isSafeInteger(start)||start<0||start>end)return new Response(null,{status:416,headers:{'Content-Range':'bytes */'+size}});
    headers.set('Content-Range','bytes '+start+'-'+end+'/'+size);
    headers.set('Content-Length',String(end-start+1));
    return new Response(request.method==='HEAD'?null:data.slice(start,end+1),{status:206,headers});
  }
  headers.set('Content-Length',String(data.byteLength));
  return new Response(request.method==='HEAD'?null:data,{headers});
}
self.addEventListener('fetch',event=>{
  const url=new URL(event.request.url);
  if(url.origin===base.origin&&url.pathname.startsWith(appPath)&&['GET','HEAD'].includes(event.request.method)){
    event.respondWith(serve(event.request,url).catch(()=>new Response('파일을 불러오지 못했습니다.',{status:502})));
  }
});
