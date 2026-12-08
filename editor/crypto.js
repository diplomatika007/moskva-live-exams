/* Криптография входа в редактор (WebCrypto). Ключей здесь нет. */
// Общая криптография редактора (браузер и node). Ключей здесь нет.
const enc=new TextEncoder(), dec=new TextDecoder();
function b64u(u8){ let s=''; for(let i=0;i<u8.length;i++) s+=String.fromCharCode(u8[i]); return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
function ub64u(s){ s=String(s).replace(/-/g,'+').replace(/_/g,'/'); while(s.length%4) s+='='; const b=atob(s); const u=new Uint8Array(b.length); for(let i=0;i<b.length;i++) u[i]=b.charCodeAt(i); return u; }
function rnd(n){ return crypto.getRandomValues(new Uint8Array(n)); }
const B32='ABCDEFGHJKMNPQRSTVWXYZ23456789';
function b32(n){ const r=rnd(n); let s=''; for(let i=0;i<n;i++) s+=B32[r[i]%B32.length]; return s; }
async function kdf(secret,salt,iter){ const base=await crypto.subtle.importKey('raw',enc.encode(secret),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(salt),iterations:iter},base,{name:'AES-GCM',length:128},false,['encrypt','decrypt']); }
async function aesKey(raw){ return crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']); }
async function seal(key,data,iv){ iv=iv||rnd(12); const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,data)); return {iv,ct}; }
async function open_(key,ct,iv){ return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv},key,ct)); }
async function sha(s){ const h=new Uint8Array(await crypto.subtle.digest('SHA-256',typeof s==='string'?enc.encode(s):s)); return Array.from(h).map(x=>x.toString(16).padStart(2,'0')).join(''); }
const EC={name:'ECDH',namedCurve:'P-256'};
// общий ключ устройства и главы отдела
async function sharedKey(priv,pubRaw){ const pub=await crypto.subtle.importKey('raw',pubRaw,EC,false,[]);
  const bits=new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH',public:pub},priv,256));
  const h=new Uint8Array(await crypto.subtle.digest('SHA-256',new Uint8Array([...bits,...enc.encode('mlive-editor-v2')])));
  return aesKey(h.slice(0,16)); }
async function devId(pubRaw){ return (await sha(pubRaw)).slice(0,10); }
// Код = ML2-<iv+шифр(ключ движка + имя)>, расшифровать может только устройство, приславшее запрос
async function makeCode(headPriv,reqStr,K,name){ const m=String(reqStr).trim().replace(/\s+/g,'').match(/^MLR-([A-Za-z0-9_-]{80,})$/); if(!m) throw new Error('req');
  const devPub=ub64u(m[1]); const key=await sharedKey(headPriv,devPub);
  const nm=enc.encode(String(name).slice(0,24)); const p=new Uint8Array(16+nm.length); p.set(K,0); p.set(nm,16);
  const {iv,ct}=await seal(key,p); const all=new Uint8Array(12+ct.length); all.set(iv,0); all.set(ct,12);
  return {code:'ML2-'+b64u(all), id:await devId(devPub)}; }
async function readCode(devPriv,headPubRaw,code){ const m=String(code).trim().replace(/\s+/g,'').match(/^ML2-([A-Za-z0-9_-]{40,})$/); if(!m) throw new Error('format');
  const all=ub64u(m[1]); const key=await sharedKey(devPriv,headPubRaw); const p=await open_(key,all.slice(12),all.slice(0,12));
  return {K:p.slice(0,16), name:dec.decode(p.slice(16))}; }
if(typeof module!=='undefined' && module.exports) module.exports={b64u,ub64u,rnd,b32,kdf,aesKey,seal,open_,sha,sharedKey,devId,makeCode,readCode,enc,dec,EC};
