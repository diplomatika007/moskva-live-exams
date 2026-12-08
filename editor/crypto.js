/* Криптография входа в редактор (WebCrypto). Ключей здесь нет. */
// Общая криптография (браузер и node): WebCrypto
const B32='ABCDEFGHJKMNPQRSTVWXYZ23456789';
const enc=new TextEncoder(), dec=new TextDecoder();
function b64u(u8){ let s=''; for(let i=0;i<u8.length;i++) s+=String.fromCharCode(u8[i]); return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
function ub64u(s){ s=s.replace(/-/g,'+').replace(/_/g,'/'); while(s.length%4) s+='='; const b=atob(s); const u=new Uint8Array(b.length); for(let i=0;i<b.length;i++) u[i]=b.charCodeAt(i); return u; }
function rnd(n){ return crypto.getRandomValues(new Uint8Array(n)); }
function b32(n){ const r=rnd(n); let s=''; for(let i=0;i<n;i++) s+=B32[r[i]%B32.length]; return s; }
async function kdf(secret,salt,iter){ const base=await crypto.subtle.importKey('raw',enc.encode(secret),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(salt),iterations:iter},base,{name:'AES-GCM',length:128},false,['encrypt','decrypt']); }
async function aesKey(raw){ return crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']); }
async function seal(key,data,iv){ iv=iv||rnd(12); const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,data)); return {iv,ct}; }
async function open_(key,ct,iv){ return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv},key,ct)); }
const ZIV=new Uint8Array(12);
async function sha(s){ const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s))); return Array.from(h).map(x=>x.toString(16).padStart(2,'0')).join(''); }
// Код доступа: ML-<секрет 16>-<зашифрованные ключ+имя>
async function makeCode(K,name){ const S=b32(16); const wk=await kdf(S,'mlive-editor-v1',20000);
  const nm=enc.encode(String(name).slice(0,24)); const p=new Uint8Array(16+nm.length); p.set(K,0); p.set(nm,16);
  const {ct}=await seal(wk,p,ZIV); return {code:'ML-'+S+'-'+b64u(ct), id:await codeId(S)}; }
async function codeId(S){ return (await sha('id:'+S)).slice(0,10); }
async function readCode(code){ const m=String(code).trim().replace(/\s+/g,'').match(/^ML-([A-Z0-9]{16})-([A-Za-z0-9_-]{20,})$/); if(!m) throw new Error('format');
  const wk=await kdf(m[1],'mlive-editor-v1',20000); const p=await open_(wk,ub64u(m[2]),ZIV);
  return {K:p.slice(0,16), name:dec.decode(p.slice(16)), id:await codeId(m[1])}; }
if(typeof module!=='undefined' && module.exports) module.exports={b64u,ub64u,rnd,b32,kdf,aesKey,seal,open_,sha,makeCode,readCode,codeId,enc,dec};
