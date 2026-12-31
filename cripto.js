const enc=new TextEncoder();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const bin=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const normaliza=n=>n.normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().trim().replace(/\s+/g,' ');
const idDoNome=async n=>b64(await crypto.subtle.digest('SHA-256',enc.encode(normaliza(n))));
async function chave(senha,sal){
 const base=await crypto.subtle.importKey('raw',enc.encode(normaliza(senha)),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',salt:sal,iterations:600000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function cifrar(texto,senha){
 const sal=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
 const dados=await crypto.subtle.encrypt({name:'AES-GCM',iv},await chave(senha,sal),enc.encode(texto));
 return {sal:b64(sal),iv:b64(iv),dados:b64(dados)};
}
async function decifrar(o,senha){
 const r=await crypto.subtle.decrypt({name:'AES-GCM',iv:bin(o.iv)},await chave(senha,bin(o.sal)),bin(o.dados));
 return new TextDecoder().decode(r);
}
