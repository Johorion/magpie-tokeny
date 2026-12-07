// tokeny-core.mjs — Tokeny 内置模型反代核心（DPoP + PKCE）
// 运行于 magpie 插件宿主（Bun），仅依赖 node: 内置模块与 bun:sqlite。
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

export const ORIGIN = 'https://api.tokeny-ai.com';
export const GW_BASE = ORIGIN + '/api/v1/gateway/openai';

const APPDIR = path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'tokeny');
const LOCAL_STATE = path.join(APPDIR, 'Local State');
const PLATFORM_AUTH = path.join(APPDIR, 'platform-authorization.enc');
const TOKENY_DB = path.join(APPDIR, 'data', 'tokeny.db');

// 插件自己的持久状态（独立于 Tokeny 桌面端的令牌族，避免被动过期）
const STATE_DIR = path.join(process.env.APPDATA || os.homedir(), 'magpie-tokeny');
const STATE_FILE = path.join(STATE_DIR, 'state.json');
export function loadState(){ try{ return JSON.parse(fs.readFileSync(STATE_FILE,'utf8')); }catch{ return {}; } }
export function saveState(patch){ try{ fs.mkdirSync(STATE_DIR,{recursive:true}); fs.writeFileSync(STATE_FILE, JSON.stringify({...loadState(),...patch})); }catch{} }

// ---------- 编码 / 哈希 ----------
export function b64url(input){
  return (Buffer.isBuffer(input) ? input : Buffer.from(input)).toString('base64url');
}
export function sha256b64u(input){
  return crypto.createHash('sha256').update(input).digest('base64url');
}

// ---------- DPAPI + safeStorage 解密 ----------
let _aesKey = null;
function dpapiUnprotect(b64blob){
  const cmd =
    "Add-Type -AssemblyName System.Security;" +
    "$b=[Convert]::FromBase64String('" + b64blob + "');" +
    "$u=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);" +
    "[Convert]::ToBase64String($u)";
  const out = execFileSync('powershell.exe', ['-NoProfile','-NonInteractive','-Command', cmd], { encoding:'utf8' });
  return Buffer.from(out.trim(), 'base64');
}
export function getAesKey(){
  if(_aesKey) return _aesKey;
  const ls = JSON.parse(fs.readFileSync(LOCAL_STATE, 'utf8'));
  const enc = Buffer.from(ls.os_crypt.encrypted_key, 'base64');
  if(enc.slice(0,5).toString('ascii') !== 'DPAPI') throw new Error('Local State 缺少 DPAPI 前缀');
  const key = dpapiUnprotect(enc.slice(5).toString('base64'));
  if(key.length !== 32) throw new Error('DPAPI AES key 长度异常: ' + key.length);
  _aesKey = key;
  return key;
}
// Electron safeStorage v10: 'v10' + 12B nonce + ciphertext + 16B tag (AES-256-GCM)
function decryptV10(blob){
  const pref = blob.slice(0,3).toString('ascii') === 'v10' ? 3 : 0;
  const nonce = blob.slice(pref, pref+12);
  const tag = blob.slice(blob.length-16);
  const ct = blob.slice(pref+12, blob.length-16);
  const d = crypto.createDecipheriv('aes-256-gcm', getAesKey(), nonce);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}
export function decEncV1(value){
  if(value == null) return null;
  let s = String(value).trim();
  if(s.startsWith('"')){ try{ s = JSON.parse(s); }catch{} }
  if(!s.startsWith('enc:v1:')) return s;
  return decryptV10(Buffer.from(s.slice(7), 'base64')).toString('utf8');
}
export function readPlatformAuth(){
  return JSON.parse(decryptV10(fs.readFileSync(PLATFORM_AUTH)).toString('utf8'));
}
export function readAccountJwt(){
  // 同步读 tokeny.db（bun:sqlite）；非 Bun 环境回退到子进程读取。
  try{
    const { Database } = require('bun:sqlite');
    const db = new Database(TOKENY_DB, { readonly: true });
    try{
      const row = db.query("select value from settings where key='auth:accessToken'").get();
      if(!row) throw new Error('tokeny.db 无 auth:accessToken，请先在 Tokeny 登录');
      return decEncV1(row.value).trim();
    } finally { db.close(); }
  }catch(e){
    if(e && /bun:sqlite/.test(String(e.message))) throw e;
    throw e;
  }
}

// ---------- EC 私钥 / JWK / DPoP proof（node:crypto） ----------
let _priv = null, _jwk = null;
function loadKey(privateKeyPem){
  if(_priv) return;
  _priv = crypto.createPrivateKey(privateKeyPem);
  const p = crypto.createPublicKey(_priv).export({ format:'jwk' });
  _jwk = { kty: p.kty, crv: p.crv, x: p.x, y: p.y };
}
// 优先用桌面端 Tokeny 的设备私钥；桌面端不存在时用临时 P-256 密钥（PKCE 会把它绑定到新授权）
function ensureKey(){
  if(_priv) return;
  try{
    loadKey(readPlatformAuth().privateKey);
  }catch{
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve:'P-256' });
    loadKey(privateKey.export({ type:'pkcs8', format:'pem' }));
  }
}
export function makeProof({ htm, htu, nonce, athToken, skew = 0 }){
  ensureKey();
  const header = { typ:'dpop+jwt', alg:'ES256', jwk:_jwk };
  const payload = { htm, htu, iat: Math.floor(Date.now()/1000) + skew, jti: crypto.randomUUID() };
  if(nonce) payload.nonce = nonce;
  if(athToken) payload.ath = sha256b64u(athToken);
  const si = b64url(JSON.stringify(header)) + '.' + b64url(JSON.stringify(payload));
  const sig = crypto.sign('sha256', Buffer.from(si), { key:_priv, dsaEncoding:'ieee-p1363' });
  return si + '.' + sig.toString('base64url');
}

// 全局 nonce / 时钟偏移
let _nonce = '', _skew = 0;
function absorb(resp){
  const n = resp.headers.get('dpop-nonce');
  if(n) _nonce = n;
  const st = resp.headers.get('x-tokeny-server-time');
  if(st) _skew = Number(st) - Math.floor(Date.now()/1000);
}
export async function dpopRequest(url, { method='POST', body, ctype='application/json', authScheme, authToken, athToken } = {}){
  for(let attempt=0; attempt<5; attempt++){
    const headers = { 'content-type': ctype, 'DPoP': makeProof({ htm:method, htu:url, nonce:_nonce, athToken, skew:_skew }) };
    if(authToken) headers['Authorization'] = `${authScheme} ${authToken}`;
    const res = await fetch(url, { method, headers, body });
    absorb(res);
    if(res.status === 401){
      const txt = await res.clone().text();
      let j = null; try{ j = JSON.parse(txt); }catch{}
      if(j && (j.error === 'use_dpop_nonce' || /nonce/.test(j.error_description||''))) continue;
      return res;
    }
    return res;
  }
  return fetch(url, { method, body, headers:{ 'content-type': ctype } });
}

// ---------- 浏览器登录兜底：从 Chrome/Edge 的 localStorage LevelDB 抠 accessToken ----------
const BROWSER_ROOTS = {
  Chrome: path.join(process.env.LOCALAPPDATA || '', 'Google', 'Chrome', 'User Data'),
  Edge: path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'Edge', 'User Data'),
  Brave: path.join(process.env.LOCALAPPDATA || '', 'BraveSoftware', 'Brave-Browser', 'User Data'),
};
function listProfileStoreDirs(root){
  const out = [];
  try{
    for(const d of fs.readdirSync(root)){
      if(d !== 'Default' && !d.startsWith('Profile') && d !== 'Guest Profile') continue;
      for(const sub of ['Local Storage', 'Session Storage']){
        const p = path.join(root, d, sub, 'leveldb');
        if(fs.existsSync(p)) out.push(p);
      }
    }
  }catch{}
  return out;
}
const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g;
export function scanLeveldbJwts(dir){
  const toks = new Set();
  let files = [];
  try{ files = fs.readdirSync(dir); }catch{ return []; }
  for(const f of files){
    if(f === 'LOCK') continue;
    let buf; try{ buf = fs.readFileSync(path.join(dir, f)); }catch{ continue; }
    const s = buf.toString('latin1');
    let m; JWT_RE.lastIndex = 0;
    while((m = JWT_RE.exec(s))) toks.add(m[0]);
  }
  return [...toks];
}
function jwtPayload(tok){
  try{ return JSON.parse(Buffer.from(tok.split('.')[1], 'base64url').toString('utf8')); }catch{ return null; }
}
function jwtScore(p){
  let s = 0;
  if(String(p.iss || '').toLowerCase().includes('tokeny')) s += 5;
  if(String(p.aud || '').toLowerCase().includes('tokeny')) s += 3;
  if(p.act) s += 2; if(p.sid) s += 2; if(p.sub) s += 1;
  return s;
}
export async function validateAccountJwt(tok){
  try{
    const r = await fetch(ORIGIN + '/api/v1/users/me', { headers: { authorization: 'Bearer ' + tok } });
    if(r.status !== 200) return false;
    const j = await r.json().catch(() => null);
    return !!(j && (j.id || j.nickname || j.mobile));
  }catch{ return false; }
}
export async function fetchMe(jwt){
  const r = await fetch(ORIGIN + '/api/v1/users/me', { headers: { authorization: 'Bearer ' + jwt } });
  if(!r.ok) throw new Error('users/me ' + r.status);
  return r.json();
}
export async function fetchGatewayAccount(jwt){
  const r = await fetch(ORIGIN + '/api/v1/model-gateway/account', { headers: { authorization: 'Bearer ' + jwt } });
  if(!r.ok) throw new Error('model-gateway/account ' + r.status);
  return r.json();
}
export async function findBrowserAccountJwt(dirs){
  const scanDirs = dirs || Object.values(BROWSER_ROOTS).flatMap(listProfileStoreDirs);
  const now = Math.floor(Date.now()/1000);
  const cands = [];
  for(const d of scanDirs){ for(const t of scanLeveldbJwts(d)) cands.push(t); }
  const uniq = [...new Set(cands)];
  const pre = [];
  for(const t of uniq){ const p = jwtPayload(t); if(!p) continue; if(p.exp && p.exp < now) continue; pre.push({ t, p }); }
  pre.sort((a, b) => jwtScore(b.p) - jwtScore(a.p));
  for(const { t } of pre){ if(await validateAccountJwt(t)) return t; }
  return null;
}
// 等待用户在浏览器完成 tokeny-ai.com 登录后，自动抓到有效令牌
export async function waitForBrowserLogin({ signal, dirs, timeoutMs = 5*60*1000, intervalMs = 3000 } = {}){
  const deadline = Date.now() + timeoutMs;
  while(Date.now() < deadline){
    if(signal && signal.aborted) return { ok:false, error:'登录已取消' };
    const t = await findBrowserAccountJwt(dirs);
    if(t && await validateAccountJwt(t)) return { ok:true, token:t };
    await new Promise(r => setTimeout(r, intervalMs));
  }
  return { ok:false, error:'超时未检测到浏览器登录态' };
}

// ---------- 令牌管理 ----------
let _tok = null; // { access, exp, refresh }
function primeKey(){
  ensureKey();
}
async function sessionExchangeInner(accountJwt){
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = sha256b64u(verifier);
  const sess = await dpopRequest(ORIGIN + '/api/v1/model-authorizations/session', {
    method:'POST',
    body: JSON.stringify({ client_id:'tokeny-desktop', scope:'models:read inference:invoke usage:read', code_challenge: challenge, code_challenge_method:'S256', device_name:'magpie-tokeny' }),
    authScheme:'Bearer', authToken: accountJwt, athToken: accountJwt,
  });
  const sj = await sess.json();
  if(!sj.code) throw new Error('开启模型授权失败: ' + (sj.message || sj.error_description || JSON.stringify(sj)));
  const form = new URLSearchParams({ grant_type:'authorization_code', code:sj.code, code_verifier:verifier, client_id:'tokeny-desktop', redirect_uri:'urn:tokeny:desktop:session' }).toString();
  const ex = await dpopRequest(ORIGIN + '/oauth/token', { method:'POST', body:form, ctype:'application/x-www-form-urlencoded' });
  const ej = await ex.json();
  if(!ej.access_token) throw new Error('换取模型令牌失败: ' + (ej.error_description || JSON.stringify(ej)));
  return ej;
}
// privateKeyPem 可选：测试/浏览器兜底时用临时密钥
export async function sessionExchange(accountJwt, privateKeyPem){
  if(privateKeyPem){
    const prevP = _priv, prevJ = _jwk;
    _priv = null; _jwk = null; loadKey(privateKeyPem);
    try{ return await sessionExchangeInner(accountJwt); }
    finally{ _priv = prevP; _jwk = prevJ; }
  }
  return sessionExchangeInner(accountJwt);
}
async function refreshGrant(refreshToken){
  const form = new URLSearchParams({ grant_type:'refresh_token', refresh_token:refreshToken, client_id:'tokeny-desktop' }).toString();
  const r = await dpopRequest(ORIGIN + '/oauth/token', { method:'POST', body:form, ctype:'application/x-www-form-urlencoded' });
  return r.json();
}
export async function getAccountJwt(){
  // 1) 桌面端 Tokeny 的 DB 令牌（最稳）
  try{
    const j = readAccountJwt();
    if(j && await validateAccountJwt(j)) return j;
  }catch{}
  // 2) 浏览器 localStorage 里的网页登录令牌（兜底）
  const b = await findBrowserAccountJwt();
  if(b) return b;
  throw new Error('未找到可用 Tokeny 登录态：桌面端未登录，且浏览器里也没检测到 tokeny-ai.com 的有效登录令牌（请打开 Tokeny 登录，或在浏览器登录 tokeny-ai.com）');
}
export async function ensureToken(){
  primeKey();
  const now = Date.now();
  if(_tok && _tok.exp > now + 30*1000) return _tok.access;
  // 1) 用插件自己持久化的模型授权 refresh_token 续期（独立令牌族，最省心）
  const st = loadState();
  const rt = _tok?.refresh || st.refresh;
  if(rt){
    try{
      const j = await refreshGrant(rt);
      if(j.access_token){
        _tok = { access:j.access_token, exp: now + (j.expires_in||300)*1000, refresh: j.refresh_token || rt };
        saveState({ refresh: _tok.refresh });
        return _tok.access;
      }
    }catch{}
  }
  // 2) 首次引导：需要一次有效的账户 JWT（桌面端 DB 或浏览器 localStorage）
  const accountJwt = await getAccountJwt();
  const j = await sessionExchange(accountJwt);
  _tok = { access:j.access_token, exp: now + (j.expires_in||300)*1000, refresh: j.refresh_token };
  saveState({ refresh: j.refresh_token });
  return _tok.access;
}

// ---------- 代理 fetch ----------
export async function proxyFetch(input, init = {}){
  const url = typeof input === 'string' ? input : (input && input.url) || String(input);
  const token = await ensureToken();
  const method = ((init && init.method) || (input && input.method) || 'POST').toUpperCase();
  return dpopRequest(url, { method, body: init && init.body, ctype:'application/json', athToken: token, authToken: token, authScheme:'DPoP' });
}

// 模型清单
export const MODELS = [
  { id:'deepseek-flash',     name:'DeepSeek-V4.1-Flash', context:1048576, output:64000, reasoning:true, tool:true,  image:true  },
  { id:'deepseek-v4-pro',    name:'DeepSeek-V4-Pro',     context:1048576, output:64000, reasoning:true, tool:true,  image:true  },
  { id:'MiniMax-M3',         name:'MiniMax-M3',          context:1000000, output:64000, reasoning:true, tool:true,  image:true  },
  { id:'MiniMax-M3.1-Flash', name:'MiniMax-M3.1-Flash',  context:1000000, output:64000, reasoning:true, tool:true,  image:true  },
  { id:'glm-5-3-flash',      name:'GLM-5-3-Flash',       context:1048576, output:64000, reasoning:true, tool:false, image:true  },
  { id:'glm-5.3',            name:'GLM-5.3',             context:1000000, output:64000, reasoning:true, tool:true,  image:false },
  { id:'kimi-k3',            name:'Kimi-K3',             context:1048576, output:64000, reasoning:true, tool:true,  image:true  },
  { id:'kimi-k3.1-pro',      name:'Kimi-K3.1-Pro',       context:1048576, output:64000, reasoning:true, tool:true,  image:true  },
];
