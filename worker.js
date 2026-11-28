const ALLOWED_ORIGINS = new Set([
  "https://nyotaprojectlaikipia2026cohort8.github.io",
  "http://localhost:5500",
  "http://127.0.0.1:5500",
  "http://localhost:8787",
  "http://127.0.0.1:8787"
]);
const CATEGORIES = ["Mentorship Inquiry","Cohort 8 Support","Community Initiative","General Greeting"];
const ROLES = ["Cohort 8 Participant","Youth Applicant","Community Member","Partner"];
const PBKDF2_ITERATIONS = 310000;
const SESSION_TTL = 8 * 60 * 60;
const ADMIN_TTL = 2 * 60 * 60;

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    if (request.method === "OPTIONS") {
      if (!ALLOWED_ORIGINS.has(origin)) return new Response(null,{status:403});
      return new Response(null,{status:204,headers:corsHeaders(origin)});
    }
    if (!ALLOWED_ORIGINS.has(origin)) return json({success:false,error:"Origin not allowed."},403);
    if (request.method !== "POST") return withCors(json({success:false,error:"Method not allowed."},405),origin);
    try {
      const ip = request.headers.get("CF-Connecting-IP") || "unknown";
      const announcedLength = Number(request.headers.get("Content-Length") || "0");
      if (announcedLength > 20000) throw httpError("Request is too large.",413);
      const rawBody = await request.text();
      if (new TextEncoder().encode(rawBody).length > 20000) throw httpError("Request is too large.",413);
      let body;
      try { body = JSON.parse(rawBody); } catch (e) { throw httpError("Invalid JSON request body."); }
      if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("Invalid request body.");
      const action = String(body.action || "");
      if (["register","login","adminLogin"].includes(action)) {
        await rateLimit(env, action + ":" + ip, action === "register" ? 5 : 10, 3600);
        if (action === "login") {
          const accountPhone = normalizePhone(body.phone);
          await rateLimit(env, "login-account:" + await sha256(accountPhone), 10, 3600);
        }
        await verifyTurnstile(body.turnstileToken, ip, env);
      } else if (action === "messageSend") {
        await rateLimit(env,"message:" + ip,20,3600);
      } else {
        await rateLimit(env,"general:" + ip,120,3600);
      }
      const result = await route(action,body,ip,env);
      return withCors(json({success:true,data:result}),origin);
    } catch (err) {
      const status = err && err.status ? err.status : 400;
      return withCors(json({success:false,error:safeError(err)} ,status),origin);
    }
  }
};

async function route(action,b,ip,env) {
  if (action === "register") {
    const fullName = clean(b.fullName,100);
    const phone = normalizePhone(b.phone);
    const subCounty = clean(b.subCounty,80);
    const ward = clean(b.ward,80);
    const role = String(b.role || "");
    const pin = String(b.pin || "");
    if (!fullName || fullName.length < 3 || !subCounty || !ward || !ROLES.includes(role)) throw httpError("Complete all registration fields.");
    if (!/^\d{4,6}$/.test(pin)) throw httpError("PIN must contain 4 to 6 digits.");
    if (String(b.website || "").trim()) throw httpError("Unable to process registration.");
    const salt = randomHex(16);
    const pinHash = await derivePin(pin,salt,env.PIN_PEPPER);
    const userId = crypto.randomUUID();
    const data = await gas(env,{action:"register",user:{
      userId,fullName,phone,subCounty,ward,role,pinHash,pinSalt:salt
    },ipHash:await sha256(ip)});
    const user = data.data;
    return {user,token:await signSession({sub:user.userId,role:"user"},env.SESSION_SECRET,SESSION_TTL)};
  }
  if (action === "login") {
    const phone = normalizePhone(b.phone), pin = String(b.pin || "");
    if (!/^\d{4,6}$/.test(pin)) throw httpError("Phone number or PIN is incorrect.");
    const lookup = await gas(env,{action:"authLookup",phone});
    const record = lookup.data;
    const candidate = await derivePin(pin,record.pinSalt,env.PIN_PEPPER);
    if (!constantTimeEqual(candidate,record.pinHash)) throw httpError("Phone number or PIN is incorrect.",401);
    const user = {userId:record.userId,fullName:record.fullName,phone:record.phone,subCounty:record.subCounty,ward:record.ward,role:record.role};
    return {user,token:await signSession({sub:user.userId,role:"user"},env.SESSION_SECRET,SESSION_TTL)};
  }
  if (action === "adminLogin") {
    const pin = String(b.pin || "");
    if (!env.ADMIN_PIN || env.ADMIN_PIN.length < 12 || !constantTimeEqual(pin,env.ADMIN_PIN)) throw httpError("Administrator passphrase is incorrect.",401);
    return {user:{userId:"programme-office",fullName:"Madam Jedida Nzuki’s Office",role:"admin"},
      token:await signSession({sub:"programme-office",role:"admin"},env.SESSION_SECRET,ADMIN_TTL)};
  }
  const token = String(b.token || "");
  const claims = await verifySession(token,env.SESSION_SECRET);
  const auth = {userId:claims.sub,role:claims.role};
  if (action === "messageSend") {
    if (claims.role !== "user") throw httpError("Participant access required.",403);
    const body = clean(b.body,1000), category = String(b.category || "");
    if (!body || body.length > 1000 || !CATEGORIES.includes(category)) throw httpError("Check your message and category.");
    return (await gas(env,{action:"messageSend",auth,body,category,ipHash:await sha256(ip)})).data;
  }
  if (action === "messagesList") {
    if (claims.role !== "user") throw httpError("Participant access required.",403);
    return (await gas(env,{action:"messagesList",auth})).data;
  }
  if (action === "adminThreads") {
    if (claims.role !== "admin") throw httpError("Administrator access required.",403);
    return (await gas(env,{action:"adminThreads",auth,unreadOnly:!!b.unreadOnly})).data;
  }
  if (action === "adminConversation") {
    if (claims.role !== "admin") throw httpError("Administrator access required.",403);
    return (await gas(env,{action:"adminConversation",auth,threadId:String(b.threadId || "")})).data;
  }
  if (action === "adminReply") {
    if (claims.role !== "admin") throw httpError("Administrator access required.",403);
    const body = clean(b.body,1000);
    if (!body || body.length > 1000 || !String(b.threadId || "")) throw httpError("A thread and reply are required.");
    return (await gas(env,{action:"adminReply",auth,threadId:String(b.threadId),body,ipHash:await sha256(ip)})).data;
  }
  if (action === "adminMarkRead") {
    if (claims.role !== "admin") throw httpError("Administrator access required.",403);
    return (await gas(env,{action:"adminMarkRead",auth,messageIds:Array.isArray(b.messageIds)?b.messageIds:[]})).data;
  }
  if (action === "userMarkRead") {
    if (claims.role !== "user") throw httpError("Participant access required.",403);
    return (await gas(env,{action:"userMarkRead",auth})).data;
  }
  throw httpError("Unsupported action.",404);
}

async function gas(env,payload) {
  if (!env.GAS_URL || !env.GATEWAY_SECRET) throw httpError("The service is not configured.",503);
  const response = await fetch(env.GAS_URL,{
    method:"POST",
    headers:{"Content-Type":"text/plain;charset=utf-8"},
    body:JSON.stringify({...payload,gateway_secret:env.GATEWAY_SECRET})
  });
  if (!response.ok) throw httpError("The programme service is temporarily unavailable.",502);
  const result = await response.json();
  if (!result.success) throw httpError(result.error || "The request could not be completed.",result.error === "Unauthorized" ? 502 : 400);
  return result;
}
async function verifyTurnstile(token,ip,env) {
  if (!env.TURNSTILE_SECRET) throw httpError("Anti-spam verification is not configured.",503);
  if (!token || typeof token !== "string" || token.length > 2048) throw httpError("Complete the anti-spam check.");
  const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify",{
    method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},
    body:new URLSearchParams({secret:env.TURNSTILE_SECRET,response:token,remoteip:ip})
  });
  const result = await response.json();
  if (!result.success || !["nyotaprojectlaikipia2026cohort8.github.io","localhost"].includes(result.hostname)) {
    throw httpError("Anti-spam verification failed. Please try again.",403);
  }
}
async function rateLimit(env,key,max,windowSeconds) {
  if (!env.RATE_LIMITER) throw httpError("Rate limiting is not configured.",503);
  const split=key.indexOf(":");
  const scope=split<0 ? "general" : key.slice(0,split);
  const ip=split<0 ? key : key.slice(split+1);
  const id=env.RATE_LIMITER.idFromName(ip);
  const stub=env.RATE_LIMITER.get(id);
  const response=await stub.fetch("https://rate-limiter/check",{
    method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({scope,limit:max,windowSeconds})
  });
  const result=await response.json();
  if(!response.ok || !result.allowed) throw httpError("Too many attempts. Please wait before trying again.",429);
}
async function derivePin(pin,salt,pepper) {
  if (!pepper) throw httpError("PIN security is not configured.",503);
  const material = await crypto.subtle.importKey("raw",new TextEncoder().encode(pin + ":" + pepper),"PBKDF2",false,["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2",salt:hexToBytes(salt),iterations:PBKDF2_ITERATIONS,hash:"SHA-256"},material,256);
  return bytesToHex(new Uint8Array(bits));
}
async function signSession(claims,secret,ttl) {
  if (!secret) throw httpError("Session signing is not configured.",503);
  const payload = {sub:claims.sub,role:claims.role,iat:Math.floor(Date.now()/1000),exp:Math.floor(Date.now()/1000)+ttl,jti:crypto.randomUUID()};
  const encoded = base64url(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await hmacKey(secret);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(encoded)));
  return encoded + "." + base64url(sig);
}
async function verifySession(token,secret) {
  if (!secret || typeof token !== "string" || token.length > 2048) throw httpError("Please sign in again.",401);
  const parts=token.split(".");
  if(parts.length!==2) throw httpError("Invalid session.",401);
  const key=await hmacKey(secret);
  const valid=await crypto.subtle.verify("HMAC",key,base64urlBytes(parts[1]),new TextEncoder().encode(parts[0]));
  if(!valid) throw httpError("Invalid session.",401);
  let c; try {c=JSON.parse(new TextDecoder().decode(base64urlBytes(parts[0])));} catch(e){throw httpError("Invalid session.",401);}
  if(!c.sub || !c.role || c.exp < Math.floor(Date.now()/1000)) throw httpError("Your session has expired. Sign in again.",401);
  if(!["user","admin"].includes(c.role)) throw httpError("Invalid session.",401);
  return c;
}
async function hmacKey(secret) {
  return crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);
}
function normalizePhone(v) {
  let s=String(v||"").replace(/[\s()-]/g,"");
  if(/^0[17]\d{8}$/.test(s)) s="+254"+s.slice(1);
  if(/^254[17]\d{8}$/.test(s)) s="+"+s;
  if(!/^\+254[17]\d{8}$/.test(s)) throw httpError("Enter a valid Kenyan mobile number.");
  return s;
}
function clean(v,max) {
  return String(v == null ? "" : v).replace(/[\u0000-\u001F\u007F]/g," ").replace(/<[^>]*>/g,"").trim().slice(0,max);
}
function randomHex(n) {const a=crypto.getRandomValues(new Uint8Array(n));return bytesToHex(a);}
function bytesToHex(a) {return Array.from(a).map(x=>x.toString(16).padStart(2,"0")).join("");}
function hexToBytes(s) {if(!/^[a-f0-9]{32}$/i.test(s)) throw httpError("Invalid account credentials.",401);return new Uint8Array(s.match(/.{2}/g).map(x=>parseInt(x,16)));}
async function sha256(s) {const d=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s));return bytesToHex(new Uint8Array(d));}
function constantTimeEqual(a,b) {
  const x=new TextEncoder().encode(String(a)), y=new TextEncoder().encode(String(b));
  let diff=x.length^y.length; const n=Math.max(x.length,y.length);
  for(let i=0;i<n;i++) diff |= (x[i % (x.length||1)]||0) ^ (y[i % (y.length||1)]||0);
  return diff===0;
}
function base64url(bytes) {let s="";bytes.forEach(b=>s+=String.fromCharCode(b));return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");}
function base64urlBytes(s) {const x=s.replace(/-/g,"+").replace(/_/g,"/");return Uint8Array.from(atob(x+"=".repeat((4-x.length%4)%4)),c=>c.charCodeAt(0));}
function httpError(message,status=400) {const e=new Error(message);e.status=status;return e;}
function safeError(e) {return e && e.message ? String(e.message).slice(0,240) : "The request could not be completed.";}
function json(obj,status=200) {return new Response(JSON.stringify(obj),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Permissions-Policy":"camera=(), microphone=(), geolocation=()","Strict-Transport-Security":"max-age=31536000; includeSubDomains","Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'"}});}
function corsHeaders(origin) {return {"Access-Control-Allow-Origin":origin,"Access-Control-Allow-Methods":"POST, OPTIONS","Access-Control-Allow-Headers":"Content-Type","Access-Control-Max-Age":"86400","Vary":"Origin"};}
function withCors(response,origin) {const h=new Headers(response.headers);Object.entries(corsHeaders(origin)).forEach(([k,v])=>h.set(k,v));h.set("Cross-Origin-Resource-Policy","same-site");return new Response(response.body,{status:response.status,headers:h});}

/**
 * Strongly consistent per-IP rate limiter. One Durable Object instance serializes
 * the hourly event windows for a single client IP; unlike KV, updates are atomic.
 */
export class RateLimiter {
  constructor(ctx, env) { this.ctx=ctx; this.env=env; }
  async fetch(request) {
    if(request.method!=="POST") return new Response("Method not allowed",{status:405});
    let input;
    try { input=await request.json(); } catch(e) { return Response.json({allowed:false},{status:400}); }
    const scope=String(input.scope||"general").slice(0,40);
    const limit=Math.max(1,Math.min(500,Number(input.limit)||1));
    const windowSeconds=Math.max(60,Math.min(86400,Number(input.windowSeconds)||3600));
    const now=Date.now(), windowMs=windowSeconds*1000;
    const allowed=await this.ctx.storage.transaction(async txn=>{
      const all=(await txn.get("windows"))||{};
      const recent=(Array.isArray(all[scope])?all[scope]:[]).filter(t=>Number(t)>now-windowMs);
      if(recent.length>=limit){all[scope]=recent;await txn.put("windows",all);return false;}
      recent.push(now);all[scope]=recent;
      await txn.put("windows",all);
      return true;
    });
    return Response.json({allowed:allowed});
  }
}