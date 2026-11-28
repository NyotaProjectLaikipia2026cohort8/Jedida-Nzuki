/**
 * NYOTA Laikipia — secure registration and messaging API
 * Bind this script to the programme Google Sheet. Run setupSheets() once.
 * All application requests must pass through the Cloudflare Worker.
 */
const APP = Object.freeze({
  SHEETS: {
    USERS: 'Users',
    MESSAGES: 'Messages',
    AUDIT: 'Audit_Logs'
  },
  HEADERS: {
    Users: ['userId','createdAt','fullName','phone','subCounty','ward','role','pinHash','pinSalt','status','lastLoginAt'],
    Messages: ['messageId','threadId','createdAt','senderRole','senderName','category','body','readByAdminAt','readByUserAt'],
    Audit_Logs: ['timestamp','actorId','action','targetId','ipHash','details']
  },
  ROLES: ['Cohort 8 Participant','Youth Applicant','Community Member','Partner'],
  CATEGORIES: ['Mentorship Inquiry','Cohort 8 Support','Community Initiative','General Greeting']
});

function doGet(e) {
  try {
    const secret = PropertiesService.getScriptProperties().getProperty('GATEWAY_SECRET');
    const supplied = e && e.parameter ? e.parameter.gateway_secret : '';
    if (!secret || !constantTimeEqual_(String(supplied || ''), secret)) {
      return json_({success:false,error:'Unauthorized'});
    }
    return json_({success:true,service:'NYOTA Laikipia Portal API',status:'online'});
  } catch (err) {
    return json_({success:false,error:'Service unavailable'});
  }
}

function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) throw new Error('Invalid request.');
    const payload = JSON.parse(e.postData.contents);
    const secret = PropertiesService.getScriptProperties().getProperty('GATEWAY_SECRET');
    if (!secret || !constantTimeEqual_(String(payload.gateway_secret || ''), secret)) {
      return json_({success:false,error:'Unauthorized'});
    }
    ensureSheets_();
    const action = String(payload.action || '');
    let result;
    switch (action) {
      case 'register': result = register_(payload); break;
      case 'authLookup': result = authLookup_(payload); break;
      case 'messageSend': result = messageSend_(payload); break;
      case 'messagesList': result = messagesList_(payload); break;
      case 'adminThreads': result = adminThreads_(payload); break;
      case 'adminConversation': result = adminConversation_(payload); break;
      case 'adminReply': result = adminReply_(payload); break;
      case 'adminMarkRead': result = adminMarkRead_(payload); break;
      case 'userMarkRead': result = userMarkRead_(payload); break;
      default: throw new Error('Unsupported action.');
    }
    return json_({success:true,data:result});
  } catch (err) {
    const message = err && err.message ? err.message : 'Request could not be completed.';
    return json_({success:false,error:message});
  }
}

function setupSheets() {
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  if (!ss) throw new Error('Open this script from the bound Google Sheet.');
  Object.keys(APP.HEADERS).forEach(function(name) {
    let sheet = ss.getSheetByName(name);
    if (!sheet) sheet = ss.insertSheet(name);
    const headers = APP.HEADERS[name];
    sheet.getRange(1,1,1,headers.length).setValues([headers]);
    sheet.setFrozenRows(1);
    sheet.getRange(1,1,1,headers.length)
      .setBackground('#1B4332').setFontColor('#FFFFFF').setFontWeight('bold');
    sheet.getRange(1,1,Math.max(sheet.getMaxRows(),2),headers.length).setNumberFormat('@');
    sheet.autoResizeColumns(1,headers.length);
  });
  return 'Users, Messages and Audit_Logs are ready.';
}

function register_(p) {
  const user = p.user || {};
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(10000)) throw new Error('The service is busy. Please try again.');
  try {
    const phone = normalizePhone_(user.phone);
    if (!user.userId || !user.pinHash || !user.pinSalt) throw new Error('Registration data is incomplete.');
    if (findUserByPhone_(phone)) throw new Error('This phone number is already registered. Please sign in.');
    const role = String(user.role || '');
    if (APP.ROLES.indexOf(role) < 0) throw new Error('Select a valid participant role.');
    const now = new Date().toISOString();
    const row = [
      safeCell_(String(user.userId)), now, safeCell_(clean_(user.fullName,100)),
      safeCell_(phone), safeCell_(clean_(user.subCounty,80)), safeCell_(clean_(user.ward,80)),
      safeCell_(role), safeCell_(String(user.pinHash)), safeCell_(String(user.pinSalt)),
      'active', ''
    ];
    sheet_(APP.SHEETS.USERS).appendRow(row);
    audit_(user.userId,'REGISTER',user.userId,p.ipHash || '', 'New participant registration');
    return publicUser_(row);
  } finally {
    lock.releaseLock();
  }
}

function authLookup_(p) {
  const phone = normalizePhone_(p.phone);
  const row = findUserByPhone_(phone);
  if (!row || row[9] !== 'active') throw new Error('Phone number or PIN is incorrect.');
  return {
    userId: unsafe_(row[0]), fullName: unsafe_(row[2]), phone: unsafe_(row[3]),
    subCounty: unsafe_(row[4]), ward: unsafe_(row[5]), role: unsafe_(row[6]),
    pinHash: String(row[7]), pinSalt: String(row[8])
  };
}

function messageSend_(p) {
  const actor = requireUser_(p);
  const body = clean_(p.body,1000);
  const category = String(p.category || '');
  if (!body || body.length > 1000) throw new Error('Write a message of 1–1,000 characters.');
  if (APP.CATEGORIES.indexOf(category) < 0) throw new Error('Select a valid message category.');
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(10000)) throw new Error('The service is busy. Please try again.');
  try {
    const id = Utilities.getUuid();
    const row = [
      id, actor.userId, new Date().toISOString(), 'user',
      safeCell_(actor.fullName), safeCell_(category), safeCell_(body), '', ''
    ];
    sheet_(APP.SHEETS.MESSAGES).appendRow(row);
    audit_(actor.userId,'MESSAGE_SENT',id,p.ipHash || '',category);
    return {messageId:id,threadId:actor.userId,createdAt:row[2],senderRole:'user',senderName:actor.fullName,category:category,body:body};
  } finally {
    lock.releaseLock();
  }
}

function messagesList_(p) {
  const actor = requireUser_(p);
  const sh = sheet_(APP.SHEETS.MESSAGES);
  const values = sh.getDataRange().getDisplayValues();
  const out = [];
  for (let i=1;i<values.length;i++) {
    const r = values[i];
    if (unsafe_(r[1]) === actor.userId) {
      out.push(messageObject_(r));
    }
  }
  return {messages:out.slice(-150),user:actor};
}

function adminThreads_(p) {
  requireAdmin_(p);
  const sh = sheet_(APP.SHEETS.MESSAGES);
  const values = sh.getDataRange().getDisplayValues();
  const map = {};
  for (let i=1;i<values.length;i++) {
    const r = values[i], id = unsafe_(r[1]);
    if (!map[id]) map[id] = {threadId:id,messages:[],unread:0,lastAt:r[2],participantName:unsafe_(r[4])};
    const msg = messageObject_(r);
    map[id].messages.push(msg);
    if (r[3] === 'user' && !r[7]) map[id].unread++;
    map[id].lastAt = r[2];
  }
  let threads = Object.keys(map).map(function(k) {
    const t=map[k]; t.lastMessage=t.messages[t.messages.length-1]; delete t.messages; return t;
  });
  threads.sort(function(a,b){return String(b.lastAt).localeCompare(String(a.lastAt));});
  if (p.unreadOnly) threads = threads.filter(function(t){return t.unread>0;});
  return {threads:threads.slice(0,200)};
}


function adminConversation_(p) {
  requireAdmin_(p);
  const threadId=String(p.threadId || '');
  if(!threadId) throw new Error('Select a conversation first.');
  const sh=sheet_(APP.SHEETS.MESSAGES), values=sh.getDataRange().getDisplayValues(), out=[];
  for(let i=1;i<values.length;i++) {
    if(unsafe_(values[i][1])===threadId) {
      const r=values[i];
      out.push(messageObject_(r));
    }
  }
  return {threadId:threadId,messages:out.slice(-200)};
}

function adminReply_(p) {
  const admin = requireAdmin_(p);
  const threadId = String(p.threadId || '');
  const body = clean_(p.body,1000);
  if (!threadId || !body) throw new Error('Thread and reply are required.');
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(10000)) throw new Error('The service is busy. Please try again.');
  try {
    const id=Utilities.getUuid(), now=new Date().toISOString();
    const row=[id,threadId,now,'admin','Madam Jedida Nzuki’s Office', 'Official Reply',safeCell_(body),'',''];
    sheet_(APP.SHEETS.MESSAGES).appendRow(row);
    audit_(admin.userId,'ADMIN_REPLY',id,p.ipHash || '',threadId);
    return messageObject_(row.map(function(v){return String(v);}));
  } finally { lock.releaseLock(); }
}

function adminMarkRead_(p) {
  requireAdmin_(p);
  const ids = Array.isArray(p.messageIds) ? p.messageIds.slice(0,200) : [];
  const wanted = {};
  ids.forEach(function(id){wanted[String(id)]=true;});
  const lock=LockService.getScriptLock();
  if(!lock.tryLock(10000)) throw new Error('The service is busy. Please try again.');
  try {
    const sh=sheet_(APP.SHEETS.MESSAGES), values=sh.getDataRange().getDisplayValues();
    for(let i=1;i<values.length;i++) {
      if(wanted[values[i][0]] && values[i][3]==='user' && !values[i][7]) sh.getRange(i+1,8).setValue(new Date().toISOString());
    }
    return {updated:ids.length};
  } finally { lock.releaseLock(); }
}

function userMarkRead_(p) {
  const actor=requireUser_(p), lock=LockService.getScriptLock();
  if(!lock.tryLock(10000)) throw new Error('The service is busy. Please try again.');
  try {
    const sh=sheet_(APP.SHEETS.MESSAGES), values=sh.getDataRange().getDisplayValues();
    for(let i=1;i<values.length;i++) {
      if(unsafe_(values[i][1])===actor.userId && values[i][3]==='admin' && !values[i][8]) sh.getRange(i+1,9).setValue(new Date().toISOString());
    }
    return {ok:true};
  } finally { lock.releaseLock(); }
}

function requireUser_(p) {
  const c=p.auth || {};
  if (!c.userId || c.role!=='user') throw new Error('A valid participant session is required.');
  const row=findUserById_(String(c.userId));
  if (!row || row[9]!=='active') throw new Error('Participant account is unavailable.');
  return {userId:unsafe_(row[0]),fullName:unsafe_(row[2]),role:'user'};
}
function requireAdmin_(p) {
  const c=p.auth || {};
  if (c.role!=='admin' || !c.userId) throw new Error('Administrator access is required.');
  return {userId:String(c.userId),role:'admin'};
}
function findUserByPhone_(phone) {
  const values=sheet_(APP.SHEETS.USERS).getDataRange().getDisplayValues();
  for(let i=1;i<values.length;i++) if(normalizePhone_(unsafe_(values[i][3]))===phone) return values[i];
  return null;
}
function findUserById_(id) {
  const values=sheet_(APP.SHEETS.USERS).getDataRange().getDisplayValues();
  for(let i=1;i<values.length;i++) if(unsafe_(values[i][0])===id) return values[i];
  return null;
}
function publicUser_(r) {
  return {userId:unsafe_(r[0]),fullName:unsafe_(r[2]),phone:unsafe_(r[3]),subCounty:unsafe_(r[4]),ward:unsafe_(r[5]),role:unsafe_(r[6])};
}
function messageObject_(r) {
  return {messageId:r[0],threadId:unsafe_(r[1]),createdAt:r[2],senderRole:r[3],senderName:unsafe_(r[4]),category:unsafe_(r[5]),body:unsafe_(r[6]),readByAdminAt:r[7],readByUserAt:r[8]};
}
function sheet_(name) {
  const sh=SpreadsheetApp.getActiveSpreadsheet().getSheetByName(name);
  if(!sh) throw new Error('Missing sheet. Run setupSheets() first.');
  return sh;
}
function ensureSheets_() {
  const lock=LockService.getScriptLock();
  if(!lock.tryLock(10000)) throw new Error('The service is busy. Please try again.');
  try {
    const ss=SpreadsheetApp.getActiveSpreadsheet();
    Object.keys(APP.HEADERS).forEach(function(name){
      if(!ss.getSheetByName(name)) {
        const sh=ss.insertSheet(name), h=APP.HEADERS[name];
        sh.getRange(1,1,1,h.length).setValues([h]);
        sh.setFrozenRows(1);
        sh.getRange(1,1,1,h.length).setBackground('#1B4332').setFontColor('#FFFFFF').setFontWeight('bold');
        sh.getRange(1,1,Math.max(sh.getMaxRows(),2),h.length).setNumberFormat('@');
      }
    });
  } finally { lock.releaseLock(); }
}
function audit_(actor,action,target,ipHash,details) {
  sheet_(APP.SHEETS.AUDIT).appendRow([new Date().toISOString(),safeCell_(actor),safeCell_(action),safeCell_(target),safeCell_(ipHash),safeCell_(clean_(details,300))]);
}
function normalizePhone_(value) {
  let s=String(value||'').replace(/[\s()-]/g,'');
  if(/^0[17]\d{8}$/.test(s)) s='+254'+s.substring(1);
  if(/^254[17]\d{8}$/.test(s)) s='+'+s;
  if(!/^\+254[17]\d{8}$/.test(s)) throw new Error('Enter a valid Kenyan mobile number, e.g. 0712345678 or +254712345678.');
  return s;
}
function clean_(value,max) {
  return String(value==null?'':value).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g,'').replace(/<[^>]*>/g,'').trim().slice(0,max);
}
function safeCell_(value) {
  const s=String(value==null?'':value);
  return /^[=+\-@]/.test(s) ? "'"+s : s;
}
function unsafe_(value) {
  const s=String(value==null?'':value);
  return s.charAt(0)==="'" && /^[=+\-@]/.test(s.substring(1)) ? s.substring(1) : s;
}
function constantTimeEqual_(a,b) {
  const x=Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256,a,Utilities.Charset.UTF_8);
  const y=Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256,b,Utilities.Charset.UTF_8);
  let diff=0; for(let i=0;i<x.length;i++) diff|=(x[i]^y[i]); return diff===0;
}
function json_(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}