// NM Naiyer AI Retailer — standalone Cloudflare Worker + D1. Powered by NM Enterprises.
const enc=new TextEncoder();
async function sha(s){const h=await crypto.subtle.digest('SHA-256',enc.encode(s));return [...new Uint8Array(h)].map(b=>b.toString(16).padStart(2,'0')).join('')}
const hex=buf=>[...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,'0')).join('');
const unhex=s=>new Uint8Array(s.match(/../g).map(h=>parseInt(h,16)));
// IronVault-proven pattern: single native PBKDF2 deriveBits (100k). The old
// 60000 sequential crypto.subtle.digest calls blew the Workers CPU limit,
// so every auth request died before validation -> generic client error.
async function hashPw(pw){const salt=crypto.getRandomValues(new Uint8Array(16));const key=await crypto.subtle.importKey('raw',enc.encode(String(pw)),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:100000,hash:'SHA-256'},key,256);return 'pbkdf2:'+hex(salt.buffer)+':'+hex(bits)}
async function checkPw(pw,stored){if(!stored)return false;
 if(stored.startsWith('pbkdf2:')){const[,saltHex,hashHex]=stored.split(':');const key=await crypto.subtle.importKey('raw',enc.encode(String(pw)),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:unhex(saltHex),iterations:100000,hash:'SHA-256'},key,256);const calc=hex(bits);if(calc.length!==hashHex.length)return false;let d=0;for(let i=0;i<calc.length;i++)d|=calc.charCodeAt(i)^hashHex.charCodeAt(i);return d===0}
 if(stored.includes('$')){const[salt,h]=stored.split('$');let x=salt+pw;for(let i=0;i<60000;i++)x=await sha(x);return x===h}
 return false}
const randToken=(n=32)=>hex(crypto.getRandomValues(new Uint8Array(n)).buffer);
const now=()=>new Date().toISOString(), today=()=>now().slice(0,10);
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{'Content-Type':'application/json','X-Content-Type-Options':'nosniff'}});
const num=v=>{const n=parseFloat(v);return isFinite(n)?n:0};
function gst(taxable,rate,inter){const tax=+(taxable*rate/100).toFixed(2);return inter?{cgst:0,sgst:0,igst:tax,total:+(taxable+tax).toFixed(2)}:{cgst:+(tax/2).toFixed(2),sgst:+(tax-tax/2).toFixed(2),igst:0,total:+(taxable+tax).toFixed(2)}}
function gstFromTotal(total,rate,inter){total=+Number(total||0).toFixed(2);const taxable=rate>0?+(total/(1+rate/100)).toFixed(2):total;const tax=+(total-taxable).toFixed(2);return{taxable,...(inter?{cgst:0,sgst:0,igst:tax}:{cgst:+(tax/2).toFixed(2),sgst:+(tax-tax/2).toFixed(2),igst:0}),total}}
async function log(db,uid,a,d){try{await db.prepare('INSERT INTO munshi_activity_log(user_id,action,detail,created_at) VALUES(?,?,?,?)').bind(uid,a,d||'',now()).run()}catch(e){}}
const SCHEMA=[
"CREATE TABLE IF NOT EXISTS munshi_users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('nm_admin','retailer')),firm_name TEXT DEFAULT '',gstin TEXT DEFAULT '',address TEXT DEFAULT '',phone TEXT DEFAULT '',ca_name TEXT DEFAULT '',ca_whatsapp TEXT DEFAULT '',pin_hash TEXT DEFAULT '',created_at TEXT NOT NULL)",
"CREATE TABLE IF NOT EXISTS munshi_sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires_at TEXT NOT NULL,created_at TEXT NOT NULL)",
"CREATE TABLE IF NOT EXISTS munshi_manufacturers(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,name TEXT NOT NULL,phone TEXT DEFAULT '',gstin TEXT DEFAULT '',created_at TEXT NOT NULL,UNIQUE(user_id,name))",
"CREATE TABLE IF NOT EXISTS munshi_purchases(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,manufacturer TEXT NOT NULL,model TEXT NOT NULL,qty REAL NOT NULL,taxable REAL NOT NULL,gst_rate REAL DEFAULT 0,cgst REAL DEFAULT 0,sgst REAL DEFAULT 0,igst REAL DEFAULT 0,total REAL NOT NULL,paid REAL DEFAULT 0,hsn TEXT DEFAULT '',bill_no TEXT DEFAULT '',party_gstin TEXT DEFAULT '',date TEXT NOT NULL,bill_photo TEXT DEFAULT '',created_at TEXT NOT NULL)",
"CREATE TABLE IF NOT EXISTS munshi_sales(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,customer TEXT NOT NULL,phone TEXT DEFAULT '',model TEXT NOT NULL,qty REAL NOT NULL,taxable REAL NOT NULL,gst_rate REAL DEFAULT 0,cgst REAL DEFAULT 0,sgst REAL DEFAULT 0,igst REAL DEFAULT 0,total REAL NOT NULL,received REAL DEFAULT 0,payment_method TEXT DEFAULT 'Cash',hsn TEXT DEFAULT '',bill_no TEXT DEFAULT '',party_gstin TEXT DEFAULT '',date TEXT NOT NULL,bill_photo TEXT DEFAULT '',created_at TEXT NOT NULL)",
"CREATE TABLE IF NOT EXISTS munshi_expenses(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,category TEXT NOT NULL,amount REAL NOT NULL,payment_method TEXT DEFAULT 'Cash',note TEXT DEFAULT '',date TEXT NOT NULL,slip_photo TEXT DEFAULT '',created_at TEXT NOT NULL)",
"CREATE TABLE IF NOT EXISTS munshi_support(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,message TEXT NOT NULL,reply TEXT DEFAULT '',status TEXT DEFAULT 'open',created_at TEXT NOT NULL,replied_at TEXT DEFAULT '')",
"CREATE TABLE IF NOT EXISTS munshi_activity_log(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER,action TEXT,detail TEXT,created_at TEXT NOT NULL)",
// Inventory transaction ledger (Nexora audit fix, 2026-12-28). One row per stock
// movement. ref_type purchase/sale rows are DERIVED from munshi_purchases /
// munshi_sales and fully recomputed (see recomputeLedger); manual rows
// (opening/sales_return/purchase_return/damage/adjustment) are user entries
// and are preserved across recomputes. qty_delta/value_delta are signed;
// value_delta is the change in inventory value at cost (ex-GST taxable cost).
"CREATE TABLE IF NOT EXISTS munshi_inventory_ledger(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,model TEXT NOT NULL,type TEXT NOT NULL,qty_delta REAL NOT NULL,unit_cost REAL NOT NULL DEFAULT 0,value_delta REAL NOT NULL DEFAULT 0,given_unit_cost REAL,amount REAL NOT NULL DEFAULT 0,ref_type TEXT NOT NULL DEFAULT 'manual',ref_id INTEGER,date TEXT NOT NULL,note TEXT DEFAULT '',cost_known INTEGER NOT NULL DEFAULT 1,balance_qty REAL NOT NULL DEFAULT 0,balance_value REAL NOT NULL DEFAULT 0,seq INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL)",
"CREATE INDEX IF NOT EXISTS idx_munshi_ledger_user ON munshi_inventory_ledger(user_id,seq)"];
const schemaReadyByDb=new WeakMap();
// Live bug (2026-12-25): register inserted the user row then 500'd, retry
// said "already exists", login always 500. Cause: live D1 already had a
// `sessions` table from an earlier wrong schema (different columns), so
// CREATE TABLE IF NOT EXISTS kept it and every session INSERT failed.
// Fix: all retailer tables are munshi_-prefixed (no collision with any
// pre-existing/wrong tables), and rows are copied over from the old
// unprefixed tables when their columns line up (no data loss: the
// already-created test/admin accounts keep working).
const MIGRATE=[
 ['users','munshi_users',['id','email','password_hash','role','firm_name','gstin','address','phone','ca_name','ca_whatsapp','pin_hash','created_at']],
 ['sessions','munshi_sessions',['token_hash','user_id','expires_at','created_at']],
 ['manufacturers','munshi_manufacturers',['id','user_id','name','phone','gstin','created_at']],
 ['purchases','munshi_purchases',['id','user_id','manufacturer','model','qty','taxable','gst_rate','cgst','sgst','igst','total','paid','hsn','bill_no','party_gstin','date','bill_photo','created_at']],
 ['sales','munshi_sales',['id','user_id','customer','phone','model','qty','taxable','gst_rate','cgst','sgst','igst','total','received','payment_method','hsn','bill_no','party_gstin','date','bill_photo','created_at']],
 ['expenses','munshi_expenses',['id','user_id','category','amount','payment_method','note','date','slip_photo','created_at']],
 ['activity_log','munshi_activity_log',['id','user_id','action','detail','created_at']]];
async function tableCols(db,t){
 try{const r=await db.prepare(`PRAGMA table_info(${t})`).all();const cols=(r.results||[]).map(x=>x.name).filter(Boolean);if(cols.length)return cols}catch(e){}
 try{const r=await db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name=?").bind(t).first();
  if(r&&r.sql){const inner=r.sql.slice(r.sql.indexOf('(')+1,r.sql.lastIndexOf(')'));
   return inner.split(',').map(x=>x.trim().split(/\s+/)[0].replace(/["`\[\]]/g,'')).filter(x=>x&&!/^(PRIMARY|UNIQUE|CHECK|FOREIGN|CONSTRAINT)$/i.test(x))}}catch(e){}
 return[]}
async function migrateOld(db){
 for(const[oldT,newT,cols]of MIGRATE){
  try{
   const oldCols=await tableCols(db,oldT);if(!oldCols.length)continue;
   // only copy when the old table really looks like ours
   if(oldT==='users'&&!(oldCols.includes('email')&&oldCols.includes('password_hash')))continue;
   if(oldT==='sessions'&&!(oldCols.includes('token_hash')&&oldCols.includes('user_id')))continue;
   const sel=cols.map(c=>oldCols.includes(c)?c:(c==='role'?"'retailer'":(c==='created_at'||c==='expires_at'||c==='date')?`'${now()}'`:"''"));
   await db.prepare(`INSERT OR IGNORE INTO ${newT}(${cols.join(',')}) SELECT ${sel.join(',')} FROM ${oldT}`).run();
  }catch(e){console.error('migrate',oldT,e&&e.message)}}}
function ensureSchema(db){let pr=schemaReadyByDb.get(db);if(!pr){pr=(async()=>{await Promise.all(SCHEMA.map(q=>db.prepare(q).run()));await migrateOld(db)})().catch(e=>{schemaReadyByDb.delete(db);throw e});schemaReadyByDb.set(db,pr)}return pr}
const adminSeededDbs=new WeakSet();async function seedAdmin(env){if(adminSeededDbs.has(env.DB))return;adminSeededDbs.add(env.DB);try{if(!env.ADMIN_EMAIL||!env.ADMIN_PASSWORD)return;const ae=normEmail(env.ADMIN_EMAIL);const u=await env.DB.prepare('SELECT id FROM munshi_users WHERE lower(email)=?').bind(ae).first();if(!u)await env.DB.prepare('INSERT INTO munshi_users(email,password_hash,role,firm_name,created_at) VALUES(?,?,?,?,?)').bind(ae,await hashPw(env.ADMIN_PASSWORD),'nm_admin','NM Enterprises',now()).run()}catch(e){console.error('seedAdmin',e&&e.message)}}
const bodyJson=async req=>{try{return await req.json()}catch{return{}}}
async function auth(req,env){const t=(req.headers.get('Authorization')||'').replace('Bearer ','');if(!t)return null;return await env.DB.prepare('SELECT u.* FROM munshi_sessions s JOIN munshi_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?').bind(await sha(t),now()).first()}
async function session(env,uid){const t=randToken();await env.DB.prepare('INSERT INTO munshi_sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)').bind(await sha(t),uid,new Date(Date.now()+30*864e5).toISOString(),now()).run();return t}
const normEmail=e=>String(e||'').trim().toLowerCase();
const pub=u=>({id:u.id,email:u.email,role:u.role,firm_name:u.firm_name,gstin:u.gstin,address:u.address,phone:u.phone,ca_name:u.ca_name,ca_whatsapp:u.ca_whatsapp,has_pin:!!u.pin_hash});

// ===== Inventory ledger + weighted-average costing (Nexora audit fix) =====
// Costing method: MOVING WEIGHTED-AVERAGE cost per model.
//  - Inflows (opening, purchase receipt, sales return, +adjustment) add
//    qty and value; purchase value = taxable amount (GST excluded: input
//    GST is a tax credit, not stock cost; revenue likewise uses taxable).
//  - Outflows (sale issue, purchase return, damage/write-off, -adjustment)
//    leave at the current weighted-average unit cost, so COGS is the cost
//    of units actually sold -- never the month's total purchases.
//  - Events replay in date order (same date: opening, purchase, returns,
//    damage, adjustment, then sale), so editing/deleting an old purchase
//    or sale and recomputing fixes every later COGS/stock value.
//  - Derived purchase/sale rows are rebuilt on every recompute; manual
//    rows (opening/returns/damage/adjustment) are kept and only their
//    computed unit_cost/value/balance fields are refreshed.
//  - Legacy data: first dashboard/ledger read backfills derived rows from
//    existing purchases/sales; nothing old is deleted.
//  - Sale with no cost history (no opening/purchase before it): COGS 0 and
//    cost_known=0 so the dashboard can warn instead of faking profit.
const LEDGER_MANUAL=['opening','sales_return','purchase_return','damage','adjustment'];
const r2=n=>+Number(n||0).toFixed(2);
async function recomputeLedger(db,uid){
 const [pur,sal,man]=await Promise.all([
  db.prepare('SELECT id,model,qty,taxable,date,created_at FROM munshi_purchases WHERE user_id=?').bind(uid).all(),
  db.prepare('SELECT id,model,qty,taxable,date,created_at FROM munshi_sales WHERE user_id=?').bind(uid).all(),
  db.prepare("SELECT * FROM munshi_inventory_ledger WHERE user_id=? AND ref_type='manual'").bind(uid).all()]).then(a=>a.map(x=>x.results));
 const PRIO={opening:0,purchase:1,sales_return:2,purchase_return:3,damage:4,adjustment:5,sale:6};
 const ev=[];
 pur.forEach(x=>ev.push({type:'purchase',model:x.model,qty:num(x.qty),value:num(x.taxable),date:x.date,ref_type:'purchase',ref_id:x.id,created_at:x.created_at||''}));
 sal.forEach(x=>ev.push({type:'sale',model:x.model,qty:num(x.qty),date:x.date,ref_type:'sale',ref_id:x.id,created_at:x.created_at||''}));
 man.forEach(x=>ev.push({type:x.type,model:x.model,qty_delta:num(x.qty_delta),given:(x.given_unit_cost===null||x.given_unit_cost===undefined)?null:num(x.given_unit_cost),date:x.date,ref_type:'manual',ref_id:x.id,created_at:x.created_at||''}));
 ev.sort((a,b)=>String(a.date).localeCompare(String(b.date))||(PRIO[a.type]-PRIO[b.type])||String(a.created_at).localeCompare(String(b.created_at))||((a.ref_id||0)-(b.ref_id||0)));
 const st={};let seq=0;const derived=[],manualUpd=[];
 for(const e of ev){
  const m=st[e.model]||(st[e.model]={qty:0,value:0,lastAvg:0});
  const avg=m.qty>0?m.value/m.qty:(m.lastAvg||0);
  let qd=0,vd=0,unit=0,known=1;
  if(e.type==='purchase'){qd=e.qty;vd=r2(e.value);unit=qd>0?r2(vd/qd):0}
  else if(e.type==='sale'){qd=-e.qty;unit=r2(avg);known=(avg>0||m.qty>0)?1:0;vd=-r2(e.qty*avg)}
  else if(e.type==='opening'||e.type==='sales_return'){qd=Math.abs(e.qty_delta);unit=r2(e.given!==null?e.given:avg);known=(e.given!==null||avg>0)?1:0;vd=r2(qd*unit)}
  else if(e.type==='purchase_return'||e.type==='damage'){qd=-Math.abs(e.qty_delta);unit=r2(e.given!==null?e.given:avg);known=(e.given!==null||avg>0)?1:0;vd=-r2(Math.abs(qd)*unit)}
  else if(e.type==='adjustment'){qd=e.qty_delta;unit=r2(e.given!==null?e.given:avg);known=(e.given!==null||avg>0)?1:0;vd=r2(qd*unit)}
  m.qty=r2(m.qty+qd);m.value=r2(m.value+vd);
  if(m.qty===0)m.value=0; // no phantom value on empty stock
  if(m.qty>0)m.lastAvg=m.value/m.qty;
  seq++;
  const row={unit_cost:unit,value_delta:vd,cost_known:known,balance_qty:m.qty,balance_value:m.value,seq};
  if(e.ref_type==='manual')manualUpd.push({id:e.ref_id,...row});
  else derived.push({model:e.model,type:e.type,qty_delta:qd,date:e.date,ref_type:e.ref_type,ref_id:e.ref_id,...row});
 }
 await db.prepare("DELETE FROM munshi_inventory_ledger WHERE user_id=? AND ref_type IN ('purchase','sale')").bind(uid).run();
 for(const d of derived)await db.prepare('INSERT INTO munshi_inventory_ledger(user_id,model,type,qty_delta,unit_cost,value_delta,ref_type,ref_id,date,cost_known,balance_qty,balance_value,seq,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(uid,d.model,d.type,d.qty_delta,d.unit_cost,d.value_delta,d.ref_type,d.ref_id,d.date,d.cost_known,d.balance_qty,d.balance_value,d.seq,now()).run();
 for(const d of manualUpd)await db.prepare('UPDATE munshi_inventory_ledger SET unit_cost=?,value_delta=?,cost_known=?,balance_qty=?,balance_value=?,seq=? WHERE id=? AND user_id=?').bind(d.unit_cost,d.value_delta,d.cost_known,d.balance_qty,d.balance_value,d.seq,d.id,uid).run();
 return derived.length+manualUpd.length;
}
// Self-healing backfill: if derived ledger rows do not match the purchase/
// sale rows (legacy data from before the ledger, or any drift), recompute.
async function ensureLedger(db,uid,purCount,salCount){
 const c=await db.prepare("SELECT COUNT(*) c FROM munshi_inventory_ledger WHERE user_id=? AND ref_type IN ('purchase','sale')").bind(uid).first();
 if(!c||c.c!==purCount+salCount)await recomputeLedger(db,uid);
}
const validQty=(b,def)=>{const q=(b.qty===undefined||b.qty===''||b.qty===null)?def:num(b.qty);return q>0?q:null};

async function api(req,env,url){
 const db=env.DB,p=url.pathname;await ensureSchema(db);await seedAdmin(env);
 if(p==='/api/auth/register'&&req.method==='POST'){const b=await bodyJson(req);b.email=normEmail(b.email);if(!b.email)return J({error:'Email daalo pehle'},400);if(!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(b.email))return J({error:'Please enter a correct email address'},400);if(!b.password)return J({error:'Password daalo pehle'},400);if(b.password.length<6)return J({error:'Password must be at least 6 characters'},400);if(await db.prepare('SELECT id FROM munshi_users WHERE lower(email)=?').bind(b.email).first())return J({error:'Account already exists. Please login.'},409);const r=await db.prepare('INSERT INTO munshi_users(email,password_hash,role,firm_name,created_at) VALUES(?,?,?,?,?)').bind(b.email,await hashPw(b.password),'retailer',b.firm_name||'',now()).run();const u=await db.prepare('SELECT * FROM munshi_users WHERE id=?').bind(r.meta.last_row_id).first();await log(db,u.id,'register',u.email);return J({token:await session(env,u.id),user:pub(u)})}
 if(p==='/api/auth/login'&&req.method==='POST'){const b=await bodyJson(req);b.email=normEmail(b.email);if(!b.email)return J({error:'Email daalo pehle'},400);if(!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(b.email))return J({error:'Please enter a correct email address'},400);if(!b.password)return J({error:'Password daalo pehle'},400);const u=await db.prepare('SELECT * FROM munshi_users WHERE lower(email)=?').bind(b.email).first();if(!u||!await checkPw(b.password||'',u.password_hash))return J({error:'Wrong email or password. New user? Tap Create account.'},401);await log(db,u.id,'login','');return J({token:await session(env,u.id),user:pub(u)})}
 const u=await auth(req,env);if(!u)return J({error:'Login required'},401);
 if(p.startsWith('/api/admin/')){if(u.role!=='nm_admin'){await log(db,u.id,'admin_denied',p);return J({error:'Forbidden'},403)}
   if(p==='/api/admin/overview'){const users=(await db.prepare('SELECT id,email,role,firm_name,phone,created_at FROM munshi_users ORDER BY id DESC').all()).results;
    const stats={};for(const t of['munshi_purchases','munshi_sales','munshi_expenses']){const rows=(await db.prepare(`SELECT user_id,COUNT(*) c FROM ${t} GROUP BY user_id`).all()).results;rows.forEach(r=>{(stats[r.user_id]=stats[r.user_id]||{})[t]=r.c})}
    const support=(await db.prepare("SELECT s.*,u.email,u.firm_name FROM munshi_support s JOIN munshi_users u ON u.id=s.user_id ORDER BY CASE WHEN s.status='open' THEN 0 ELSE 1 END,s.id DESC LIMIT 100").all()).results;
    const activity=(await db.prepare('SELECT a.action,a.detail,a.created_at,u.email FROM munshi_activity_log a LEFT JOIN munshi_users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 30').all()).results;
    return J({users,retailers:users.filter(x=>x.role==='retailer').length,stats,support,activity,open_support:support.filter(x=>x.status==='open').length})}
   const sm=p.match(/^\/api\/admin\/support\/(\d+)\/reply$/);if(sm&&req.method==='POST'){const b=await bodyJson(req);if(!b.reply)return J({error:'Reply likho pehle'},400);const r=await db.prepare("UPDATE munshi_support SET reply=?,status='replied',replied_at=? WHERE id=?").bind(b.reply,now(),+sm[1]).run();await log(db,u.id,'support_reply','ticket '+sm[1]);return J({ok:true,changed:r.meta&&r.meta.changes})}
   return J({error:'Not found'},404)}

 if(p==='/api/scan-bill'&&req.method==='POST'){const b=await bodyJson(req);const img=String(b.image||'');const m=img.match(/^data:(image\/[a-z+]+);base64,(.+)$/);if(!m)return J({error:'Photo choose karo pehle'},400);
  if(!env.AI_API_KEY)return J({ai:false,error:'AI scan abhi connected nahi hai. Photo save ho jayegi, details khud check karke bharo.'},200);
  const prompt='Extract this Indian GST bill as JSON only, no markdown: {"party_name":"","model":"","qty":0,"taxable":0,"gst_rate":0,"total":0,"paid":0,"hsn":"","bill_no":"","party_gstin":"","date":"YYYY-MM-DD"}. Unknown = empty/0. taxable = value before GST.';
  try{let txt='';
   if((env.AI_PROVIDER||'gemini')==='openai'){const r=await fetch((env.AI_BASE_URL||'https://api.openai.com/v1')+'/chat/completions',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+env.AI_API_KEY},body:JSON.stringify({model:env.AI_MODEL||'gpt-4o-mini',messages:[{role:'user',content:[{type:'text',text:prompt},{type:'image_url',image_url:{url:img}}]}],response_format:{type:'json_object'}})});const d=await r.json();if(!r.ok)throw new Error((d.error&&d.error.message)||('AI error '+r.status));txt=d.choices[0].message.content}
   else{const r=await fetch('https://generativelanguage.googleapis.com/v1beta/models/'+(env.AI_MODEL||'gemini-2.0-flash')+':generateContent?key='+encodeURIComponent(env.AI_API_KEY),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({contents:[{parts:[{text:prompt},{inline_data:{mime_type:m[1],data:m[2]}}]}],generationConfig:{responseMimeType:'application/json'}})});const d=await r.json();if(!r.ok)throw new Error((d.error&&d.error.message)||('AI error '+r.status));txt=d.candidates[0].content.parts.map(x=>x.text||'').join('')}
   const f=JSON.parse(txt.replace(/```json|```/g,''));await log(db,u.id,'ai_scan','');return J({ai:true,fields:f})}
  catch(e){return J({ai:false,error:'AI scan fail: '+String(e.message||e).slice(0,140)+'. Details khud bharo.'},200)}}
 if(p==='/api/me')return J({user:pub(u)});
 if(p==='/api/firm'&&req.method==='POST'){const b=await bodyJson(req);if(b.gstin&&!/^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(b.gstin))return J({error:'GSTIN format looks wrong'},400);await db.prepare('UPDATE munshi_users SET firm_name=?,gstin=?,address=?,phone=?,ca_name=?,ca_whatsapp=? WHERE id=?').bind(b.firm_name||'',b.gstin||'',b.address||'',b.phone||'',b.ca_name||'',b.ca_whatsapp||'',u.id).run();return J({ok:true})}
 if(p==='/api/pin'&&req.method==='POST'){const b=await bodyJson(req);if(b.pin&&!/^\d{4,6}$/.test(b.pin))return J({error:'PIN must be 4-6 digits'},400);await db.prepare('UPDATE munshi_users SET pin_hash=? WHERE id=?').bind(b.pin?await hashPw(b.pin):'',u.id).run();await log(db,u.id,b.pin?'pin_set':'pin_removed','');return J({ok:true})}
 if(p==='/api/pin/verify'&&req.method==='POST'){const b=await bodyJson(req);return J({ok:!u.pin_hash||await checkPw(b.pin||'',u.pin_hash)})}
 if(p==='/api/manufacturers'){if(req.method==='POST'){const b=await bodyJson(req);if(!b.name)return J({error:'Name required'},400);await db.prepare('INSERT OR IGNORE INTO munshi_manufacturers(user_id,name,phone,gstin,created_at) VALUES(?,?,?,?,?)').bind(u.id,b.name,b.phone||'',b.gstin||'',now()).run()}return J({manufacturers:(await db.prepare('SELECT * FROM munshi_manufacturers WHERE user_id=? ORDER BY name').bind(u.id).all()).results})}
 if(p==='/api/purchases'){if(req.method==='POST'){const b=await bodyJson(req);const qty=validQty(b,null);if(!String(b.model||'').trim())return J({error:'Model likho pehle'},400);if(qty===null)return J({error:'Qty 0 se zyada honi chahiye'},400);if(num(b.taxable)<0)return J({error:'Amount negative nahi ho sakta'},400);const g=gst(num(b.taxable),num(b.gst_rate),b.inter_state);await db.prepare('INSERT OR IGNORE INTO munshi_manufacturers(user_id,name,created_at) VALUES(?,?,?)').bind(u.id,b.manufacturer,now()).run();await db.prepare('INSERT INTO munshi_purchases(user_id,manufacturer,model,qty,taxable,gst_rate,cgst,sgst,igst,total,paid,hsn,bill_no,party_gstin,date,bill_photo,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(u.id,b.manufacturer,b.model,qty,num(b.taxable),num(b.gst_rate),g.cgst,g.sgst,g.igst,g.total,num(b.paid),b.hsn||'',b.bill_no||'',b.party_gstin||'',b.date||today(),(b.bill_photo||'').slice(0,1500000),now()).run();await recomputeLedger(db,u.id);await log(db,u.id,'purchase',b.manufacturer+' '+b.model)}return J({purchases:(await db.prepare('SELECT id,manufacturer,model,qty,taxable,gst_rate,cgst,sgst,igst,total,paid,hsn,bill_no,party_gstin,date,(bill_photo<>\'\') AS has_photo FROM munshi_purchases WHERE user_id=? ORDER BY date DESC,id DESC').bind(u.id).all()).results})}
 if(p==='/api/sales'){if(req.method==='POST'){const b=await bodyJson(req);const qty=validQty(b,1);if(!String(b.model||'').trim())return J({error:'Model likho pehle'},400);if(qty===null)return J({error:'Qty 0 se zyada honi chahiye'},400);if(num(b.taxable)<0||num(b.total_amount)<0)return J({error:'Amount negative nahi ho sakta'},400);const gt=num(b.total_amount)>0?gstFromTotal(num(b.total_amount),num(b.gst_rate),b.inter_state):null,g=gt||gst(num(b.taxable),num(b.gst_rate),b.inter_state);await db.prepare('INSERT INTO munshi_sales(user_id,customer,phone,model,qty,taxable,gst_rate,cgst,sgst,igst,total,received,payment_method,hsn,bill_no,party_gstin,date,bill_photo,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(u.id,b.customer,b.phone||'',b.model,qty,gt?gt.taxable:num(b.taxable),num(b.gst_rate),g.cgst,g.sgst,g.igst,g.total,num(b.received),b.payment_method||'Cash',b.hsn||'',b.bill_no||'',b.party_gstin||'',b.date||today(),(b.bill_photo||'').slice(0,1500000),now()).run();await recomputeLedger(db,u.id);await log(db,u.id,'sale',b.customer+' '+b.model)}return J({sales:(await db.prepare('SELECT id,customer,phone,model,qty,taxable,gst_rate,cgst,sgst,igst,total,received,payment_method,hsn,bill_no,party_gstin,date,(bill_photo<>\'\') AS has_photo FROM munshi_sales WHERE user_id=? ORDER BY date DESC,id DESC').bind(u.id).all()).results})}
 if(p==='/api/expenses'){if(req.method==='POST'){const b=await bodyJson(req);await db.prepare('INSERT INTO munshi_expenses(user_id,category,amount,payment_method,note,date,slip_photo,created_at) VALUES(?,?,?,?,?,?,?,?)').bind(u.id,b.category,num(b.amount),b.payment_method||'Cash',b.note||'',b.date||today(),(b.slip_photo||'').slice(0,1500000),now()).run();await log(db,u.id,'expense',b.category)}return J({expenses:(await db.prepare('SELECT id,category,amount,payment_method,note,date,(slip_photo<>\'\') AS has_photo FROM munshi_expenses WHERE user_id=? ORDER BY date DESC,id DESC').bind(u.id).all()).results})}
 const cm=p.match(/^\/api\/(purchases|sales|expenses|manufacturers)\/(\d+)$/);
 if(cm&&(req.method==='PUT'||req.method==='DELETE')){const kind=cm[1],id=+cm[2],tbl='munshi_'+kind;
  const row=await db.prepare(`SELECT * FROM ${tbl} WHERE id=? AND user_id=?`).bind(id,u.id).first();if(!row)return J({error:'Not found'},404);
  if(req.method==='DELETE'){await db.prepare(`DELETE FROM ${tbl} WHERE id=? AND user_id=?`).bind(id,u.id).run();if(kind==='purchases'||kind==='sales')await recomputeLedger(db,u.id);await log(db,u.id,'delete_'+kind.slice(0,-1),String(id));return J({ok:true,deleted:id})}
  const b=await bodyJson(req);
  if(kind==='manufacturers'){if(!b.name)return J({error:'Name required'},400);await db.prepare('UPDATE munshi_manufacturers SET name=?,phone=?,gstin=? WHERE id=? AND user_id=?').bind(b.name,b.phone||'',b.gstin||'',id,u.id).run();if(b.name!==row.name)await db.prepare('UPDATE munshi_purchases SET manufacturer=? WHERE user_id=? AND manufacturer=?').bind(b.name,u.id,row.name).run()}
  else if(kind==='purchases'){const qty=validQty(b,null);if(!String(b.model||'').trim())return J({error:'Model likho pehle'},400);if(qty===null)return J({error:'Qty 0 se zyada honi chahiye'},400);if(num(b.taxable)<0)return J({error:'Amount negative nahi ho sakta'},400);const g=gst(num(b.taxable),num(b.gst_rate),b.inter_state);await db.prepare('INSERT OR IGNORE INTO munshi_manufacturers(user_id,name,created_at) VALUES(?,?,?)').bind(u.id,b.manufacturer,now()).run();await db.prepare('UPDATE munshi_purchases SET manufacturer=?,model=?,qty=?,taxable=?,gst_rate=?,cgst=?,sgst=?,igst=?,total=?,paid=?,hsn=?,bill_no=?,party_gstin=?,date=? WHERE id=? AND user_id=?').bind(b.manufacturer,b.model,qty,num(b.taxable),num(b.gst_rate),g.cgst,g.sgst,g.igst,g.total,num(b.paid),b.hsn||'',b.bill_no||'',b.party_gstin||'',b.date||row.date,id,u.id).run()}
  else if(kind==='sales'){const qty=validQty(b,1);if(!String(b.model||'').trim())return J({error:'Model likho pehle'},400);if(qty===null)return J({error:'Qty 0 se zyada honi chahiye'},400);if(num(b.taxable)<0||num(b.total_amount)<0)return J({error:'Amount negative nahi ho sakta'},400);const gt=num(b.total_amount)>0?gstFromTotal(num(b.total_amount),num(b.gst_rate),b.inter_state):null,g=gt||gst(num(b.taxable),num(b.gst_rate),b.inter_state);await db.prepare('UPDATE munshi_sales SET customer=?,phone=?,model=?,qty=?,taxable=?,gst_rate=?,cgst=?,sgst=?,igst=?,total=?,received=?,payment_method=?,hsn=?,bill_no=?,party_gstin=?,date=? WHERE id=? AND user_id=?').bind(b.customer,b.phone||'',b.model,qty,gt?gt.taxable:num(b.taxable),num(b.gst_rate),g.cgst,g.sgst,g.igst,g.total,num(b.received),b.payment_method||'Cash',b.hsn||'',b.bill_no||'',b.party_gstin||'',b.date||row.date,id,u.id).run()}
  else{await db.prepare('UPDATE munshi_expenses SET category=?,amount=?,payment_method=?,note=?,date=? WHERE id=? AND user_id=?').bind(b.category,num(b.amount),b.payment_method||'Cash',b.note||'',b.date||row.date,id,u.id).run()}
  if(kind==='purchases'||kind==='sales')await recomputeLedger(db,u.id);await log(db,u.id,'edit_'+kind.slice(0,-1),String(id));return J({ok:true})}
 if(p==='/api/support'){if(req.method==='POST'){const b=await bodyJson(req);if(!String(b.message||'').trim())return J({error:'Message likho pehle'},400);await db.prepare('INSERT INTO munshi_support(user_id,message,created_at) VALUES(?,?,?)').bind(u.id,String(b.message).slice(0,2000),now()).run();await log(db,u.id,'support','new ticket')}return J({support:(await db.prepare('SELECT * FROM munshi_support WHERE user_id=? ORDER BY id DESC LIMIT 50').bind(u.id).all()).results})}
 if(p==='/api/bill-photo'){const t=url.searchParams.get('type'),id=+url.searchParams.get('id');const tbl=t==='sale'?'munshi_sales':t==='expense'?'munshi_expenses':'munshi_purchases',col=t==='expense'?'slip_photo':'bill_photo';const r=await db.prepare(`SELECT ${col} AS photo FROM ${tbl} WHERE id=? AND user_id=?`).bind(id,u.id).first();return r?J({photo:r.photo}):J({error:'Not found'},404)}
  if(p==='/api/inventory-ledger'){
   const counts=await Promise.all([db.prepare('SELECT COUNT(*) c FROM munshi_purchases WHERE user_id=?').bind(u.id).first(),db.prepare('SELECT COUNT(*) c FROM munshi_sales WHERE user_id=?').bind(u.id).first()]);
   await ensureLedger(db,u.id,counts[0].c,counts[1].c);
   if(req.method==='POST'){const b=await bodyJson(req);const type=String(b.type||'');
    if(!LEDGER_MANUAL.includes(type))return J({error:'Type galat hai: opening, sales_return, purchase_return, damage ya adjustment'},400);
    if(!String(b.model||'').trim())return J({error:'Model likho pehle'},400);
    const q=num(b.qty);
    if(type==='adjustment'?(q===0):(q<=0))return J({error:type==='adjustment'?'Adjustment qty 0 nahi ho sakti (+ ya - daalo)':'Qty 0 se zyada honi chahiye'},400);
    const hasCost=b.unit_cost!==undefined&&b.unit_cost!==''&&b.unit_cost!==null;
    if(type==='opening'&&!hasCost)return J({error:'Opening stock ka per-unit cost daalo (₹0 bhi chalega agar free mila tha)'},400);
    if(hasCost&&num(b.unit_cost)<0)return J({error:'Unit cost negative nahi ho sakta'},400);
    if(num(b.amount)<0)return J({error:'Amount negative nahi ho sakta'},400);
    if(type==='sales_return'&&(b.amount===undefined||b.amount===''||b.amount===null))return J({error:'Customer return ka amount (GST ke bina) daalo, warna profit zyada dikhega'},400);
    const date=b.date||today();if(!/^\d{4}-\d{2}-\d{2}$/.test(date))return J({error:'Date format YYYY-MM-DD rakho'},400);
    const qd=(type==='purchase_return'||type==='damage')?-Math.abs(q):(type==='adjustment'?q:Math.abs(q));
    const ins=await db.prepare("INSERT INTO munshi_inventory_ledger(user_id,model,type,qty_delta,given_unit_cost,amount,ref_type,date,note,created_at) VALUES(?,?,?,?,?,?,'manual',?,?,?)").bind(u.id,String(b.model).trim(),type,qd,hasCost?num(b.unit_cost):null,num(b.amount),date,String(b.note||'').slice(0,300),now()).run();
    await recomputeLedger(db,u.id);await log(db,u.id,'ledger_'+type,String(b.model).trim()+' '+qd);
    const row=await db.prepare('SELECT * FROM munshi_inventory_ledger WHERE id=? AND user_id=?').bind(ins.meta.last_row_id,u.id).first();
    return J({ok:true,entry:row,costing:'weighted-average'})}
   return J({costing:'weighted-average',ledger:(await db.prepare('SELECT * FROM munshi_inventory_ledger WHERE user_id=? ORDER BY seq DESC LIMIT 200').bind(u.id).all()).results})}
  const lm=p.match(/^\/api\/inventory-ledger\/(\d+)$/);
  if(lm&&req.method==='DELETE'){const row=await db.prepare("SELECT * FROM munshi_inventory_ledger WHERE id=? AND user_id=? AND ref_type='manual'").bind(+lm[1],u.id).first();if(!row)return J({error:'Not found (purchase/sale entry yahan se delete nahi hoti, bill delete karo)'},404);await db.prepare('DELETE FROM munshi_inventory_ledger WHERE id=? AND user_id=?').bind(+lm[1],u.id).run();await recomputeLedger(db,u.id);await log(db,u.id,'ledger_delete',row.type+' '+row.model);return J({ok:true,deleted:+lm[1]})}
 if(p==='/api/dashboard'||p==='/api/report'){const month=url.searchParams.get('month')||today().slice(0,7);
  const [pur,sal,exp]=await Promise.all([db.prepare("SELECT id,manufacturer,model,qty,taxable,gst_rate,cgst,sgst,igst,total,paid,hsn,bill_no,party_gstin,date,(bill_photo<>'') AS has_photo FROM munshi_purchases WHERE user_id=?").bind(u.id).all(),db.prepare("SELECT id,customer,phone,model,qty,taxable,gst_rate,cgst,sgst,igst,total,received,payment_method,hsn,bill_no,party_gstin,date,(bill_photo<>'') AS has_photo FROM munshi_sales WHERE user_id=?").bind(u.id).all(),db.prepare("SELECT id,category,amount,payment_method,note,date,(slip_photo<>'') AS has_photo FROM munshi_expenses WHERE user_id=?").bind(u.id).all()]).then(a=>a.map(x=>x.results));
  // Stock qty/value + COGS come from the inventory ledger (weighted-average
  // cost), NOT from monthly purchases. Legacy rows backfill on first read.
  await ensureLedger(db,u.id,pur.length,sal.length);
  const ledger=(await db.prepare('SELECT * FROM munshi_inventory_ledger WHERE user_id=? ORDER BY seq').bind(u.id).all()).results;
  const stock={},stockVal={},closing={};
  ledger.forEach(x=>{stock[x.model]=x.balance_qty;stockVal[x.model]=x.balance_value;if(String(x.date).slice(0,7)<=month)closing[x.model]={qty:x.balance_qty,value:x.balance_value}});
  const inM=x=>String(x.date).startsWith(month),pm=pur.filter(inM),sm=sal.filter(inM),em=exp.filter(inM),lm=ledger.filter(inM);
  const sum=(a,k)=>+a.reduce((s,x)=>s+(x[k]||0),0).toFixed(2);
  const duesC={},duesM={};sal.forEach(x=>{if(x.total>x.received)duesC[x.customer]=(duesC[x.customer]||0)+(x.total-x.received)});pur.forEach(x=>{if(x.total>x.paid)duesM[x.manufacturer]=(duesM[x.manufacturer]||0)+(x.total-x.paid)});
  const receivedBy={};sm.forEach(x=>receivedBy[x.customer]=(receivedBy[x.customer]||0)+x.received);
  // COGS = cost of units sold this month (sale issues minus sales returns
  // back into stock), at weighted-average cost. GST stays out of profit:
  // revenue and cost are both taxable (ex-GST) values.
  const cogs=r2(-lm.filter(x=>x.type==='sale'||x.type==='sales_return').reduce((a,x)=>a+x.value_delta,0));
  const revenueTaxable=r2(sum(sm,'taxable')-lm.filter(x=>x.type==='sales_return').reduce((a,x)=>a+(x.amount||0),0));
  const grossProfit=r2(revenueTaxable-cogs);
  const inventoryNet=r2(lm.filter(x=>x.type==='damage'||x.type==='adjustment').reduce((a,x)=>a+x.value_delta,0));
  const inventoryLoss=r2(-inventoryNet);
  const operatingProfit=r2(grossProfit-sum(em,'amount')+inventoryNet);
  // Cash flow is separate from profit: actual cash in minus cash out
  // (GST collected/paid is cash, so it belongs here, not in profit).
  const cashflowMonth=r2(sum(sm,'received')-sum(pm,'paid')-sum(em,'amount'));
  const closingQty=r2(Object.values(closing).reduce((a,x)=>a+x.qty,0)),closingValue=r2(Object.values(closing).reduce((a,x)=>a+x.value,0));
  const stockValueTotal=r2(Object.values(stockVal).reduce((a,x)=>a+x,0));
  const costMissing=lm.filter(x=>x.type==='sale'&&!x.cost_known).length;
  const returnsInMonth=lm.filter(x=>x.type==='sales_return'||x.type==='purchase_return').length;
  
  const ai=(()=>{const dp=x=>{const d=new Date(String(x||'')+'T00:00:00');return isNaN(d)?null:d};const nowD=new Date();const daysAgo=x=>{const d=dp(x);return d?Math.floor((nowD-d)/864e5):9999};
  const daily=[];for(let i=6;i>=0;i--){const d=new Date(nowD.getTime()-i*864e5);const iso=d.toISOString().slice(0,10);daily.push({date:iso,sale:+sal.filter(x=>x.date===iso).reduce((a,x)=>a+x.total,0).toFixed(2),qty:sal.filter(x=>x.date===iso).reduce((a,x)=>a+x.qty,0)})}
  const sold30={},lastSale={};sal.forEach(x=>{if(daysAgo(x.date)<=30)sold30[x.model]=(sold30[x.model]||0)+x.qty;if(!lastSale[x.model]||x.date>lastSale[x.model])lastSale[x.model]=x.date});
  const models=Object.entries(stock).map(([model,qty])=>{const avg=qty>0?(stockVal[model]||0)/qty:0;const s30=sold30[model]||0;const cover=s30>0?Math.round(qty/(s30/30)):null;return{model,qty,sold_30d:s30,last_sale:lastSale[model]||'',days_since_sale:lastSale[model]?daysAgo(lastSale[model]):null,cover_days:cover,avg_cost:r2(avg),stock_value:r2(stockVal[model]||0)}});
  const low=models.filter(x=>x.qty>0&&x.qty<=2),negative=models.filter(x=>x.qty<0),slow=models.filter(x=>x.qty>0&&(x.days_since_sale===null||x.days_since_sale>45));
  const reorder=models.filter(x=>x.qty>=0&&((x.sold_30d>0&&x.cover_days!==null&&x.cover_days<21)||x.qty===0&&x.sold_30d>0)).map(x=>({...x,suggest_qty:Math.max(1,Math.ceil(x.sold_30d/2)-x.qty)}));
  const dueMap={};sal.forEach(x=>{const due=+(x.total-x.received).toFixed(2);if(due>0){const c=dueMap[x.customer]||{customer:x.customer,amount:0,phone:'',oldest:x.date,bills:0};c.amount=+(c.amount+due).toFixed(2);c.bills++;if(x.phone)c.phone=x.phone;if(x.date<c.oldest)c.oldest=x.date;dueMap[x.customer]=c}});
  const reminders=Object.values(dueMap).map(x=>({...x,days:daysAgo(x.oldest),message:'Namaste '+x.customer+', your pending amount is ₹'+x.amount.toLocaleString('en-IN')+'. Please pay at your convenience. Thank you — '+(u.firm_name||'NM Enterprises')})).sort((a,b)=>b.amount-a.amount);
  const mfrDues=Object.entries(duesM).map(([name,amount])=>({name,amount:+amount.toFixed(2)})).sort((a,b)=>b.amount-a.amount);
  const gstOut=+(sum(sm,'cgst')+sum(sm,'sgst')+sum(sm,'igst')).toFixed(2),gstIn=+(sum(pm,'cgst')+sum(pm,'sgst')+sum(pm,'igst')).toFixed(2);
  const saleTaxable=revenueTaxable,profit=operatingProfit;
  const collection=sum(sm,'total')>0?Math.round(sum(sm,'received')/sum(sm,'total')*100):100;
  const margin=saleTaxable>0?+(profit/saleTaxable*100).toFixed(1):0;const grossMargin=saleTaxable>0?+(grossProfit/saleTaxable*100).toFixed(1):0;
  const cashflow=cashflowMonth;
  const totalDue=reminders.reduce((a,x)=>a+x.amount,0);
  let score=100;if(totalDue>0)score-=Math.min(25,Math.round(totalDue/Math.max(sum(sm,'total'),1)*25));score-=Math.min(20,low.length*7+negative.length*15);score-=Math.min(15,slow.length*5);if(profit<0)score-=20;if(collection<70)score-=10;score=Math.max(0,Math.min(100,score));
  const alerts=[];negative.forEach(x=>alerts.push({level:'red',title:'Stock looks wrong',detail:x.model+' stock is '+x.qty+' — please check the sale/purchase entry.',view:'buy'}));
  reminders.slice(0,3).forEach(x=>alerts.push({level:x.days>30?'red':'amber',title:'Collect ₹'+x.amount.toLocaleString('en-IN')+' from '+x.customer,detail:x.bills+' bill(s) pending, oldest is '+x.days+' day(s) old.',view:'whatsapp'}));
  reorder.forEach(x=>alerts.push({level:'amber',title:x.model+' is running low',detail:'Stock '+x.qty+', sold '+x.sold_30d+' in the last 30 days. Order about '+x.suggest_qty+' more.',view:'buy'}));
  slow.forEach(x=>alerts.push({level:'amber',title:x.model+' is slow-moving',detail:'Stock '+x.qty+' (about ₹'+x.stock_value.toLocaleString('en-IN')+'), '+(x.days_since_sale===null?'no sale yet':'last sale '+x.days_since_sale+' day(s) ago')+'. Show it in offers/catalogue.',view:'sell'}));
  if(profit<0)alerts.push({level:'red',title:'Operating profit is negative this month',detail:'Operating profit ₹'+profit.toLocaleString('en-IN')+' (gross ₹'+grossProfit.toLocaleString('en-IN')+') — check expenses, damage and sale rates.',view:'expense'});
  if(costMissing)alerts.push({level:'amber',title:'Cost missing for '+costMissing+' sale(s)',detail:'Un sales se pehle stock/purchase entry nahi mili, isliye unka COGS ₹0 gina hai — profit zyada dikh sakta hai. Opening stock ya purchase entry daalo.',view:'stock'});
  if(returnsInMonth)alerts.push({level:'amber',title:'Return entry hai is month',detail:'Stock aur profit me return gin liya hai, lekin GST credit note ka hisaab CA se confirm karo — GST estimate abhi bills par hai.',view:'report'});
  if(!alerts.length)alerts.push({level:'green',title:'Everything looks fine',detail:'No big problem found in dues, stock or profit.',view:'home'});
  const topModel=models.slice().sort((a,b)=>b.sold_30d-a.sold_30d)[0]||null;
  const summary='Naiyer AI summary ('+month+') — Sale ₹'+sum(sm,'total').toLocaleString('en-IN')+' (without GST ₹'+revenueTaxable.toLocaleString('en-IN')+'), COGS ₹'+cogs.toLocaleString('en-IN')+', Gross profit ₹'+grossProfit.toLocaleString('en-IN')+', Operating profit ₹'+profit.toLocaleString('en-IN')+', Cashflow ₹'+cashflow.toLocaleString('en-IN')+', Received ₹'+sum(sm,'received').toLocaleString('en-IN')+', Customer dues ₹'+totalDue.toLocaleString('en-IN')+', Stock '+Object.values(stock).reduce((a,b)=>a+b,0)+' (value ₹'+stockValueTotal.toLocaleString('en-IN')+'), estimated GST payable ₹'+Math.max(gstOut-gstIn,0).toLocaleString('en-IN')+' (confirm with your CA).';
  return{score,daily_sales:daily,models,low_stock:low,negative_stock:negative,slow_stock:slow,reorder,reminders,manufacturer_dues_list:mfrDues,gst:{output:gstOut,input:gstIn,net_payable_estimate:+(gstOut-gstIn).toFixed(2)},collection_percent:collection,profit_margin_percent:margin,gross_margin_percent:grossMargin,cashflow,revenue_taxable:revenueTaxable,cogs,gross_profit:grossProfit,operating_profit:operatingProfit,inventory_loss:inventoryLoss,closing_stock_qty:closingQty,closing_stock_value:closingValue,stock_value:stockValueTotal,costing:'weighted-average',cogs_incomplete:costMissing>0,total_customer_due:totalDue,top_model:topModel,alerts,summary,note:'Naiyer AI works from your own data. WhatsApp messages are ready for you — you tap send, nothing is sent automatically.'}})();
  return J({month,ai,stock,stock_value:stockValueTotal,costing:'weighted-average',inventory_ledger:ledger.slice(-50).reverse(),stock_left:r2(Object.values(stock).reduce((a,b)=>a+b,0)),purchases:pm,sales:sm,expenses:em,totals:{purchase:sum(pm,'total'),purchase_taxable:sum(pm,'taxable'),sale:sum(sm,'total'),revenue_taxable:revenueTaxable,cogs,gross_profit:grossProfit,operating_profit:operatingProfit,inventory_loss:inventoryLoss,cashflow:cashflowMonth,closing_stock_qty:closingQty,closing_stock_value:closingValue,received:sum(sm,'received'),paid:sum(pm,'paid'),expense:sum(em,'amount'),cgst:r2(sum(pm,'cgst')+sum(sm,'cgst')),sgst:r2(sum(pm,'sgst')+sum(sm,'sgst')),igst:r2(sum(pm,'igst')+sum(sm,'igst')),profit:operatingProfit},customer_dues:duesC,manufacturer_dues:duesM,received_by:receivedBy,firm:pub(u)})}
 if(p==='/api/activity')return J({activity:(await db.prepare('SELECT action,detail,created_at FROM munshi_activity_log WHERE user_id=? ORDER BY id DESC LIMIT 100').bind(u.id).all()).results});
 if(p==='/api/backup'){const t=async q=>(await db.prepare(q).bind(u.id).all()).results;return J({firm:pub(u),manufacturers:await t('SELECT * FROM munshi_manufacturers WHERE user_id=?'),purchases:await t('SELECT * FROM munshi_purchases WHERE user_id=?'),sales:await t('SELECT * FROM munshi_sales WHERE user_id=?'),expenses:await t('SELECT * FROM munshi_expenses WHERE user_id=?'),inventory_ledger:await t('SELECT * FROM munshi_inventory_ledger WHERE user_id=? ORDER BY seq')})}
 return J({error:'Not found'},404);
}
const PAGE=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Naiyer AI — Retailer</title><link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#0e7c72"><style>
:root{--bg:#f4f6f1;--paper:#fffdf8;--ink:#16233f;--mut:#5d6b82;--line:#e3e8dc;--teal:#0e7c72;--teal2:#12a594;--coral:#ff6a4d;--coral2:#ff8a5c;--violet:#6d5df6;--violet2:#9b7bff;--sun:#ffc53d;--mint:#dff3ec;--peach:#ffe7dc;--lav:#e9e5ff;--spring:cubic-bezier(.22,1.36,.36,1);--ease:cubic-bezier(.22,1,.36,1)}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:radial-gradient(700px 420px at 90% -5%,#ffe7dc 0,transparent 60%),radial-gradient(650px 420px at -10% 20%,#dff3ec 0,transparent 55%),var(--bg);color:var(--ink);line-height:1.5;overflow-x:hidden}
#splash{position:fixed;inset:0;background:linear-gradient(160deg,#fffdf8,#dff3ec 55%,#e9e5ff);display:flex;flex-direction:column;align-items:center;justify-content:center;z-index:200;transition:opacity .5s}
.face{width:104px;height:104px;border-radius:32px;background:linear-gradient(145deg,var(--teal2),var(--teal) 50%,var(--violet));display:flex;align-items:center;justify-content:center;font-size:48px;color:#fff;box-shadow:0 24px 48px rgba(14,124,114,.32),inset 0 2px 0 #ffffff66;transform:perspective(600px) rotateX(8deg) rotateY(-8deg)}
header{position:sticky;top:0;background:rgba(255,253,248,.92);backdrop-filter:blur(14px);border-bottom:1px solid var(--line);padding:11px 14px;display:flex;gap:10px;align-items:center;z-index:60}
button{background:linear-gradient(145deg,var(--coral2),var(--coral));color:#fff;border:0;border-radius:99px;padding:12px 18px;font-weight:800;cursor:pointer;box-shadow:0 10px 24px rgba(255,106,77,.28);transition:transform .35s var(--spring),box-shadow .35s;font:inherit}
button:active{transform:scale(.96)}button.ghost{background:#fff;color:var(--teal);border:1.5px solid var(--line);box-shadow:0 6px 16px rgba(22,35,63,.06)}
input,select,textarea{width:100%;padding:13px 14px;border:1.5px solid var(--line);border-radius:14px;margin:5px 0 12px;background:#fff;font:inherit;color:var(--ink)}input:focus,select:focus{outline:2px solid var(--teal2);border-color:transparent}
label{font-size:13px;font-weight:700;color:var(--mut)}
.card{background:var(--paper);border:1px solid var(--line);border-radius:26px;padding:20px;margin:14px;box-shadow:0 18px 40px rgba(22,35,63,.08),inset 0 1px 0 #fff;animation:rise .6s var(--ease) both}
@keyframes rise{from{opacity:0;transform:translateY(18px) scale(.98)}to{opacity:1;transform:none}}
.big{font-size:42px;font-weight:900;color:var(--teal);letter-spacing:-1px}.grid{display:grid;grid-template-columns:1fr 1fr;gap:4px}.grid .card{margin:7px}
.hero{background:linear-gradient(150deg,var(--teal2),var(--teal) 55%,#0a5f58);color:#fff;border:0;position:relative;overflow:hidden;box-shadow:0 28px 56px rgba(14,124,114,.32)}
.hero:before{content:"";position:absolute;width:280px;height:280px;border-radius:50%;background:radial-gradient(circle,#ffffff33,transparent 65%);right:-90px;top:-110px}.hero .big{color:#fff}.hero .muted{color:#d7f3ec}
.ai-card{background:linear-gradient(150deg,var(--violet2),var(--violet) 60%,#4c3fd6);color:#fff;border:0;box-shadow:0 28px 56px rgba(109,93,246,.34);cursor:pointer}.ai-card .muted{color:#e6e1ff}
.stat{border-radius:24px;padding:18px;margin:7px;border:1px solid var(--line);box-shadow:0 16px 34px rgba(22,35,63,.08)}.stat b{font-size:25px;display:block;letter-spacing:-.5px}.s-mint{background:var(--mint)}.s-peach{background:var(--peach)}.s-lav{background:var(--lav)}.s-sun{background:#fff3d6}
.quick{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:14px}.quick button{background:#fff;color:var(--ink);border:1px solid var(--line);border-radius:20px;padding:16px 4px;box-shadow:0 14px 30px rgba(22,35,63,.08);font-size:13px}.quick span{display:block;font-size:24px;margin-bottom:5px}
.chart{display:flex;align-items:flex-end;gap:8px;height:120px;padding-top:14px}.bar{flex:1;border-radius:12px 12px 5px 5px;background:linear-gradient(180deg,var(--teal2),var(--teal));min-height:6px;position:relative;box-shadow:0 10px 20px rgba(14,124,114,.22)}.bar.hot{background:linear-gradient(180deg,var(--coral2),var(--coral))}.bar i{position:absolute;left:50%;transform:translateX(-50%);bottom:-22px;font-style:normal;font-size:10px;color:var(--mut)}
.alert{border-radius:18px;padding:14px 16px;margin:10px 0;border:1px solid var(--line);background:#fff}.alert.red{background:#fff0ec;border-color:#ffc9bb}.alert.amber{background:#fff7e0;border-color:#ffe1a1}.alert.green{background:var(--mint);border-color:#bfe6da}
.score{width:92px;height:92px;border-radius:50%;display:grid;place-items:center;background:conic-gradient(var(--teal2) calc(var(--p)*1%),#e9e5ff 0);flex:none}.score div{width:74px;height:74px;border-radius:50%;background:#fff;display:grid;place-items:center;font-weight:900;font-size:22px;color:var(--teal)}
#drawer{position:fixed;left:-300px;top:0;bottom:0;width:282px;background:var(--paper);z-index:120;transition:transform .55s var(--ease);padding:24px 18px;box-shadow:24px 0 60px rgba(22,35,63,.16);overflow:auto}
#drawer.open{transform:translateX(300px)}#drawer button{display:block;width:100%;text-align:left;background:none;color:var(--mut);padding:13px 14px;border-radius:14px;box-shadow:none;font-weight:700}#drawer button:hover{background:var(--mint);color:var(--teal)}
#scrim{position:fixed;inset:0;background:rgba(22,35,63,.45);backdrop-filter:blur(3px);z-index:110;opacity:0;pointer-events:none;transition:.35s}#scrim.show{opacity:1;pointer-events:auto}
main{max-width:920px;margin:auto;padding-bottom:110px}.muted{color:var(--mut)}.row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid #eef1e7;flex-wrap:wrap}
#bottomnav{position:fixed;left:12px;right:12px;bottom:calc(12px + env(safe-area-inset-bottom));z-index:90;background:rgba(255,253,248,.94);backdrop-filter:blur(16px);border:1px solid var(--line);border-radius:26px;display:grid;grid-template-columns:repeat(4,1fr);padding:8px;box-shadow:0 24px 52px rgba(22,35,63,.18)}
#bottomnav .navind{position:absolute;top:8px;bottom:8px;left:8px;width:calc((100% - 16px)/4);background:var(--mint);border-radius:18px;transition:transform .55s var(--spring),opacity .3s;pointer-events:none}#bottomnav button{position:relative;z-index:1;background:none;color:var(--mut);box-shadow:none;border-radius:18px;padding:8px 2px;font-size:12px;font-weight:700;transition:color .3s,transform .45s var(--spring)}#bottomnav button span{display:block;font-size:20px;transition:transform .45s var(--spring)}#bottomnav button.active{color:var(--teal)}#bottomnav button.active span{transform:scale(1.18) translateY(-1px)}
#aiSheet{position:fixed;inset:0;z-index:130;background:rgba(22,35,63,.5);backdrop-filter:blur(4px);display:none;align-items:flex-end}#aiSheet.show{display:flex}
#aiPanel{background:var(--paper);width:100%;max-height:88vh;overflow:auto;border-radius:30px 30px 0 0;padding:22px 18px calc(24px + env(safe-area-inset-bottom));animation:sheet .5s var(--spring) both}@keyframes sheet{from{transform:translateY(60px);opacity:0}to{transform:none;opacity:1}}
.tilt{transform-style:preserve-3d;will-change:transform}
@media(min-width:900px){#drawer{left:0;transform:none}main{margin-left:300px}header{margin-left:282px}#bottomnav{display:none!important}.grid{grid-template-columns:repeat(4,1fr)}}

.bigactions{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:14px 14px 4px}
.bigbtn{padding:24px 10px;border-radius:26px;font-size:19px;line-height:1.25;transition:transform .45s var(--spring),box-shadow .45s}
.bigbtn span{display:block;font-size:30px;margin-bottom:6px;transition:transform .45s var(--spring)}
.bigbtn:active{transform:scale(.95)}.bigbtn:active span{transform:scale(1.15)}
.bigbtn.coral{background:linear-gradient(150deg,var(--coral2),var(--coral) 60%,#e84e2e);box-shadow:0 22px 44px rgba(255,106,77,.36)}
.bigbtn.teal{background:linear-gradient(150deg,var(--teal2),var(--teal) 60%,#0a5f58);box-shadow:0 22px 44px rgba(14,124,114,.36)}
main>.card:nth-child(2){animation-delay:.06s}main>.card:nth-child(3){animation-delay:.12s}main>.card:nth-child(4){animation-delay:.18s}main>.card:nth-child(5){animation-delay:.24s}main>.card:nth-child(6){animation-delay:.3s}
.card,.stat{transition:transform .5s var(--spring),box-shadow .5s}
@media(hover:hover){.card:hover,.stat:hover{transform:translateY(-3px) scale(1.008)}}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0 10px}
.chip{background:#fff;color:var(--ink);border:1.5px solid var(--line);border-radius:99px;padding:10px 14px;font-size:14px;box-shadow:0 6px 16px rgba(22,35,63,.06);transition:transform .4s var(--spring),background .25s,color .25s}
.chip:active{transform:scale(.93)}.chip.sel{background:var(--teal);color:#fff;border-color:var(--teal);transform:scale(1.05)}
.chip.low{border-color:#ffb59f;color:#c93a1e}.chip small{opacity:.75;font-weight:700}
.liveline{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;background:var(--mint);border:1px solid #bfe6da;border-radius:20px;padding:14px;margin:10px 0;text-align:center;animation:rise .5s var(--spring) both}
.liveline small{display:block;color:var(--mut);font-weight:700}.liveline b{font-size:20px;letter-spacing:-.4px}
.liveline .bal b{color:#c93a1e}
details.more{border:1.5px dashed var(--line);border-radius:18px;padding:12px 14px;margin:12px 0;background:#fff}
details.more summary{font-weight:800;color:var(--teal);cursor:pointer;padding:4px 0;list-style:none}
details.more summary::-webkit-details-marker{display:none}
details.more[open] summary{margin-bottom:8px}
.lowstrip{border-radius:20px;padding:6px 16px;margin:12px 14px;border:1.5px solid;animation:rise .55s var(--spring) both}
.lowstrip.red{background:#fff0ec;border-color:#ffb59f}.lowstrip.amber{background:#fff7e0;border-color:#ffe1a1}
.lowrow{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:11px 0;border-bottom:1px solid rgba(22,35,63,.07);cursor:pointer;font-weight:700}
.lowrow:last-child{border-bottom:0}.lowrow:active{transform:scale(.985)}
.qtybadge{border-radius:99px;padding:3px 11px;font-size:12.5px;font-weight:900;background:#fff}
.qtybadge.red{background:#ffe0d6;color:#b02e12}.qtybadge.amber{background:#ffedb8;color:#8a6100}.qtybadge.ok{background:var(--mint);color:var(--teal)}
.stockrow{cursor:pointer;transition:transform .4s var(--spring)}.stockrow:active{transform:scale(.985)}
.skel{border-radius:26px;margin:14px;padding:20px;background:var(--paper);border:1px solid var(--line)}
.skel div{height:18px;border-radius:9px;margin:12px 0;background:linear-gradient(100deg,#eef1e7 40%,#fff 50%,#eef1e7 60%);background-size:200% 100%;animation:shimmer 1.15s infinite linear}
@keyframes shimmer{from{background-position:180% 0}to{background-position:-20% 0}}
.spinner{width:34px;height:34px;border-radius:50%;border:4px solid var(--mint);border-top-color:var(--teal);animation:spin .8s linear infinite;margin:14px auto}
@keyframes spin{to{transform:rotate(360deg)}}
.actioncard{display:flex;gap:12px;align-items:center;background:#fff;border:1px solid var(--line);border-radius:20px;padding:15px 16px;margin:10px 0;box-shadow:0 12px 28px rgba(22,35,63,.07);animation:rise .55s var(--spring) both}
.actioncard .ic{font-size:26px;flex:none}.actioncard b{display:block}
.scorewords{font-size:23px;font-weight:900;letter-spacing:-.4px;line-height:1.25}
.success{background:var(--mint);border:1.5px solid #9fd8c6;border-radius:22px;padding:18px;margin:12px 0;animation:pop .55s var(--spring) both}
@keyframes pop{from{opacity:0;transform:scale(.92)}to{opacity:1;transform:scale(1)}}
.wabtn{background:linear-gradient(150deg,#25c05e,#128c4a)!important;box-shadow:0 16px 34px rgba(18,140,74,.32)!important}
@media(prefers-reduced-motion:reduce){*{animation-duration:.01s!important;transition-duration:.01s!important}}
@media(max-width:560px){.grid{grid-template-columns:1fr 1fr}.big{font-size:34px}.card{margin:12px;padding:18px}}
</style></head><body>
<div id="splash"><div class="face">◉‿◉</div><h1>Naiyer AI</h1><p class="muted">Powered by NM Enterprises</p><div class="spinner"></div><p class="muted">Loading…</p></div>
<header><button class="ghost" onclick="toggleDrawer()">☰</button><b id="title">Naiyer AI</b><span style="flex:1"></span><select id="lang" style="width:auto;margin:0" onchange="setLang(this.value)"><option value="en">English</option><option value="hi">Hindi</option><option value="hing">Hinglish</option><option value="pa">Punjabi</option></select></header>
<nav id="drawer"><div class="face" style="width:64px;height:64px;font-size:30px">◉‿◉</div><h3>Naiyer AI</h3><div id="menu"></div></nav>
<div id="scrim" onclick="closeDrawer()"></div><main id="app"></main><nav id="bottomnav"></nav><div id="aiSheet" onclick="if(event.target===this)closeAi()"><div id="aiPanel"></div></div>
<script>setTimeout(function(){var s=document.getElementById('splash');if(s){s.style.opacity=0;setTimeout(function(){s.remove()},400)}},2500)</script>
<script>
let T=localStorage.token||'',U=null,view='home',EDIT=null,DC=null,DCt=0,MC=null,LANG=localStorage.lang||'en',locked=false,lastAct=Date.now(),PREFILL_MODEL='',LAST_BILL=null;
const L={en:{ai:'Naiyer AI',home:'Home',buy:'Stock In',sell:'Make Bill',bill:'Bill',expense:'Expense',whatsapp:'Dues',bills:'Bills',report:'Report',security:'Security',support:'Help / Support',stock:'Stock',login:'Login',register:'Create account',makeBill:'Make Bill',stockIn:'Stock In',customer:'Customer name',model:'Model',totalAmt:'Total amount ₹',received:'Received ₹',balance:'Balance',moreDetails:'More details',saveBill:'Save Bill',lowStock:'Low stock',toCollect:'To collect',toPay:'To pay',stockLeft:'Stock left',grossProfit:'Gross profit',operatingProfit:'Operating profit',cashflow:'Cashflow',stockValue:'Stock value'},
hi:{ai:'मुंशी AI',home:'होम',buy:'माल आया',sell:'बिल बनाएं',bill:'बिल',expense:'खर्च',whatsapp:'लेना-देना',bills:'बिल',report:'रिपोर्ट',security:'सुरक्षा',support:'मदद',stock:'स्टॉक',login:'लॉगिन',register:'खाता बनाएं',makeBill:'बिल बनाएं',stockIn:'माल आया',customer:'ग्राहक का नाम',model:'मॉडल',totalAmt:'कुल कीमत ₹',received:'मिला ₹',balance:'बचा',moreDetails:'और जानकारी',saveBill:'बिल सेव करें',lowStock:'कम स्टॉक',toCollect:'लेना है',toPay:'देना है',stockLeft:'बचा स्टॉक',grossProfit:'सकल लाभ',operatingProfit:'परिचालन लाभ',cashflow:'नकद प्रवाह',stockValue:'स्टॉक मूल्य'},
hing:{ai:'Naiyer AI',home:'Home',buy:'Maal Aaya',sell:'Bill Banao',bill:'Bill',expense:'Kharcha',whatsapp:'Lena-Dena',bills:'Bill',report:'Report',security:'Security',support:'Help / Support',stock:'Stock',login:'Login',register:'Account Banao',makeBill:'Bill Banao',stockIn:'Maal Aaya',customer:'Customer naam',model:'Model',totalAmt:'Kul keemat ₹',received:'Kitna mila ₹',balance:'Bacha',moreDetails:'Aur details',saveBill:'Bill Save Karo',lowStock:'Kam stock',toCollect:'Lena hai',toPay:'Dena hai',stockLeft:'Stock bacha',grossProfit:'Gross profit',operatingProfit:'Operating profit',cashflow:'Cashflow',stockValue:'Stock value'},
pa:{ai:'ਮੁਨਸ਼ੀ AI',home:'ਘਰ',buy:'ਮਾਲ ਆਇਆ',sell:'ਬਿੱਲ ਬਣਾਓ',bill:'ਬਿੱਲ',expense:'ਖਰਚ',whatsapp:'ਲੈਣ-ਦੇਣ',bills:'ਬਿੱਲ',report:'ਰਿਪੋਰਟ',security:'ਸੁਰੱਖਿਆ',support:'ਮਦਦ',stock:'ਸਟਾਕ',login:'ਲਾਗਿਨ',register:'ਖਾਤਾ ਬਣਾਓ',makeBill:'ਬਿੱਲ ਬਣਾਓ',stockIn:'ਮਾਲ ਆਇਆ',customer:'ਗਾਹਕ ਦਾ ਨਾਮ',model:'ਮਾਡਲ',totalAmt:'ਕੁੱਲ ਕੀਮਤ ₹',received:'ਮਿਲਿਆ ₹',balance:'ਬਾਕੀ',moreDetails:'ਹੋਰ ਜਾਣਕਾਰੀ',saveBill:'ਬਿੱਲ ਸੇਵ ਕਰੋ',lowStock:'ਘੱਟ ਸਟਾਕ',toCollect:'ਲੈਣਾ ਹੈ',toPay:'ਦੇਣਾ ਹੈ',stockLeft:'ਬਚਿਆ ਸਟਾਕ',grossProfit:'ਕੁੱਲ ਮੁਨਾਫ਼ਾ',operatingProfit:'ਸੰਚਾਲਨ ਮੁਨਾਫ਼ਾ',cashflow:'ਨਕਦ ਪ੍ਰਵਾਹ',stockValue:'ਸਟਾਕ ਮੁੱਲ'}};
const t=k=>(L[LANG]||L.en)[k]||L.en[k]||k, $=id=>document.getElementById(id), esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])), rs=n=>'₹'+Number(n||0).toLocaleString('en-IN');
function setLang(v){LANG=v;localStorage.lang=v;render()}
async function api(p,m='GET',b){let r;try{r=await fetch(p,{signal:AbortSignal.timeout?AbortSignal.timeout(10000):undefined,method:m,headers:{'Content-Type':'application/json',...(T?{Authorization:'Bearer '+T}:{})},body:b?JSON.stringify(b):undefined})}catch(e){throw new Error('Network problem. Internet check karke phir try karo.')}const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||('Server error '+r.status+'. Phir try karo.'));return d}
function menu(){$('menu').innerHTML=['home','sell','buy','stock','whatsapp','ai','expense','bills','report','security','support'].map(v=>'<button onclick="go(\\''+v+'\\')">'+t(v)+'</button>').join('')+'<button onclick="lock()">🔒 Lock</button><button onclick="logout()">Logout</button>'}
function skeleton(){return '<div class=skel><div style="width:45%"></div><div style="width:85%;height:52px"></div><div style="width:70%"></div><div style="width:60%"></div></div><div class=skel><div style="width:55%"></div><div style="width:90%">'+'</div></div>'}
function go(v){view=v;closeDrawer();closeAi();if(T&&!DC)$('app').innerHTML=skeleton();render()}
function sellModel(m){PREFILL_MODEL=m||'';LAST_BILL=null;go('sell')}
function countUp(){document.querySelectorAll('[data-count]').forEach(el=>{const target=parseFloat(el.dataset.count)||0,pre=el.dataset.prefix||'',t0=performance.now(),dur=750;const step=now=>{const k=Math.min(1,(now-t0)/dur),e=1-Math.pow(1-k,3);el.textContent=pre+Math.round(target*e).toLocaleString('en-IN');if(k<1)requestAnimationFrame(step)};requestAnimationFrame(step)})}
function logout(){localStorage.removeItem('token');T='';U=null;render()}
function lock(){if(U&&U.has_pin){locked=true;render()}}
setInterval(()=>{if(U&&U.has_pin&&Date.now()-lastAct>5*60e3)lock()},30000);addEventListener('click',()=>lastAct=Date.now());
async function photo(input){const f=input.files[0];if(!f)return'';try{const bmp=await createImageBitmap(f);const sc=Math.min(1,1200/Math.max(bmp.width,bmp.height));const c=document.createElement('canvas');c.width=Math.round(bmp.width*sc);c.height=Math.round(bmp.height*sc);c.getContext('2d').drawImage(bmp,0,0,c.width,c.height);return c.toDataURL('image/jpeg',0.8)}catch(e){return await new Promise(r=>{const fr=new FileReader();fr.onload=()=>r(fr.result);fr.readAsDataURL(f)})}}
async function scanBill(kind){const img=await photo($('photo'));if(!img){alert('Pehle bill photo choose karo');return}const b=$('scanbtn');b.textContent='AI padh raha hai…';try{const d=await api('/api/scan-bill','POST',{image:img});if(!d.ai){alert(d.error);return}const f=d.fields||{};const set=(id,v)=>{const el=$(id);if(el&&v!==undefined&&v!==''&&v!==0)el.value=v};
if(kind==='buy'){if(f.party_name){const sel=$('mfr');let found=[...sel.options].some(o=>o.value===f.party_name);if(found)sel.value=f.party_name;else{sel.value='__new';mfrNew();$('mfrname').value=f.party_name}}set('paid',f.paid||f.total)}else{set('cust',f.party_name);set('received',f.paid||'');set('totalamt',f.total||(f.taxable?Math.round(f.taxable*(1+(f.gst_rate||18)/100)*100)/100:''))}
set('model',f.model);set('qty',f.qty);set('taxable',f.taxable);set('rate',f.gst_rate);set('hsn',f.hsn);set('billno',f.bill_no);set('pgstin',f.party_gstin);set('date',f.date);const md=document.querySelector('details.more');if(md)md.open=true;if(kind==='sell')liveCalc();alert('AI filled it — please check before saving.')}catch(e){alert(e.message)}finally{b.textContent='🤖 AI Scan Bill'}}
function rowBtns(kind,x){return ' <button class=ghost data-k="'+kind+'" data-id="'+x.id+'" onclick="editRow(this.dataset.k,+this.dataset.id)">✏️ Edit</button> <button class=ghost style="background:#fee2e2;color:#991b1b" data-k="'+kind+'" data-id="'+x.id+'" onclick="delRow(this.dataset.k,+this.dataset.id)">🗑 Delete</button>'}
window._rows={};

function toggleDrawer(){const o=$('drawer').classList.toggle('open');$('scrim').classList.toggle('show',o)}
function closeDrawer(){$('drawer').classList.remove('open');$('scrim').classList.remove('show')}
function bottomNav(){const nav=$('bottomnav');const items=[['home','⌂','home'],['sell','₹','bill'],['stock','▦','stock'],['whatsapp','◉','whatsapp']];
 if(!T||locked){nav.style.display='none';return}
 nav.style.display='';
 if(window._navLang!==LANG||!nav.querySelector('.navind')){window._navLang=LANG;nav.innerHTML='<span class=navind></span>'+items.map(x=>'<button data-v="'+x[0]+'" onclick="go(\\''+x[0]+'\\')"><span>'+x[1]+'</span>'+t(x[2])+'</button>').join('')}
 const idx=items.findIndex(x=>x[0]===view);const ind=nav.querySelector('.navind');
 if(ind){ind.style.opacity=idx<0?'0':'1';if(idx>=0)ind.style.transform='translateX('+(idx*100)+'%)'}
 nav.querySelectorAll('button').forEach(b=>b.classList.toggle('active',b.dataset.v===view))}
function waLink(phone,msg){let n=String(phone||'').replace(/\\D/g,'');if(n.length===10)n='91'+n;return n.length>=11?'https://wa.me/'+n+'?text='+encodeURIComponent(msg):'https://api.whatsapp.com/send?text='+encodeURIComponent(msg)}
function scoreWords(a){const sc=a.score||0;if(sc>=80)return{t:'Shop is doing well',d:'Dues, stock and profit look healthy.'};if(sc>=55)return{t:'Needs a little attention',d:'A few things below need your tap today.'};return{t:'Needs attention now',d:'Please look at the actions below first.'}}
function aiHtml(d,full){const a=d.ai||{};const w=scoreWords(a);const acts=[];
 const rem=(a.reminders||[])[0],reo1=(a.reorder||[])[0],slow1=(a.slow_stock||[])[0],gstNet=Math.max((a.gst||{}).net_payable_estimate||0,0);
 if(rem)acts.push({ic:'💬',title:'Collect '+rs(rem.amount)+' from '+esc(rem.customer),detail:rem.bills+' bill(s) pending · oldest '+rem.days+' day(s) old'+(rem.phone?' · '+esc(rem.phone):' · no WhatsApp number saved'),btn:rem.phone?'<a target="_blank" href="'+waLink(rem.phone,rem.message)+'"><button class=wabtn>WhatsApp</button></a>':'<button onclick="closeAi();go(\\'whatsapp\\')">Open Dues</button>'});
 if(reo1)acts.push({ic:'📦',title:'Order more '+esc(reo1.model),detail:'Stock '+reo1.qty+' · sold '+reo1.sold_30d+' in 30 days · order about '+reo1.suggest_qty,btn:'<button onclick="closeAi();go(\\'buy\\')">'+t('stockIn')+'</button>'});
 if(slow1&&acts.length<3)acts.push({ic:'🏷️',title:'Push slow stock: '+esc(slow1.model),detail:'Stock '+slow1.qty+' (about '+rs(slow1.stock_value)+') · '+(slow1.days_since_sale===null?'no sale yet':'last sale '+slow1.days_since_sale+' day(s) ago'),btn:'<button data-m="'+esc(slow1.model)+'" onclick="closeAi();sellModel(this.dataset.m)">'+t('makeBill')+'</button>'});
 if(acts.length<3)acts.push({ic:'🧾',title:'GST estimate payable '+rs(gstNet),detail:'This month, from your bills. Confirm with your CA before filing.',btn:'<button class=ghost onclick="closeAi();go(\\'report\\')">CA Report</button>'});
 const alerts=(a.alerts||[]).filter(x=>x.level!=='green').map(x=>'<div class="alert '+esc(x.level)+'"><b>'+esc(x.title)+'</b><div class="muted">'+esc(x.detail)+'</div><button class="ghost" style="margin-top:8px" onclick="closeAi();go(\\''+esc(x.view||'home')+'\\')">Open →</button></div>').join('');
 const rems=(a.reminders||[]).map(x=>'<div class="row"><span><b>'+esc(x.customer)+'</b><br><span class="muted">'+x.bills+' bill(s) · '+x.days+' day(s) old'+(x.phone?' · '+esc(x.phone):' · no number saved')+'</span></span><span><b>'+rs(x.amount)+'</b> '+(x.phone?'<a target="_blank" href="'+waLink(x.phone,x.message)+'"><button class=wabtn>WhatsApp</button></a>':'')+'</span></div>').join('')||'<p class="muted">No customer dues. Well done!</p>';
 const reo=(a.reorder||[]).map(x=>'<div class="row"><span><b>'+esc(x.model)+'</b><br><span class="muted">Stock '+x.qty+' · sold '+x.sold_30d+' in 30 days</span></span><b>Order '+x.suggest_qty+'</b></div>').join('')||'<p class="muted">Nothing urgent to order.</p>';
 const slow=(a.slow_stock||[]).map(x=>'<div class="row"><span><b>'+esc(x.model)+'</b><br><span class="muted">'+(x.days_since_sale===null?'No sale yet':'Last sale '+x.days_since_sale+' day(s) ago')+'</span></span><b>'+x.qty+' · '+rs(x.stock_value)+'</b></div>').join('')||'<p class="muted">No slow stock found.</p>';
 return '<div><div class="muted">✦ Naiyer AI</div><div class="scorewords">'+w.t+'</div><p class="muted" style="margin:4px 0">'+w.d+'</p></div>'
 +'<h3>Today\\'s actions</h3>'+(acts.slice(0,3).map((x,i)=>'<div class=actioncard style="animation-delay:'+(i*0.08)+'s"><span class=ic>'+x.ic+'</span><span style="flex:1"><b>'+x.title+'</b><span class=muted>'+x.detail+'</span></span>'+x.btn+'</div>').join('')||'<p class=muted>All good. Nothing needs you right now.</p>')
 +'<div class="grid"><div class="stat s-mint">'+t('grossProfit')+' (month)<b>'+rs(a.gross_profit)+'</b><span class="muted">Sale without GST − cost of sold stock</span></div><div class="stat s-peach">'+t('operatingProfit')+'<b>'+rs(a.operating_profit)+'</b><span class="muted">After expenses &amp; damage</span></div><div class="stat s-lav">'+t('cashflow')+' (month)<b>'+rs(a.cashflow)+'</b><span class="muted">Cash in − cash out</span></div><div class="stat s-sun">GST estimate payable<b>'+rs(gstNet)+'</b><span class="muted">Confirm with CA</span></div></div>'
 +(full?'<h3>Alerts</h3>'+(alerts||'<p class=muted>All good.</p>')+'<h3>Customer dues — reminder ready</h3>'+rems+'<h3>Reorder list</h3>'+reo+'<h3>Slow stock</h3>'+slow+'<h3>Month summary</h3><p>'+esc(a.summary||'')+'</p><button onclick="copySummary()">Copy Summary</button> <button class="ghost" onclick="go(\\'report\\')">Open CA Report</button>':'<button style="width:100%;margin-top:14px" onclick="closeAi();go(\\'ai\\')">Open Full Naiyer AI</button>')
 +'<p class="muted" style="font-size:12.5px">'+esc(a.note||'')+' Bill photo scan is in Make Bill / Stock In; if the AI key is connected it fills details, you check before saving.</p>'}
function openAi(){if(!T)return;if(!DC){go('ai');return}$('aiPanel').innerHTML='<div style="display:flex;justify-content:space-between;align-items:center"><b>✦ Naiyer AI</b><button class="ghost" onclick="closeAi()">Close ✕</button></div>'+aiHtml(DC,false);$('aiSheet').classList.add('show')}
function closeAi(){$('aiSheet').classList.remove('show')}
async function copySummary(){try{await navigator.clipboard.writeText((DC&&DC.ai&&DC.ai.summary)||'');alert('Summary copy ho gaya')}catch(e){alert((DC&&DC.ai&&DC.ai.summary)||'')}}
addEventListener('pointermove',e=>{const el=e.target.closest&&e.target.closest('.tilt');document.querySelectorAll('.tilt').forEach(x=>{if(x!==el)x.style.transform=''});if(!el||matchMedia('(hover:none)').matches)return;const r=el.getBoundingClientRect();const x=(e.clientX-r.left)/r.width-.5,y=(e.clientY-r.top)/r.height-.5;el.style.transform='perspective(800px) rotateY('+(x*7)+'deg) rotateX('+(-y*7)+'deg) translateY(-2px)'});
function pickModel(m){const el=$('model');if(el)el.value=m;document.querySelectorAll('.chip').forEach(c=>c.classList.toggle('sel',c.dataset.m===m))}
function liveCalc(){const tot=parseFloat(($('totalamt')||{}).value)||0,rec=parseFloat(($('received')||{}).value)||0;if($('liveTotal'))$('liveTotal').textContent=rs(tot);if($('liveRec'))$('liveRec').textContent=rs(rec);if($('liveBal'))$('liveBal').textContent=rs(Math.max(tot-rec,0))}
function qtyBadge(v){return '<span class="qtybadge '+(v<=1?'red':v<=2?'amber':'ok')+'">'+v+(v<=2?' · low':'')+'</span>'}
function filterStock(q){q=String(q||'').toLowerCase();document.querySelectorAll('.stockrow').forEach(r=>r.style.display=r.dataset.m.toLowerCase().includes(q)?'':'none')}
async function render(){menu();bottomNav();$('lang').value=LANG;const app=$('app');
 if(!T){app.innerHTML='<div class=card style="max-width:420px;margin:40px auto;padding:28px;border-radius:20px;box-shadow:0 12px 40px rgba(14,124,114,.15)"><div class=face style="width:72px;height:72px;font-size:34px;margin:auto">◉‿◉</div><h2 style="text-align:center">Naiyer AI</h2><p class=muted style="text-align:center">Retailer Login · Powered by NM Enterprises</p><input id=email type=email inputmode=email autocomplete=email autocapitalize=none autocorrect=off spellcheck=false placeholder=Email><input id=pw type="password" autocomplete=current-password placeholder=Password><input id=firm placeholder="Firm name (new account)"><button onclick="login()">'+t('login')+'</button> <button class=ghost onclick="register()">'+t('register')+'</button><p class=muted>Your data stays in your own account.</p></div>';return}
 try{if(!U)U=(await api('/api/me')).user}catch(e){logout();return}
 if(locked){app.innerHTML='<div class=card><h2>🔒 PIN</h2><input id=pin type="password" inputmode=numeric placeholder=PIN><button onclick="unlock()">Unlock</button></div>';return}
 let d=DC;const fresh=DC&&Date.now()-DCt<60000;
 if(!fresh){const load=api('/api/dashboard').then(x=>{DC=x;DCt=Date.now();if(d)render();return x});
  if(!d){app.innerHTML=skeleton();try{d=await load}catch(e){app.innerHTML='<div class=card><h2>Connection problem</h2><p class=muted>'+esc(e.message)+'</p><button onclick="DC=null;render()">Try again</button> <button class=ghost onclick="logout()">Logout</button></div>';return}}}
 const day=new Date().getDate();window._rows={purchases:d.purchases,sales:d.sales,expenses:d.expenses};
 if(view==='home'){const a=d.ai||{};const daily=a.daily_sales||[];const mx=Math.max(...daily.map(x=>x.sale),1);const w=scoreWords(a);
  const lowModels=Object.entries(d.stock).filter(([k,v])=>v<=2).sort((x,y)=>x[1]-y[1]);
  const collect=Object.values(d.customer_dues).reduce((x,y)=>x+y,0),pay=Object.values(d.manufacturer_dues).reduce((x,y)=>x+y,0);
  const todaySale=daily.length?daily[daily.length-1].sale:0;
  app.innerHTML='<div style="padding:14px 16px 0"><div class="muted">Namaste, '+esc((U&&U.firm_name)||'Retailer')+'</div><div style="font-size:15px;font-weight:700">Today\\'s sale <b style="color:var(--teal)" data-count="'+todaySale+'" data-prefix="₹">₹0</b></div></div>'
  +'<div class=bigactions><button class="bigbtn coral" onclick="sellModel(\\'\\')"><span>🧾</span>'+t('makeBill')+'</button><button class="bigbtn teal" onclick="go(\\'buy\\')"><span>📦</span>'+t('stockIn')+'</button></div>'
  +(lowModels.length?'<div class="lowstrip '+(lowModels.some(x=>x[1]<=1)?'red':'amber')+'"><div style="padding-top:10px;font-weight:900">⚠ '+t('lowStock')+'</div>'+lowModels.map(([k,v])=>'<div class=lowrow data-m="'+esc(k)+'" onclick="sellModel(this.dataset.m)"><span>'+esc(k)+'</span>'+qtyBadge(v)+'</div>').join('')+'</div>':'')
  +'<div class="grid"><div class="stat s-peach stockrow" onclick="go(\\'whatsapp\\')">'+t('toCollect')+'<b data-count="'+collect+'" data-prefix="₹">₹0</b><span class=muted>'+(a.reminders?a.reminders.length:Object.keys(d.customer_dues).length)+' customer(s) →</span></div><div class="stat s-sun stockrow" onclick="go(\\'whatsapp\\')">'+t('toPay')+'<b data-count="'+pay+'" data-prefix="₹">₹0</b><span class=muted>'+Object.keys(d.manufacturer_dues).length+' manufacturer(s) →</span></div></div>'
  +'<div class="card"><div class="muted">'+t('stockLeft')+'</div><div class="big" data-count="'+d.stock_left+'">0</div>'+(Object.entries(d.stock).length?Object.entries(d.stock).map(([k,v])=>'<div class="row stockrow" data-m="'+esc(k)+'" onclick="sellModel(this.dataset.m)"><span>'+esc(k)+'</span><span>'+qtyBadge(v)+' <b style="color:var(--teal)">'+t('makeBill')+' →</b></span></div>').join(''):'<p class=muted>No stock yet. Tap '+t('stockIn')+' to add your first model.</p>')+'</div>'
  +'<div class="card ai-card" onclick="openAi()"><b style="font-size:18px">✦ Naiyer AI</b><div class="scorewords" style="margin:4px 0">'+w.t+'</div><p class="muted" style="margin:2px 0 10px">'+w.d+'</p><button style="background:#fff;color:#6d5df6;box-shadow:none">See today\\'s actions →</button></div>'
  +'<div class="grid"><div class="stat s-mint">Sale (month)<b data-count="'+d.totals.sale+'" data-prefix="₹">₹0</b></div><div class="stat s-lav">'+t('grossProfit')+' (month)<b>'+rs(d.totals.gross_profit)+'</b></div><div class="stat s-peach">'+t('operatingProfit')+'<b>'+rs(d.totals.operating_profit)+'</b></div><div class="stat s-sun">'+t('cashflow')+' (month)<b>'+rs(d.totals.cashflow)+'</b></div></div>'
  +'<div class="card"><b>Last 7 days sale</b><div class="chart">'+daily.map((x,i)=>'<div class="bar'+(i===daily.length-1?' hot':'')+'" style="height:'+Math.max(6,Math.round(x.sale/mx*92))+'px" title="'+esc(x.date)+' '+rs(x.sale)+'"><i>'+esc(x.date.slice(8))+'</i></div>').join('')+'</div><p class="muted" style="margin-top:26px">'+(a.top_model&&a.top_model.sold_30d?'Best seller: <b>'+esc(a.top_model.model)+'</b> ('+a.top_model.sold_30d+' / 30 days)':'Naiyer AI will show trends once sales come in.')+'</p></div>'
  +(day<=10?'<div class="card"><b>📄 CA / GST report is ready</b><p class="muted">Last month\\'s report for GST filing.</p><button onclick="go(\\'report\\')">Open Report</button></div>':'');
  countUp()}
 if(view==='ai')app.innerHTML='<div class="card">'+aiHtml(d,true)+'</div>';
 if(view==='buy'){if(!MC)MC=(await api('/api/manufacturers')).manufacturers;const m=MC;app.innerHTML='<div class=card><h2>'+t('buy')+'</h2><label>Manufacturer</label><select id=mfr onchange="mfrNew()"><option value="">Choose manufacturer…</option>'+m.map(x=>'<option>'+esc(x.name)+'</option>').join('')+'<option value="__new">+ New manufacturer</option></select><input id=mfrname placeholder="New manufacturer name" style="display:none"><input id=model placeholder="Model"><input id=qty type=number placeholder=Qty><input id=taxable type=number placeholder="Amount before GST ₹"><input id=rate type=number placeholder="GST rate %" value=18><label><input type=checkbox id=inter style="width:auto"> Other state (IGST)</label><input id=paid type=number placeholder="Paid ₹"><input id=hsn placeholder="HSN code"><input id=billno placeholder="Bill number"><input id=pgstin placeholder="Manufacturer GSTIN"><input id=date type=date><label>Bill photo</label><input id=photo type=file accept="image/*"><button class=ghost id=scanbtn onclick="scanBill(\\'buy\\')">🤖 AI Scan Bill</button> <button onclick="saveBuy()">Save Purchase</button></div><div class=card>'+d.purchases.map(x=>'<div class=row><span>'+esc(x.manufacturer)+' · '+esc(x.model)+' ×'+x.qty+'</span><b>'+rs(x.total)+'</b>'+rowBtns('purchases',x)+'</div>').join('')+'</div><div class=card><h3>Manufacturers</h3><p class=muted>Galat naam ho to Edit karo. Delete se purani purchase nahi hategi.</p>'+m.map(x=>'<div class=row><span>'+esc(x.name)+'</span>'+rowBtns('manufacturers',x)+'</div>').join('')+'</div>'}
 if(view==='sell'){const models=Object.entries(d.stock);const todayIso=new Date().toISOString().slice(0,10);
  const last=LAST_BILL?'<div class=success><b>✓ Bill saved</b><div class=muted>'+esc(LAST_BILL.customer)+' · '+esc(LAST_BILL.model)+' · Total '+rs(LAST_BILL.total)+' · Received '+rs(LAST_BILL.received)+' · Balance '+rs(Math.max(LAST_BILL.total-LAST_BILL.received,0))+'</div><div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap"><a target="_blank" href="'+waLink(LAST_BILL.phone,LAST_BILL.msg)+'"><button class=wabtn>💬 WhatsApp Bill Bhejo</button></a><button class=ghost onclick="LAST_BILL=null;render()">Make Another Bill</button><button class=ghost onclick="LAST_BILL=null;go(\\'home\\')">Done</button></div></div>':'';
  app.innerHTML='<div class=card><h2>'+t('makeBill')+'</h2>'+last
  +'<label>'+t('customer')+'</label><input id=cust placeholder="'+t('customer')+'" autocomplete=off>'
  +'<label>'+t('model')+'</label>'+(models.length?'<div class=chips>'+models.map(([k,v])=>'<button type=button class="chip'+(v<=2?' low':'')+(k===PREFILL_MODEL?' sel':'')+'" data-m="'+esc(k)+'" onclick="pickModel(this.dataset.m)">'+esc(k)+' <small>×'+v+'</small></button>').join('')+'</div>':'')
  +'<input id=model placeholder="'+t('model')+'" value="'+esc(PREFILL_MODEL)+'" autocomplete=off>'
  +'<label>'+t('totalAmt')+'</label><input id=totalamt type=number inputmode=decimal placeholder="0" oninput="liveCalc()">'
  +'<label>'+t('received')+'</label><input id=received type=number inputmode=decimal placeholder="0" oninput="liveCalc()">'
  +'<div class=liveline><span><small>Total</small><b id=liveTotal>₹0</b></span><span><small>'+t('received').replace(' ₹','')+'</small><b id=liveRec>₹0</b></span><span class=bal><small>'+t('balance')+'</small><b id=liveBal>₹0</b></span></div>'
  +'<details class=more><summary>'+t('moreDetails')+' ▾</summary>'
  +'<label>WhatsApp number</label><input id=phone type=tel inputmode=tel placeholder="WhatsApp number">'
  +'<label>Qty</label><input id=qty type=number inputmode=numeric value=1>'
  +'<label>GST rate %</label><input id=rate type=number inputmode=decimal value=18 oninput="liveCalc()">'
  +'<label><input type=checkbox id=inter style="width:auto"> Other state (IGST)</label>'
  +'<label>Payment</label><select id=pm><option>Cash</option><option>UPI</option><option>Bank</option><option>Credit Card</option></select>'
  +'<label>HSN code</label><input id=hsn placeholder="HSN code">'
  +'<label>Bill number</label><input id=billno placeholder="Bill number">'
  +'<label>Customer GSTIN</label><input id=pgstin placeholder="Customer GSTIN">'
  +'<label>Date</label><input id=date type=date value="'+todayIso+'">'
  +'<label>Bill photo</label><input id=photo type=file accept="image/*">'
  +'<button class=ghost id=scanbtn onclick="scanBill(\\'sell\\')">🤖 AI Scan Bill</button></details>'
  +'<button style="width:100%;padding:16px;font-size:17px" onclick="saveSell()">'+t('saveBill')+'</button></div>'
  +'<div class=card><h3>Recent bills</h3>'+(d.sales.map(x=>'<div class=row><span>'+esc(x.customer)+' · '+esc(x.model)+' ×'+x.qty+'</span><b>'+rs(x.total)+'</b>'+rowBtns('sales',x)+'</div>').join('')||'<p class=muted>No bills yet this month.</p>')+'</div>';
  PREFILL_MODEL='';liveCalc()}
 if(view==='expense')app.innerHTML='<div class=card><h2>'+t('expense')+'</h2><select id=cat><option>Fuel</option><option>Transport</option><option>Food</option><option>Phone</option><option>Other</option></select><input id=amt type=number placeholder="Amount ₹"><select id=pm><option>Cash</option><option>UPI</option><option>Bank</option><option>Credit Card</option></select><input id=note placeholder="Note e.g. customer visit"><input id=date type=date><label>Slip photo</label><input id=photo type=file accept="image/*"><button onclick="saveExp()">Save Expense</button></div><div class=card>'+d.expenses.map(x=>'<div class=row><span>'+esc(x.category)+' · '+esc(x.payment_method)+'</span><b>'+rs(x.amount)+'</b>'+rowBtns('expenses',x)+'</div>').join('')+'</div>';
 if(view==='whatsapp'){const rems=(d.ai&&d.ai.reminders)||Object.entries(d.customer_dues).map(([k,v])=>({customer:k,amount:v,phone:'',bills:1,days:0,message:'Namaste '+k+', your pending amount is '+rs(v)+'. Please pay at your convenience. — '+(U.firm_name||'NM Enterprises')}));
  app.innerHTML='<div class=card><h2>'+t('whatsapp')+'</h2><p class=muted>One tap opens WhatsApp with the message ready. You tap send there — nothing is sent automatically.</p><h3>'+t('toCollect')+'</h3>'
  +(rems.map(x=>'<div class=row><span><b>'+esc(x.customer)+'</b><br><span class=muted>'+(x.phone?esc(x.phone):'No WhatsApp number saved — add it in More details while making the bill')+'</span></span><span><b>'+rs(x.amount)+'</b> '+(x.phone?'<a target="_blank" href="'+waLink(x.phone,x.message)+'"><button class=wabtn>WhatsApp</button></a>':'')+'</span></div>').join('')||'<p class=muted>No customer dues. Well done!</p>')
  +'<h3>'+t('toPay')+'</h3>'+(Object.entries(d.manufacturer_dues).map(([k,v])=>'<div class=row><span>'+esc(k)+'</span><b>'+rs(v)+'</b></div>').join('')||'<p class=muted>Nothing to pay.</p>')+'</div>'}
 if(view==='stock'){const entries=Object.entries(d.stock).sort((a,b)=>a[1]-b[1]);const valMap={};((d.ai&&d.ai.models)||[]).forEach(m=>valMap[m.model]=m.stock_value);
  const led=(d.inventory_ledger||[]).map(x=>'<div class=row><span>'+esc(x.date)+' · '+esc(x.type)+' · '+esc(x.model)+' '+(x.qty_delta>0?'+':'')+x.qty_delta+'<br><span class=muted>value '+(x.value_delta>0?'+':'')+rs(x.value_delta)+' · balance '+x.balance_qty+' ('+rs(x.balance_value)+')</span></span>'+(x.ref_type==='manual'?'<button class=ghost style="background:#fee2e2;color:#991b1b" onclick="delLedger('+x.id+')">🗑</button>':'')+'</div>').join('');
  app.innerHTML='<div class=card><h2>'+t('stock')+'</h2><div class=muted>'+t('stockLeft')+' · '+t('stockValue')+' '+rs(d.stock_value)+'</div><div class=big data-count="'+d.stock_left+'">0</div>'
  +'<input placeholder="Search model…" oninput="filterStock(this.value)">'
  +(entries.length?entries.map(([k,v])=>'<div class="row stockrow" data-m="'+esc(k)+'" onclick="sellModel(this.dataset.m)"><span><b>'+esc(k)+'</b>'+(v<=2?'<br><span class=muted>'+t('lowStock')+'</span>':'')+'<br><span class=muted>'+t('stockValue')+' '+rs(valMap[k])+'</span></span><span>'+qtyBadge(v)+' <b style="color:var(--teal)">'+t('makeBill')+' →</b></span></div>').join(''):'<p class=muted>No stock yet. Tap '+t('stockIn')+' to add your first model.</p>')
  +'<button style="margin-top:14px" onclick="go(\\'buy\\')">'+t('stockIn')+'</button></div>'
  +'<div class=card><h3>Stock correction / return / damage</h3><p class=muted>Opening stock, customer return, manufacturer return, damage ya ginti correction yahan daalo. Stock, cost aur profit apne aap theek ho jayega (weighted-average cost).</p>'
  +'<select id=ltype><option value="opening">Opening stock (purana stock)</option><option value="sales_return">Customer return (maal wapas aaya)</option><option value="purchase_return">Manufacturer return (maal wapas bheja)</option><option value="damage">Damage / write-off</option><option value="adjustment">Adjustment (+ zyada / − kam)</option></select>'
  +'<input id=lmodel placeholder="Model"><input id=lqty type=number inputmode=decimal placeholder="Qty (adjustment me + ya −)"><input id=lcost type=number inputmode=decimal placeholder="Per-unit cost ₹ (opening me zaroor, baaki optional)"><input id=lamount type=number inputmode=decimal placeholder="Return amount without GST ₹ (customer return me zaroor)"><input id=ldate type=date><input id=lnote placeholder="Note (optional)"><button onclick="saveLedger()">Save Stock Entry</button></div>'
  +'<div class=card><h3>Stock ledger</h3>'+(led||'<p class=muted>Abhi koi stock entry nahi hai.</p>')+'</div>';countUp()}
 if(view==='bills'){const all=[...d.purchases.map(x=>({...x,k:'purchase'})),...d.sales.map(x=>({...x,k:'sale'})),...d.expenses.map(x=>({...x,k:'expense'}))];app.innerHTML='<div class=card><h2>Bill / Slip Vault</h2><p class=muted>Photos stay safe even if paper slip is lost.</p>'+all.map(x=>'<div class=row><span>'+x.k+' · '+esc(x.date)+' · '+esc(x.model||x.category||'')+'</span>'+(x.has_photo?'<button class=ghost onclick="viewPhoto(\\''+x.k+'\\','+x.id+')">View</button>':'<span class=muted>No photo</span>')+'</div>').join('')+'<div id=ph></div></div>'}
 if(view==='report')app.innerHTML='<div class=card><h2>CA / GST Report</h2><input id=firmname placeholder="Firm name" value="'+esc(U.firm_name)+'"><input id=gstin placeholder="GST number" value="'+esc(U.gstin)+'"><input id=addr placeholder=Address value="'+esc(U.address)+'"><input id=fphone placeholder=Phone value="'+esc(U.phone)+'"><input id=caname placeholder="CA name" value="'+esc(U.ca_name)+'"><input id=cawa placeholder="CA WhatsApp" value="'+esc(U.ca_whatsapp)+'"><button onclick="saveFirm()">Save Firm Profile</button><hr><input id=month type=month value="'+d.month+'"><button onclick="pdf()">Download CA Report PDF</button> <button class=ghost onclick="waCA()">WhatsApp Summary to CA</button><div class=row><span>Sale (with GST)</span><b>'+rs(d.totals.sale)+'</b></div><div class=row><span>Revenue (without GST)</span><b>'+rs(d.totals.revenue_taxable)+'</b></div><div class=row><span>Cost of sold stock (COGS)</span><b>'+rs(d.totals.cogs)+'</b></div><div class=row><span>'+t('grossProfit')+'</span><b>'+rs(d.totals.gross_profit)+'</b></div><div class=row><span>Expenses</span><b>'+rs(d.totals.expense)+'</b></div><div class=row><span>Damage / adjustment loss</span><b>'+rs(d.totals.inventory_loss)+'</b></div><div class=row><span>'+t('operatingProfit')+'</span><b>'+rs(d.totals.operating_profit)+'</b></div><div class=row><span>'+t('cashflow')+' (cash in − out)</span><b>'+rs(d.totals.cashflow)+'</b></div><div class=row><span>Closing stock</span><b>'+d.totals.closing_stock_qty+' · '+rs(d.totals.closing_stock_value)+'</b></div><div class=row><span>Received</span><b>'+rs(d.totals.received)+'</b></div><div class=row><span>CGST / SGST / IGST</span><b>'+rs(d.totals.cgst)+' / '+rs(d.totals.sgst)+' / '+rs(d.totals.igst)+'</b></div><p class=muted>Cost weighted-average se ginta hai. GST profit me nahi ginta. Return ka GST credit note CA se confirm karo.</p></div>';
 if(view==='support'){const sup=window._sup||(window._sup=(await api('/api/support')).support);app.innerHTML='<div class=card><h2>Help / Support</h2><p class=muted>Problem likho, NM team yahin reply karegi. Reply dekhne ke liye ye page dobara kholo.</p><input id=supmsg placeholder="Apni problem likho…"><button onclick="sendSupport()">Send to NM Team</button></div><div class=card><h3>My messages</h3>'+(sup.map(x=>'<div style="padding:10px 0;border-bottom:1px solid #f1f5f9"><b>You:</b> '+esc(x.message)+'<br>'+(x.reply?'<b style="color:#0e7c72">NM Team:</b> '+esc(x.reply):'<span class=muted>Reply ka wait karo…</span>')+'</div>').join('')||'<p class=muted>No messages yet.</p>')+'</div>'}
 if(view==='security'){const a=window._act||(window._act=(await api('/api/activity')).activity);app.innerHTML='<div class=card><h2>Security</h2><input id=newpin type="password" inputmode=numeric placeholder="New PIN 4-6 digits"><button onclick="setPin()">Set PIN</button> <button class=ghost onclick="setPin(true)">Remove PIN</button><p class=muted>Auto-lock after 5 minutes.</p><button class=ghost onclick="backup()">Download Data Backup</button><h3>Activity</h3>'+a.map(x=>'<div class=row><span>'+esc(x.action)+' '+esc(x.detail)+'</span><span class=muted>'+esc(x.created_at.slice(0,10))+'</span></div>').join('')+'</div>'}
}
function authVals(){const email=$('email').value.trim().toLowerCase(),password=$('pw').value;if(!email){alert('Email daalo pehle');return null}if(!/^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$/i.test(email)){alert('Sahi email daalo');return null}if(!password){alert('Password daalo pehle');return null}return{email,password}}
async function login(){const v=authVals();if(!v)return;try{const d=await api('/api/auth/login','POST',v);T=d.token;localStorage.token=T;U=d.user;render()}catch(e){alert(e.message)}}
async function register(){const v=authVals();if(!v)return;if(v.password.length<6){alert('Password kam se kam 6 character ka rakho');return}try{const d=await api('/api/auth/register','POST',{...v,firm_name:$('firm').value.trim()});T=d.token;localStorage.token=T;U=d.user;render()}catch(e){alert(e.message)}}
async function unlock(){const d=await api('/api/pin/verify','POST',{pin:$('pin').value});if(d.ok){locked=false;render()}else alert('Wrong PIN')}
function mfrNew(){$('mfrname').style.display=$('mfr').value==='__new'?'block':'none'}
async function saveLedger(){try{await api('/api/inventory-ledger','POST',{type:$('ltype').value,model:$('lmodel').value.trim(),qty:$('lqty').value,unit_cost:$('lcost').value,amount:$('lamount').value,date:$('ldate').value,note:$('lnote').value});DC=null;alert('Stock entry save ho gayi');render()}catch(e){alert(e.message)}}
async function delLedger(id){if(!confirm('Pakka delete karna hai? Stock aur hisaab apne aap theek ho jayega.'))return;try{await api('/api/inventory-ledger/'+id,'DELETE');DC=null;render()}catch(e){alert(e.message)}}
async function delRow(kind,id){if(!confirm('Pakka delete karna hai? Stock aur hisaab apne aap theek ho jayega.'))return;await api('/api/'+kind+'/'+id,'DELETE');DC=null;MC=null;window._act=null;render()}
async function editRow(kind,id){let x=(window._rows[kind]||[]).find(r=>r.id===id);if(kind==='manufacturers'){x=(MC||[]).find(r=>r.id===id);if(!x)return;const name=prompt('Manufacturer name',x.name);if(!name)return;await api('/api/manufacturers/'+id,'PUT',{name,phone:x.phone||'',gstin:x.gstin||''});DC=null;MC=null;render();return}
 if(!x)return;EDIT={kind,id};view=kind==='purchases'?'buy':kind==='sales'?'sell':'expense';await render();
 const set=(i,v)=>{const e=$(i);if(e&&v!==undefined)e.value=v};
 if(kind==='purchases'){set('mfr',x.manufacturer);set('paid',x.paid);set('pgstin',x.party_gstin)}
 if(kind==='sales'){set('cust',x.customer);set('phone',x.phone);set('totalamt',x.total);set('received',x.received);set('pm',['Cash','UPI','Bank','Credit Card'].includes(x.payment_method)?x.payment_method:'Credit Card');set('pgstin',x.party_gstin);const md=document.querySelector('details.more');if(md)md.open=true}
 if(kind==='expenses'){set('cat',x.category);set('amt',x.amount);set('pm',['Cash','UPI','Bank','Credit Card'].includes(x.payment_method)?x.payment_method:'Credit Card');set('note',x.note)}
 set('model',x.model);pickModel(x.model||'');set('qty',x.qty);if(kind!=='sales')set('taxable',x.taxable);set('rate',x.gst_rate);set('hsn',x.hsn);set('billno',x.bill_no);set('date',x.date);if(kind==='sales')liveCalc();
 alert('Details are in the form. Fix and tap Save.')}
async function sendSupport(){const m=$('supmsg').value.trim();if(!m){alert('Message likho pehle');return}await api('/api/support','POST',{message:m});window._sup=null;alert('Bhej diya. NM team yahin reply karegi.');render()}
async function saveBuy(){const mfr=$('mfr').value==='__new'?$('mfrname').value:$('mfr').value;if(!$('model').value.trim()){alert('Model likho pehle');return}if(!(parseFloat($('qty').value)>0)){alert('Qty 0 se zyada daalo');return}try{DC=null;MC=null;await api(EDIT&&EDIT.kind==='purchases'?'/api/purchases/'+EDIT.id:'/api/purchases',EDIT&&EDIT.kind==='purchases'?'PUT':'POST',{manufacturer:mfr,model:$('model').value,qty:$('qty').value,taxable:$('taxable').value,gst_rate:$('rate').value,inter_state:$('inter').checked,paid:$('paid').value,hsn:$('hsn').value,bill_no:$('billno').value,party_gstin:$('pgstin').value,date:$('date').value,bill_photo:await photo($('photo'))});EDIT=null;go('home')}catch(e){alert(e.message)}}
async function saveSell(){const cust=$('cust').value.trim(),model=$('model').value.trim(),total=parseFloat($('totalamt').value)||0,rec=parseFloat($('received').value)||0,rate=parseFloat($('rate').value)||0;if(!cust){alert('Customer name likho pehle');return}if(!model){alert('Model choose karo pehle');return}if(total<=0){alert('Total amount daalo pehle');return}if(!(parseFloat($('qty').value)>0)){alert('Qty 0 se zyada daalo (More details me hai)');return}const taxable=rate>0?Math.round(total/(1+rate/100)*100)/100:total;const phone=$('phone').value.trim();await api(EDIT&&EDIT.kind==='sales'?'/api/sales/'+EDIT.id:'/api/sales',EDIT&&EDIT.kind==='sales'?'PUT':'POST',{customer:cust,phone,model,qty:$('qty').value||1,total_amount:total,taxable,gst_rate:rate,inter_state:$('inter').checked,received:rec,payment_method:$('pm').value,hsn:$('hsn').value,bill_no:$('billno').value,party_gstin:$('pgstin').value,date:$('date').value,bill_photo:await photo($('photo'))});EDIT=null;DC=null;LAST_BILL={customer:cust,model,total,received:rec,phone,msg:'Namaste '+cust+', your bill from '+((U&&U.firm_name)||'NM Enterprises')+': '+model+' — Total '+rs(total)+', Received '+rs(rec)+', Balance '+rs(Math.max(total-rec,0))+'. Thank you!'};render();window.scrollTo({top:0,behavior:'smooth'})}
async function saveExp(){DC=null;await api(EDIT&&EDIT.kind==='expenses'?'/api/expenses/'+EDIT.id:'/api/expenses',EDIT&&EDIT.kind==='expenses'?'PUT':'POST',{category:$('cat').value,amount:$('amt').value,payment_method:$('pm').value,note:$('note').value,date:$('date').value,slip_photo:await photo($('photo'))});EDIT=null;go('home')}
async function viewPhoto(k,id){const d=await api('/api/bill-photo?type='+k+'&id='+id);$('ph').innerHTML='<img src="'+d.photo+'" style="max-width:100%;border-radius:12px">'}
async function saveFirm(){await api('/api/firm','POST',{firm_name:$('firmname').value,gstin:$('gstin').value,address:$('addr').value,phone:$('fphone').value,ca_name:$('caname').value,ca_whatsapp:$('cawa').value});U=(await api('/api/me')).user;alert('Saved')}
async function pdf(){const m=$('month').value,d=await api('/api/report?month='+m);const w=open('','_blank');w.document.write('<title>CA Report</title><h1>'+esc(U.firm_name||'NM Enterprises')+'</h1><p>GSTIN: '+esc(U.gstin||'Not added yet')+'<br>'+esc(U.address)+'</p><h2>CA / GST Report '+m+'</h2><p>Closing stock: '+d.totals.closing_stock_qty+' (value '+rs(d.totals.closing_stock_value)+', weighted-average cost) '+JSON.stringify(d.stock)+'</p><p>Sale '+rs(d.totals.sale)+' · Revenue without GST '+rs(d.totals.revenue_taxable)+' · COGS '+rs(d.totals.cogs)+' · Gross profit '+rs(d.totals.gross_profit)+' · Expense '+rs(d.totals.expense)+' · Damage/adjustment loss '+rs(d.totals.inventory_loss)+' · Operating profit '+rs(d.totals.operating_profit)+' · Cashflow '+rs(d.totals.cashflow)+' · Received '+rs(d.totals.received)+' · Purchase '+rs(d.totals.purchase)+'</p><p>CGST '+rs(d.totals.cgst)+' SGST '+rs(d.totals.sgst)+' IGST '+rs(d.totals.igst)+'</p><h3>Received from</h3>'+Object.entries(d.received_by).map(([k,v])=>k+': '+rs(v)+'<br>').join('')+'<h3>Pending from customers</h3>'+Object.entries(d.customer_dues).map(([k,v])=>k+': '+rs(v)+'<br>').join('')+'<h3>Payable to manufacturers</h3>'+Object.entries(d.manufacturer_dues).map(([k,v])=>k+': '+rs(v)+'<br>').join(''));w.document.close();w.print()}
async function waCA(){let d;try{d=await api('/api/dashboard')}catch(e){app.innerHTML='<div class=card><h2>Connection problem</h2><p class=muted>'+esc(e.message)+'</p><button onclick="render()">Try again</button> <button class=ghost onclick="logout()">Logout</button></div>';return}open('https://wa.me/'+(U.ca_whatsapp||'').replace(/\\D/g,'')+'?text='+encodeURIComponent('CA Report '+(U.firm_name||'')+' GSTIN '+(U.gstin||'Not added')+' Sale '+rs(d.totals.sale)+' Revenue without GST '+rs(d.totals.revenue_taxable)+' COGS '+rs(d.totals.cogs)+' Gross profit '+rs(d.totals.gross_profit)+' Operating profit '+rs(d.totals.operating_profit)+' Cashflow '+rs(d.totals.cashflow)+' Closing stock value '+rs(d.totals.closing_stock_value)))}
async function setPin(remove){await api('/api/pin','POST',{pin:remove?'':$('newpin').value});U=(await api('/api/me')).user;alert('Done');render()}
async function backup(){const d=await api('/api/backup');const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(d,null,2)],{type:'application/json'}));a.download='naiyer-ai-backup.json';a.click()}
if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js');
setTimeout(()=>{const sp=$('splash');if(sp){sp.style.opacity=0;setTimeout(()=>sp.remove(),400)}},900);
render();
</script></body></html>`;
const ADMIN=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Naiyer AI — NM Admin</title><style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui;background:#f8fafc;color:#0f172a}header{background:#fff;border-bottom:1px solid #e2e8f0;padding:14px 18px;position:sticky;top:0}main{max-width:1000px;margin:auto;padding:16px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:16px;margin:14px 0;box-shadow:0 2px 10px #0f172a0d}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.num{font-size:34px;font-weight:800;color:#0e7c72}.muted{color:#64748b}
button{background:#0e7c72;color:#fff;border:0;border-radius:10px;padding:10px 14px;font-weight:600;cursor:pointer}button.ghost{background:#e0f2fe;color:#075985}input{width:100%;padding:11px;border:1px solid #cbd5e1;border-radius:10px;margin:6px 0}.row{display:flex;justify-content:space-between;gap:10px;padding:10px 0;border-bottom:1px solid #f1f5f9;flex-wrap:wrap}.badge{background:#fef3c7;color:#92400e;border-radius:99px;padding:2px 9px;font-size:12px;font-weight:700}.ok{background:#dcfce7;color:#166534}
</style></head><body><header><b>Naiyer AI — NM Admin</b> <span class="muted">NM team only · Retailer clients</span></header><main id="app"></main><script>
let T=localStorage.atoken||'',D=null;const $=id=>document.getElementById(id),esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function api(p,m,b){const r=await fetch(p,{method:m||'GET',headers:{'Content-Type':'application/json',...(T?{Authorization:'Bearer '+T}:{})},body:b?JSON.stringify(b):undefined});const d=await r.json().catch(()=>null);if(!r.ok)throw new Error((d&&d.error)||'Server error '+r.status);return d}
async function render(){const app=$('app');
 if(!T){app.innerHTML='<div class="card" style="max-width:420px;margin:40px auto"><h2>NM Team Login</h2><p class="muted">Sirf NM Enterprises team ke liye. Client login yahan nahi chalega.</p><input id="e" type="email" placeholder="Admin email" autocapitalize="none"><input id="p" type="password" placeholder="Password"><button onclick="login()" style="width:100%">Login</button></div>';return}
 try{D=await api('/api/admin/overview')}catch(e){app.innerHTML='<div class="card">'+esc(e.message)+' <button onclick="logout()">Logout</button></div>';return}
 const q=($('q')?$('q').value:'').toLowerCase();
 app.innerHTML='<div class="grid">'
 +'<div class="card"><div class="muted">Total retailer clients</div><div class="num">'+D.retailers+'</div></div>'
 +'<div class="card"><div class="muted">Support — reply pending</div><div class="num">'+D.open_support+'</div><p class="muted">Neeche Support Inbox me reply karo</p></div>'
 +'<div class="card"><div class="muted">Total users</div><div class="num">'+D.users.length+'</div></div></div>'
 +'<div class="card"><h2>💬 Support Inbox</h2><p class="muted"><b>Employee guide:</b> Client ki problem padho → Reply box me jawab likho → <b>Send Reply</b> dabao. Client ko reply uske app ke <b>Help / Support</b> page me dikhega.</p>'
 +(D.support.map(x=>'<div style="padding:12px 0;border-bottom:1px solid #f1f5f9"><b>'+esc(x.firm_name||x.email)+'</b> <span class="muted">'+esc(x.email)+' · '+esc(String(x.created_at).slice(0,10))+'</span> '+(x.status==='open'?'<span class="badge">REPLY PENDING</span>':'<span class="badge ok">REPLIED</span>')+'<p>'+esc(x.message)+'</p>'+(x.reply?'<p><b style="color:#0e7c72">NM Team:</b> '+esc(x.reply)+'</p>':'')+'<input id="rep'+x.id+'" placeholder="Reply likho…"><button onclick="reply('+x.id+')">Send Reply</button></div>').join('')||'<p class="muted">No support messages yet. Jab client Help page se likhega, yahan ayega.</p>')+'</div>'
 +'<div class="card"><h2>Retailer Clients</h2><input id="q" placeholder="Search firm name or email…" value="'+esc(q)+'" oninput="renderList()"><div id="list"></div></div>'
 +'<div class="card"><h2>Recent Activity</h2><p class="muted">Kaun kab login / kharid / bikri / delete kar raha hai.</p>'+D.activity.map(a=>'<div class="row"><span>'+esc(a.email||'')+' · '+esc(a.action)+' '+esc(a.detail||'')+'</span><span class="muted">'+esc(String(a.created_at).slice(0,16).replace('T',' '))+'</span></div>').join('')+'</div>'
 +'<button class="ghost" onclick="logout()">Logout</button>';
 renderList();}
function renderList(){const q=($('q').value||'').toLowerCase();$('list').innerHTML=D.users.filter(u=>!q||(u.email+' '+(u.firm_name||'')).toLowerCase().includes(q)).map(u=>{const st=D.stats[u.id]||{};return '<div class="row"><span><b>'+esc(u.firm_name||'(firm name nahi)')+'</b><br><span class="muted">'+esc(u.email)+' · '+esc(u.role)+' · joined '+esc(String(u.created_at).slice(0,10))+'</span></span><span class="muted">Purchases '+(st.munshi_purchases||0)+' · Sales '+(st.munshi_sales||0)+' · Expenses '+(st.munshi_expenses||0)+'</span></div>'}).join('')||'<p class="muted">No client found.</p>'}
async function reply(id){const v=$('rep'+id).value.trim();if(!v){alert('Reply likho pehle');return}await api('/api/admin/support/'+id+'/reply','POST',{reply:v});alert('Reply bhej diya. Client ko app me dikhega.');render()}
async function login(){try{const d=await api('/api/auth/login','POST',{email:$('e').value.trim().toLowerCase(),password:$('p').value});if(d.user.role!=='nm_admin'){alert('Ye NM admin account nahi hai.');return}T=d.token;localStorage.atoken=T;render()}catch(e){alert(e.message)}}
function logout(){localStorage.removeItem('atoken');T='';render()}
render();
</script></body></html>
`;
const TERMS=`<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>Naiyer AI — Terms & Privacy</title><body style="font-family:system-ui;max-width:760px;margin:auto;padding:20px"><h1>Terms & Privacy</h1><p>Naiyer AI by NM Enterprises helps retailers record stock, bills, GST and dues. You are responsible for entries and GST filing with your CA. Data is stored in your account database and used only to provide the service. WhatsApp buttons open WhatsApp with a ready message; sending is done by you. Bill photos are stored in your account. Contact: nmenterprisessteel@gmail.com</p>`;
export default{async fetch(req,env){try{const url=new URL(req.url);
 if(url.pathname.startsWith('/api/'))return api(req,env,url);
 const stat=(body,type)=>{const et='"'+body.length+'-'+[...body.slice(0,200)].reduce((a,c)=>a+c.charCodeAt(0),0)+'"';if(req.headers.get('If-None-Match')===et)return new Response(null,{status:304,headers:{ETag:et}});return new Response(body,{headers:{'Content-Type':type,'Cache-Control':'public,max-age=300,stale-while-revalidate=86400',ETag:et}})};
 if(url.pathname==='/admin')return stat(ADMIN,'text/html; charset=utf-8');
 if(url.pathname==='/terms')return stat(TERMS,'text/html; charset=utf-8');
 if(url.pathname==='/manifest.webmanifest')return new Response(JSON.stringify({name:'Naiyer AI Retailer',short_name:'Naiyer AI',start_url:'/',display:'standalone',background_color:'#f4f6f1',theme_color:'#0e7c72',icons:[{src:'/icon.svg',sizes:'any',type:'image/svg+xml'}]}),{headers:{'Content-Type':'application/manifest+json'}});
 if(url.pathname==='/icon.svg')return new Response('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><circle cx="50" cy="50" r="48" fill="#0e7c72"/><circle cx="35" cy="42" r="6" fill="#fff"/><circle cx="65" cy="42" r="6" fill="#fff"/><path d="M30 65 Q50 82 70 65" stroke="#fff" stroke-width="6" fill="none" stroke-linecap="round"/></svg>',{headers:{'Content-Type':'image/svg+xml'}});
 if(url.pathname==='/sw.js')return new Response("const C='naiyer-v3';self.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.add('/')));self.skipWaiting()});self.addEventListener('activate',e=>e.waitUntil(clients.claim()));self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.pathname.startsWith('/api/'))return;e.respondWith(caches.match(e.request).then(r=>{const f=fetch(e.request).then(n=>{const cl=n.clone();caches.open(C).then(c=>c.put(e.request,cl));return n}).catch(()=>r);return r||f}))})",{headers:{'Content-Type':'application/javascript','Cache-Control':'no-cache'}});
 return stat(PAGE,'text/html; charset=utf-8')}catch(e){console.error(e&&e.stack||e);return J({error:'Server error: '+String(e&&e.message||e).slice(0,160)},500)}}};
export {gst,gstFromTotal,hashPw,checkPw};
