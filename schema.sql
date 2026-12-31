CREATE TABLE IF NOT EXISTS munshi_users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('nm_admin','retailer')),firm_name TEXT DEFAULT '',gstin TEXT DEFAULT '',address TEXT DEFAULT '',phone TEXT DEFAULT '',ca_name TEXT DEFAULT '',ca_whatsapp TEXT DEFAULT '',pin_hash TEXT DEFAULT '',plan TEXT DEFAULT 'free',plan_expires_at TEXT DEFAULT '',plan_cycle TEXT DEFAULT '',google_sub TEXT DEFAULT '',consent_at TEXT DEFAULT '',onboarding_done INTEGER NOT NULL DEFAULT 1,frozen INTEGER NOT NULL DEFAULT 0,email_verified_at TEXT DEFAULT '',created_at TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_munshi_users_google_sub ON munshi_users(google_sub) WHERE google_sub IS NOT NULL AND google_sub<>'';
CREATE TABLE IF NOT EXISTS munshi_sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires_at TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS munshi_manufacturers(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,name TEXT NOT NULL,phone TEXT DEFAULT '',gstin TEXT DEFAULT '',created_at TEXT NOT NULL,UNIQUE(user_id,name));
CREATE TABLE IF NOT EXISTS munshi_purchases(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,manufacturer TEXT NOT NULL,model TEXT NOT NULL,qty REAL NOT NULL,taxable REAL NOT NULL,gst_rate REAL DEFAULT 0,cgst REAL DEFAULT 0,sgst REAL DEFAULT 0,igst REAL DEFAULT 0,total REAL NOT NULL,paid REAL DEFAULT 0,hsn TEXT DEFAULT '',bill_no TEXT DEFAULT '',party_gstin TEXT DEFAULT '',date TEXT NOT NULL,bill_photo TEXT DEFAULT '',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS munshi_sales(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,customer TEXT NOT NULL,phone TEXT DEFAULT '',model TEXT NOT NULL,qty REAL NOT NULL,taxable REAL NOT NULL,gst_rate REAL DEFAULT 0,cgst REAL DEFAULT 0,sgst REAL DEFAULT 0,igst REAL DEFAULT 0,total REAL NOT NULL,received REAL DEFAULT 0,payment_method TEXT DEFAULT 'Cash',hsn TEXT DEFAULT '',bill_no TEXT DEFAULT '',party_gstin TEXT DEFAULT '',date TEXT NOT NULL,bill_photo TEXT DEFAULT '',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS munshi_expenses(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,category TEXT NOT NULL,amount REAL NOT NULL,payment_method TEXT DEFAULT 'Cash',note TEXT DEFAULT '',date TEXT NOT NULL,slip_photo TEXT DEFAULT '',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS munshi_activity_log(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER,action TEXT,detail TEXT,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS munshi_support(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,message TEXT NOT NULL,reply TEXT DEFAULT '',status TEXT DEFAULT 'open',created_at TEXT NOT NULL,replied_at TEXT DEFAULT '');
-- Inventory transaction ledger (2026-12-28 Nexora audit fix). Weighted-average
-- costing. ref_type purchase/sale rows are derived + recomputed by worker.js;
-- manual rows (opening/sales_return/purchase_return/damage/adjustment) are
-- user entries. Existing purchases/sales backfill automatically on first
-- dashboard/ledger read -- no manual D1 migration needed beyond this table,
-- and the worker also creates it itself (self-healing) if schema.sql was
-- not re-run. Old data is never deleted by the backfill.
CREATE TABLE IF NOT EXISTS munshi_inventory_ledger(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,model TEXT NOT NULL,type TEXT NOT NULL,qty_delta REAL NOT NULL,unit_cost REAL NOT NULL DEFAULT 0,value_delta REAL NOT NULL DEFAULT 0,given_unit_cost REAL,amount REAL NOT NULL DEFAULT 0,ref_type TEXT NOT NULL DEFAULT 'manual',ref_id INTEGER,date TEXT NOT NULL,note TEXT DEFAULT '',cost_known INTEGER NOT NULL DEFAULT 1,balance_qty REAL NOT NULL DEFAULT 0,balance_value REAL NOT NULL DEFAULT 0,seq INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_munshi_ledger_user ON munshi_inventory_ledger(user_id,seq);
-- Plan payment requests: method 'upi_utr' (manual, NM admin approves) or
-- 'razorpay' (online; server amount from PLANS, signature-verified).
-- amount = rupees charged. One Razorpay order/payment activates at most once.
CREATE TABLE IF NOT EXISTS munshi_plan_requests(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,plan TEXT NOT NULL,cycle TEXT DEFAULT 'monthly',utr TEXT DEFAULT '',status TEXT DEFAULT 'pending',created_at TEXT NOT NULL,decided_at TEXT DEFAULT '',method TEXT DEFAULT 'upi_utr',amount INTEGER DEFAULT 0,razorpay_order_id TEXT DEFAULT '',razorpay_payment_id TEXT DEFAULT '',paid_at TEXT DEFAULT '');
CREATE UNIQUE INDEX IF NOT EXISTS idx_munshi_plan_req_rzp_order ON munshi_plan_requests(razorpay_order_id) WHERE razorpay_order_id IS NOT NULL AND razorpay_order_id<>'';
CREATE UNIQUE INDEX IF NOT EXISTS idx_munshi_plan_req_rzp_payment ON munshi_plan_requests(razorpay_payment_id) WHERE razorpay_payment_id IS NOT NULL AND razorpay_payment_id<>'';
-- Audit 2026-12-29: one UTR = one plan (race-proof), derived ledger rows
-- unique per bill, tenant lookup indexes.
CREATE UNIQUE INDEX IF NOT EXISTS idx_munshi_plan_req_utr ON munshi_plan_requests(upper(utr)) WHERE method='upi_utr' AND utr<>'' AND status IN ('pending','approved');
CREATE UNIQUE INDEX IF NOT EXISTS idx_munshi_ledger_derived ON munshi_inventory_ledger(user_id,ref_type,ref_id) WHERE ref_type IN ('purchase','sale');
CREATE INDEX IF NOT EXISTS idx_munshi_sessions_user ON munshi_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_munshi_purchases_user_date ON munshi_purchases(user_id,date);
CREATE INDEX IF NOT EXISTS idx_munshi_sales_user_date ON munshi_sales(user_id,date);
CREATE INDEX IF NOT EXISTS idx_munshi_expenses_user_date ON munshi_expenses(user_id,date);
CREATE INDEX IF NOT EXISTS idx_munshi_plan_req_user ON munshi_plan_requests(user_id,status);
CREATE INDEX IF NOT EXISTS idx_munshi_support_user ON munshi_support(user_id,id);
-- Unified NM Admin access requests (2026-12-30): nm-admin stores a request
-- via the internal-token notify route; the retailer sees Allow/Deny in the
-- app and the decision is saved here (status pending/allowed/denied/revoked).
CREATE TABLE IF NOT EXISTS munshi_access_requests(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,request_id TEXT NOT NULL,reason TEXT DEFAULT '',scope TEXT DEFAULT '',requested_by TEXT DEFAULT '',status TEXT DEFAULT 'pending',grant_expires_at TEXT DEFAULT '',created_at TEXT NOT NULL,decided_at TEXT DEFAULT '',UNIQUE(user_id,request_id));
CREATE INDEX IF NOT EXISTS idx_munshi_access_user ON munshi_access_requests(user_id,status);
-- F03 (2026-12-30): persistent rate limits (login/register/AI/PIN/...).
-- Key is an HMAC hash, never plain email/IP. Worker also creates this
-- table itself (self-healing) if schema.sql was not re-run.
CREATE TABLE IF NOT EXISTS munshi_rate_limits(key TEXT PRIMARY KEY,window_start INTEGER NOT NULL DEFAULT 0,count INTEGER NOT NULL DEFAULT 0,locked_until INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS munshi_google_exchange(code_hash TEXT PRIMARY KEY,kind TEXT NOT NULL,user_id INTEGER,claims_json TEXT DEFAULT '',expires_at TEXT NOT NULL,used_at TEXT DEFAULT '',created_at TEXT NOT NULL);

-- Stage2 (2026-12-30): password reset + email verification one-time tokens.
-- Plain token sirf email link me; DB me SHA-256 hash + expiry + used_at.
-- Worker bhi khud bana leta hai (self-healing) agar schema.sql dobara na chale.
CREATE TABLE IF NOT EXISTS munshi_auth_tokens(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,kind TEXT NOT NULL,expires_at TEXT NOT NULL,used_at TEXT DEFAULT '',created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_munshi_auth_tokens_user ON munshi_auth_tokens(user_id,kind);

-- Phase1-3 (2026-12-31): Cash/Bank book, partial payments, audit trail.
-- Worker also creates these itself (self-healing) and adds due_date to
-- sales/purchases + payment_method to purchases if missing.
CREATE TABLE IF NOT EXISTS munshi_money_entries(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,type TEXT NOT NULL,account TEXT NOT NULL DEFAULT 'cash',amount REAL NOT NULL DEFAULT 0,diff REAL NOT NULL DEFAULT 0,denominations TEXT DEFAULT '',note TEXT DEFAULT '',date TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_munshi_money_user_date ON munshi_money_entries(user_id,date);
CREATE TABLE IF NOT EXISTS munshi_payments(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,party_type TEXT NOT NULL,party_name TEXT NOT NULL,sale_id INTEGER,purchase_id INTEGER,amount REAL NOT NULL,method TEXT NOT NULL DEFAULT 'Cash',note TEXT DEFAULT '',date TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_munshi_payments_user_date ON munshi_payments(user_id,date);
CREATE TABLE IF NOT EXISTS munshi_audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,action TEXT NOT NULL,entity TEXT NOT NULL,entity_id TEXT DEFAULT '',before_json TEXT DEFAULT '',after_json TEXT DEFAULT '',detail TEXT DEFAULT '',created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_munshi_audit_user ON munshi_audit_log(user_id,id);
