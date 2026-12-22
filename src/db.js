const { DatabaseSync } = require('node:sqlite');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const dataDir = path.join(__dirname, '..', 'data');
const dbPath = process.env.PHARMACY_DB_PATH ? path.resolve(process.env.PHARMACY_DB_PATH) : path.join(dataDir, 'pharmacy.db');
fs.mkdirSync(path.dirname(dbPath), { recursive: true });

const seedGzPath = path.join(__dirname, '..', 'seed', 'pharmacy.db.gz');
if ((!process.env.PHARMACY_DB_PATH || process.env.PHARMACY_ALLOW_SEED === '1') && fs.existsSync(seedGzPath)) {
  let needsSeed = !fs.existsSync(dbPath);
  if (!needsSeed && fs.statSync(dbPath).size < 1024 * 1024) {
    try {
      const probe = new DatabaseSync(dbPath, { readOnly: true });
      const itemsC = probe.prepare("SELECT COUNT(*) AS n FROM items").get().n;
      const salesC = probe.prepare("SELECT COUNT(*) AS n FROM sales").get().n;
      const purC = probe.prepare("SELECT COUNT(*) AS n FROM purchases").get().n;
      probe.close();
      if (itemsC === 0 && salesC === 0 && purC === 0) needsSeed = true;
    } catch {
      needsSeed = true;
    }
  }
  if (needsSeed) {
    for (const suf of ['', '-wal', '-shm']) {
      try { if (fs.existsSync(dbPath + suf)) fs.unlinkSync(dbPath + suf); } catch {}
    }
    fs.writeFileSync(dbPath, zlib.gunzipSync(fs.readFileSync(seedGzPath)));
  }
}

const db = new DatabaseSync(dbPath);
db.pragma = p => db.exec(`PRAGMA ${p};`);
db.transaction = fn => (...args) => {
  db.exec('BEGIN');
  try {
    const res = fn(...args);
    db.exec('COMMIT');
    return res;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
};
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  company TEXT NOT NULL DEFAULT '',
  pack TEXT NOT NULL DEFAULT '',
  composition TEXT NOT NULL DEFAULT '',
  hsn TEXT NOT NULL DEFAULT '',
  gst_percent REAL NOT NULL DEFAULT 12,
  mrp REAL NOT NULL DEFAULT 0,
  schedule TEXT NOT NULL DEFAULT '',
  rack TEXT NOT NULL DEFAULT '',
  barcode TEXT,
  min_stock INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (name, company, pack)
);
CREATE INDEX IF NOT EXISTS idx_items_name ON items(name);

CREATE TABLE IF NOT EXISTS parties (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('customer','supplier','doctor')),
  phone TEXT NOT NULL DEFAULT '',
  address TEXT NOT NULL DEFAULT '',
  gstin TEXT NOT NULL DEFAULT '',
  dl_no TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (name, type)
);

CREATE TABLE IF NOT EXISTS batches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_id INTEGER NOT NULL REFERENCES items(id),
  batch_no TEXT NOT NULL,
  expiry TEXT NOT NULL,
  mrp REAL NOT NULL DEFAULT 0,
  purchase_rate REAL NOT NULL DEFAULT 0,
  UNIQUE (item_id, batch_no, expiry)
);

-- Stock is never stored as one number: every change is a movement row.
CREATE TABLE IF NOT EXISTS stock_movements (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id INTEGER NOT NULL REFERENCES batches(id),
  qty REAL NOT NULL,
  reason TEXT NOT NULL,
  ref_type TEXT,
  ref_id INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_mov_batch ON stock_movements(batch_id);
CREATE INDEX IF NOT EXISTS idx_batches_item ON batches(item_id);

CREATE TABLE IF NOT EXISTS purchases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bill_no TEXT NOT NULL UNIQUE,
  supplier_id INTEGER NOT NULL REFERENCES parties(id),
  supplier_bill_no TEXT NOT NULL DEFAULT '',
  bill_date TEXT NOT NULL,
  subtotal REAL NOT NULL DEFAULT 0,
  discount_amount REAL NOT NULL DEFAULT 0,
  cgst REAL NOT NULL DEFAULT 0,
  sgst REAL NOT NULL DEFAULT 0,
  igst REAL NOT NULL DEFAULT 0,
  round_off REAL NOT NULL DEFAULT 0,
  other_amount REAL NOT NULL DEFAULT 0,
  net_amount REAL NOT NULL DEFAULT 0,
  payment_mode TEXT NOT NULL DEFAULT 'credit',
  paid_amount REAL NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS purchase_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  purchase_id INTEGER NOT NULL REFERENCES purchases(id) ON DELETE CASCADE,
  item_id INTEGER NOT NULL REFERENCES items(id),
  batch_id INTEGER NOT NULL REFERENCES batches(id),
  batch_no TEXT NOT NULL,
  expiry TEXT NOT NULL,
  qty REAL NOT NULL,
  free_qty REAL NOT NULL DEFAULT 0,
  mrp REAL NOT NULL DEFAULT 0,
  purchase_rate REAL NOT NULL DEFAULT 0,
  discount_percent REAL NOT NULL DEFAULT 0,
  gst_percent REAL NOT NULL DEFAULT 0,
  taxable_amount REAL NOT NULL DEFAULT 0,
  cgst REAL NOT NULL DEFAULT 0,
  sgst REAL NOT NULL DEFAULT 0,
  igst REAL NOT NULL DEFAULT 0,
  total_amount REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sales (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bill_no TEXT NOT NULL UNIQUE,
  customer_id INTEGER REFERENCES parties(id),
  customer_name TEXT NOT NULL DEFAULT 'Walk-in Customer',
  customer_phone TEXT NOT NULL DEFAULT '',
  doctor_id INTEGER REFERENCES parties(id),
  doctor_name TEXT NOT NULL DEFAULT '',
  bill_date TEXT NOT NULL,
  bill_type TEXT NOT NULL DEFAULT 'gst',
  tax_mode TEXT NOT NULL DEFAULT 'inclusive',
  subtotal REAL NOT NULL DEFAULT 0,
  discount_amount REAL NOT NULL DEFAULT 0,
  cgst REAL NOT NULL DEFAULT 0,
  sgst REAL NOT NULL DEFAULT 0,
  igst REAL NOT NULL DEFAULT 0,
  round_off REAL NOT NULL DEFAULT 0,
  other_amount REAL NOT NULL DEFAULT 0,
  net_amount REAL NOT NULL DEFAULT 0,
  payment_mode TEXT NOT NULL DEFAULT 'cash',
  paid_amount REAL NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sale_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sale_id INTEGER NOT NULL REFERENCES sales(id) ON DELETE CASCADE,
  item_id INTEGER NOT NULL REFERENCES items(id),
  batch_id INTEGER NOT NULL REFERENCES batches(id),
  batch_no TEXT NOT NULL,
  expiry TEXT NOT NULL,
  qty_packs REAL NOT NULL DEFAULT 0,
  qty_loose REAL NOT NULL DEFAULT 0,
  units_sold REAL NOT NULL,
  mrp REAL NOT NULL DEFAULT 0,
  rate REAL NOT NULL DEFAULT 0,
  discount_percent REAL NOT NULL DEFAULT 0,
  gst_percent REAL NOT NULL DEFAULT 0,
  taxable_amount REAL NOT NULL DEFAULT 0,
  cgst REAL NOT NULL DEFAULT 0,
  sgst REAL NOT NULL DEFAULT 0,
  igst REAL NOT NULL DEFAULT 0,
  total_amount REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sale_items_item ON sale_items(item_id);
CREATE INDEX IF NOT EXISTS idx_sale_items_sale ON sale_items(sale_id);
CREATE INDEX IF NOT EXISTS idx_sales_date ON sales(bill_date);
CREATE INDEX IF NOT EXISTS idx_purchases_date ON purchases(bill_date);

CREATE TABLE IF NOT EXISTS sale_returns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  return_no TEXT NOT NULL UNIQUE,
  sale_id INTEGER REFERENCES sales(id),
  customer_id INTEGER REFERENCES parties(id),
  customer_name TEXT NOT NULL DEFAULT 'Walk-in Customer',
  return_date TEXT NOT NULL,
  net_amount REAL NOT NULL DEFAULT 0,
  refund_mode TEXT NOT NULL DEFAULT 'cash',
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sale_return_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  return_id INTEGER NOT NULL REFERENCES sale_returns(id) ON DELETE CASCADE,
  item_id INTEGER NOT NULL REFERENCES items(id),
  batch_id INTEGER NOT NULL REFERENCES batches(id),
  batch_no TEXT NOT NULL,
  expiry TEXT NOT NULL,
  units_returned REAL NOT NULL,
  rate REAL NOT NULL DEFAULT 0,
  gst_percent REAL NOT NULL DEFAULT 0,
  total_amount REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS purchase_returns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  return_no TEXT NOT NULL UNIQUE,
  purchase_id INTEGER REFERENCES purchases(id),
  supplier_id INTEGER NOT NULL REFERENCES parties(id),
  return_date TEXT NOT NULL,
  net_amount REAL NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS purchase_return_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  return_id INTEGER NOT NULL REFERENCES purchase_returns(id) ON DELETE CASCADE,
  item_id INTEGER NOT NULL REFERENCES items(id),
  batch_id INTEGER NOT NULL REFERENCES batches(id),
  batch_no TEXT NOT NULL,
  expiry TEXT NOT NULL,
  units_returned REAL NOT NULL,
  rate REAL NOT NULL DEFAULT 0,
  gst_percent REAL NOT NULL DEFAULT 0,
  total_amount REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS vouchers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  voucher_no TEXT NOT NULL UNIQUE,
  voucher_type TEXT NOT NULL CHECK (voucher_type IN ('receipt','payment','expense','contra')),
  party_id INTEGER REFERENCES parties(id),
  party_name TEXT NOT NULL DEFAULT '',
  voucher_date TEXT NOT NULL,
  amount REAL NOT NULL,
  mode TEXT NOT NULL DEFAULT 'cash',
  reference_no TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS purchase_orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  po_no TEXT NOT NULL UNIQUE,
  supplier_id INTEGER NOT NULL REFERENCES parties(id),
  po_date TEXT NOT NULL,
  expected_date TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','received','cancelled')),
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS purchase_order_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  po_id INTEGER NOT NULL REFERENCES purchase_orders(id) ON DELETE CASCADE,
  item_id INTEGER NOT NULL REFERENCES items(id),
  qty REAL NOT NULL,
  est_rate REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  full_name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'staff' CHECK (role IN ('admin','staff')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);
`);

const defaultSettings = {
  company_name: 'My Medical Store',
  financial_year: '2026-27',
  gstin: '',
  dl_no: '',
  phone: '',
  address: '',
  state_code: '27',
  invoice_prefix: 'INV-',
  purchase_prefix: 'PUR-',
  print_format: 'half_a4',
  tax_mode: 'inclusive',
  theme: 'blue',
};
const insSetting = db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
for (const [k, v] of Object.entries(defaultSettings)) insSetting.run(k, v);

function ensureColumns(table, cols) {
  const existing = new Set(db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name));
  for (const [name, def] of cols) {
    if (!existing.has(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${def}`);
  }
}

ensureColumns('items', [
  ['units_per_pack', 'INTEGER NOT NULL DEFAULT 1'],
  ['purchase_rate', 'REAL NOT NULL DEFAULT 0'],
  ['sale_rate', 'REAL NOT NULL DEFAULT 0'],
  ['discount_percent', 'REAL NOT NULL DEFAULT 0'],
]);
ensureColumns('sales', [
  ['other_amount', 'REAL NOT NULL DEFAULT 0'],
]);

ensureColumns('parties', [
  ['credit_limit', 'REAL NOT NULL DEFAULT 0'],
  ['credit_days', 'INTEGER NOT NULL DEFAULT 0'],
  ['opening_balance', 'REAL NOT NULL DEFAULT 0'],
  ['state_code', "TEXT NOT NULL DEFAULT ''"],
]);

ensureColumns('purchases', [
  ['bill_type', "TEXT NOT NULL DEFAULT 'gst'"],
]);

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(pw), salt, 32).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(pw, stored) {
  const [salt, hash] = String(stored || '').split(':');
  if (!salt || !hash) return false;
  const derived = crypto.scryptSync(String(pw), salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(derived, 'hex'));
}
db.hashPassword = hashPassword;
db.verifyPassword = verifyPassword;

if (db.prepare('SELECT COUNT(*) AS n FROM users').get().n === 0) {
  db.prepare('INSERT INTO users (username, password_hash, full_name, role) VALUES (?,?,?,?)')
    .run('admin', hashPassword('admin123'), 'Store Admin', 'admin');
}

db.exec(`
CREATE TABLE IF NOT EXISTS sync_map (
  entity_type TEXT NOT NULL,
  local_id INTEGER NOT NULL,
  sync_uuid TEXT NOT NULL UNIQUE,
  PRIMARY KEY (entity_type, local_id)
);
CREATE TABLE IF NOT EXISTS sync_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sync_uuid TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id INTEGER NOT NULL DEFAULT 0,
  action TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  device_id TEXT NOT NULL DEFAULT 'desktop',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  synced_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_sync_outbox_pending ON sync_outbox(synced_at);
CREATE TABLE IF NOT EXISTS sync_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('push','pull')),
  device_id TEXT NOT NULL DEFAULT '',
  remote_path TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  record_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ok',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS sync_applied (
  batch_id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL DEFAULT '',
  applied_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS customer_reminders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_name TEXT NOT NULL DEFAULT '',
  customer_phone TEXT NOT NULL UNIQUE,
  last_sale_id INTEGER,
  last_bill_no TEXT NOT NULL DEFAULT '',
  last_bill_date TEXT NOT NULL DEFAULT '',
  medicines_summary TEXT NOT NULL DEFAULT '',
  reminder_days INTEGER NOT NULL DEFAULT 30,
  next_reminder_date TEXT NOT NULL DEFAULT '',
  auto_enabled INTEGER NOT NULL DEFAULT 1,
  last_reminded_at TEXT,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT DEFAULT (datetime('now')),
  updated_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS deleted_purchases_backup (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  original_purchase_id INTEGER,
  bill_no TEXT NOT NULL DEFAULT '',
  supplier_id INTEGER,
  supplier_name TEXT NOT NULL DEFAULT '',
  supplier_bill_no TEXT NOT NULL DEFAULT '',
  bill_date TEXT NOT NULL DEFAULT '',
  net_amount REAL NOT NULL DEFAULT 0,
  payload_json TEXT NOT NULL,
  deleted_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL DEFAULT (datetime('now', '+7 days'))
);
CREATE TABLE IF NOT EXISTS supplier_payment_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  supplier_id INTEGER,
  supplier_name TEXT NOT NULL DEFAULT '',
  bill_count INTEGER NOT NULL DEFAULT 1,
  bill_nos TEXT NOT NULL DEFAULT '',
  amount_paid REAL NOT NULL DEFAULT 0,
  payment_mode TEXT NOT NULL DEFAULT 'cash',
  action_type TEXT NOT NULL DEFAULT 'paid',
  undo_json TEXT NOT NULL DEFAULT '',
  paid_at TEXT NOT NULL DEFAULT (datetime('now', '+5 hours', '+30 minutes'))
);
`);
try { db.exec("ALTER TABLE supplier_payment_log ADD COLUMN undo_json TEXT NOT NULL DEFAULT ''"); } catch {}

const syncDefaults = {
  sync_device_id: 'desktop',
  sync_github_repo: '',
  sync_github_token: '',
  sync_github_branch: 'main',
  sync_auto_startup: '1',
};
for (const [k, v] of Object.entries(syncDefaults)) insSetting.run(k, v);

db.getSyncUuid = function getSyncUuid(entityType, localId) {
  const row = db.prepare('SELECT sync_uuid FROM sync_map WHERE entity_type=? AND local_id=?').get(entityType, Number(localId));
  if (row) return row.sync_uuid;
  const u = crypto.randomUUID();
  db.prepare('INSERT OR IGNORE INTO sync_map (entity_type, local_id, sync_uuid) VALUES (?,?,?)').run(entityType, Number(localId), u);
  return u;
};
db.setSyncUuid = function setSyncUuid(entityType, localId, syncUuid) {
  db.prepare('INSERT OR IGNORE INTO sync_map (entity_type, local_id, sync_uuid) VALUES (?,?,?)').run(entityType, Number(localId), String(syncUuid));
};
db.findLocalBySyncUuid = function findLocalBySyncUuid(entityType, syncUuid) {
  const row = db.prepare('SELECT local_id FROM sync_map WHERE entity_type=? AND sync_uuid=?').get(entityType, String(syncUuid));
  return row ? row.local_id : null;
};
db.enqueueSync = function enqueueSync(entityType, entityId, action, payload, existingUuid = null) {
  try {
    const dev = db.prepare("SELECT value FROM settings WHERE key='sync_device_id'").get()?.value || 'desktop';
    const syncUuid = existingUuid || db.getSyncUuid(entityType, entityId);
    db.prepare('INSERT INTO sync_outbox (sync_uuid, entity_type, entity_id, action, payload_json, device_id) VALUES (?,?,?,?,?,?)')
      .run(syncUuid, entityType, Number(entityId || 0), action, JSON.stringify(payload || {}), dev);
    if (typeof db.onEnqueueSync === 'function') {
      try { db.onEnqueueSync(); } catch {}
    }
    return syncUuid;
  } catch (e) {
    console.error('enqueueSync error:', e.message);
    return null;
  }
};

module.exports = db;
