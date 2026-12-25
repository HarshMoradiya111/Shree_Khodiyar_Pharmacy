const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const zlib = require('zlib');
const multer = require('multer');
const path = require('path');
const os = require('os');
const { execFile } = require('child_process');
const { parse } = require('csv-parse/sync');
const db = require('./db');
const billTable = require('./billTable');
billTable.ensureSourceTable(db);   // creates purchase_source_tables; safe to run on every start
const { makeImageToCsvHandler } = require('./imageToCsvRoute');

const app = express();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });

let secRow = db.prepare("SELECT value FROM settings WHERE key='session_secret'").get();
if (!secRow) {
    const sec = crypto.randomBytes(32).toString('hex');
    db.prepare("INSERT INTO settings (key, value) VALUES ('session_secret', ?)").run(sec);
    secRow = { value: sec };
}
const SESSION_SECRET = secRow.value;

function signToken(payload) {
    const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
    return `${data}.${sig}`;
}
function verifyToken(token) {
    if (!token || !token.includes('.')) return null;
    const [data, sig] = token.split('.');
    const expected = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
    if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    try {
        const obj = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
        if (!obj || obj.exp < Date.now()) return null;
        return obj;
    } catch { return null; }
}
function getSessionUser(req) {
    const cookie = String(req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith('pd_sess='));
    if (!cookie) return null;
    return verifyToken(cookie.slice('pd_sess='.length));
}

app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public'), {
    setHeaders: res => res.setHeader('Cache-Control', 'no-store'),
}));

// ---------- Auth & Users ----------
app.get('/api/auth/me', (req, res) => {
    const u = getSessionUser(req);
    if (!u) return res.status(401).json({ error: 'Not logged in' });
    res.json({ user: { id: u.id, username: u.username, full_name: u.full_name, role: u.role } });
});

app.post('/api/auth/login', (req, res) => {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
    if (!u || !db.verifyPassword(password, u.password_hash)) {
        return res.status(401).json({ error: 'Invalid username or password' });
    }
    const token = signToken({ id: u.id, username: u.username, full_name: u.full_name, role: u.role, exp: Date.now() + 7 * 86400000 });
    res.setHeader('Set-Cookie', `pd_sess=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${7 * 86400}`);
    res.json({ user: { id: u.id, username: u.username, full_name: u.full_name, role: u.role } });
});

app.post('/api/auth/logout', (req, res) => {
    res.setHeader('Set-Cookie', 'pd_sess=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0');
    res.json({ ok: true });
});

app.use('/api', (req, res, next) => {
    if (req.path === '/auth/login' || req.path === '/auth/logout' || req.path === '/auth/me') return next();
    const u = getSessionUser(req);
    if (!u) return res.status(401).json({ error: 'Login required' });
    req.user = u;
    next();
});

app.get('/api/users', (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
    res.json(db.prepare('SELECT id, username, full_name, role, created_at FROM users ORDER BY id').all());
});

app.post('/api/users', (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    if (!username || password.length < 4) return res.status(400).json({ error: 'Username and password (min 4 chars) required' });
    const role = req.body.role === 'admin' ? 'admin' : 'staff';
    const fullName = String(req.body.full_name || username).trim();
    try {
        const existing = db.prepare('SELECT id FROM users WHERE username=?').get(username);
        if (existing) {
            db.prepare('UPDATE users SET password_hash=?, full_name=?, role=? WHERE id=?').run(db.hashPassword(password), fullName, role, existing.id);
            return res.json({ id: existing.id, updated: true });
        }
        const r = db.prepare('INSERT INTO users (username, password_hash, full_name, role) VALUES (?,?,?,?)').run(username, db.hashPassword(password), fullName, role);
        res.json({ id: r.lastInsertRowid });
    } catch (e) { res.status(400).json({ error: e.message }); }
});

app.delete('/api/users/:id', (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
    if (Number(req.params.id) === req.user.id) return res.status(400).json({ error: 'Cannot delete yourself' });
    res.json({ changed: db.prepare('DELETE FROM users WHERE id=?').run(req.params.id).changes });
});

// ---------- Items ----------
function buildSmartItemsQuery(rawQ, preferInStock = false, stockedOnly = false) {
    const q = (rawQ || '').trim();
    const nowYm = new Date().toISOString().slice(0, 7);
    const stockCheck = `EXISTS (SELECT 1 FROM batches b JOIN stock_movements m ON m.batch_id=b.id WHERE b.item_id=items.id AND (b.expiry >= '${nowYm}' OR b.expiry = '1000-01') GROUP BY b.id HAVING SUM(m.qty) > 0)`;
    const stockExpr = preferInStock ? `(${stockCheck}) DESC, ` : '';
    const stockedWhere = stockedOnly ? ` AND ${stockCheck}` : '';

    if (!q) {
        return {
            whereSql: `active=1${stockedWhere}`,
            whereParams: [],
            orderSql: `ORDER BY ${stockExpr}(name GLOB '[A-Za-z]*') DESC, name ASC`,
            orderParams: [],
        };
    }

    const rangeMatch = /^(\d+(?:\.\d+)?)\s*-\s*(\d+(?:\.\d+)?)$/.exec(q);
    if (rangeMatch) {
        const lo = Number(rangeMatch[1]), hi = Number(rangeMatch[2]);
        return {
            whereSql: `active=1${stockedWhere} AND mrp BETWEEN ? AND ?`,
            whereParams: [lo, hi],
            orderSql: `ORDER BY ${stockExpr}mrp ASC, name ASC`,
            orderParams: [],
        };
    }

    const mrpPrefixMatch = /^(\d+(?:\.\d+)?)\s*([a-zA-Z]+)$/.exec(q);
    if (mrpPrefixMatch) {
        const num = Number(mrpPrefixMatch[1]);
        const pfx = mrpPrefixMatch[2];
        return {
            whereSql: `active=1${stockedWhere} AND (ABS(mrp - ?) < 0.01 OR ABS(sale_rate - ?) < 0.01 OR EXISTS (SELECT 1 FROM batches b WHERE b.item_id=items.id AND ABS(b.mrp - ?) < 0.01)) AND LTRIM(name, '*& ') LIKE ?`,
            whereParams: [num, num, num, `${pfx}%`],
            orderSql: `ORDER BY ${stockExpr}(ABS(mrp - ?) < 0.01) DESC, name ASC`,
            orderParams: [num],
        };
    }

    const tokens = q.split(/\s+/).filter(Boolean);
    const whereParts = [];
    const params = [];
    for (const tok of tokens) {
        const like = `%${tok}%`;
        if (/^\d+(?:\.\d+)?$/.test(tok)) {
            const num = Number(tok);
            whereParts.push(`(ABS(mrp - ?) < 0.01 OR ABS(sale_rate - ?) < 0.01 OR EXISTS (SELECT 1 FROM batches b WHERE b.item_id=items.id AND ABS(b.mrp - ?) < 0.01) OR CAST(mrp AS TEXT) LIKE ? OR name LIKE ? OR company LIKE ? OR composition LIKE ? OR barcode = ? OR hsn LIKE ?)`);
            params.push(num, num, num, `${tok}%`, like, like, like, tok, like);
        } else {
            whereParts.push(`(name LIKE ? OR company LIKE ? OR composition LIKE ? OR rack LIKE ? OR barcode = ? OR hsn LIKE ?)`);
            params.push(like, like, like, like, tok, like);
        }
    }

    const isExactNum = /^\d+(?:\.\d+)?$/.test(q);
    const orderSql = isExactNum
        ? `ORDER BY ${stockExpr}(ABS(mrp - ?) < 0.01) DESC, (barcode = ?) DESC, mrp ASC, name ASC`
        : `ORDER BY ${stockExpr}(barcode = ?) DESC, (name LIKE ?) DESC, name ASC`;
    const orderParams = isExactNum ? [Number(q), q] : [q, `${q}%`];

    return {
        whereSql: `active=1${stockedWhere} AND ${whereParts.join(' AND ')}`,
        whereParams: params,
        orderSql,
        orderParams,
    };
}

function querySmartItems(rawQ, limit = 50, preferInStock = false, offset = 0, stockedOnly = false) {
    const { whereSql, whereParams, orderSql, orderParams } = buildSmartItemsQuery(rawQ, preferInStock, stockedOnly);
    return db.prepare(`SELECT items.*, COALESCE((SELECT SUM(m.qty) FROM stock_movements m JOIN batches b ON b.id=m.batch_id WHERE b.item_id=items.id), 0) AS stock_units FROM items WHERE ${whereSql} ${orderSql} LIMIT ? OFFSET ?`)
        .all(...whereParams, ...orderParams, limit, offset);
}

app.get('/api/items', (req, res) => {
    const limit = Math.min(Math.max(parseInt(req.query.limit) || 50, 1), 500);
    const offset = Math.max(parseInt(req.query.offset) || 0, 0);
    const stockedOnly = req.query.stocked === '1';
    const preferStock = req.query.preferStock === '1';
    if (req.query.paged === '1') {
        const { whereSql, whereParams, orderSql, orderParams } = buildSmartItemsQuery(req.query.q, preferStock, stockedOnly);
        const total = db.prepare(`SELECT COUNT(*) AS n FROM items WHERE ${whereSql}`).get(...whereParams).n;
        const items = db.prepare(`SELECT items.*, COALESCE((SELECT SUM(m.qty) FROM stock_movements m JOIN batches b ON b.id=m.batch_id WHERE b.item_id=items.id), 0) AS stock_units FROM items WHERE ${whereSql} ${orderSql} LIMIT ? OFFSET ?`)
            .all(...whereParams, ...orderParams, limit, offset);
        return res.json({ items, total, limit, offset });
    }
    res.json(querySmartItems(req.query.q, limit, preferStock, offset, stockedOnly));
});

app.get('/api/items/count', (req, res) => {
    res.json(db.prepare('SELECT COUNT(*) AS n FROM items WHERE active=1').get());
});

app.post('/api/items', (req, res) => {
    const b = req.body;
    if (!b.name || !b.name.trim()) return res.status(400).json({ error: 'name required' });
    const unitsPerPack = Math.max(1, parseInt(b.units_per_pack || 1, 10) || 1);
    try {
        const r = db.prepare(`INSERT INTO items (name, company, pack, composition, hsn, gst_percent, mrp, schedule, rack, barcode, min_stock, units_per_pack, purchase_rate, sale_rate, discount_percent)
      VALUES (@name,@company,@pack,@composition,@hsn,@gst_percent,@mrp,@schedule,@rack,@barcode,@min_stock,@units_per_pack,@purchase_rate,@sale_rate,@discount_percent)`).run({
            name: b.name.trim(), company: (b.company || '').trim(), pack: (b.pack || '').trim(),
            composition: b.composition || '', hsn: b.hsn || '', gst_percent: Number(b.gst_percent ?? 12),
            mrp: Number(b.mrp || 0), schedule: b.schedule || '', rack: b.rack || '',
            barcode: b.barcode || null, min_stock: Number(b.min_stock || 0),
            units_per_pack: unitsPerPack, purchase_rate: Number(b.purchase_rate || 0),
            sale_rate: Number(b.sale_rate || 0), discount_percent: Number(b.discount_percent || 0),
        });
        const newId = Number(r.lastInsertRowid);
        const initPacks = Number(b.stock_packs || 0);
        if (Number.isFinite(initPacks) && initPacks > 0) {
            const batchId = Number(db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,?)')
                .run(newId, 'OPENING', '2099-12', Number(b.mrp || 0), Number(b.purchase_rate || 0)).lastInsertRowid);
            db.prepare('INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)')
                .run(batchId, Math.round(initPacks * unitsPerPack), 'opening', 'manual_edit', newId);
        }
        const createdItem = db.prepare('SELECT * FROM items WHERE id=?').get(newId);
        if (createdItem) db.enqueueSync('item', newId, 'upsert', createdItem);
        res.json({ id: newId });
    } catch (e) {
        if (String(e.message).includes('UNIQUE')) return res.status(409).json({ error: 'Item with same name, company and pack already exists' });
        res.status(500).json({ error: e.message });
    }
});

app.put('/api/items/:id', (req, res) => {
    const b = req.body;
    const itemId = Number(req.params.id);
    const oldItem = db.prepare('SELECT * FROM items WHERE id=?').get(itemId);
    if (!oldItem) return res.status(404).json({ error: 'Item not found' });
    const unitsPerPack = Math.max(1, parseInt(b.units_per_pack || 1, 10) || 1);
    const newMrp = Number(b.mrp || 0);
    const newPurRate = Number(b.purchase_rate || 0);
    const r = db.prepare(`UPDATE items SET name=@name, company=@company, pack=@pack, composition=@composition, hsn=@hsn,
    gst_percent=@gst_percent, mrp=@mrp, schedule=@schedule, rack=@rack, barcode=@barcode, min_stock=@min_stock,
    units_per_pack=@units_per_pack, purchase_rate=@purchase_rate, sale_rate=@sale_rate, discount_percent=@discount_percent WHERE id=@id`).run({
        id: itemId, name: b.name, company: b.company || '', pack: b.pack || '', composition: b.composition || '',
        hsn: b.hsn || '', gst_percent: Number(b.gst_percent ?? 12), mrp: newMrp, schedule: b.schedule || '',
        rack: b.rack || '', barcode: b.barcode || null, min_stock: Number(b.min_stock || 0),
        units_per_pack: unitsPerPack, purchase_rate: newPurRate,
        sale_rate: Number(b.sale_rate || 0), discount_percent: Number(b.discount_percent || 0),
    });

    if (newMrp > 0 && Math.abs(newMrp - Number(oldItem.mrp || 0)) > 0.001) {
        const latestB = db.prepare('SELECT id FROM batches WHERE item_id=? ORDER BY id DESC LIMIT 1').get(itemId);
        if (latestB) db.prepare('UPDATE batches SET mrp=? WHERE id=?').run(newMrp, latestB.id);
    }

    if (b.stock_packs !== undefined && b.stock_packs !== '' && Number.isFinite(Number(b.stock_packs))) {
        const curUnits = db.prepare('SELECT COALESCE(SUM(m.qty), 0) AS u FROM stock_movements m JOIN batches bt ON bt.id=m.batch_id WHERE bt.item_id=?').get(itemId).u;
        const targetUnits = Math.round(Number(b.stock_packs) * unitsPerPack);
        const delta = targetUnits - curUnits;
        if (Math.abs(delta) > 0.0001) {
            let batchRow = db.prepare('SELECT id FROM batches WHERE item_id=? ORDER BY id DESC LIMIT 1').get(itemId);
            const batchId = batchRow
                ? batchRow.id
                : Number(db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,?)').run(itemId, 'OPENING', '2099-12', newMrp, newPurRate).lastInsertRowid);
            db.prepare('INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)')
                .run(batchId, delta, 'manual_edit', 'manual_edit', itemId);
        }
    }

    const updatedItem = db.prepare('SELECT * FROM items WHERE id=?').get(itemId);
    if (r.changes && updatedItem) db.enqueueSync('item', itemId, 'upsert', updatedItem);
    res.json({ changed: r.changes });
});

app.delete('/api/items/:id', (req, res) => {
    const r = db.prepare('UPDATE items SET active=0 WHERE id=?').run(req.params.id);
    if (r.changes) {
        const it = db.prepare('SELECT id, name, company, pack FROM items WHERE id=?').get(req.params.id);
        if (it) db.enqueueSync('item', req.params.id, 'deactivate', it);
    }
    res.json({ changed: r.changes });
});

app.delete('/api/items', (req, res) => {
    const r = db.prepare(`
    DELETE FROM items
    WHERE id NOT IN (SELECT DISTINCT item_id FROM batches)
      AND id NOT IN (SELECT DISTINCT item_id FROM purchase_items)
      AND id NOT IN (SELECT DISTINCT item_id FROM sale_items)
  `).run();
    const remaining = db.prepare('SELECT COUNT(*) AS n FROM items WHERE active=1').get().n;
    res.json({ deleted: r.changes, remaining });
});

// ---------- Parties ----------
app.get('/api/parties', (req, res) => {
    const type = req.query.type;
    const q = `%${(req.query.q || '').trim()}%`;
    const limit = Math.min(parseInt(req.query.limit) || 5000, 10000);
    const rows = type
        ? db.prepare("SELECT * FROM parties WHERE type=? AND (name LIKE ? OR phone LIKE ? OR gstin LIKE ?) ORDER BY (name GLOB '[A-Za-z]*') DESC, name ASC LIMIT ?").all(type, q, q, q, limit)
        : db.prepare("SELECT * FROM parties WHERE (name LIKE ? OR phone LIKE ? OR gstin LIKE ?) ORDER BY (name GLOB '[A-Za-z]*') DESC, name ASC LIMIT ?").all(q, q, q, limit);
    res.json(rows);
});

app.post('/api/parties', (req, res) => {
    const b = req.body;
    if (!b.name || !['customer', 'supplier', 'doctor'].includes(b.type)) return res.status(400).json({ error: 'name and valid type required' });
    try {
        const r = db.prepare(`INSERT INTO parties (name,type,phone,address,gstin,dl_no,credit_limit,credit_days,opening_balance,state_code) VALUES (?,?,?,?,?,?,?,?,?,?)`)
            .run(b.name.trim(), b.type, b.phone || '', b.address || '', b.gstin || '', b.dl_no || '',
                Number(b.credit_limit || 0), parseInt(b.credit_days || 0, 10) || 0, Number(b.opening_balance || 0), (b.state_code || '').trim());
        const newId = Number(r.lastInsertRowid);
        const createdParty = db.prepare('SELECT * FROM parties WHERE id=?').get(newId);
        if (createdParty) db.enqueueSync('party', newId, 'upsert', createdParty);
        res.json({ id: newId });
    } catch (e) {
        if (String(e.message).includes('UNIQUE')) return res.status(409).json({ error: 'Party already exists' });
        res.status(500).json({ error: e.message });
    }
});

app.put('/api/parties/:id', (req, res) => {
    const b = req.body;
    if (!b.name || !['customer', 'supplier', 'doctor'].includes(b.type)) return res.status(400).json({ error: 'name and valid type required' });
    try {
        const r = db.prepare(`UPDATE parties SET name=?, type=?, phone=?, address=?, gstin=?, dl_no=?, credit_limit=?, credit_days=?, opening_balance=?, state_code=? WHERE id=?`)
            .run(b.name.trim(), b.type, b.phone || '', b.address || '', b.gstin || '', b.dl_no || '',
                Number(b.credit_limit || 0), parseInt(b.credit_days || 0, 10) || 0, Number(b.opening_balance || 0), (b.state_code || '').trim(), req.params.id);
        const updatedParty = db.prepare('SELECT * FROM parties WHERE id=?').get(req.params.id);
        if (r.changes && updatedParty) db.enqueueSync('party', req.params.id, 'upsert', updatedParty);
        res.json({ changed: r.changes });
    } catch (e) {
        if (String(e.message).includes('UNIQUE')) return res.status(409).json({ error: 'Party already exists' });
        res.status(500).json({ error: e.message });
    }
});

app.delete('/api/parties/:id', (req, res) => {
    res.json({ changed: db.prepare('DELETE FROM parties WHERE id=?').run(req.params.id).changes });
});

// ---------- CSV import ----------
const FIELD_ALIASES = {
    name: ['name', 'medicine name', 'medicine_name', 'item', 'item name', 'product name'],
    company: ['manufacturer_name', 'manufacturer', 'company', 'mfr'],
    pack: ['pack_size_label', 'pack', 'pack size', 'packing'],
    mrp: ['price(₹)', 'price', 'mrp'],
    c1: ['short_composition1', 'composition', 'salt'],
    c2: ['short_composition2'],
    discontinued: ['is_discontinued', 'discontinued'],
    hsn: ['hsn', 'hsn code'],
    gst: ['gst', 'gst %', 'gst_percent'],
};

function pick(row, keys) {
    for (const k of Object.keys(row)) {
        if (keys.includes(k.trim().toLowerCase())) return String(row[k] ?? '').trim();
    }
    return '';
}

// dryRun=1 previews counts without saving
app.post('/api/import/items', upload.single('file'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'file required' });
    const dryRun = req.query.dryRun === '1';
    const defaultGst = Number(req.query.defaultGst ?? 12);
    let records;
    try {
        records = parse(req.file.buffer, { columns: true, skip_empty_lines: true, bom: true, relax_column_count: true, trim: true });
    } catch (e) {
        return res.status(400).json({ error: 'Could not parse CSV: ' + e.message });
    }

    const stats = { rows: records.length, imported: 0, duplicates: 0, discontinued: 0, invalid: 0 };
    const errors = [];
    const ins = db.prepare(`INSERT OR IGNORE INTO items (name, company, pack, composition, hsn, gst_percent, mrp)
                          VALUES (?,?,?,?,?,?,?)`);

    const seen = new Set();
    const exists = db.prepare('SELECT 1 FROM items WHERE name=? AND company=? AND pack=?');
    const run = db.transaction(() => {
        records.forEach((row, i) => {
            const name = pick(row, FIELD_ALIASES.name);
            if (!name) { stats.invalid++; if (errors.length < 20) errors.push(`Row ${i + 2}: missing name`); return; }
            if (['true', '1', 'yes'].includes(pick(row, FIELD_ALIASES.discontinued).toLowerCase())) { stats.discontinued++; return; }
            const comp = [pick(row, FIELD_ALIASES.c1), pick(row, FIELD_ALIASES.c2)].filter(Boolean).join(' + ');
            const gstRaw = pick(row, FIELD_ALIASES.gst);
            const mrp = parseFloat(pick(row, FIELD_ALIASES.mrp)) || 0;
            if (dryRun) {
                const key = [name, pick(row, FIELD_ALIASES.company), pick(row, FIELD_ALIASES.pack)].join('\u0001');
                if (seen.has(key) || exists.get(name, pick(row, FIELD_ALIASES.company), pick(row, FIELD_ALIASES.pack))) stats.duplicates++;
                else { seen.add(key); stats.imported++; }
                return;
            }
            const r = ins.run(name, pick(row, FIELD_ALIASES.company), pick(row, FIELD_ALIASES.pack), comp,
                pick(row, FIELD_ALIASES.hsn), gstRaw ? parseFloat(gstRaw) : defaultGst, mrp);
            if (r.changes) stats.imported++; else stats.duplicates++;
        });
    });
    run();
    res.json({ dryRun, stats, errors });
});

// Import Opening Stock + Batches from old software CSV
const STOCK_ALIASES = {
    ...FIELD_ALIASES,
    batch_no: ['batch', 'batch_no', 'batch no', 'batch number', 'lot'],
    expiry: ['expiry', 'exp', 'exp_date', 'expiry date', 'exp date'],
    qty: ['qty', 'stock', 'quantity', 'closing stock', 'opening stock', 'bal qty', 'balance', 'units'],
    purchase_rate: ['purchase_rate', 'pur rate', 'pur.rate', 'p.rate', 'cost', 'rate', 'ptr'],
    sale_rate: ['sale_rate', 's.rate', 'sale rate'],
    rack: ['rack', 'shelf', 'location'],
    schedule: ['schedule', 'sch'],
    units_per_pack: ['units_per_pack', 'units', 'conv'],
};

app.post('/api/import/stock', upload.single('file'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'file required' });
    const dryRun = req.query.dryRun === '1';
    const defaultGst = Number(req.query.defaultGst ?? 12);
    const qtyMode = req.query.qtyMode === 'units' ? 'units' : 'packs';

    let records;
    try {
        records = parse(req.file.buffer, { columns: true, skip_empty_lines: true, bom: true, relax_column_count: true, trim: true });
    } catch (e) {
        return res.status(400).json({ error: 'Could not parse CSV: ' + e.message });
    }

    const stats = { rows: records.length, itemsCreated: 0, batchesAdded: 0, totalUnits: 0, skippedZero: 0, invalid: 0 };
    const errors = [];

    const findItem = db.prepare('SELECT id, units_per_pack FROM items WHERE name=? AND company=? AND pack=?');
    const insItem = db.prepare(`INSERT INTO items (name, company, pack, composition, hsn, gst_percent, mrp, purchase_rate, sale_rate, rack, schedule, units_per_pack)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`);
    const findBatch = db.prepare('SELECT id FROM batches WHERE item_id=? AND batch_no=? AND expiry=?');
    const insBatch = db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,?)');
    const insMov = db.prepare(`INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)`);

    const run = db.transaction(() => {
        records.forEach((row, i) => {
            const name = pick(row, STOCK_ALIASES.name);
            if (!name) { stats.invalid++; if (errors.length < 20) errors.push(`Row ${i + 2}: missing medicine name`); return; }

            const qtyRaw = parseFloat(pick(row, STOCK_ALIASES.qty)) || 0;
            if (qtyRaw <= 0) { stats.skippedZero++; return; }

            const expRaw = pick(row, STOCK_ALIASES.expiry);
            const expiry = expRaw ? normalizeExpiry(expRaw) : '2099-12';
            if (!expiry) { stats.invalid++; if (errors.length < 20) errors.push(`Row ${i + 2}: invalid expiry "${expRaw}"`); return; }

            const company = pick(row, STOCK_ALIASES.company);
            const pack = pick(row, STOCK_ALIASES.pack);
            const batchNo = pick(row, STOCK_ALIASES.batch_no) || 'OPENING';
            const mrp = parseFloat(pick(row, STOCK_ALIASES.mrp)) || 0;
            const purRate = parseFloat(pick(row, STOCK_ALIASES.purchase_rate)) || 0;
            const saleRate = parseFloat(pick(row, STOCK_ALIASES.sale_rate)) || mrp;
            const gstRaw = pick(row, STOCK_ALIASES.gst);
            const gstPct = gstRaw ? (parseFloat(gstRaw) || defaultGst) : defaultGst;
            const upp = Math.max(1, parseInt(pick(row, STOCK_ALIASES.units_per_pack) || '1', 10) || 1);
            const comp = [pick(row, STOCK_ALIASES.c1), pick(row, STOCK_ALIASES.c2)].filter(Boolean).join(' + ');

            if (dryRun) {
                const ex = findItem.get(name, company, pack);
                if (!ex) stats.itemsCreated++;
                const rowUpp = ex ? Math.max(1, ex.units_per_pack || 1) : upp;
                const units = qtyMode === 'units' ? qtyRaw : qtyRaw * rowUpp;
                stats.batchesAdded++;
                stats.totalUnits += units;
                return;
            }

            let item = findItem.get(name, company, pack);
            let itemId, rowUpp;
            if (!item) {
                itemId = Number(insItem.run(name, company, pack, comp, pick(row, STOCK_ALIASES.hsn), gstPct, mrp, purRate, saleRate, pick(row, STOCK_ALIASES.rack), pick(row, STOCK_ALIASES.schedule), upp).lastInsertRowid);
                rowUpp = upp;
                stats.itemsCreated++;
            } else {
                itemId = item.id;
                rowUpp = Math.max(1, item.units_per_pack || 1);
            }

            let batch = findBatch.get(itemId, batchNo, expiry);
            let batchId;
            if (!batch) {
                batchId = Number(insBatch.run(itemId, batchNo, expiry, mrp, purRate).lastInsertRowid);
            } else {
                batchId = batch.id;
            }

            const units = qtyMode === 'units' ? qtyRaw : qtyRaw * rowUpp;
            insMov.run(batchId, units, 'opening', 'csv_import', null);
            stats.batchesAdded++;
            stats.totalUnits += units;
        });
    });

    run();
    res.json({ dryRun, stats, errors });
});

// ---------- Purchases & Batch Inventory ----------
function normalizeExpiry(raw) {
    const s = String(raw || '').trim();
    let m;
    if ((m = /^(\d{4})-(\d{2})$/.exec(s))) {
        const mo = Number(m[2]);
        if (mo >= 1 && mo <= 12) return `${m[1]}-${m[2]}`;
    } else if ((m = /^(\d{1,2})[\/\-](\d{2,4})$/.exec(s))) {
        const mo = Number(m[1]);
        const yr = m[2].length === 2 ? `20${m[2]}` : m[2];
        if (mo >= 1 && mo <= 12) return `${yr}-${String(mo).padStart(2, '0')}`;
    }
    return null;
}

function getSettingsMap() {
    const rows = db.prepare('SELECT key, value FROM settings').all();
    const obj = {};
    for (const r of rows) obj[r.key] = r.value;
    return obj;
}

const SORT_MAP = {
    date_desc: 'bill_date DESC, id DESC',
    date_asc: 'bill_date ASC, id ASC',
    amt_desc: 'net_amount DESC, id DESC',
    amt_asc: 'net_amount ASC, id ASC',
    bill_desc: 'bill_no DESC',
};

function localDateYmd(offsetDays = 0) {
    const d = new Date(Date.now() + offsetDays * 86400000);
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
}

function normPhoneDigits(phone) {
    const d = String(phone || '').replace(/\D/g, '');
    if (d.length < 10) return '';
    return d.length > 10 && d.startsWith('91') ? d.slice(-10) : (d.length > 10 && d.startsWith('0') ? d.slice(-10) : d.slice(-10));
}

function addDaysYmd(ymd, days) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(ymd || '').trim());
    const base = m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])) : new Date();
    base.setDate(base.getDate() + (parseInt(days, 10) || 0));
    const y = base.getFullYear();
    const mo = String(base.getMonth() + 1).padStart(2, '0');
    const da = String(base.getDate()).padStart(2, '0');
    return `${y}-${mo}-${da}`;
}

function upsertCustomerReminder({ customer_name, customer_phone, last_sale_id, last_bill_no, last_bill_date, medicines_summary, reminder_days = 30, auto_enabled = 1, notes = '' }) {
    const phone = normPhoneDigits(customer_phone);
    if (!phone) return null;
    const days = Math.max(1, Math.min(365, parseInt(reminder_days, 10) || 30));
    const baseDate = /^\d{4}-\d{2}-\d{2}$/.test(String(last_bill_date || '')) ? last_bill_date : localDateYmd(0);
    const nextDate = addDaysYmd(baseDate, days);
    const name = String(customer_name || '').trim() || 'Customer';
    const existing = db.prepare('SELECT id, reminder_days FROM customer_reminders WHERE customer_phone=?').get(phone);
    if (existing) {
        const useDays = reminder_days != null ? days : (existing.reminder_days || 30);
        const updNext = addDaysYmd(baseDate, useDays);
        db.prepare(`UPDATE customer_reminders
          SET customer_name=CASE WHEN ?!='' THEN ? ELSE customer_name END,
              last_sale_id=COALESCE(?, last_sale_id),
              last_bill_no=CASE WHEN ?!='' THEN ? ELSE last_bill_no END,
              last_bill_date=CASE WHEN ?!='' THEN ? ELSE last_bill_date END,
              medicines_summary=CASE WHEN ?!='' THEN ? ELSE medicines_summary END,
              reminder_days=?, next_reminder_date=?, auto_enabled=?, updated_at=datetime('now')
          WHERE id=?`).run(
            name, name, last_sale_id || null,
            last_bill_no || '', last_bill_no || '',
            baseDate, baseDate,
            medicines_summary || '', medicines_summary || '',
            useDays, updNext, auto_enabled ? 1 : 0, existing.id
        );
        return existing.id;
    }
    const r = db.prepare(`INSERT INTO customer_reminders
      (customer_name, customer_phone, last_sale_id, last_bill_no, last_bill_date, medicines_summary, reminder_days, next_reminder_date, auto_enabled, notes)
      VALUES (?,?,?,?,?,?,?,?,?,?)`).run(
        name, phone, last_sale_id || null, last_bill_no || '', baseDate, medicines_summary || '', days, nextDate, auto_enabled ? 1 : 0, String(notes || '')
    );
    return Number(r.lastInsertRowid);
}

function periodFromDate(period) {
    if (period === 'today') return localDateYmd(0);
    if (period === 'month') return localDateYmd(0).slice(0, 7) + '-01';
    if (period === '30d') return localDateYmd(-30);
    return '2000-01-01';
}

app.get('/api/purchases', (req, res) => {
    const q = `%${(req.query.q || '').trim()}%`;
    const fromDate = periodFromDate(req.query.period || 'all');
    const status = req.query.status || 'all';
    const supplierId = parseInt(req.query.supplier_id, 10) || 0;
    const statusSql = status === 'due' ? 'AND (p.net_amount - p.paid_amount) > 0.01' : (status === 'paid' ? 'AND (p.net_amount - p.paid_amount) <= 0.01' : '');
    const supSql = supplierId > 0 ? 'AND p.supplier_id = ?' : '';
    const sortKey = req.query.sort || 'date_desc';
    const orderSql = sortKey === 'party_asc' ? 'pt.name ASC, p.bill_date DESC'
        : (sortKey === 'party_desc' ? 'pt.name DESC, p.bill_date DESC'
            : (SORT_MAP[sortKey] || SORT_MAP.date_desc).replace(/(\w+) (ASC|DESC)/g, 'p.$1 $2'));
    const limit = Math.min(Math.max(parseInt(req.query.limit) || 200, 1), 500);
    const offset = Math.max(parseInt(req.query.offset) || 0, 0);

    const baseWhere = `FROM purchases p JOIN parties pt ON pt.id = p.supplier_id
    WHERE (p.bill_no LIKE ? OR p.supplier_bill_no LIKE ? OR pt.name LIKE ?)
      AND p.bill_date >= ? ${statusSql} ${supSql}`;
    const baseParams = supplierId > 0 ? [q, q, q, fromDate, supplierId] : [q, q, q, fromDate];
    const rows = db.prepare(`
    SELECT p.*, pt.name AS supplier_name,
      (SELECT COUNT(*) FROM purchase_items pi WHERE pi.purchase_id = p.id) AS item_count
    ${baseWhere}
    ORDER BY ${orderSql}
    LIMIT ? OFFSET ?
  `).all(...baseParams, limit, offset);
    if (req.query.paged === '1') {
        const total = db.prepare(`SELECT COUNT(*) AS n ${baseWhere}`).get(...baseParams).n;
        return res.json({ items: rows, total, limit, offset });
    }
    res.json(rows);
});

app.get('/api/purchases/supplier-dues', (req, res) => {
    const q = `%${(req.query.q || '').trim()}%`;
    const fromDate = periodFromDate(req.query.period || 'all');
    const onlyDue = req.query.onlyDue !== '0';
    const havingSql = onlyDue ? 'HAVING total_due > 0.01' : '';
    const rows = db.prepare(`
    SELECT pt.id AS supplier_id, pt.name AS supplier_name, pt.phone,
      COUNT(p.id) AS total_bills,
      SUM(CASE WHEN p.id IS NOT NULL AND (p.net_amount - p.paid_amount) > 0.01 THEN 1 ELSE 0 END) AS due_bills,
      ROUND(COALESCE(SUM(p.net_amount), 0), 2) AS total_net,
      ROUND(COALESCE(SUM(CASE WHEN p.paid_amount > p.net_amount THEN p.net_amount ELSE p.paid_amount END), 0), 2) AS total_paid,
      ROUND(COALESCE(SUM(CASE WHEN (p.net_amount - p.paid_amount) > 0 THEN (p.net_amount - p.paid_amount) ELSE 0 END), 0), 2) AS total_due,
      MAX(p.bill_date) AS last_bill_date
    FROM parties pt
    LEFT JOIN purchases p ON p.supplier_id = pt.id AND p.bill_date >= ?
    WHERE pt.type = 'supplier' AND pt.name LIKE ?
    GROUP BY pt.id
    ${havingSql}
    ORDER BY total_due DESC, pt.name ASC
  `).all(fromDate, q);

    let grandNet = 0, grandPaid = 0, grandDue = 0, dueBillCount = 0;
    for (const r of rows) {
        grandNet += Number(r.total_net || 0);
        grandPaid += Number(r.total_paid || 0);
        grandDue += Number(r.total_due || 0);
        dueBillCount += Number(r.due_bills || 0);
    }
    res.json({
        suppliers: rows,
        supplier_count: rows.length,
        due_bill_count: dueBillCount,
        grand_net: +grandNet.toFixed(2),
        grand_paid: +grandPaid.toFixed(2),
        grand_due: +grandDue.toFixed(2),
    });
});

function enqueuePurchasePaymentSync(purchaseId) {
    const row = db.prepare('SELECT id, bill_no, supplier_bill_no, bill_date, net_amount, paid_amount, payment_mode FROM purchases WHERE id=?').get(purchaseId);
    if (row) {
        db.enqueueSync('purchase', row.id, 'payment', {
            bill_no: row.bill_no,
            supplier_bill_no: row.supplier_bill_no || '',
            bill_date: row.bill_date || '',
            net_amount: Number(row.net_amount || 0),
            paid_amount: row.paid_amount,
            payment_mode: row.payment_mode,
        });
    }
}

function logSupplierPayment({ supplier_id, supplier_name, bill_count = 1, bill_nos = '', amount_paid = 0, payment_mode = 'cash', action_type = 'paid', undo_data = null }) {
    try {
        db.prepare(`
            INSERT INTO supplier_payment_log (supplier_id, supplier_name, bill_count, bill_nos, amount_paid, payment_mode, action_type, undo_json)
            VALUES (?,?,?,?,?,?,?,?)
        `).run(
            supplier_id || null,
            String(supplier_name || '').trim() || 'Supplier',
            Number(bill_count || 1),
            String(bill_nos || '').slice(0, 500),
            +Number(amount_paid || 0).toFixed(2),
            String(payment_mode || 'cash'),
            String(action_type || 'paid'),
            undo_data ? JSON.stringify(undo_data) : ''
        );
    } catch {}
}

app.get('/api/purchases/recent-supplier-payments', (req, res) => {
    const q = String(req.query.q || '').trim().toLowerCase();
    const from = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.from || '').trim()) ? String(req.query.from).trim() : '';
    const to = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.to || '').trim()) ? String(req.query.to).trim() : '';
    let where = 'WHERE 1=1';
    const params = [];
    if (from) { where += ' AND date(paid_at) >= ?'; params.push(from); }
    if (to) { where += ' AND date(paid_at) <= ?'; params.push(to); }
    if (q) { where += ' AND (LOWER(supplier_name) LIKE ? OR LOWER(bill_nos) LIKE ?)'; params.push(`%${q}%`, `%${q}%`); }
    const rows = db.prepare(`SELECT id, supplier_id, supplier_name, bill_count, bill_nos, amount_paid, payment_mode, action_type, paid_at, CASE WHEN LENGTH(undo_json) > 2 THEN 1 ELSE 0 END AS can_undo FROM supplier_payment_log ${where} ORDER BY paid_at DESC, id DESC LIMIT 300`).all(...params);
    res.json(rows);
});

app.post('/api/purchases/supplier/:supplierId/pay-all', (req, res) => {
    const supplierId = Number(req.params.supplierId);
    const supplier = db.prepare("SELECT id, name FROM parties WHERE id=? AND type='supplier'").get(supplierId);
    if (!supplier) return res.status(404).json({ error: 'Supplier not found' });
    const mode = ['cash', 'bank', 'upi'].includes(req.body.payment_mode) ? req.body.payment_mode : 'cash';
    const fromDate = periodFromDate(req.body.period || 'all');
    const billIds = Array.isArray(req.body.bill_ids)
        ? req.body.bill_ids.map(n => Number(n)).filter(n => Number.isInteger(n) && n > 0)
        : [];
    const idClause = billIds.length ? `AND id IN (${billIds.map(() => '?').join(',')})` : '';
    const dateClause = billIds.length ? '' : 'AND bill_date >= ?';
    const queryParams = billIds.length ? [supplierId, ...billIds] : [supplierId, fromDate];
    const updParams = billIds.length ? [mode, supplierId, ...billIds] : [mode, supplierId, fromDate];

    const result = db.transaction(() => {
        const affected = db.prepare(`
            SELECT id, bill_no, paid_amount, payment_mode, (net_amount - paid_amount) AS due
            FROM purchases
            WHERE supplier_id = ? ${dateClause} ${idClause} AND (net_amount - paid_amount) > 0.01
        `).all(...queryParams);
        const totalDue = affected.reduce((s, r) => s + Number(r.due || 0), 0);
        const r = db.prepare(`
            UPDATE purchases
            SET paid_amount = net_amount, payment_mode = ?
            WHERE supplier_id = ? ${dateClause} ${idClause} AND (net_amount - paid_amount) > 0.01
        `).run(...updParams);
        const undoItems = affected.map(x => ({ id: x.id, paid_amount: x.paid_amount, payment_mode: x.payment_mode }));
        if (r.changes > 0) {
            logSupplierPayment({
                supplier_id: supplierId,
                supplier_name: supplier.name,
                bill_count: r.changes,
                bill_nos: affected.map(x => x.bill_no).slice(0, 12).join(', ') + (affected.length > 12 ? ` (+${affected.length - 12} more)` : ''),
                amount_paid: totalDue,
                payment_mode: mode,
                action_type: billIds.length ? 'pay-selected' : 'pay-all',
                undo_data: { items: undoItems },
            });
        }
        return {
            ok: true,
            supplier_name: supplier.name,
            updated_bills: r.changes,
            cleared_amount: +totalDue.toFixed(2),
            payment_mode: mode,
            undo_items: undoItems,
        };
    })();
    for (const x of (result.undo_items || [])) enqueuePurchasePaymentSync(x.id);
    res.json(result);
});

app.post('/api/purchases/supplier/:supplierId/undo-pay-all', (req, res) => {
    const supplierId = Number(req.params.supplierId);
    const items = Array.isArray(req.body.items) ? req.body.items : [];
    const voucherId = Number(req.body.voucher_id || 0);
    if (!items.length && !voucherId) return res.status(400).json({ error: 'Nothing to undo' });
    const upd = db.prepare('UPDATE purchases SET paid_amount=?, payment_mode=? WHERE id=? AND supplier_id=?');
    const restored = db.transaction(() => {
        let count = 0;
        for (const it of items) {
            const r = upd.run(Number(it.paid_amount || 0), String(it.payment_mode || 'credit'), Number(it.id), supplierId);
            count += r.changes;
        }
        if (voucherId > 0) {
            db.prepare('DELETE FROM vouchers WHERE id=? AND party_id=?').run(voucherId, supplierId);
        }
        return count;
    })();
    for (const it of items) enqueuePurchasePaymentSync(Number(it.id));
    if (restored > 0 || voucherId > 0) {
        const supName = db.prepare('SELECT name FROM parties WHERE id=?').get(supplierId)?.name || 'Supplier';
        logSupplierPayment({
            supplier_id: supplierId,
            supplier_name: supName,
            bill_count: restored,
            bill_nos: `${restored} bill(s) restored to due`,
            amount_paid: 0,
            payment_mode: 'credit',
            action_type: 'undo',
        });
    }
    res.json({ ok: true, restored_bills: restored });
});

app.post('/api/purchases/payment-log/:logId/undo', (req, res) => {
    const logId = Number(req.params.logId);
    const row = db.prepare('SELECT * FROM supplier_payment_log WHERE id=?').get(logId);
    if (!row) return res.status(404).json({ error: 'Payment log entry not found' });
    let data = null;
    try { data = row.undo_json ? JSON.parse(row.undo_json) : null; } catch {}
    const items = Array.isArray(data?.items) ? data.items : [];
    const voucherId = Number(data?.voucher_id || 0);
    if (!items.length && !voucherId) return res.status(400).json({ error: 'This entry cannot be undone or was already undone' });

    const upd = db.prepare('UPDATE purchases SET paid_amount=?, payment_mode=? WHERE id=?');
    const restored = db.transaction(() => {
        let count = 0;
        for (const it of items) {
            const r = upd.run(Number(it.paid_amount || 0), String(it.payment_mode || 'credit'), Number(it.id));
            count += r.changes;
        }
        if (voucherId > 0) {
            db.prepare('DELETE FROM vouchers WHERE id=?').run(voucherId);
        }
        db.prepare("UPDATE supplier_payment_log SET undo_json='', action_type='undone' WHERE id=?").run(logId);
        return count;
    })();
    for (const it of items) enqueuePurchasePaymentSync(Number(it.id));
    logSupplierPayment({
        supplier_id: row.supplier_id,
        supplier_name: row.supplier_name,
        bill_count: restored,
        bill_nos: `Undid: ${row.bill_nos}`,
        amount_paid: -Number(row.amount_paid || 0),
        payment_mode: 'credit',
        action_type: 'undo-pay-all',
    });
    res.json({ ok: true, restored_bills: restored, voucher_deleted: voucherId > 0 });
});

app.post('/api/purchases/supplier/:supplierId/voucher-pay', (req, res) => {
    const supplierId = Number(req.params.supplierId);
    const supplier = db.prepare("SELECT id, name FROM parties WHERE id=? AND type='supplier'").get(supplierId);
    if (!supplier) return res.status(404).json({ error: 'Supplier not found' });

    const amount = Number(req.body.amount || 0);
    if (!(amount > 0)) return res.status(400).json({ error: 'Payment amount must be greater than 0' });

    const rawMode = String(req.body.payment_mode || 'cash').toLowerCase();
    const voucherMode = ['cash', 'bank', 'upi', 'cheque'].includes(rawMode) ? rawMode : 'cash';
    const purchaseMode = voucherMode === 'cheque' ? 'bank' : voucherMode;
    const voucherDate = String(req.body.voucher_date || '').trim() || new Date(Date.now() + 5.5 * 3600000).toISOString().slice(0, 10);
    const refNo = String(req.body.reference_no || '').trim();
    const notesIn = String(req.body.notes || '').trim();
    const customAllocs = Array.isArray(req.body.allocations) ? req.body.allocations : null;

    const result = db.transaction(() => {
        const pendingBills = db.prepare(`
            SELECT id, bill_no, supplier_bill_no, bill_date, net_amount, paid_amount, payment_mode,
                   ROUND(net_amount - paid_amount, 2) AS due
            FROM purchases
            WHERE supplier_id = ? AND (net_amount - paid_amount) > 0.01
            ORDER BY bill_date ASC, id ASC
        `).all(supplierId);

        const billMap = new Map(pendingBills.map(b => [b.id, b]));
        const applied = [];
        const undoItems = [];
        let remaining = +amount.toFixed(2);
        let allocatedTotal = 0;

        if (customAllocs && customAllocs.length) {
            for (const a of customAllocs) {
                const pid = Number(a.purchase_id || a.id);
                const bill = billMap.get(pid);
                if (!bill) continue;
                const reqPay = Math.max(0, Number(a.pay_amount || 0));
                const payAmt = +Math.min(reqPay, bill.due, remaining > 0 ? remaining + 0.01 : 0).toFixed(2);
                const actualPay = +Math.min(payAmt, bill.due).toFixed(2);
                if (actualPay <= 0.009) continue;
                undoItems.push({ id: bill.id, paid_amount: bill.paid_amount, payment_mode: bill.payment_mode });
                const newPaid = +Math.min(bill.net_amount, Number(bill.paid_amount || 0) + actualPay).toFixed(2);
                db.prepare('UPDATE purchases SET paid_amount=?, payment_mode=? WHERE id=?').run(newPaid, purchaseMode, bill.id);
                allocatedTotal = +(allocatedTotal + actualPay).toFixed(2);
                remaining = +Math.max(0, amount - allocatedTotal).toFixed(2);
                applied.push({ id: bill.id, bill_no: bill.bill_no, paid_now: actualPay, new_due: +(bill.net_amount - newPaid).toFixed(2) });
            }
        } else {
            for (const bill of pendingBills) {
                if (remaining <= 0.009) break;
                const payAmt = +Math.min(bill.due, remaining).toFixed(2);
                if (payAmt <= 0.009) continue;
                undoItems.push({ id: bill.id, paid_amount: bill.paid_amount, payment_mode: bill.payment_mode });
                const newPaid = +Math.min(bill.net_amount, Number(bill.paid_amount || 0) + payAmt).toFixed(2);
                db.prepare('UPDATE purchases SET paid_amount=?, payment_mode=? WHERE id=?').run(newPaid, purchaseMode, bill.id);
                allocatedTotal = +(allocatedTotal + payAmt).toFixed(2);
                remaining = +(remaining - payAmt).toFixed(2);
                applied.push({ id: bill.id, bill_no: bill.bill_no, paid_now: payAmt, new_due: +(bill.net_amount - newPaid).toFixed(2) });
            }
        }

        const nextVchId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM vouchers').get().n;
        const voucherNo = `PAY-${String(nextVchId).padStart(4, '0')}`;
        const billListStr = applied.map(x => `${x.bill_no} (${x.paid_now.toFixed(2)})`).slice(0, 8).join(', ')
            + (applied.length > 8 ? ` (+${applied.length - 8} more)` : '');
        const autoNotes = notesIn || (applied.length ? `Adjusted ${applied.length} bill(s): ${billListStr}` : 'Advance / On-account payment');

        const vRes = db.prepare(`INSERT INTO vouchers (voucher_no, voucher_type, party_id, party_name, voucher_date, amount, mode, reference_no, notes)
            VALUES (?,?,?,?,?,?,?,?,?)`).run(
            voucherNo, 'payment', supplierId, supplier.name, voucherDate,
            +amount.toFixed(2), voucherMode, refNo, autoNotes
        );

        const logBillNos = `${voucherNo}: ` + (applied.length
            ? (applied.map(x => x.bill_no).slice(0, 10).join(', ') + (applied.length > 10 ? ` (+${applied.length - 10} more)` : ''))
            : 'On-Account');
        const voucherId = Number(vRes.lastInsertRowid);
        logSupplierPayment({
            supplier_id: supplierId,
            supplier_name: supplier.name,
            bill_count: applied.length,
            bill_nos: logBillNos,
            amount_paid: +amount.toFixed(2),
            payment_mode: voucherMode,
            action_type: 'voucher-pay',
            undo_data: { voucher_id: voucherId, items: undoItems },
        });

        return {
            ok: true,
            voucher_id: voucherId,
            voucher_no: voucherNo,
            supplier_name: supplier.name,
            amount_paid: +amount.toFixed(2),
            allocated_amount: allocatedTotal,
            unallocated_amount: +Math.max(0, amount - allocatedTotal).toFixed(2),
            updated_bills: applied.length,
            payment_mode: voucherMode,
            applied,
            undo_items: undoItems,
        };
    })();

    for (const x of (result.undo_items || [])) enqueuePurchasePaymentSync(x.id);
    res.json(result);
});

app.patch('/api/purchases/:id/payment', (req, res) => {
    const bill = db.prepare('SELECT p.id, p.bill_no, p.supplier_id, p.net_amount, p.paid_amount, pt.name AS supplier_name FROM purchases p LEFT JOIN parties pt ON pt.id=p.supplier_id WHERE p.id=?').get(req.params.id);
    if (!bill) return res.status(404).json({ error: 'Purchase bill not found' });
    const mode = ['credit', 'cash', 'bank', 'upi'].includes(req.body.payment_mode) ? req.body.payment_mode : 'cash';
    const paid = Math.max(0, Number(req.body.paid_amount ?? bill.net_amount));
    const delta = +(paid - Number(bill.paid_amount || 0)).toFixed(2);
    db.prepare('UPDATE purchases SET paid_amount=?, payment_mode=? WHERE id=?').run(+paid.toFixed(2), mode, bill.id);
    enqueuePurchasePaymentSync(bill.id);
    if (delta > 0.01) {
        logSupplierPayment({
            supplier_id: bill.supplier_id,
            supplier_name: bill.supplier_name || 'Supplier',
            bill_count: 1,
            bill_nos: bill.bill_no,
            amount_paid: delta,
            payment_mode: mode,
            action_type: 'paid',
        });
    }
    res.json({ ok: true, paid_amount: +paid.toFixed(2), payment_mode: mode });
});

function purgeExpiredDeletedPurchases() {
    try {
        db.prepare("DELETE FROM deleted_purchases_backup WHERE expires_at <= datetime('now')").run();
    } catch {}
}
purgeExpiredDeletedPurchases();

app.get('/api/purchases/deleted', (req, res) => {
    purgeExpiredDeletedPurchases();
    const rows = db.prepare(`
        SELECT id, original_purchase_id, bill_no, supplier_id, supplier_name, supplier_bill_no, bill_date, net_amount, deleted_at, expires_at,
               CAST(MAX(0, CEIL(julianday(expires_at) - julianday('now'))) AS INTEGER) AS days_left
        FROM deleted_purchases_backup
        ORDER BY id DESC
    `).all();
    res.json(rows);
});

app.post('/api/purchases/deleted/:backupId/restore', (req, res) => {
    purgeExpiredDeletedPurchases();
    const bak = db.prepare('SELECT * FROM deleted_purchases_backup WHERE id=?').get(req.params.backupId);
    if (!bak) return res.status(404).json({ error: 'Deleted backup not found or expired' });
    const data = JSON.parse(bak.payload_json || '{}');
    const bill = data.bill || {};
    const items = Array.isArray(data.items) ? data.items : [];
    const sourceTable = data.source_table || null;

    try {
        const result = db.transaction(() => {
            let supplierId = Number(bill.supplier_id || 0);
            if (!supplierId || !db.prepare('SELECT id FROM parties WHERE id=?').get(supplierId)) {
                const exSup = db.prepare("SELECT id FROM parties WHERE type='supplier' AND LOWER(TRIM(name))=LOWER(TRIM(?)) LIMIT 1").get(bak.supplier_name || 'Supplier');
                supplierId = exSup ? exSup.id : Number(db.prepare("INSERT INTO parties (name, type, state_code) VALUES (?, 'supplier', '24')").run(bak.supplier_name || 'Supplier').lastInsertRowid);
            }
            let billNo = String(bill.bill_no || bak.bill_no || '').trim();
            if (!billNo || db.prepare('SELECT id FROM purchases WHERE bill_no=?').get(billNo)) {
                const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM purchases').get().n;
                billNo = `${billNo ? billNo + '-R' : 'PUR-'}${String(nextId).padStart(4, '0')}`;
            }

            const pRes = db.prepare(`INSERT INTO purchases (bill_no, supplier_id, supplier_bill_no, bill_date, bill_type, subtotal, discount_amount, cgst, sgst, igst, round_off, net_amount, payment_mode, paid_amount, notes)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
                billNo, supplierId, String(bill.supplier_bill_no || ''), bill.bill_date || bak.bill_date, bill.bill_type || 'gst',
                Number(bill.subtotal || 0), Number(bill.discount_amount || 0), Number(bill.cgst || 0), Number(bill.sgst || 0), Number(bill.igst || 0),
                Number(bill.round_off || 0), Number(bill.net_amount || 0), bill.payment_mode || 'credit', Number(bill.paid_amount || 0), String(bill.notes || '')
            );
            const purchaseId = Number(pRes.lastInsertRowid);

            const findBatch = db.prepare('SELECT id FROM batches WHERE item_id=? AND batch_no=? AND expiry=?');
            const insBatch = db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,?)');
            const insItem = db.prepare(`INSERT INTO purchase_items (purchase_id, item_id, batch_id, batch_no, expiry, qty, free_qty, mrp, purchase_rate, discount_percent, gst_percent, taxable_amount, cgst, sgst, igst, total_amount)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
            const insMov = db.prepare('INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)');
            const findItem = db.prepare('SELECT id, units_per_pack FROM items WHERE id=?');

            for (const it of items) {
                const itemRow = findItem.get(it.item_id);
                if (!itemRow) continue;
                let batch = findBatch.get(it.item_id, it.batch_no, it.expiry);
                let batchId = batch ? batch.id : Number(insBatch.run(it.item_id, it.batch_no, it.expiry, Number(it.mrp || 0), Number(it.purchase_rate || 0)).lastInsertRowid);
                insItem.run(
                    purchaseId, it.item_id, batchId, it.batch_no, it.expiry,
                    Number(it.qty || 0), Number(it.free_qty || 0), Number(it.mrp || 0), Number(it.purchase_rate || 0),
                    Number(it.discount_percent || 0), Number(it.gst_percent || 0),
                    Number(it.taxable_amount || 0), Number(it.cgst || 0), Number(it.sgst || 0), Number(it.igst || 0), Number(it.total_amount || 0)
                );
                const units = (Number(it.qty || 0) + Number(it.free_qty || 0)) * Math.max(1, itemRow.units_per_pack || 1);
                insMov.run(batchId, units, 'purchase', 'purchase', purchaseId);
            }
            if (sourceTable && Array.isArray(sourceTable.columns)) {
                billTable.saveSourceTable(db, purchaseId, sourceTable);
            }
            db.prepare('DELETE FROM deleted_purchases_backup WHERE id=?').run(bak.id);
            return { id: purchaseId, bill_no: billNo };
        })();
        res.json({ ok: true, ...result });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.delete('/api/purchases/deleted/:backupId', (req, res) => {
    db.prepare('DELETE FROM deleted_purchases_backup WHERE id=?').run(req.params.backupId);
    res.json({ ok: true });
});

app.delete('/api/purchases/:id', (req, res) => {
    purgeExpiredDeletedPurchases();
    const purchaseId = Number(req.params.id);
    const bill = db.prepare(`
        SELECT p.*, pt.name AS supplier_name
        FROM purchases p LEFT JOIN parties pt ON pt.id = p.supplier_id
        WHERE p.id=?
    `).get(purchaseId);
    if (!bill) return res.status(404).json({ error: 'Purchase bill not found' });

    try {
        db.transaction(() => {
            const items = db.prepare('SELECT * FROM purchase_items WHERE purchase_id=?').all(purchaseId);
            const sourceTable = billTable.loadSourceTable(db, purchaseId);
            db.prepare(`
                INSERT INTO deleted_purchases_backup
                  (original_purchase_id, bill_no, supplier_id, supplier_name, supplier_bill_no, bill_date, net_amount, payload_json)
                VALUES (?,?,?,?,?,?,?,?)
            `).run(
                purchaseId, bill.bill_no, bill.supplier_id, bill.supplier_name || '', bill.supplier_bill_no || '',
                bill.bill_date || '', Number(bill.net_amount || 0), JSON.stringify({ bill, items, source_table: sourceTable })
            );

            const hadOwnMovements = db.prepare("SELECT COUNT(*) AS n FROM stock_movements WHERE ref_type='purchase' AND ref_id=?").get(purchaseId).n > 0;
            if (hadOwnMovements) {
                db.prepare("DELETE FROM stock_movements WHERE ref_type='purchase' AND ref_id=?").run(purchaseId);
            } else {
                const insMov = db.prepare('INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)');
                const itemUpp = db.prepare('SELECT units_per_pack FROM items WHERE id=?');
                for (const oi of items) {
                    const upp = Math.max(1, itemUpp.get(oi.item_id)?.units_per_pack || 1);
                    const units = (Number(oi.qty || 0) + Number(oi.free_qty || 0)) * upp;
                    if (units > 0 && oi.batch_id) insMov.run(oi.batch_id, -units, 'purchase_delete', 'purchase_delete', purchaseId);
                }
            }
            try { db.prepare('DELETE FROM purchase_source_tables WHERE purchase_id=?').run(purchaseId); } catch {}
            db.prepare('DELETE FROM purchase_items WHERE purchase_id=?').run(purchaseId);
            db.prepare('DELETE FROM purchases WHERE id=?').run(purchaseId);
        })();
        res.json({ ok: true, bill_no: bill.bill_no });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/purchases/:id', (req, res) => {
    const bill = db.prepare(`
    SELECT p.*, pt.name AS supplier_name, pt.gstin AS supplier_gstin, pt.dl_no AS supplier_dl_no
    FROM purchases p JOIN parties pt ON pt.id = p.supplier_id WHERE p.id=?
  `).get(req.params.id);
    if (!bill) return res.status(404).json({ error: 'Purchase bill not found' });
    const items = db.prepare(`
    SELECT pi.*, i.name AS item_name, i.pack, i.company
    FROM purchase_items pi JOIN items i ON i.id = pi.item_id WHERE pi.purchase_id=?
  `).all(req.params.id);
    res.json({ ...bill, items, source_table: billTable.loadSourceTable(db, req.params.id) });
});

// ---------- Purchase Orders ----------
app.get('/api/purchase-orders', (req, res) => {
    const status = req.query.status || '';
    const where = status ? 'WHERE po.status = ?' : '';
    const rows = db.prepare(`
    SELECT po.*, pt.name AS supplier_name, pt.phone AS supplier_phone,
      (SELECT COUNT(*) FROM purchase_order_items poi WHERE poi.po_id = po.id) AS item_count,
      (SELECT COALESCE(SUM(poi.qty * poi.est_rate), 0) FROM purchase_order_items poi WHERE poi.po_id = po.id) AS est_total
    FROM purchase_orders po
    JOIN parties pt ON pt.id = po.supplier_id
    ${where}
    ORDER BY po.po_date DESC, po.id DESC
    LIMIT 200
  `).all(...(status ? [status] : []));
    res.json(rows);
});

app.get('/api/purchase-orders/:id', (req, res) => {
    const po = db.prepare(`
    SELECT po.*, pt.name AS supplier_name, pt.phone AS supplier_phone
    FROM purchase_orders po JOIN parties pt ON pt.id = po.supplier_id WHERE po.id=?
  `).get(req.params.id);
    if (!po) return res.status(404).json({ error: 'Purchase order not found' });
    const items = db.prepare(`
    SELECT poi.*, i.name AS item_name, i.pack, i.company, i.mrp, i.gst_percent, i.purchase_rate
    FROM purchase_order_items poi JOIN items i ON i.id = poi.item_id WHERE poi.po_id=?
  `).all(req.params.id);
    res.json({ ...po, items });
});

app.post('/api/purchase-orders', (req, res) => {
    const b = req.body;
    if (!b.supplier_id) return res.status(400).json({ error: 'Supplier is required' });
    if (!b.po_date) return res.status(400).json({ error: 'PO date is required' });
    if (!Array.isArray(b.items) || !b.items.length) return res.status(400).json({ error: 'At least one medicine item is required' });

    try {
        const result = db.transaction(() => {
            const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM purchase_orders').get().n;
            const poNo = `PO-${String(nextId).padStart(4, '0')}`;
            const r = db.prepare(`INSERT INTO purchase_orders (po_no, supplier_id, po_date, expected_date, notes) VALUES (?,?,?,?,?)`)
                .run(poNo, Number(b.supplier_id), b.po_date, String(b.expected_date || '').trim(), String(b.notes || '').trim());
            const poId = Number(r.lastInsertRowid);
            const ins = db.prepare(`INSERT INTO purchase_order_items (po_id, item_id, qty, est_rate) VALUES (?,?,?,?)`);
            for (const l of b.items) {
                const qty = Number(l.qty || 0);
                if (qty <= 0) continue;
                ins.run(poId, Number(l.item_id), qty, Number(l.est_rate || 0));
            }
            return { id: poId, po_no: poNo };
        })();
        res.json(result);
    } catch (e) {
        res.status(400).json({ error: e.message });
    }
});

app.patch('/api/purchase-orders/:id/status', (req, res) => {
    const st = req.body.status;
    if (!['pending', 'received', 'cancelled'].includes(st)) return res.status(400).json({ error: 'Invalid status' });
    const r = db.prepare('UPDATE purchase_orders SET status=? WHERE id=?').run(st, req.params.id);
    res.json({ changed: r.changes, status: st });
});

app.delete('/api/purchase-orders/:id', (req, res) => {
    res.json({ changed: db.prepare('DELETE FROM purchase_orders WHERE id=?').run(req.params.id).changes });
});

app.post('/api/purchases/parse-csv', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'CSV file is required' });
  const rawText = req.file.buffer.toString('utf8').replace(/^\uFEFF/, '');
  if (!rawText.trim()) return res.status(400).json({ error: 'CSV file is empty' });

  const normKey = s => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  const NAME_KEYS = [
    'name', 'medicinename', 'medicine', 'item', 'itemname', 'itemdesc', 'itemdescription',
    'product', 'productname', 'prodname', 'productdesc', 'description', 'particulars', 'particular',
    'drugname', 'drug', 'brandname', 'pname', 'iname', 'material', 'desc',
  ];
  const pickAny = (row, keys) => {
    for (const k of Object.keys(row)) {
      if (keys.includes(normKey(k))) return String(row[k] ?? '').trim();
    }
    return '';
  };
  const pickFuzzyName = row => {
    const exact = pickAny(row, NAME_KEYS);
    if (exact) return exact;
    for (const k of Object.keys(row)) {
      const nk = normKey(k);
      if (/(particular|item|medicine|product|drug|desc)/.test(nk) && !/(code|id|no|count|qty)/.test(nk)) {
        const v = String(row[k] ?? '').trim();
        if (v) return v;
      }
    }
    return '';
  };
  const parseNum = v => {
    const n = parseFloat(String(v || '').replace(/[₹,\s%]/g, ''));
    return Number.isFinite(n) ? n : 0;
  };
  const normCsvDate = s => {
    const t = String(s || '').trim();
    if (/^\d{4}-\d{2}-\d{2}/.test(t)) return t.slice(0, 10);
    if (/^\d{8}$/.test(t)) return `${t.slice(4, 8)}-${t.slice(2, 4)}-${t.slice(0, 2)}`;
    const m = /^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{2,4})$/.exec(t);
    if (m) {
      const yr = m[3].length === 2 ? '20' + m[3] : m[3];
      return `${yr}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`;
    }
    return '';
  };

  let header = { supplier_id: null, supplier_name: '', supplier_bill_no: '', bill_date: '' };
  let parsedRows = [];
  let detectedHeaders = [];

  try {
    const rawLines = rawText.split(/\r?\n/).filter(l => l.trim());
    const sampleChunk = rawLines.slice(0, 10).join('\n');
    const delims = [',', '\t', ';', '|'];
    let delimiter = ',';
    let bestDelimCount = 0;
    for (const d of delims) {
      const cnt = sampleChunk.split(d).length - 1;
      if (cnt > bestDelimCount) { bestDelimCount = cnt; delimiter = d; }
    }

    const firstCols = parse(rawLines[0], { delimiter, relax_column_count: true })[0] || [];
    const firstTag = String(firstCols[0] || '').trim().toUpperCase();
    const isHT = (firstTag === 'H' || firstTag === 'T') && firstCols.length >= 4;

    if (isHT) {
      for (const line of rawLines) {
        const c = parse(line, { delimiter, relax_column_count: true })[0] || [];
        const tag = String(c[0] || '').trim().toUpperCase();
        if (tag === 'H') {
          header.supplier_bill_no = String(c[1] || '').trim();
          header.supplier_name = String(c[2] || '').trim();
          header.bill_date = normCsvDate(c[3]);
        } else if (tag === 'T') {
          const name = String(c[2] || '').trim();
          if (!name) continue;
          parsedRows.push({
            name,
            company: String(c[5] || '').trim(),
            pack: '',
            hsn: '',
            batch_no: String(c[6] || '').trim() || 'IMP',
            expiry: String(c[7] || '').replace(/^'/, '').trim() || '12/28',
            qty: parseNum(c[9]) || parseNum(c[3]) || 1,
            free_qty: parseNum(c[10]) || 0,
            purchase_rate: parseNum(c[8]) || parseNum(c[18]) || 0,
            mrp: parseNum(c[17]) || parseNum(c[11]) || 0,
            discount_percent: parseNum(c[13]) || 0,
            gst_percent: parseNum(c[12]) || 12,
            amount: parseNum(c[16]) || 0,
          });
        }
      }
    } else {
      const allRows = parse(rawText, { delimiter, skip_empty_lines: true, bom: true, relax_column_count: true, trim: true });
      let headerRowIdx = 0;
      for (let i = 0; i < Math.min(allRows.length, 15); i++) {
        const colsNorm = allRows[i].map(normKey);
        const hasName = colsNorm.some(k => NAME_KEYS.includes(k) || /(particular|itemname|medicinename|productname|description)/.test(k));
        const hasOther = colsNorm.some(k => /^(qty|quantity|mrp|rate|purrate|purchaserate|batch|batchno|exp|expiry|amount|total)$/.test(k));
        if (hasName && hasOther) {
          headerRowIdx = i;
          break;
        }
      }

      // Scan preamble lines above headerRowIdx for supplier / bill no / date
      if (headerRowIdx > 0) {
        const preamble = allRows.slice(0, headerRowIdx).map(r => r.join(' ').trim()).join('\n');
        const bNoM = /(?:bill\s*no|inv(?:oice)?\s*no|order\s*no)[:.\s#-]*([A-Za-z0-9\-\/]+)/i.exec(preamble);
        if (bNoM) header.supplier_bill_no = bNoM[1].trim();
        const dtM = /\b(\d{1,4}[\/\-]\d{1,2}[\/\-]\d{2,4})\b/.exec(preamble);
        if (dtM) header.bill_date = normCsvDate(dtM[1]);
      }

      const hdrCols = (allRows[headerRowIdx] || []).map((c, idx) => String(c || '').trim() || `col_${idx}`);
      detectedHeaders = hdrCols;
      const records = [];
      for (let i = headerRowIdx + 1; i < allRows.length; i++) {
        const vals = allRows[i];
        const obj = {};
        hdrCols.forEach((h, idx) => { obj[h] = vals[idx] ?? ''; });
        records.push(obj);
      }

      const CORE_CSV_KEYS = new Set([
        ...NAME_KEYS,
        'supplier', 'suppliername', 'party', 'partyname', 'distributor', 'vendor',
        'billno', 'supplierbillno', 'invoiceno', 'invno', 'challanno', 'refno', 'orderno',
        'billdate', 'invoicedate', 'date', 'invdate', 'sr', 'srno', 'sno', 'slno',
        'pack', 'packing', 'packsize', 'packsizelabel', 'unit',
        'batch', 'batchno', 'batchnumber', 'lot', 'lotno',
        'expiry', 'exp', 'expdate', 'expirydate', 'expdt',
        'qty', 'quantity', 'billedqty', 'pqty', 'purqty', 'packs', 'strips',
        'free', 'freeqty', 'fq', 'sch', 'scheme', 'bonus',
        'mrp', 'mrprate', 'price', 'maxretailprice',
        'purchaserate', 'purrate', 'prate', 'ptr', 'rate', 'unitrate', 'basicrate', 'netrate', 'cost',
        'amount', 'amt', 'total', 'totalamount', 'netamt', 'netamount', 'gross', 'grossamount', 'value',
        'disc', 'dis', 'discper', 'disper', 'discount', 'discountpercent', 'discpct', 'discountpct', 'discp', 'discpercent',
        'gst', 'gstper', 'gstpercent', 'gstpct', 'gstp', 'tax', 'taxper', 'taxpct', 'igst', 'igstper', 'igstpct', 'cgst', 'cgstper', 'cgstpct', 'sgst', 'sgstper', 'sgstpct',
      ]);
      for (const row of records) {
        const supNm = pickAny(row, ['supplier', 'suppliername', 'party', 'partyname', 'distributor', 'vendor']);
        if (supNm && !header.supplier_name) header.supplier_name = supNm;
        const bNo = pickAny(row, ['billno', 'supplierbillno', 'invoiceno', 'invno', 'challanno', 'refno', 'orderno']);
        if (bNo && !header.supplier_bill_no) header.supplier_bill_no = bNo;
        const bDt = pickAny(row, ['billdate', 'invoicedate', 'date', 'invdate']);
        if (bDt && !header.bill_date) header.bill_date = normCsvDate(bDt);

        const name = pickFuzzyName(row);
        if (!name || /^(total|grand\s*total|sub\s*total|net\s*amount)$/i.test(name)) continue;

        const freeQty = parseNum(pickAny(row, ['free', 'freeqty', 'fq', 'sch', 'scheme', 'bonus']));
        const qtyRaw = pickAny(row, ['qty', 'quantity', 'billedqty', 'pqty', 'purqty', 'packs', 'strips']);
        const qty = qtyRaw !== '' ? parseNum(qtyRaw) : (freeQty > 0 ? 0 : 1);
        const mrp = parseNum(pickAny(row, ['mrp', 'mrprate', 'price', 'maxretailprice']));
        let pRate = parseNum(pickAny(row, ['purchaserate', 'purrate', 'prate', 'ptr', 'rate', 'unitrate', 'basicrate', 'netrate', 'cost']));
        const amount = parseNum(pickAny(row, ['amount', 'amt', 'total', 'totalamount', 'netamt', 'netamount', 'gross', 'grossamount', 'value']));
        if (pRate <= 0 && amount > 0 && qty > 0) pRate = +(amount / qty).toFixed(2);
        const discPct = parseNum(pickAny(row, ['disc', 'dis', 'discper', 'disper', 'discount', 'discountpercent', 'discpct', 'discountpct', 'discp', 'discpercent']));

        let gstRaw = pickAny(row, ['gst', 'gstper', 'gstpercent', 'gstpct', 'gstp', 'tax', 'taxper', 'taxpct', 'igst', 'igstper', 'igstpct']);
        let gstPct = gstRaw !== '' ? parseNum(gstRaw) : NaN;
        if (isNaN(gstPct)) {
          const cg = pickAny(row, ['cgst', 'cgstper', 'cgstpct']);
          const sg = pickAny(row, ['sgst', 'sgstper', 'sgstpct']);
          if (cg !== '' || sg !== '') gstPct = parseNum(cg) + parseNum(sg);
        }

        const extra = {};
        for (const h of hdrCols) {
          const nk = normKey(h);
          if (!CORE_CSV_KEYS.has(nk) || ['hsn', 'hsncode', 'hsncd', 'mfg', 'manufacturer', 'company', 'taxablevalue', 'taxable', 'netamount', 'netamt'].includes(nk)) {
            const v = String(row[h] ?? '').trim();
            if (v) extra[h] = v;
          }
        }

        parsedRows.push({
          name,
          company: pickAny(row, ['company', 'mfg', 'manufacturer', 'manufacturername', 'mfr', 'brand']),
          pack: pickAny(row, ['pack', 'packing', 'packsize', 'packsizelabel', 'unit']),
          hsn: pickAny(row, ['hsn', 'hsncode', 'hsncd']),
          batch_no: pickAny(row, ['batch', 'batchno', 'batchnumber', 'lot', 'lotno']) || 'IMP',
          expiry: pickAny(row, ['expiry', 'exp', 'expdate', 'expirydate', 'expdt']) || '12/28',
          qty,
          free_qty: freeQty,
          mrp,
          purchase_rate: pRate,
          discount_percent: discPct,
          gst_percent: Number.isFinite(gstPct) ? gstPct : null,
          amount,
          extra,
        });
      }
    }
  } catch (e) {
    return res.status(400).json({ error: 'Could not parse purchase CSV: ' + e.message });
  }

  if (!parsedRows.length) {
    const hint = detectedHeaders.length ? ` (Detected columns: ${detectedHeaders.slice(0, 12).join(', ')})` : '';
    return res.status(400).json({ error: `No medicine rows found in CSV${hint}` });
  }

  if (req.body && req.body.supplier_name && String(req.body.supplier_name).trim()) {
    header.supplier_name = String(req.body.supplier_name).trim();
  }
  if (req.body && req.body.supplier_bill_no && String(req.body.supplier_bill_no).trim()) {
    header.supplier_bill_no = String(req.body.supplier_bill_no).trim();
  }

  const findItem = db.prepare("SELECT * FROM items WHERE active=1 AND (LOWER(TRIM(name)) = LOWER(TRIM(?)) OR LOWER(LTRIM(name, '*& ')) = LOWER(TRIM(?))) LIMIT 1");
  const insItem = db.prepare(`INSERT INTO items (name, company, pack, units_per_pack, composition, hsn, gst_percent, mrp, purchase_rate, sale_rate, active)
    VALUES (?,?,?,1,'',?,?,?,?,?,1)`);
  const findSup = db.prepare("SELECT id, name FROM parties WHERE type='supplier' AND LOWER(TRIM(name)) = LOWER(TRIM(?)) LIMIT 1");
  const insSup = db.prepare("INSERT INTO parties (name, type, state_code) VALUES (?, 'supplier', '24')");

  let matched = 0, created = 0;
  const itemsOut = [];
  const extraColSet = new Set();

  db.transaction(() => {
    if (header.supplier_name) {
      let sup = findSup.get(header.supplier_name);
      if (!sup) {
        const sr = insSup.run(header.supplier_name);
        sup = { id: Number(sr.lastInsertRowid), name: header.supplier_name };
      }
      header.supplier_id = sup.id;
    }

    for (const r of parsedRows) {
      let it = findItem.get(r.name, r.name);
      if (it) {
        matched++;
      } else {
        const g = r.gst_percent != null ? r.gst_percent : 12;
        const ir = insItem.run(r.name, r.company, r.pack, r.hsn, g, r.mrp, r.purchase_rate, r.mrp);
        it = db.prepare('SELECT * FROM items WHERE id=?').get(Number(ir.lastInsertRowid));
        created++;
      }
      const normExp = normalizeExpiry(r.expiry) || '2028-12';
      const expMMYY = /^\d{4}-\d{2}$/.test(normExp) ? `${normExp.slice(5, 7)}/${normExp.slice(2, 4)}` : r.expiry;
      const extraObj = r.extra && typeof r.extra === 'object' ? { ...r.extra } : {};
      for (const k of Object.keys(extraObj)) extraColSet.add(k);
      itemsOut.push({
        item_id: it.id,
        name: it.name,
        pack: r.pack || it.pack || '',
        batch_no: r.batch_no,
        expiry: expMMYY,
        qty: r.qty,
        free_qty: r.free_qty,
        mrp: r.mrp || Number(it.mrp || 0),
        purchase_rate: r.purchase_rate || Number(it.purchase_rate || 0),
        discount_percent: r.discount_percent,
        gst_percent: r.gst_percent != null ? r.gst_percent : Number(it.gst_percent ?? 12),
        csv_amount: r.amount > 0 ? r.amount : null,
        extra: extraObj,
      });
    }
  })();

  res.json({ header, items: itemsOut, extra_columns: [...extraColSet], stats: { rows: itemsOut.length, matched, created } });
});

// ---------- Purchase Bill Photo / Image Import (Offline Windows OCR + Optional Gemini Vision) ----------
async function runWindowsOcrOnImage(imgBuffer, ext, rotateDeg = 0) {
  const tmpId = `skm_ocr_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  const tmpImg = path.join(os.tmpdir(), `${tmpId}${ext || '.jpg'}`);
  const tmpPs1 = path.join(os.tmpdir(), `${tmpId}.ps1`);
  const rotAction = rotateDeg === 90 ? 'Rotate90FlipNone' : (rotateDeg === 270 ? 'Rotate270FlipNone' : (rotateDeg === 180 ? 'Rotate180FlipNone' : ''));
  const psCode = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime] | Out-Null
[Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime] | Out-Null

$tmpPng = '${tmpImg.replace(/'/g, "''")}.ocr.png'
try {
  $orig = [System.Drawing.Image]::FromFile('${tmpImg.replace(/'/g, "''")}')
  try {
    if ($orig.PropertyIdList -contains 0x0112) {
      $ori = $orig.GetPropertyItem(0x0112).Value[0]
      if ($ori -eq 3) { $orig.RotateFlip([System.Drawing.RotateFlipType]::Rotate180FlipNone) }
      elseif ($ori -eq 6) { $orig.RotateFlip([System.Drawing.RotateFlipType]::Rotate90FlipNone) }
      elseif ($ori -eq 8) { $orig.RotateFlip([System.Drawing.RotateFlipType]::Rotate270FlipNone) }
    }
  } catch {}
  if ('${rotAction}') { $orig.RotateFlip([System.Drawing.RotateFlipType]::${rotAction || 'RotateNoneFlipNone'}) }
  $scale = if ($orig.Width -lt 1800) { [Math]::Min(3.5, 2200.0 / [Math]::Max(1, $orig.Width)) } else { 1.0 }
  $nw = [int]([Math]::Max(1, $orig.Width * $scale))
  $nh = [int]([Math]::Max(1, $orig.Height * $scale))
  $bmp = New-Object System.Drawing.Bitmap($nw, $nh)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $cm = New-Object System.Drawing.Imaging.ColorMatrix
  $c = 1.35; $t = 0.5 * (1.0 - $c)
  $cm.Matrix00 = 0.3*$c; $cm.Matrix01 = 0.3*$c; $cm.Matrix02 = 0.3*$c
  $cm.Matrix10 = 0.59*$c; $cm.Matrix11 = 0.59*$c; $cm.Matrix12 = 0.59*$c
  $cm.Matrix20 = 0.11*$c; $cm.Matrix21 = 0.11*$c; $cm.Matrix22 = 0.11*$c
  $cm.Matrix40 = $t; $cm.Matrix41 = $t; $cm.Matrix42 = $t
  $ia = New-Object System.Drawing.Imaging.ImageAttributes
  $ia.SetColorMatrix($cm)
  $g.DrawImage($orig, (New-Object System.Drawing.Rectangle(0,0,$nw,$nh)), 0, 0, $orig.Width, $orig.Height, [System.Drawing.GraphicsUnit]::Pixel, $ia)
  $g.Dispose(); $orig.Dispose()
  $bmp.Save($tmpPng, [System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
} catch {
  Copy-Item -LiteralPath '${tmpImg.replace(/'/g, "''")}' -Destination $tmpPng -Force
}

$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation\`1'
})[0]
function Await($op, $type) {
  $m = $asTask.MakeGenericMethod($type)
  $t = $m.Invoke($null, @($op))
  $t.GetAwaiter().GetResult()
}

$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($tmpPng)) ([Windows.Storage.StorageFile])
$stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$dec = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$sbmp = Await ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (-not $eng) { $eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage((New-Object Windows.Globalization.Language('en-US'))) }
$res = Await ($eng.RecognizeAsync($sbmp)) ([Windows.Media.Ocr.OcrResult])
$stream.Dispose()
Remove-Item -LiteralPath $tmpPng -Force -ErrorAction SilentlyContinue

$words = @()
foreach ($line in $res.Lines) {
  foreach ($w in $line.Words) {
    $words += [PSCustomObject]@{
      t = $w.Text
      x = [Math]::Round($w.BoundingRect.X, 1)
      y = [Math]::Round($w.BoundingRect.Y, 1)
      w = [Math]::Round($w.BoundingRect.Width, 1)
      h = [Math]::Round($w.BoundingRect.Height, 1)
    }
  }
}
[PSCustomObject]@{ text = $res.Text; words = $words } | ConvertTo-Json -Compress -Depth 4
`;
  fs.writeFileSync(tmpImg, imgBuffer);
  fs.writeFileSync(tmpPs1, psCode, 'utf8');
  try {
    const { stdout } = await runCmdAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', tmpPs1], os.tmpdir());
    const cleanJson = String(stdout || '{"text":"","words":[]}').replace(/[\u0000-\u001F]/g, ' ');
    return JSON.parse(cleanJson);
  } finally {
    try { fs.unlinkSync(tmpImg); } catch {}
    try { fs.unlinkSync(tmpPs1); } catch {}
  }
}

function groupOcrWordsIntoRows(words) {
  if (!Array.isArray(words) || !words.length) return [];
  const sorted = [...words].sort((a, b) => a.y - b.y || a.x - b.x);
  const rows = [];
  for (const w of sorted) {
    const yMid = Number(w.y || 0) + Number(w.h || 14) / 2;
    const tol = Math.max(8, Number(w.h || 14) * 0.65);
    let target = null;
    for (let i = rows.length - 1; i >= 0 && i >= rows.length - 5; i--) {
      if (Math.abs(rows[i].yMid - yMid) <= tol) { target = rows[i]; break; }
    }
    if (!target) {
      target = { yMid, words: [] };
      rows.push(target);
    }
    target.words.push(w);
  }
  for (const r of rows) {
    r.words.sort((a, b) => a.x - b.x);
    r.text = r.words.map(w => w.t).join(' ').trim();
  }
  return rows.filter(r => r.text);
}

function parseInvoiceDateText(s) {
  const txt = String(s || '');
  const iso = /\b(20\d{2})[\/\-](0?[1-9]|1[0-2])[\/\-](0?[1-9]|[12]\d|3[01])\b/.exec(txt);
  if (iso) return `${iso[1]}-${String(parseInt(iso[2], 10)).padStart(2, '0')}-${String(parseInt(iso[3], 10)).padStart(2, '0')}`;
  const dmy = /\b(0?[1-9]|[12]\d|3[01])[\/\-](0?[1-9]|1[0-2])[\/\-](20\d{2}|\d{2})\b/.exec(txt);
  if (!dmy) return '';
  const yr = dmy[3].length === 2 ? '20' + dmy[3] : dmy[3];
  return `${yr}-${String(parseInt(dmy[2], 10)).padStart(2, '0')}-${String(parseInt(dmy[1], 10)).padStart(2, '0')}`;
}

function parseExpColumnText(s) {
  const m = /(?:^|\D)(0?[1-9]|1[0-2])[\s\/\-]+(20\d{2}|\d{2})(?:\D|$)/.exec(String(s || ''));
  if (!m) return '12/28';
  const mo = String(parseInt(m[1], 10)).padStart(2, '0');
  const yr = m[2].length === 4 ? m[2].slice(2) : m[2];
  return `${mo}/${yr}`;
}

function parseFirstNum(s, defVal = 0) {
  const m = /\d+(?:\.\d+)?/.exec(String(s || '').replace(/,/g, ''));
  return m ? parseFloat(m[0]) : defVal;
}

function detectColumnRole(tok, allRowWords, idx) {
  const t = tok.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (!t) return null;
  if (t === 'sr' || t === 'sno' || t === 'sn') return 'sr';
  if (/^(particular|particulars|item|itemname|product|productname|description|medicine|drug)$/.test(t)) return 'name';
  if (/^(quantity|pack|packing|packsize|unit)$/.test(t)) return 'pack';
  if (/^(mfg|mfr|comp|company)$/.test(t)) return 'mfg';
  if (/^(hsn|hsncode|hsncd)$/.test(t)) return 'hsn';
  if (/^(batch|batchno|datch|betch|lot)$/.test(t)) return 'batch';
  if (/^(exp|expiry|expdt|expdate)$/.test(t)) return 'exp';
  if (t === 'mrp') return 'mrp';
  if (/^(rate|prate|purrate|purchaserate|ptr)$/.test(t)) return 'rate';
  if (t === 'qty' || t === 'billedqty' || t === 'pqty') return 'qty';
  if (t === 'free' || t === 'freeqty' || t === 'sch') return 'free';
  if (t === 'disamt' || t === 'discamt' || t === 'discountamt' || t === 'discountamount') return 'dis_amt';
  if (t === 'dis' || t === 'disc' || t === 'discper' || t === 'discount') return 'disc';
  if (t === 'gstamt' || t === 'taxamt') return 'gst_amt';
  if (t === 'gst' || t === 'gstper' || t === 'tax') return 'gst';
  if (/^(sgst|cgst|igst|sgsv|sgsvcgst)/.test(t)) return 'gst';
  if (t === 'gross' || t === 'grossamt' || t === 'grossamount') return 'gross_amount';
  if (t === 'net' || t === 'netamt' || t === 'netamount') return 'net_amount';
  if (/^(amount|amt|total|value)$/.test(t)) return 'amount';
  return null;
}

function parseTableByColumns(wordRows) {
  let hdrIdx = -1;
  let cols = [];
  for (let i = 0; i < wordRows.length; i++) {
    const r = wordRows[i];
    const detected = [];
    for (let j = 0; j < r.words.length; j++) {
      const w = r.words[j];
      const nextW = j + 1 < r.words.length ? r.words[j + 1] : null;
      const t1 = w.t.toLowerCase().replace(/[^a-z0-9%]/g, '');
      const t2 = nextW ? nextW.t.toLowerCase().replace(/[^a-z0-9%]/g, '') : '';
      let role = null;
      if (nextW && (nextW.x - (w.x + (w.w || 15))) < 35) {
        const pair = t1 + t2;
        if (pair === 'disamt' || pair === 'discamt' || pair === 'discountamt') { role = 'dis_amt'; j++; }
        else if (pair === 'dis%' || pair === 'disc%' || pair === 'disper' || pair === 'discper') { role = 'disc'; j++; }
        else if (pair === 'grossamount' || pair === 'grossamt') { role = 'gross_amount'; j++; }
        else if (pair === 'gst%' || pair === 'gstper') { role = 'gst'; j++; }
        else if (pair === 'gstamt' || pair === 'taxamt') { role = 'gst_amt'; j++; }
        else if (pair === 'netamount' || pair === 'netamt') { role = 'net_amount'; j++; }
        else if (pair === 'batchno' || pair === 'datchno') { role = 'batch'; j++; }
      }
      if (!role) role = detectColumnRole(w.t, r.words, j);
      if (role) {
        if (detected.some(d => d.role === role)) continue;
        detected.push({ role, x: w.x, w: w.w || 25, cx: w.x + (w.w || 20) / 2 });
      }
    }
    const roles = new Set(detected.map(d => d.role));
    const hasName = roles.has('name');
    const score = ['batch', 'exp', 'mrp', 'rate', 'qty', 'amount'].filter(k => roles.has(k)).length;
    if (hasName && score >= 2) {
      hdrIdx = i;
      cols = detected.sort((a, b) => a.x - b.x);
      break;
    }
  }
  if (hdrIdx < 0 || cols.length < 3) return null;

  // Build horizontal boundaries; keep SR column tight so centered DESCRIPTION/PARTICULAR headers don't lose left-aligned medicine names
  const bounds = cols.map((c, idx) => {
    const prev = idx > 0 ? cols[idx - 1] : null;
    const next = idx < cols.length - 1 ? cols[idx + 1] : null;
    let left;
    if (!prev) {
      left = -Infinity;
    } else if (prev.role === 'sr') {
      left = prev.x + (prev.w || 22) + 4;
    } else if (c.role === 'name') {
      left = prev.x + (prev.w || 22) + 4;
    } else {
      left = Math.max(prev.x + 12, c.x - 22);
    }
    let right;
    if (!next) {
      right = Infinity;
    } else if (c.role === 'sr') {
      right = c.x + (c.w || 22) + 4;
    } else if (next.role === 'name') {
      right = c.x + (c.w || 22) + 4;
    } else {
      right = Math.max(c.x + 12, next.x - 22);
    }
    return { role: c.role, x: c.x, left, right };
  });

  // If 'pack' (Quantity) exists but 'qty' (Qty.) doesn't, keep 'pack' as qty only when no other qty
  const hasSr = cols.some(c => c.role === 'sr');
  const srCol = bounds.find(b => b.role === 'sr');
  const hdrY = wordRows[hdrIdx].yMid;

  const bodyWords = [];
  let stopY = Infinity;
  for (let i = hdrIdx + 1; i < wordRows.length; i++) {
    const r = wordRows[i];
    if (/^\s*(total|grand\s*total|sub\s*total|net\s*amount|return\s*shall|thank\s*you|for\s+)/i.test(r.text)
        || /\btotal\b.*\d+/i.test(r.text) && r.words.length <= 4) {
      stopY = r.yMid - 5;
      break;
    }
    bodyWords.push(...r.words);
  }

  const filteredWords = bodyWords.filter(w => w.y > hdrY + 5 && (w.y + (w.h || 10) / 2) < stopY);
  if (!filteredWords.length) return [];

  // Identify item anchor rows
  let anchors = [];
  if (hasSr && srCol) {
    const srWords = filteredWords
      .filter(w => (w.x + (w.w || 10) / 2) >= srCol.left && (w.x + (w.w || 10) / 2) < srCol.right && /^\d{1,3}[.,)]?$/.test(w.t.trim()))
      .sort((a, b) => a.y - b.y);
    for (const sw of srWords) {
      const yMid = sw.y + (sw.h || 14) / 2;
      if (!anchors.length || yMid - anchors[anchors.length - 1].yMid > 11) {
        anchors.push({ sr: parseInt(sw.t, 10), yMid });
      }
    }
  }
  if (anchors.length < 2) {
    anchors = [];
    const priceCol = bounds.find(b => b.role === 'amount') || bounds.find(b => b.role === 'mrp') || bounds.find(b => b.role === 'rate');
    if (priceCol) {
      const pWords = filteredWords
        .filter(w => (w.x + (w.w || 10) / 2) >= priceCol.left && (w.x + (w.w || 10) / 2) < priceCol.right && /\d/.test(w.t))
        .sort((a, b) => a.y - b.y);
      for (const pw of pWords) {
        const yMid = pw.y + (pw.h || 14) / 2;
        if (!anchors.length || yMid - anchors[anchors.length - 1].yMid > 18) {
          anchors.push({ sr: anchors.length + 1, yMid });
        }
      }
    }
  }
  if (!anchors.length) return null;

  // Assign each word to the vertically closest anchor row, then to its column
  const itemBuckets = anchors.map(() => ({}));
  for (const w of filteredWords) {
    const wy = w.y + (w.h || 14) / 2;
    let bestIdx = 0;
    let bestDist = Infinity;
    for (let i = 0; i < anchors.length; i++) {
      const d = Math.abs(wy - anchors[i].yMid);
      if (d < bestDist) { bestDist = d; bestIdx = i; }
    }
    const wx = w.x + (w.w || 10) / 2;
    let colRole = null;
    for (const b of bounds) {
      if (wx >= b.left && wx < b.right) { colRole = b.role; break; }
    }
    if (!colRole) continue;
    if (!itemBuckets[bestIdx][colRole]) itemBuckets[bestIdx][colRole] = [];
    itemBuckets[bestIdx][colRole].push(w);
  }

  const items = [];
  for (const bucket of itemBuckets) {
    const joinCol = role => (bucket[role] || []).sort((a, b) => a.y - b.y || a.x - b.x).map(w => w.t).join(' ').trim();
    const medName = joinCol('name').replace(/\s+/g, ' ').trim();
    if (!medName || medName.length < 2) continue;

    const batchNo = joinCol('batch').replace(/\s+/g, '').toUpperCase() || 'IMP';
    const expiry = parseExpColumnText(joinCol('exp'));
    let mrp = parseFirstNum(joinCol('mrp'), 0);
    let rate = parseFirstNum(joinCol('rate'), 0);
    const qty = parseFirstNum(joinCol('qty'), 0) || parseFirstNum(joinCol('pack'), 1) || 1;
    let freeQty = parseFirstNum(joinCol('free'), 0);
    if (freeQty >= 100 && qty < 50) freeQty = 0;
    let discPct = parseFirstNum(joinCol('disc'), 0);
    if (discPct > 90) discPct = 0;
    const disAmt = parseFirstNum(joinCol('dis_amt'), 0);
    const grossAmt = parseFirstNum(joinCol('gross_amount'), 0);
    const gstRaw = joinCol('gst');
    let gstPct = gstRaw ? parseFirstNum(gstRaw, 12) : null;
    if (gstPct !== null && (gstPct > 28 || gstPct < 0)) gstPct = 0;
    const gstAmt = parseFirstNum(joinCol('gst_amt'), 0);
    const netAmt = parseFirstNum(joinCol('net_amount'), 0);
    const amt = parseFirstNum(joinCol('amount'), 0) || netAmt || grossAmt;
    if (rate <= 0 && amt > 0 && qty > 0) rate = +(amt / qty).toFixed(2);
    if (mrp >= 1000 && rate > 0 && rate < 1000 && mrp / rate > 30) mrp = +(mrp / 100).toFixed(2);
    if (rate >= 1000 && mrp > 0 && mrp < 1000 && rate / mrp > 30) rate = +(rate / 100).toFixed(2);
    if (mrp >= 1000 && rate >= 1000 && amt > 0 && amt < 2000 && (qty * rate) / amt > 30) {
      mrp = +(mrp / 100).toFixed(2);
      rate = +(rate / 100).toFixed(2);
    }
    if (discPct <= 0 && disAmt > 0) {
      const baseForDisc = grossAmt > 0 ? grossAmt : (qty * rate);
      if (baseForDisc > 0) discPct = +((disAmt / baseForDisc) * 100).toFixed(2);
    }

    const extra = {};
    const hsnVal = joinCol('hsn');
    const mfgVal = joinCol('mfg');
    if (hsnVal) extra['HSN'] = hsnVal;
    if (mfgVal) extra['Mfg'] = mfgVal;
    if (joinCol('dis_amt')) extra['Dis Amt'] = joinCol('dis_amt');
    if (joinCol('gross_amount')) extra['Gross Amt'] = joinCol('gross_amount');
    if (joinCol('gst_amt')) extra['GST Amt'] = joinCol('gst_amt');
    if (joinCol('net_amount')) extra['Net Amt'] = joinCol('net_amount');

    items.push({
      name: medName,
      pack: joinCol('pack'),
      hsn: hsnVal,
      batch_no: batchNo,
      expiry,
      qty,
      free_qty: freeQty,
      mrp,
      purchase_rate: rate,
      discount_percent: discPct,
      gst_percent: gstPct,
      extra,
    });
  }
  return items;
}

function parsePharmacyInvoiceOcr(ocrResult) {
  const wordRows = groupOcrWordsIntoRows(ocrResult.words || []);
  const lines = wordRows.length ? wordRows.map(r => r.text) : String(ocrResult.text || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const fullText = lines.join('\n');

  const header = { supplier_name: '', supplier_bill_no: '', bill_date: '' };
  const billNoMatch = /(?:bill\s*no|inv(?:oice)?\s*no|order\s*no|challan\s*no|memo\s*no)[:.\s#-]*([A-Za-z0-9\-\/]+)/i.exec(fullText);
  if (billNoMatch) header.supplier_bill_no = billNoMatch[1].trim();
  header.bill_date = parseInvoiceDateText(fullText) || new Date().toISOString().slice(0, 10);

  const suppliers = db.prepare("SELECT id, name FROM parties WHERE type='supplier'").all();
  const upperText = fullText.toUpperCase();
  const upperLines = lines.map(l => l.toUpperCase());
  let bestSup = null;
  for (const s of suppliers) {
    const nm = String(s.name || '').trim().toUpperCase();
    if (nm.length < 4) continue;
    const exactLine = upperLines.some(ul => ul === nm);
    if (exactLine || (nm.length >= 8 && upperText.includes(nm))) {
      if (!bestSup || nm.length > bestSup.name.length) bestSup = s;
    }
  }
  if (bestSup) {
    header.supplier_id = bestSup.id;
    header.supplier_name = bestSup.name;
  } else {
    const firstCand = lines.find(l => l.length >= 4 && !/tax\s*invoice|gstin|bill|date|phone|mobile|dl\s*no/i.test(l));
    if (firstCand) header.supplier_name = firstCand.slice(0, 100);
  }

  const colItems = parseTableByColumns(wordRows);
  if (colItems && colItems.length) {
    return { header, items: colItems, raw_text: fullText };
  }

  const skipLineRe = /\b(tax\s*invoice|gstin|dl\.?\s*no|drug\s*lic|phone|mobile|email|subtotal|grand\s*total|net\s*amount|round\s*off|cgst|sgst|igst|thank\s*you|terms|bank|ifsc|a\/c|particulars|item\s*name|product\s*name|hsn|batch|expiry|mrp|p\.?rate)\b/i;
  const items = [];

  for (const rawLine of lines) {
    if (rawLine.length < 6 || skipLineRe.test(rawLine)) continue;
    const expMatch = /\b(0?[1-9]|1[0-2])\s*[\/\-]\s*(20\d{2}|\d{2})\b/.exec(rawLine);
    const nums = [...rawLine.matchAll(/\b\d+(?:\.\d{1,2})?\b/g)].map(m => ({ val: parseFloat(m[0]), raw: m[0], idx: m.index }));
    if (!expMatch && nums.length < 3) continue;

    let clean = rawLine;
    let expiry = '12/28';
    if (expMatch) {
      const mo = String(parseInt(expMatch[1], 10)).padStart(2, '0');
      const yr = expMatch[2].length === 4 ? expMatch[2].slice(2) : expMatch[2];
      expiry = `${mo}/${yr}`;
      clean = clean.slice(0, expMatch.index) + ' ' + clean.slice(expMatch.index + expMatch[0].length);
    }

    clean = clean.replace(/^\s*\d{1,3}[.)]?\s+/, '');
    const tokens = clean.split(/\s+/).filter(Boolean);
    const nameTokens = [];
    let batchNo = '';
    const numericTail = [];
    let hitNumbers = false;

    for (const tok of tokens) {
      const isPureNum = /^\d+(?:\.\d{1,2})?%?$/.test(tok);
      const isBatchLike = /^[A-Za-z]{1,4}\d{2,}[A-Za-z0-9]*$|^\d{2,}[A-Za-z]+\d*$/.test(tok);
      if (!hitNumbers && !isPureNum && !isBatchLike) {
        nameTokens.push(tok);
      } else {
        hitNumbers = true;
        if (isBatchLike && !batchNo) {
          batchNo = tok.toUpperCase();
        } else if (isPureNum) {
          const n = parseFloat(tok.replace('%', ''));
          if (Number.isFinite(n)) numericTail.push(n);
        }
      }
    }

    const medName = nameTokens.join(' ').replace(/[^A-Za-z0-9\s.+\-\/]/g, '').trim();
    if (medName.length < 2 || numericTail.length < 2) continue;

    let qty = 1, freeQty = 0, mrp = 0, pRate = 0, discPct = 0, gstPct = null;
    const smallInts = numericTail.filter(n => Number.isInteger(n) && n >= 1 && n <= 500);
    qty = smallInts[0] || 1;
    const prices = numericTail.filter(n => n > 0 && n !== qty);
    if (prices.length >= 2) {
      mrp = Math.max(prices[0], prices[1]);
      pRate = Math.min(prices[0], prices[1]);
    } else if (prices.length === 1) {
      mrp = prices[0];
      pRate = +(mrp * 0.8).toFixed(2);
    }
    const gstCand = numericTail.find(n => [0, 5, 12, 18, 28].includes(n));
    if (gstCand !== undefined) gstPct = gstCand;

    items.push({
      name: medName,
      pack: '',
      batch_no: batchNo || 'IMP',
      expiry,
      qty,
      free_qty: freeQty,
      mrp,
      purchase_rate: pRate,
      discount_percent: discPct,
      gst_percent: gstPct,
    });
  }

  return { header, items, raw_text: fullText };
}

async function extractPurchaseWithGemini(imgBuffer, mimeType, apiKey) {
  const promptText = [
    'Extract this Indian pharmacy/distributor purchase invoice into strict JSON only (no markdown).',
    'Schema: {"supplier_name":"","supplier_bill_no":"","bill_date":"YYYY-MM-DD","items":[{"name":"","pack":"","hsn":"","batch_no":"","expiry":"MM/YY","qty":1,"free_qty":0,"mrp":0,"purchase_rate":0,"discount_percent":0,"discount_amount":0,"gross_amount":0,"gst_percent":0,"gst_amount":0,"net_amount":0}]}',
    'Rules: Keep exact item/medicine names from the bill; distinguish digit 0 from letter O in invoice/batch numbers; use MM/YY for expiry (or empty if not shown); if discount_percent is 0 but discount_amount > 0, still return discount_amount accurately; use 0 for missing numeric fields.',
  ].join(' ');
  const models = ['gemini-2.5-flash', 'gemini-3.8-flash', 'gemini-2.5-flash-lite'];
  let lastErr = null;
  for (const modelName of models) {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${modelName}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const resp = await fetch(url, {
      method: 'POST',
      signal: AbortSignal.timeout(15000),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{
          parts: [
            { text: promptText },
            { inline_data: { mime_type: mimeType || 'image/jpeg', data: imgBuffer.toString('base64') } },
          ],
        }],
        generationConfig: { responseMimeType: 'application/json', temperature: 0.1 },
      }),
    });
    if (resp.ok) {
      const data = await resp.json();
      const raw = data?.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
      const parsed = JSON.parse(raw);
      const mappedItems = (Array.isArray(parsed.items) ? parsed.items : []).map(it => {
        const qty = Number(it.qty || 1) || 1;
        const rate = Number(it.purchase_rate || 0) || 0;
        const gross = Number(it.gross_amount || 0) || (qty * rate);
        const disAmt = Number(it.discount_amount || 0) || 0;
        let discPct = Number(it.discount_percent || 0) || 0;
        if (discPct <= 0 && disAmt > 0 && gross > 0) {
          discPct = +((disAmt / gross) * 100).toFixed(2);
        }
        const extra = {};
        if (it.hsn) extra['HSN'] = String(it.hsn);
        if (disAmt > 0) extra['Dis Amt'] = String(disAmt);
        if (Number(it.gross_amount || 0) > 0) extra['Gross Amt'] = String(it.gross_amount);
        if (Number(it.gst_amount || 0) > 0) extra['GST Amt'] = String(it.gst_amount);
        if (Number(it.net_amount || 0) > 0) extra['Net Amt'] = String(it.net_amount);
        return {
          ...it,
          discount_percent: discPct,
          extra,
        };
      });
      return {
        header: {
          supplier_name: String(parsed.supplier_name || '').trim(),
          supplier_bill_no: String(parsed.supplier_bill_no || '').trim(),
          bill_date: String(parsed.bill_date || '').trim() || new Date().toISOString().slice(0, 10),
        },
        items: mappedItems,
        raw_text: raw,
      };
    }
    const errTxt = await resp.text();
    lastErr = new Error(`Gemini Vision error (${resp.status}): ${errTxt.slice(0, 200)}`);
    if (![429, 503, 404].includes(resp.status)) throw lastErr;
  }
  throw lastErr || new Error('Gemini Vision unavailable');
}

function enrichParsedPurchaseData(parsed) {
  const header = parsed.header || {};
  if (header.supplier_name && !header.supplier_id) {
    const sup = db.prepare("SELECT id, name FROM parties WHERE type='supplier' AND (LOWER(TRIM(name)) = LOWER(TRIM(?)) OR LOWER(name) LIKE ?) LIMIT 1")
      .get(header.supplier_name, `%${header.supplier_name.toLowerCase()}%`);
    if (sup) {
      header.supplier_id = sup.id;
      header.supplier_name = sup.name;
    }
  }

  const findExact = db.prepare("SELECT * FROM items WHERE active=1 AND (LOWER(TRIM(name)) = LOWER(TRIM(?)) OR LOWER(LTRIM(name, '*& ')) = LOWER(TRIM(?))) LIMIT 1");
  const findCandidates = db.prepare("SELECT * FROM items WHERE active=1 AND LOWER(LTRIM(name, '*& ')) LIKE ? LIMIT 60");

  const extraColSet = new Set();
  const itemsOut = (parsed.items || []).map(r => {
    const rawName = String(r.name || '').trim();
    let it = rawName ? findExact.get(rawName, rawName) : null;
    if (!it && rawName.length >= 3) {
      const toks = rawName.toLowerCase().replace(/(\d)(mg|ml|gm|mcg|iu)\b/g, '$1 $2').replace(/[^a-z0-9]+/g, ' ').trim().split(/\s+/).filter(Boolean);
      const firstWord = toks[0] || '';
      if (firstWord.length >= 3) {
        const cands = findCandidates.all(`${firstWord}%`);
        let best = null, bestScore = 0;
        for (const c of cands) {
          const cNorm = String(c.name || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
          const cToks = new Set(cNorm.split(/\s+/).filter(Boolean));
          let hits = 0;
          for (const t of toks) {
            if (cToks.has(t) || cNorm.includes(t)) hits++;
          }
          const numToks = toks.filter(t => /\d/.test(t));
          const numMatch = numToks.every(nt => cNorm.includes(nt));
          if (toks.length >= 2 && (hits / toks.length) < 0.85) continue;
          if (toks.length === 1 && hits < 1) continue;
          if (numToks.length > 0 && !numMatch) continue;
          const score = hits * 10 - Math.abs(cToks.size - toks.length);
          if (score > bestScore) { bestScore = score; best = c; }
        }
        if (best) it = best;
      }
    }
    const expNorm = normalizeExpiry(r.expiry) || '2028-12';
    const expMMYY = `${expNorm.slice(5, 7)}/${expNorm.slice(2, 4)}`;
    const extraObj = (r.extra && typeof r.extra === 'object') ? { ...r.extra } : {};
    for (const k of Object.keys(extraObj)) extraColSet.add(k);
    return {
      item_id: it ? it.id : null,
      matched_name: it ? it.name : '',
      name: it ? it.name : rawName,
      pack: String(r.pack || (it ? it.pack : '') || ''),
      hsn: String(r.hsn || (it ? it.hsn : '') || ''),
      batch_no: String(r.batch_no || 'IMP').trim() || 'IMP',
      expiry: expMMYY,
      qty: r.qty != null ? Number(r.qty) : (Number(r.free_qty || 0) > 0 ? 0 : 1),
      free_qty: Number(r.free_qty || 0) || 0,
      mrp: Number(r.mrp || 0) > 0 ? Number(r.mrp) : Number(it ? it.mrp : 0),
      purchase_rate: Number(r.purchase_rate || 0) > 0 ? Number(r.purchase_rate) : Number(it ? it.purchase_rate : 0),
      discount_percent: Number(r.discount_percent || 0) || 0,
      gst_percent: r.gst_percent != null ? Number(r.gst_percent) : Number(it ? it.gst_percent : 12),
      extra: extraObj,
      missing: r.missing || [],
      source_row: r.source_row || null,
    };
  });

  return { header, items: itemsOut, extra_columns: [...extraColSet], raw_text: parsed.raw_text || '' };
}

function itemsToCsvText(items) {
  const escCsv = v => {
    const s = String(v ?? '');
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const hdr = ['Particular', 'Pack', 'Batch No', 'Expiry', 'Qty', 'Free', 'MRP', 'Pur.Rate', 'Disc%', 'GST%'];
  const lines = [hdr.join(',')];
  for (const r of (items || [])) {
    lines.push([
      r.name, r.pack, r.batch_no, r.expiry, r.qty, r.free_qty,
      r.mrp, r.purchase_rate, r.discount_percent, r.gst_percent,
    ].map(escCsv).join(','));
  }
  return lines.join('\n');
}

async function runOcrWithAutoRotate(buffer, ext) {
  const ocrRes = await runWindowsOcrOnImage(buffer, ext, 0);
  let parsed = parsePharmacyInvoiceOcr(ocrRes);
  if (!parsed.items || parsed.items.length < 2) {
    for (const deg of [270, 90]) {
      const rotOcr = await runWindowsOcrOnImage(buffer, ext, deg);
      const rotParsed = parsePharmacyInvoiceOcr(rotOcr);
      if ((rotParsed.items || []).length > (parsed.items || []).length) {
        parsed = rotParsed;
        break;
      }
    }
  }
  return parsed;
}

const imageToCsvHandler = makeImageToCsvHandler({
  // lazy wrappers: these helpers are defined elsewhere in the file
  getSettingsMap: () => getSettingsMap(),
  enrichParsedPurchaseData: p => enrichParsedPurchaseData(p),
  runCmdAsync: (...a) => runCmdAsync(...a),
  runOcrWithAutoRotate: (...a) => runOcrWithAutoRotate(...a),
  parse, fs, path, os, baseDir: __dirname,
  python: process.platform === 'win32' ? 'python' : 'python3',   // use 'py' if that is what works on this machine
});
app.post('/api/purchases/image-to-csv', upload.single('file'), imageToCsvHandler);
app.post('/api/purchases/parse-image', upload.single('file'), imageToCsvHandler);

function resolveNewItemsForPurchase(rawItems) {
  const findExact = db.prepare("SELECT id FROM items WHERE active=1 AND LOWER(TRIM(name)) = LOWER(TRIM(?)) LIMIT 1");
  const insNewItem = db.prepare(`INSERT INTO items (name, company, pack, units_per_pack, composition, hsn, gst_percent, mrp, purchase_rate, sale_rate, active)
    VALUES (?,'',?,1,'',?,?,?,?,?,1)`);
  return rawItems.map(line => {
    let itemId = Number(line.item_id || 0);
    if (!itemId) {
      const nm = String(line.name || '').trim();
      if (!nm) throw new Error('Medicine name cannot be empty');
      const ex = findExact.get(nm);
      if (ex) {
        itemId = ex.id;
      } else {
        const mrp = Number(line.mrp || 0);
        const pr = Number(line.purchase_rate || 0);
        const gst = Number(line.gst_percent ?? 12);
        itemId = Number(insNewItem.run(nm, String(line.pack || '').trim(), String(line.hsn || '').trim(), gst, mrp, pr, mrp || pr).lastInsertRowid);
      }
    }
    return { ...line, item_id: itemId };
  });
}

function nextUniqueBillNo(table, prefix) {
    let n = db.prepare(`SELECT COALESCE(MAX(id), 0) + 1 AS n FROM ${table}`).get().n;
    const chk = db.prepare(`SELECT 1 FROM ${table} WHERE bill_no=? LIMIT 1`);
    let billNo = `${prefix}${String(n).padStart(4, '0')}`;
    while (chk.get(billNo)) {
        n++;
        billNo = `${prefix}${String(n).padStart(4, '0')}`;
    }
    return billNo;
}

app.post('/api/purchases/confirm-image', (req, res) => {
  const b = req.body || {};
  const rawItems = Array.isArray(b.items) ? b.items : [];
  if (!rawItems.length) return res.status(400).json({ error: 'At least one medicine item is required' });

  try {
    const prepared = db.transaction(() => {
      let supplierId = Number(b.supplier_id || 0);
      if (!supplierId && b.supplier_name && String(b.supplier_name).trim()) {
        const supName = String(b.supplier_name).trim();
        const existingSup = db.prepare("SELECT id FROM parties WHERE type='supplier' AND LOWER(TRIM(name)) = LOWER(TRIM(?)) LIMIT 1").get(supName);
        if (existingSup) {
          supplierId = existingSup.id;
        } else {
          supplierId = Number(db.prepare("INSERT INTO parties (name, type, state_code) VALUES (?, 'supplier', '24')").run(supName).lastInsertRowid);
        }
      }

      const finalItems = resolveNewItemsForPurchase(rawItems);

      return { ...b, supplier_id: supplierId, items: finalItems };
    })();

    const norm = normalizePurchasePayload(prepared);
    if (norm.error) return res.status(400).json({ error: norm.error });
    const { supplier, settings, billType, normalizedLines, subtotal, discountAmount, cgstSum, sgstSum, igstSum, netAmount, roundOff, paymentMode, paidAmount } = norm;

    const result = db.transaction(() => {
      const prefix = billType === 'non_gst' ? 'CHL-PUR-' : (settings.purchase_prefix || 'PUR-');
      const billNo = nextUniqueBillNo('purchases', prefix);

      const pRes = db.prepare(`INSERT INTO purchases (bill_no, supplier_id, supplier_bill_no, bill_date, bill_type, subtotal, discount_amount, cgst, sgst, igst, round_off, net_amount, payment_mode, paid_amount, notes)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        billNo, supplier.id, String(prepared.supplier_bill_no || '').trim(), prepared.bill_date, billType,
        +subtotal.toFixed(2), +discountAmount.toFixed(2), +cgstSum.toFixed(2), +sgstSum.toFixed(2), +igstSum.toFixed(2),
        roundOff, netAmount, paymentMode, +paidAmount.toFixed(2), String(prepared.notes || 'Imported from bill photo').trim()
      );
      const purchaseId = Number(pRes.lastInsertRowid);
      if (prepared.source_table && Array.isArray(prepared.source_table.columns)) {
        billTable.saveSourceTable(db, purchaseId, {
          ...prepared.source_table,
          engine: String(b.engine || ''),
          header: { supplier_bill_no: prepared.supplier_bill_no, bill_date: prepared.bill_date },
          warnings: Array.isArray(b.warnings) ? b.warnings : [],
        });
      }

      const findBatch = db.prepare('SELECT id FROM batches WHERE item_id=? AND batch_no=? AND expiry=?');
      const insBatch = db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,?)');
      const updBatch = db.prepare('UPDATE batches SET mrp=?, purchase_rate=? WHERE id=?');
      const insItem = db.prepare(`INSERT INTO purchase_items (purchase_id, item_id, batch_id, batch_no, expiry, qty, free_qty, mrp, purchase_rate, discount_percent, gst_percent, taxable_amount, cgst, sgst, igst, total_amount)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
      const insMov = db.prepare(`INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)`);
      const updItemRates = db.prepare('UPDATE items SET mrp=CASE WHEN ?>0 THEN ? ELSE mrp END, purchase_rate=CASE WHEN ?>0 THEN ? ELSE purchase_rate END WHERE id=?');

      for (const l of normalizedLines) {
        let batch = findBatch.get(l.item.id, l.batchNo, l.expiry);
        let batchId;
        if (!batch) {
          batchId = Number(insBatch.run(l.item.id, l.batchNo, l.expiry, l.mrp, l.rate).lastInsertRowid);
        } else {
          batchId = batch.id;
          updBatch.run(l.mrp, l.rate, batchId);
        }
        insItem.run(purchaseId, l.item.id, batchId, l.batchNo, l.expiry, l.qty, l.freeQty, l.mrp, l.rate, l.discPct, l.gstPct, +l.taxable.toFixed(2), +l.cgst.toFixed(2), +l.sgst.toFixed(2), +l.igst.toFixed(2), +l.total.toFixed(2));
        const unitsAdded = (l.qty + l.freeQty) * Math.max(1, l.item.units_per_pack || 1);
        insMov.run(batchId, unitsAdded, 'purchase', 'purchase', purchaseId);
        updItemRates.run(l.mrp, l.mrp, l.rate, l.rate, l.item.id);
      }
      return { id: purchaseId, bill_no: billNo, net_amount: netAmount };
    })();

    db.enqueueSync('purchase', result.id, 'create', buildPurchaseSyncPayload(result.bill_no, supplier, prepared, norm));
    res.json(result);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

function normalizePurchasePayload(b) {
    if (!b.supplier_id) return { error: 'Supplier is required' };
    if (!b.bill_date) return { error: 'Bill date is required' };
    if (!Array.isArray(b.items) || b.items.length === 0) return { error: 'At least one medicine item is required' };

    const supplier = db.prepare('SELECT * FROM parties WHERE id=?').get(b.supplier_id);
    if (!supplier) return { error: 'Invalid supplier' };

    const settings = getSettingsMap();
    const billType = b.bill_type === 'non_gst' ? 'non_gst' : 'gst';
    const isInterstate = Boolean(billType === 'gst' && settings.state_code && supplier.state_code && settings.state_code !== supplier.state_code);

    const normalizedLines = [];
    for (let idx = 0; idx < b.items.length; idx++) {
        const line = b.items[idx];
        const item = db.prepare('SELECT * FROM items WHERE id=? AND active=1').get(line.item_id);
        if (!item) return { error: `Row ${idx + 1}: invalid item` };
        const batchNo = String(line.batch_no || '').trim();
        if (!batchNo) return { error: `Row ${idx + 1}: batch number required` };
        const expiry = normalizeExpiry(line.expiry);
        if (!expiry) return { error: `Row ${idx + 1}: invalid expiry (use MM/YY or YYYY-MM)` };
        const qty = Number(line.qty || 0);
        const freeQty = Number(line.free_qty || 0);
        if (qty <= 0 && freeQty <= 0) return { error: `Row ${idx + 1}: quantity must be > 0` };

        const rate = Number(line.purchase_rate || 0);
        const discPct = Number(line.discount_percent || 0);
        const gstPct = billType === 'non_gst' ? 0 : Number(line.gst_percent ?? item.gst_percent ?? 12);
        const gross = qty * rate;
        const discAmt = gross * (discPct / 100);
        const taxable = gross - discAmt;
        const taxAmt = taxable * (gstPct / 100);
        const cgst = isInterstate ? 0 : taxAmt / 2;
        const sgst = isInterstate ? 0 : taxAmt / 2;
        const igst = isInterstate ? taxAmt : 0;
        const total = taxable + taxAmt;

        normalizedLines.push({
            item, batchNo, expiry, qty, freeQty,
            mrp: Number(line.mrp || item.mrp || 0),
            rate, discPct, gstPct, taxable, cgst, sgst, igst, total, gross, discAmt,
        });
    }

    let subtotal = normalizedLines.reduce((s, l) => s + l.gross, 0);
    let discountAmount = normalizedLines.reduce((s, l) => s + l.discAmt, 0);
    if (b.subtotal_override !== undefined && b.subtotal_override !== null && b.subtotal_override !== '' && Number.isFinite(Number(b.subtotal_override))) {
        subtotal = Number(b.subtotal_override);
    }
    if (b.discount_override !== undefined && b.discount_override !== null && b.discount_override !== '' && Number.isFinite(Number(b.discount_override))) {
        discountAmount = Number(b.discount_override);
    }
    let cgstSum = normalizedLines.reduce((s, l) => s + l.cgst, 0);
    let sgstSum = normalizedLines.reduce((s, l) => s + l.sgst, 0);
    const igstSum = normalizedLines.reduce((s, l) => s + l.igst, 0);
    if (b.cgst_override !== undefined && b.cgst_override !== null && b.cgst_override !== '' && Number.isFinite(Number(b.cgst_override))) {
        cgstSum = Number(b.cgst_override);
    }
    if (b.sgst_override !== undefined && b.sgst_override !== null && b.sgst_override !== '' && Number.isFinite(Number(b.sgst_override))) {
        sgstSum = Number(b.sgst_override);
    }
    const exactNet = subtotal - discountAmount + cgstSum + sgstSum + igstSum;
    const hasNetOverride = b.net_amount_override !== undefined && b.net_amount_override !== null && b.net_amount_override !== '' && Number.isFinite(Number(b.net_amount_override));
    const netAmount = hasNetOverride ? +Number(b.net_amount_override).toFixed(2) : Math.round(exactNet);
    const roundOff = +(netAmount - exactNet).toFixed(2);
    const paymentMode = ['credit', 'cash', 'bank', 'upi'].includes(b.payment_mode) ? b.payment_mode : 'credit';
    const paidAmount = paymentMode === 'credit' ? Number(b.paid_amount || 0) : netAmount;

    return {
        supplier, settings, billType, normalizedLines,
        subtotal, discountAmount, cgstSum, sgstSum, igstSum,
        netAmount, roundOff, paymentMode, paidAmount,
    };
}

function buildPurchaseSyncPayload(billNo, supplier, b, norm) {
    return {
        bill_no: billNo,
        supplier: { name: supplier.name, type: supplier.type, phone: supplier.phone, gstin: supplier.gstin, state_code: supplier.state_code },
        bill_type: norm.billType,
        supplier_bill_no: String(b.supplier_bill_no || '').trim(),
        bill_date: b.bill_date,
        payment_mode: norm.paymentMode,
        paid_amount: +norm.paidAmount.toFixed(2),
        notes: String(b.notes || '').trim(),
        subtotal: +norm.subtotal.toFixed(2),
        discount_amount: +norm.discountAmount.toFixed(2),
        cgst: +norm.cgstSum.toFixed(2),
        sgst: +norm.sgstSum.toFixed(2),
        igst: +norm.igstSum.toFixed(2),
        round_off: norm.roundOff,
        net_amount: norm.netAmount,
        items: norm.normalizedLines.map(l => ({
            item_sync_uuid: db.getSyncUuid('item', l.item.id),
            item: {
                name: l.item.name, company: l.item.company, pack: l.item.pack,
                gst_percent: l.item.gst_percent, units_per_pack: l.item.units_per_pack,
            },
            batch_no: l.batchNo, expiry: l.expiry, qty: l.qty, free_qty: l.freeQty,
            mrp: l.mrp, purchase_rate: l.rate, discount_percent: l.discPct, gst_percent: l.gstPct,
            taxable_amount: +l.taxable.toFixed(2), cgst: +l.cgst.toFixed(2),
            sgst: +l.sgst.toFixed(2), igst: +l.igst.toFixed(2), total_amount: +l.total.toFixed(2),
        })),
    };
}

app.post('/api/purchases', (req, res) => {
    const rawBody = req.body || {};
    const b = { ...rawBody };
    try {
        if (Array.isArray(b.items) && b.items.some(it => !Number(it.item_id || 0) && String(it.name || '').trim())) {
            b.items = db.transaction(() => resolveNewItemsForPurchase(b.items))();
        }
    } catch (e) {
        return res.status(400).json({ error: e.message });
    }
    const norm = normalizePurchasePayload(b);
    if (norm.error) return res.status(400).json({ error: norm.error });
    const { supplier, settings, billType, normalizedLines, subtotal, discountAmount, cgstSum, sgstSum, igstSum, netAmount, roundOff, paymentMode, paidAmount } = norm;

    try {
        const result = db.transaction(() => {
            const prefix = billType === 'non_gst' ? 'CHL-PUR-' : (settings.purchase_prefix || 'PUR-');
            const billNo = (b.bill_no && String(b.bill_no).trim()) || nextUniqueBillNo('purchases', prefix);

            const pRes = db.prepare(`INSERT INTO purchases (bill_no, supplier_id, supplier_bill_no, bill_date, bill_type, subtotal, discount_amount, cgst, sgst, igst, round_off, net_amount, payment_mode, paid_amount, notes)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
                billNo, supplier.id, String(b.supplier_bill_no || '').trim(), b.bill_date, billType,
                +subtotal.toFixed(2), +discountAmount.toFixed(2), +cgstSum.toFixed(2), +sgstSum.toFixed(2), +igstSum.toFixed(2),
                roundOff, netAmount, paymentMode, +paidAmount.toFixed(2), String(b.notes || '').trim()
            );
            const purchaseId = Number(pRes.lastInsertRowid);
            if (rawBody.source_table && Array.isArray(rawBody.source_table.columns)) {
                billTable.saveSourceTable(db, purchaseId, {
                    ...rawBody.source_table,
                    engine: String(rawBody.engine || ''),
                    header: { supplier_bill_no: String(b.supplier_bill_no || '').trim(), bill_date: b.bill_date },
                    warnings: Array.isArray(rawBody.warnings) ? rawBody.warnings : [],
                });
            }

            const findBatch = db.prepare('SELECT id FROM batches WHERE item_id=? AND batch_no=? AND expiry=?');
            const insBatch = db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,?)');
            const updBatch = db.prepare('UPDATE batches SET mrp=?, purchase_rate=? WHERE id=?');
            const insItem = db.prepare(`INSERT INTO purchase_items (purchase_id, item_id, batch_id, batch_no, expiry, qty, free_qty, mrp, purchase_rate, discount_percent, gst_percent, taxable_amount, cgst, sgst, igst, total_amount)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
            const insMov = db.prepare(`INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)`);
            const updItemRates = db.prepare('UPDATE items SET mrp=CASE WHEN ?>0 THEN ? ELSE mrp END, purchase_rate=CASE WHEN ?>0 THEN ? ELSE purchase_rate END WHERE id=?');

            for (const l of normalizedLines) {
                let batch = findBatch.get(l.item.id, l.batchNo, l.expiry);
                let batchId;
                if (!batch) {
                    batchId = Number(insBatch.run(l.item.id, l.batchNo, l.expiry, l.mrp, l.rate).lastInsertRowid);
                } else {
                    batchId = batch.id;
                    updBatch.run(l.mrp, l.rate, batchId);
                }
                insItem.run(purchaseId, l.item.id, batchId, l.batchNo, l.expiry, l.qty, l.freeQty, l.mrp, l.rate, l.discPct, l.gstPct, +l.taxable.toFixed(2), +l.cgst.toFixed(2), +l.sgst.toFixed(2), +l.igst.toFixed(2), +l.total.toFixed(2));
                const unitsAdded = (l.qty + l.freeQty) * Math.max(1, l.item.units_per_pack || 1);
                insMov.run(batchId, unitsAdded, 'purchase', 'purchase', purchaseId);
                updItemRates.run(l.mrp, l.mrp, l.rate, l.rate, l.item.id);
            }
            return { id: purchaseId, bill_no: billNo, net_amount: netAmount };
        })();
        db.enqueueSync('purchase', result.id, 'create', buildPurchaseSyncPayload(result.bill_no, supplier, b, norm));
        res.json(result);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.put('/api/purchases/:id', (req, res) => {
    const purchaseId = Number(req.params.id);
    const existing = db.prepare('SELECT * FROM purchases WHERE id=?').get(purchaseId);
    if (!existing) return res.status(404).json({ error: 'Purchase bill not found' });

    const b = { ...(req.body || {}) };
    try {
        db.transaction(() => {
            if (!Number(b.supplier_id || 0) && b.supplier_name && String(b.supplier_name).trim()) {
                const supName = String(b.supplier_name).trim();
                const exSup = db.prepare("SELECT id FROM parties WHERE type='supplier' AND LOWER(TRIM(name)) = LOWER(TRIM(?)) LIMIT 1").get(supName);
                b.supplier_id = exSup
                    ? exSup.id
                    : Number(db.prepare("INSERT INTO parties (name, type, state_code) VALUES (?, 'supplier', '24')").run(supName).lastInsertRowid);
            }
            if (Array.isArray(b.items) && b.items.some(it => !Number(it.item_id || 0) && String(it.name || '').trim())) {
                b.items = resolveNewItemsForPurchase(b.items);
            }
        })();
    } catch (e) {
        return res.status(400).json({ error: e.message });
    }
    const norm = normalizePurchasePayload(b);
    if (norm.error) return res.status(400).json({ error: norm.error });
    const { supplier, billType, normalizedLines, subtotal, discountAmount, cgstSum, sgstSum, igstSum, netAmount, roundOff, paymentMode, paidAmount } = norm;

    try {
        const result = db.transaction(() => {
            const hadOwnMovements = db.prepare("SELECT COUNT(*) AS n FROM stock_movements WHERE ref_type='purchase' AND ref_id=?").get(purchaseId).n > 0;
            const oldUnitMap = new Map();
            if (!hadOwnMovements) {
                const oldItems = db.prepare('SELECT pi.batch_id, pi.qty, pi.free_qty, i.units_per_pack FROM purchase_items pi JOIN items i ON i.id=pi.item_id WHERE pi.purchase_id=?').all(purchaseId);
                for (const oi of oldItems) {
                    const u = (Number(oi.qty || 0) + Number(oi.free_qty || 0)) * Math.max(1, oi.units_per_pack || 1);
                    oldUnitMap.set(oi.batch_id, (oldUnitMap.get(oi.batch_id) || 0) + u);
                }
            } else {
                db.prepare("DELETE FROM stock_movements WHERE ref_type='purchase' AND ref_id=?").run(purchaseId);
            }

            db.prepare('DELETE FROM purchase_items WHERE purchase_id=?').run(purchaseId);
            db.prepare(`UPDATE purchases SET supplier_id=?, supplier_bill_no=?, bill_date=?, bill_type=?, subtotal=?, discount_amount=?, cgst=?, sgst=?, igst=?, round_off=?, net_amount=?, payment_mode=?, paid_amount=?, notes=? WHERE id=?`)
                .run(
                    supplier.id, String(b.supplier_bill_no || '').trim(), b.bill_date, billType,
                    +subtotal.toFixed(2), +discountAmount.toFixed(2), +cgstSum.toFixed(2), +sgstSum.toFixed(2), +igstSum.toFixed(2),
                    roundOff, netAmount, paymentMode, +paidAmount.toFixed(2), String(b.notes || '').trim(), purchaseId
                );

            const findBatch = db.prepare('SELECT id FROM batches WHERE item_id=? AND batch_no=? AND expiry=?');
            const insBatch = db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,?)');
            const updBatch = db.prepare('UPDATE batches SET mrp=?, purchase_rate=? WHERE id=?');
            const insItem = db.prepare(`INSERT INTO purchase_items (purchase_id, item_id, batch_id, batch_no, expiry, qty, free_qty, mrp, purchase_rate, discount_percent, gst_percent, taxable_amount, cgst, sgst, igst, total_amount)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
            const insMov = db.prepare(`INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)`);
            const updItemRates = db.prepare('UPDATE items SET mrp=CASE WHEN ?>0 THEN ? ELSE mrp END, purchase_rate=CASE WHEN ?>0 THEN ? ELSE purchase_rate END WHERE id=?');

            const newUnitMap = new Map();
            for (const l of normalizedLines) {
                let batch = findBatch.get(l.item.id, l.batchNo, l.expiry);
                let batchId;
                if (!batch) {
                    batchId = Number(insBatch.run(l.item.id, l.batchNo, l.expiry, l.mrp, l.rate).lastInsertRowid);
                } else {
                    batchId = batch.id;
                    updBatch.run(l.mrp, l.rate, batchId);
                }
                insItem.run(purchaseId, l.item.id, batchId, l.batchNo, l.expiry, l.qty, l.freeQty, l.mrp, l.rate, l.discPct, l.gstPct, +l.taxable.toFixed(2), +l.cgst.toFixed(2), +l.sgst.toFixed(2), +l.igst.toFixed(2), +l.total.toFixed(2));
                const unitsAdded = (l.qty + l.freeQty) * Math.max(1, l.item.units_per_pack || 1);
                if (hadOwnMovements) {
                    insMov.run(batchId, unitsAdded, 'purchase', 'purchase', purchaseId);
                } else {
                    newUnitMap.set(batchId, (newUnitMap.get(batchId) || 0) + unitsAdded);
                }
                updItemRates.run(l.mrp, l.mrp, l.rate, l.rate, l.item.id);
            }
            if (!hadOwnMovements) {
                const allBatchIds = new Set([...oldUnitMap.keys(), ...newUnitMap.keys()]);
                for (const bid of allBatchIds) {
                    const delta = (newUnitMap.get(bid) || 0) - (oldUnitMap.get(bid) || 0);
                    if (Math.abs(delta) > 0.0001) {
                        insMov.run(bid, delta, 'purchase_edit', 'purchase_edit', purchaseId);
                    }
                }
            }
            return { id: purchaseId, bill_no: existing.bill_no, net_amount: netAmount, updated: true };
        })();
        db.enqueueSync('purchase', result.id, 'update', buildPurchaseSyncPayload(result.bill_no, supplier, b, norm));
        res.json(result);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/inventory/batches', (req, res) => {
    const rawQ = (req.query.q || '').trim();
    const includeZero = req.query.includeZero === '1';
    const whereParts = ['i.active = 1'];
    const params = [];

    const rangeMatch = /^(\d+(?:\.\d+)?)\s*-\s*(\d+(?:\.\d+)?)$/.exec(rawQ);
    if (rangeMatch) {
        whereParts.push('(b.mrp BETWEEN ? AND ? OR i.mrp BETWEEN ? AND ?)');
        const lo = Number(rangeMatch[1]), hi = Number(rangeMatch[2]);
        params.push(lo, hi, lo, hi);
    } else if (rawQ) {
        for (const tok of rawQ.split(/\s+/).filter(Boolean)) {
            const like = `%${tok}%`;
            if (/^\d+(?:\.\d+)?$/.test(tok)) {
                const num = Number(tok);
                whereParts.push('(ABS(b.mrp - ?) < 0.01 OR ABS(i.mrp - ?) < 0.01 OR CAST(b.mrp AS TEXT) LIKE ? OR i.name LIKE ? OR i.company LIKE ? OR i.composition LIKE ? OR b.batch_no LIKE ?)');
                params.push(num, num, `${tok}%`, like, like, like, like);
            } else {
                whereParts.push('(i.name LIKE ? OR i.company LIKE ? OR i.composition LIKE ? OR i.rack LIKE ? OR b.batch_no LIKE ?)');
                params.push(like, like, like, like, like);
            }
        }
    }

    const rows = db.prepare(`
    SELECT b.id AS batch_id, b.item_id, i.name, i.company, i.pack, i.units_per_pack, i.rack, i.schedule,
      b.batch_no, b.expiry, b.mrp, b.purchase_rate,
      COALESCE(SUM(m.qty), 0) AS stock_units
    FROM batches b
    JOIN items i ON i.id = b.item_id
    LEFT JOIN stock_movements m ON m.batch_id = b.id
    WHERE ${whereParts.join(' AND ')}
    GROUP BY b.id
    ${includeZero ? '' : 'HAVING stock_units > 0'}
    ORDER BY b.expiry ASC, i.name ASC
    LIMIT 300
  `).all(...params);
    res.json(rows);
});

app.get('/api/inventory/reorder', (req, res) => {
    const rows = db.prepare(`
    SELECT i.id, i.name, i.company, i.pack, i.units_per_pack, i.min_stock, i.purchase_rate,
      COALESCE((SELECT SUM(m.qty) FROM stock_movements m JOIN batches b ON b.id=m.batch_id WHERE b.item_id=i.id), 0) AS stock_units
    FROM items i
    WHERE i.active=1 AND i.min_stock > 0
      AND COALESCE((SELECT SUM(m.qty) FROM stock_movements m JOIN batches b ON b.id=m.batch_id WHERE b.item_id=i.id), 0) <= i.min_stock
    ORDER BY stock_units ASC, i.name ASC
    LIMIT 200
  `).all();
    res.json(rows);
});

// ---------- Sales POS & FEFO ----------
app.get('/api/sales/fefo', (req, res) => {
    const q = (req.query.q || '').trim();
    const nowYm = new Date().toISOString().slice(0, 7);
    const items = q ? querySmartItems(q, 20, true) : [];
    const batchStmt = db.prepare(`
    SELECT b.id AS batch_id, b.batch_no, b.expiry, b.mrp, b.purchase_rate,
      COALESCE(SUM(m.qty), 0) AS stock_units
    FROM batches b
    LEFT JOIN stock_movements m ON m.batch_id = b.id
    WHERE b.item_id = ? AND (b.expiry >= ? OR b.expiry = '1000-01')
    GROUP BY b.id
    ORDER BY (stock_units > 0) DESC, b.expiry ASC, b.id ASC
  `);
    const result = items.map(it => ({
        ...it,
        batches: batchStmt.all(it.id, nowYm),
    }));
    res.json(result);
});

app.get('/api/sales/substitutes', (req, res) => {
    const item = db.prepare('SELECT * FROM items WHERE id=?').get(req.query.item_id);
    if (!item || !item.composition || !item.composition.trim()) return res.json([]);
    const nowYm = new Date().toISOString().slice(0, 7);
    const rows = db.prepare(`
    SELECT i.id, i.name, i.company, i.pack, i.units_per_pack, i.composition, i.mrp, i.sale_rate, i.gst_percent,
      COALESCE((SELECT SUM(m.qty) FROM stock_movements m JOIN batches b ON b.id=m.batch_id WHERE b.item_id=i.id AND (b.expiry >= ? OR b.expiry = '1000-01')), 0) AS stock_units
    FROM items i
    WHERE i.active=1 AND i.id != ? AND LOWER(TRIM(i.composition)) = LOWER(TRIM(?))
    ORDER BY stock_units DESC, i.name ASC
    LIMIT 30
  `).all(nowYm, item.id, item.composition);
    res.json(rows);
});

app.get('/api/sales', (req, res) => {
    const qRaw = (req.query.q || '').trim();
    const q = `%${qRaw}%`;
    const qNum = /^\d+(?:\.\d+)?$/.test(qRaw) ? Number(qRaw) : -1;
    const medRaw = (req.query.med || '').trim();
    const dateFrom = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.from || '').trim()) ? String(req.query.from).trim() : '';
    const dateTo = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.to || '').trim()) ? String(req.query.to).trim() : '';
    const fromDate = dateFrom || periodFromDate(req.query.period || 'all');
    const toDateSql = dateTo ? 'AND s.bill_date <= ?' : '';
    const rowLimit = (dateFrom || dateTo) ? 1000 : 200;
    const status = req.query.status || 'all';
    const statusSql = status === 'due' ? 'AND (s.net_amount - s.paid_amount) > 0.01' : (status === 'paid' ? 'AND (s.net_amount - s.paid_amount) <= 0.01' : '');
    const sortKey = req.query.sort || 'date_desc';
    const orderSql = sortKey === 'party_asc' ? 's.customer_name ASC, s.bill_date DESC'
        : (sortKey === 'party_desc' ? 's.customer_name DESC, s.bill_date DESC'
            : (SORT_MAP[sortKey] || SORT_MAP.date_desc).replace(/(\w+) (ASC|DESC)/g, 's.$1 $2'));

    let medWhereSql = '';
    const medParams = [];
    let matchedSelectSql = "'' AS matched_items";
    if (medRaw) {
        const conds = [];
        const rangeMatch = /^(\d+(?:\.\d+)?)\s*-\s*(\d+(?:\.\d+)?)$/.exec(medRaw);
        if (rangeMatch) {
            conds.push('(si.mrp BETWEEN ? AND ? OR i.mrp BETWEEN ? AND ?)');
            const lo = Number(rangeMatch[1]), hi = Number(rangeMatch[2]);
            medParams.push(lo, hi, lo, hi);
        } else {
            const tokens = medRaw.split(/\s+/).filter(Boolean);
            for (const tok of tokens) {
                const mrpNumSplit = /^(\d+(?:\.\d+)?)([a-zA-Z]+)$/.exec(tok);
                if (mrpNumSplit) {
                    const num = Number(mrpNumSplit[1]);
                    const txt = `%${mrpNumSplit[2]}%`;
                    conds.push('(ABS(si.mrp - ?) < 0.01 OR ABS(i.mrp - ?) < 0.01)');
                    conds.push('(i.name LIKE ? OR i.composition LIKE ? OR i.company LIKE ?)');
                    medParams.push(num, num, txt, txt, txt);
                } else if (/^\d+(?:\.\d+)?$/.test(tok)) {
                    const num = Number(tok);
                    const like = `%${tok}%`;
                    conds.push('(ABS(si.mrp - ?) < 0.01 OR ABS(i.mrp - ?) < 0.01 OR CAST(si.mrp AS TEXT) LIKE ? OR i.name LIKE ?)');
                    medParams.push(num, num, like, like);
                } else {
                    const like = `%${tok}%`;
                    conds.push('(i.name LIKE ? OR i.composition LIKE ? OR i.company LIKE ?)');
                    medParams.push(like, like, like);
                }
            }
        }
        if (conds.length) {
            const condStr = conds.join(' AND ');
            medWhereSql = `AND EXISTS (SELECT 1 FROM sale_items si JOIN items i ON i.id = si.item_id WHERE si.sale_id = s.id AND ${condStr})`;
            matchedSelectSql = `(SELECT GROUP_CONCAT(DISTINCT i.name || ' (MRP ₹' || printf('%.2f', si.mrp) || ')') FROM sale_items si JOIN items i ON i.id = si.item_id WHERE si.sale_id = s.id AND ${condStr}) AS matched_items`;
        }
    }

    const rows = db.prepare(`
    SELECT s.*,
      (SELECT COUNT(*) FROM sale_items si WHERE si.sale_id = s.id) AS item_count,
      ${matchedSelectSql}
    FROM sales s
    WHERE (s.bill_no LIKE ? OR s.customer_name LIKE ? OR s.customer_phone LIKE ? OR (? >= 0 AND ABS(s.net_amount - ?) < 1) OR CAST(s.net_amount AS TEXT) LIKE ?)
      AND s.bill_date >= ? ${toDateSql} ${statusSql} ${medWhereSql}
    ORDER BY ${orderSql}
    LIMIT ${rowLimit}
  `).all(...(medWhereSql ? medParams : []), q, q, q, qNum, qNum, q, fromDate, ...(dateTo ? [dateTo] : []), ...medParams);
    res.json(rows);
});

app.patch('/api/sales/:id/payment', (req, res) => {
    const bill = db.prepare('SELECT id, bill_no, net_amount FROM sales WHERE id=?').get(req.params.id);
    if (!bill) return res.status(404).json({ error: 'Sale bill not found' });
    const mode = ['cash', 'upi', 'card', 'credit'].includes(req.body.payment_mode) ? req.body.payment_mode : 'cash';
    const paid = Math.max(0, Number(req.body.paid_amount ?? bill.net_amount));
    db.prepare('UPDATE sales SET paid_amount=?, payment_mode=? WHERE id=?').run(+paid.toFixed(2), mode, bill.id);
    db.enqueueSync('sale', bill.id, 'payment', { bill_no: bill.bill_no, paid_amount: +paid.toFixed(2), payment_mode: mode });
    res.json({ ok: true, paid_amount: +paid.toFixed(2), payment_mode: mode });
});

app.get('/api/sales/fix-dates/preview', (req, res) => {
    const rows = db.prepare(`
        SELECT id, bill_no, bill_date,
               date(datetime(created_at, '+5 hours', '+30 minutes')) AS actual_date
        FROM sales
        WHERE bill_no NOT LIKE 'OLD-%'
          AND created_at IS NOT NULL
          AND bill_date >= '2026-12-15'
          AND bill_date < date(datetime(created_at, '+5 hours', '+30 minutes'))
        ORDER BY id DESC
    `).all();
    res.json({ count: rows.length, rows: rows.slice(0, 50) });
});

app.post('/api/sales/fix-dates', (req, res) => {
    const rows = db.prepare(`
        SELECT id, bill_no, bill_date,
               date(datetime(created_at, '+5 hours', '+30 minutes')) AS actual_date
        FROM sales
        WHERE bill_no NOT LIKE 'OLD-%'
          AND created_at IS NOT NULL
          AND bill_date >= '2026-12-15'
          AND bill_date < date(datetime(created_at, '+5 hours', '+30 minutes'))
    `).all();
    if (!rows.length) return res.json({ updated: 0 });
    const upd = db.prepare('UPDATE sales SET bill_date=? WHERE id=?');
    db.transaction(() => {
        for (const r of rows) upd.run(r.actual_date, r.id);
    })();
    res.json({ updated: rows.length });
});

app.get('/api/sales/nav', (req, res) => {
    const dir = req.query.dir === 'next' ? 'next' : 'prev';
    const curId = parseInt(req.query.id || '0', 10) || 0;
    let row = null;
    if (dir === 'prev') {
        row = curId > 0
            ? db.prepare('SELECT id, bill_no FROM sales WHERE id < ? ORDER BY id DESC LIMIT 1').get(curId)
            : db.prepare('SELECT id, bill_no FROM sales ORDER BY id DESC LIMIT 1').get();
    } else if (curId > 0) {
        row = db.prepare('SELECT id, bill_no FROM sales WHERE id > ? ORDER BY id ASC LIMIT 1').get(curId);
    }
    res.json(row || { id: null, bill_no: null });
});

app.get('/api/sales/:id', (req, res) => {
    const bill = db.prepare('SELECT * FROM sales WHERE id=?').get(req.params.id);
    if (!bill) return res.status(404).json({ error: 'Sale bill not found' });
    const nowYm = new Date().toISOString().slice(0, 7);
    const batchStmt = db.prepare(`
    SELECT b.id AS batch_id, b.batch_no, b.expiry, b.mrp, b.purchase_rate,
      COALESCE(SUM(m.qty), 0) AS stock_units
    FROM batches b
    LEFT JOIN stock_movements m ON m.batch_id = b.id
    WHERE b.item_id = ? AND (b.expiry >= ? OR b.expiry = '1000-01' OR b.id = ?)
    GROUP BY b.id
    HAVING stock_units > 0 OR b.id = ?
    ORDER BY b.expiry ASC, b.id ASC
  `);
    const items = db.prepare(`
    SELECT si.*, i.name AS item_name, i.pack, i.company, i.hsn, i.schedule, i.units_per_pack, i.composition
    FROM sale_items si JOIN items i ON i.id = si.item_id WHERE si.sale_id=?
  `).all(req.params.id).map(si => ({
        ...si,
        batches: batchStmt.all(si.item_id, nowYm, si.batch_id, si.batch_id),
    }));
    res.json({ ...bill, items, source_table: billTable.loadSourceTable(db, req.params.id) });
});

app.delete('/api/sales/:id', (req, res) => {
    const bill = db.prepare('SELECT id, bill_no FROM sales WHERE id=?').get(req.params.id);
    if (!bill) return res.status(404).json({ error: 'Sale bill not found' });
    const retCount = db.prepare('SELECT COUNT(*) AS c FROM sale_returns WHERE sale_id=?').get(bill.id).c;
    if (retCount > 0) {
        return res.status(400).json({ error: 'Cannot delete sale bill with linked credit notes / returns' });
    }
    const saleUuid = db.getSyncUuid('sale', bill.id);
    db.transaction(() => {
        db.prepare("DELETE FROM stock_movements WHERE ref_type='sale' AND ref_id=?").run(bill.id);
        db.prepare('DELETE FROM sale_items WHERE sale_id=?').run(bill.id);
        db.prepare('DELETE FROM sales WHERE id=?').run(bill.id);
    })();
    db.enqueueSync('sale', bill.id, 'delete', { bill_no: bill.bill_no }, saleUuid);
    res.json({ ok: true, id: bill.id, bill_no: bill.bill_no });
});

function prepareSalePayload(b) {
    if (!b.bill_date) return { error: 'Bill date is required' };
    if (!Array.isArray(b.items) || b.items.length === 0) return { error: 'At least one medicine item is required' };

    const settings = getSettingsMap();
    const billType = b.bill_type === 'non_gst' ? 'non_gst' : 'gst';
    const taxMode = ['inclusive', 'exclusive'].includes(b.tax_mode) ? b.tax_mode : (settings.tax_mode || 'inclusive');

    let customer = null;
    if (b.customer_id) customer = db.prepare('SELECT * FROM parties WHERE id=?').get(b.customer_id);
    const customerName = customer ? customer.name : (String(b.customer_name || '').trim() || 'Walk-in Customer');
    const customerPhone = customer ? customer.phone : String(b.customer_phone || '').trim();
    const isInterstate = Boolean(billType === 'gst' && settings.state_code && customer && customer.state_code && settings.state_code !== customer.state_code);

    let doctor = null;
    if (b.doctor_id) doctor = db.prepare('SELECT * FROM parties WHERE id=?').get(b.doctor_id);
    const doctorName = doctor ? doctor.name : String(b.doctor_name || '').trim();

    const nowYm = new Date().toISOString().slice(0, 7);
    const normalizedLines = [];

    for (let idx = 0; idx < b.items.length; idx++) {
        const line = b.items[idx];
        const item = db.prepare('SELECT * FROM items WHERE id=? AND active=1').get(line.item_id);
        if (!item) return { error: `Row ${idx + 1}: invalid item` };
        if (['H', 'H1', 'X', 'Narcotic'].includes(item.schedule) && !doctorName) {
            return { error: `Doctor Name is required for Schedule ${item.schedule} drug (${item.name})` };
        }
        let batch = line.batch_id ? db.prepare('SELECT * FROM batches WHERE id=? AND item_id=?').get(line.batch_id, item.id) : null;
        if (!batch) {
            batch = db.prepare("SELECT * FROM batches WHERE item_id=? AND batch_no='STORE'").get(item.id);
            if (!batch) {
                const bMrp = Number(line.rate || item.mrp || 0);
                const bRes = db.prepare("INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?, 'STORE', '2029-12', ?, ?)")
                    .run(item.id, bMrp, Number(item.purchase_rate || 0));
                batch = db.prepare('SELECT * FROM batches WHERE id=?').get(Number(bRes.lastInsertRowid));
            }
        }
        if (batch.expiry !== '1000-01' && batch.expiry < nowYm) return { error: `Row ${idx + 1}: batch ${batch.batch_no} is expired (${batch.expiry})` };

        const qtyPacks = Number(line.qty_packs || 0);
        const qtyLoose = Number(line.qty_loose || 0);
        const upp = Math.max(1, item.units_per_pack || 1);
        const unitsSold = qtyPacks * upp + qtyLoose;
        if (unitsSold === 0) return { error: `Row ${idx + 1}: quantity cannot be 0` };

        const packEquiv = unitsSold / upp;
        const mrpVal = Number(batch.mrp || item.mrp || line.rate || 0);
        const rate = Number(line.rate || mrpVal || item.sale_rate || 0);
        const billPrice = mrpVal > 0 ? mrpVal : rate;
        const discPct = Number(line.discount_percent || 0);
        const gstPct = billType === 'non_gst' ? 0 : Number(line.gst_percent ?? item.gst_percent ?? 12);

        const gross = packEquiv * billPrice;
        const discAmt = gross * (discPct / 100);
        const afterDisc = gross - discAmt;

        let taxable, taxAmt, total;
        if (taxMode === 'inclusive') {
            taxable = gstPct > 0 ? afterDisc / (1 + gstPct / 100) : afterDisc;
            taxAmt = afterDisc - taxable;
            total = afterDisc;
        } else {
            taxable = afterDisc;
            taxAmt = taxable * (gstPct / 100);
            total = taxable + taxAmt;
        }
        const cgst = isInterstate ? 0 : taxAmt / 2;
        const sgst = isInterstate ? 0 : taxAmt / 2;
        const igst = isInterstate ? taxAmt : 0;

        normalizedLines.push({
            item, batch, qtyPacks, qtyLoose, unitsSold,
            mrp: Number(batch.mrp || item.mrp || 0),
            rate, discPct, gstPct, taxable, cgst, sgst, igst, total, gross, discAmt,
        });
    }

    let subtotal = normalizedLines.reduce((s, l) => s + l.gross, 0);
    let discountAmount = normalizedLines.reduce((s, l) => s + l.discAmt, 0);
    if (b.subtotal_override !== undefined && b.subtotal_override !== null && b.subtotal_override !== '' && Number.isFinite(Number(b.subtotal_override))) {
        subtotal = Number(b.subtotal_override);
    }
    if (b.discount_override !== undefined && b.discount_override !== null && b.discount_override !== '' && Number.isFinite(Number(b.discount_override))) {
        discountAmount = Number(b.discount_override);
    }
    const cgstSum = normalizedLines.reduce((s, l) => s + l.cgst, 0);
    const sgstSum = normalizedLines.reduce((s, l) => s + l.sgst, 0);
    const igstSum = normalizedLines.reduce((s, l) => s + l.igst, 0);
    const otherAmount = Number(b.other_amount || 0);
    const exactNet = normalizedLines.reduce((s, l) => s + l.total, 0) + otherAmount;
    const netAmount = Math.round(exactNet);
    const roundOff = +(netAmount - exactNet).toFixed(2);
    const paymentMode = ['cash', 'upi', 'card', 'credit', 'split'].includes(b.payment_mode) ? b.payment_mode : 'cash';
    const paidAmount = paymentMode === 'credit' ? Number(b.paid_amount || 0) : Number(b.paid_amount ?? netAmount);

    return {
        settings, billType, taxMode, customer, customerName, customerPhone, doctor, doctorName,
        billDate: b.bill_date, notes: String(b.notes || '').trim(),
        normalizedLines, subtotal, discountAmount, cgstSum, sgstSum, igstSum,
        otherAmount, netAmount, roundOff, paymentMode, paidAmount,
    };
}

function validateAndDeductSaleStock() {
    // Allow billing even when software stock is 0 or negative (store-available items)
}

function insertSaleLinesAndMovements(saleId, normalizedLines) {
    const insItem = db.prepare(`INSERT INTO sale_items (sale_id, item_id, batch_id, batch_no, expiry, qty_packs, qty_loose, units_sold, mrp, rate, discount_percent, gst_percent, taxable_amount, cgst, sgst, igst, total_amount)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
    const insMov = db.prepare(`INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)`);
    for (const l of normalizedLines) {
        insItem.run(saleId, l.item.id, l.batch.id, l.batch.batch_no, l.batch.expiry, l.qtyPacks, l.qtyLoose, l.unitsSold,
            l.mrp, l.rate, l.discPct, l.gstPct, +l.taxable.toFixed(2), +l.cgst.toFixed(2), +l.sgst.toFixed(2), +l.igst.toFixed(2), +l.total.toFixed(2));
        insMov.run(l.batch.id, -l.unitsSold, 'sale', 'sale', saleId);
    }
}

function syncPosSaleReturnRecord(saleId, billNo, p) {
    const existingAuto = db.prepare("SELECT id FROM sale_returns WHERE sale_id=? AND notes LIKE 'POS Return in %'").all(saleId);
    for (const r of existingAuto) {
        db.prepare('DELETE FROM sale_return_items WHERE return_id=?').run(r.id);
        db.prepare('DELETE FROM sale_returns WHERE id=?').run(r.id);
    }
    const retLines = p.normalizedLines.filter(l => l.unitsSold < 0);
    if (!retLines.length) return;
    const retNet = +retLines.reduce((s, l) => s + Math.abs(l.total), 0).toFixed(2);
    const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM sale_returns').get().n;
    const returnNo = `RET-${String(nextId).padStart(4, '0')}`;
    const refundMode = p.paymentMode === 'credit' ? 'credit_note' : 'cash';
    const rRes = db.prepare(`INSERT INTO sale_returns (return_no, sale_id, customer_id, customer_name, return_date, net_amount, refund_mode, notes)
        VALUES (?,?,?,?,?,?,?,?)`).run(
        returnNo, saleId, p.customer ? p.customer.id : null, p.customerName, p.billDate,
        retNet, refundMode, `POS Return in ${billNo}`
    );
    const srId = Number(rRes.lastInsertRowid);
    const insRetItem = db.prepare('INSERT INTO sale_return_items (return_id, item_id, batch_id, batch_no, expiry, units_returned, rate, gst_percent, total_amount) VALUES (?,?,?,?,?,?,?,?,?)');
    for (const l of retLines) {
        insRetItem.run(srId, l.item.id, l.batch.id, l.batch.batch_no || '', l.batch.expiry || '', Math.abs(l.unitsSold), l.rate, l.gstPct, +Math.abs(l.total).toFixed(2));
    }
}

app.post('/api/sales', (req, res) => {
    const p = prepareSalePayload(req.body);
    if (p.error) return res.status(400).json({ error: p.error });
    try {
        const result = db.transaction(() => {
            validateAndDeductSaleStock(p.normalizedLines);
            const prefix = p.billType === 'non_gst' ? 'CHL-' : (p.settings.invoice_prefix || 'INV-');
            const billNo = nextUniqueBillNo('sales', prefix);

            const sRes = db.prepare(`INSERT INTO sales (bill_no, customer_id, customer_name, customer_phone, doctor_id, doctor_name, bill_date, bill_type, tax_mode, subtotal, discount_amount, cgst, sgst, igst, round_off, other_amount, net_amount, payment_mode, paid_amount, notes)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
                billNo, p.customer ? p.customer.id : null, p.customerName, p.customerPhone, p.doctor ? p.doctor.id : null, p.doctorName,
                p.billDate, p.billType, p.taxMode, +p.subtotal.toFixed(2), +p.discountAmount.toFixed(2),
                +p.cgstSum.toFixed(2), +p.sgstSum.toFixed(2), +p.igstSum.toFixed(2), p.roundOff, +p.otherAmount.toFixed(2), p.netAmount,
                p.paymentMode, +p.paidAmount.toFixed(2), p.notes
            );
            const saleId = Number(sRes.lastInsertRowid);
            insertSaleLinesAndMovements(saleId, p.normalizedLines);
            syncPosSaleReturnRecord(saleId, billNo, p);
            if (req.body && req.body.auto_reminder && normPhoneDigits(p.customerPhone)) {
                const medsSummary = p.normalizedLines.map(l => l.item.name).filter(Boolean).slice(0, 6).join(', ');
                upsertCustomerReminder({
                    customer_name: p.customerName,
                    customer_phone: p.customerPhone,
                    last_sale_id: saleId,
                    last_bill_no: billNo,
                    last_bill_date: p.billDate,
                    medicines_summary: medsSummary,
                    reminder_days: Number(req.body.reminder_days || 30),
                    auto_enabled: 1,
                });
            }
            return { id: saleId, bill_no: billNo, net_amount: p.netAmount };
        })();
        db.enqueueSync('sale', result.id, 'upsert', {
            bill_no: result.bill_no,
            customer: p.customer ? { name: p.customer.name, type: p.customer.type, phone: p.customer.phone } : null,
            customer_name: p.customerName, customer_phone: p.customerPhone,
            doctor: p.doctor ? { name: p.doctor.name, type: p.doctor.type } : null,
            doctor_name: p.doctorName, bill_date: p.billDate, bill_type: p.billType, tax_mode: p.taxMode,
            subtotal: +p.subtotal.toFixed(2), discount_amount: +p.discountAmount.toFixed(2),
            cgst: +p.cgstSum.toFixed(2), sgst: +p.sgstSum.toFixed(2), igst: +p.igstSum.toFixed(2),
            round_off: p.roundOff, other_amount: +p.otherAmount.toFixed(2), net_amount: p.netAmount,
            payment_mode: p.paymentMode, paid_amount: +p.paidAmount.toFixed(2), notes: p.notes,
            items: p.normalizedLines.map(l => ({
                item_sync_uuid: db.getSyncUuid('item', l.item.id),
                item: { name: l.item.name, company: l.item.company, pack: l.item.pack, gst_percent: l.item.gst_percent, units_per_pack: l.item.units_per_pack, mrp: l.item.mrp },
                batch_no: l.batch ? l.batch.batch_no : (l.batchNo || 'OPENING'),
                expiry: l.batch ? l.batch.expiry : (l.expiry || '2099-12'),
                qty_packs: l.qtyPacks, units_sold: l.unitsSold, mrp: l.mrp, sale_rate: l.rate,
                discount_percent: l.discPct, gst_percent: l.gstPct,
                taxable_amount: +l.taxable.toFixed(2), cgst: +l.cgst.toFixed(2),
                sgst: +l.sgst.toFixed(2), igst: +l.igst.toFixed(2), total_amount: +l.total.toFixed(2),
            })),
        });
        res.json(result);
    } catch (e) {
        const status = String(e.message).startsWith('Insufficient stock') ? 400 : 500;
        res.status(status).json({ error: e.message });
    }
});

app.put('/api/sales/:id', (req, res) => {
    const existing = db.prepare('SELECT id, bill_no FROM sales WHERE id=?').get(req.params.id);
    if (!existing) return res.status(404).json({ error: 'Sale bill not found' });
    const retCount = db.prepare("SELECT COUNT(*) AS c FROM sale_returns WHERE sale_id=? AND notes NOT LIKE 'POS Return in %'").get(existing.id).c;
    if (retCount > 0) return res.status(400).json({ error: 'Cannot edit sale bill with linked credit notes / returns' });

    const p = prepareSalePayload(req.body);
    if (p.error) return res.status(400).json({ error: p.error });
    try {
        const result = db.transaction(() => {
            db.prepare("DELETE FROM stock_movements WHERE ref_type='sale' AND ref_id=?").run(existing.id);
            validateAndDeductSaleStock(p.normalizedLines);
            db.prepare(`UPDATE sales SET customer_id=?, customer_name=?, customer_phone=?, doctor_id=?, doctor_name=?,
        bill_date=?, bill_type=?, tax_mode=?, subtotal=?, discount_amount=?, cgst=?, sgst=?, igst=?,
        round_off=?, other_amount=?, net_amount=?, payment_mode=?, paid_amount=?, notes=? WHERE id=?`).run(
                p.customer ? p.customer.id : null, p.customerName, p.customerPhone, p.doctor ? p.doctor.id : null, p.doctorName,
                p.billDate, p.billType, p.taxMode, +p.subtotal.toFixed(2), +p.discountAmount.toFixed(2),
                +p.cgstSum.toFixed(2), +p.sgstSum.toFixed(2), +p.igstSum.toFixed(2), p.roundOff, +p.otherAmount.toFixed(2), p.netAmount,
                p.paymentMode, +p.paidAmount.toFixed(2), p.notes, existing.id
            );
            db.prepare('DELETE FROM sale_items WHERE sale_id=?').run(existing.id);
            insertSaleLinesAndMovements(existing.id, p.normalizedLines);
            syncPosSaleReturnRecord(existing.id, existing.bill_no, p);
            return { id: existing.id, bill_no: existing.bill_no, net_amount: p.netAmount };
        })();
        db.enqueueSync('sale', result.id, 'upsert', {
            bill_no: result.bill_no,
            customer: p.customer ? { name: p.customer.name, type: p.customer.type, phone: p.customer.phone } : null,
            customer_name: p.customerName, customer_phone: p.customerPhone,
            doctor: p.doctor ? { name: p.doctor.name, type: p.doctor.type } : null,
            doctor_name: p.doctorName, bill_date: p.billDate, bill_type: p.billType, tax_mode: p.taxMode,
            subtotal: +p.subtotal.toFixed(2), discount_amount: +p.discountAmount.toFixed(2),
            cgst: +p.cgstSum.toFixed(2), sgst: +p.sgstSum.toFixed(2), igst: +p.igstSum.toFixed(2),
            round_off: p.roundOff, other_amount: +p.otherAmount.toFixed(2), net_amount: p.netAmount,
            payment_mode: p.paymentMode, paid_amount: +p.paidAmount.toFixed(2), notes: p.notes,
            items: p.normalizedLines.map(l => ({
                item_sync_uuid: db.getSyncUuid('item', l.item.id),
                item: { name: l.item.name, company: l.item.company, pack: l.item.pack, gst_percent: l.item.gst_percent, units_per_pack: l.item.units_per_pack, mrp: l.item.mrp },
                batch_no: l.batch ? l.batch.batch_no : (l.batchNo || 'OPENING'),
                expiry: l.batch ? l.batch.expiry : (l.expiry || '2099-12'),
                qty_packs: l.qtyPacks, units_sold: l.unitsSold, mrp: l.mrp, sale_rate: l.rate,
                discount_percent: l.discPct, gst_percent: l.gstPct,
                taxable_amount: +l.taxable.toFixed(2), cgst: +l.cgst.toFixed(2),
                sgst: +l.sgst.toFixed(2), igst: +l.igst.toFixed(2), total_amount: +l.total.toFixed(2),
            })),
        });
        res.json(result);
    } catch (e) {
        const status = String(e.message).startsWith('Insufficient stock') ? 400 : 500;
        res.status(status).json({ error: e.message });
    }
});

// ---------- Returns & Stock Adjustments ----------
app.get('/api/sale-returns', (req, res) => {
    const q = String(req.query.q || '').trim().toLowerCase();
    const exactDate = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.date || '').trim()) ? String(req.query.date).trim() : '';
    const fromDate = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.from || '').trim()) ? String(req.query.from).trim() : '';
    const toDate = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.to || '').trim()) ? String(req.query.to).trim() : '';
    let where = 'WHERE 1=1';
    const params = [];
    if (exactDate) { where += ' AND sr.return_date = ?'; params.push(exactDate); }
    if (fromDate) { where += ' AND sr.return_date >= ?'; params.push(fromDate); }
    if (toDate) { where += ' AND sr.return_date <= ?'; params.push(toDate); }
    if (q) {
        where += ' AND (LOWER(sr.return_no) LIKE ? OR LOWER(sr.customer_name) LIKE ? OR LOWER(sr.notes) LIKE ? OR CAST(sr.net_amount AS TEXT) LIKE ? OR LOWER(COALESCE(s.bill_no, \'\')) LIKE ?)';
        params.push(`%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`);
    }
    const rows = db.prepare(`
    SELECT sr.*, s.bill_no AS sale_bill_no,
      (SELECT COUNT(*) FROM sale_return_items sri WHERE sri.return_id = sr.id) AS item_count
    FROM sale_returns sr
    LEFT JOIN sales s ON s.id = sr.sale_id
    ${where}
    ORDER BY sr.return_date DESC, sr.id DESC LIMIT 300
  `).all(...params);
    res.json(rows);
});

app.get('/api/sale-returns/:id', (req, res) => {
    const sr = db.prepare(`
        SELECT sr.*, s.bill_no AS sale_bill_no
        FROM sale_returns sr
        LEFT JOIN sales s ON s.id = sr.sale_id
        WHERE sr.id = ?
    `).get(req.params.id);
    if (!sr) return res.status(404).json({ error: 'Credit note / return not found' });
    const items = db.prepare(`
        SELECT sri.*, i.name AS item_name, i.pack, COALESCE(i.units_per_pack, 1) AS units_per_pack
        FROM sale_return_items sri
        LEFT JOIN items i ON i.id = sri.item_id
        WHERE sri.return_id = ?
        ORDER BY sri.id ASC
    `).all(sr.id);
    res.json({ ...sr, items });
});

app.put('/api/sale-returns/:id', (req, res) => {
    const sr = db.prepare('SELECT * FROM sale_returns WHERE id=?').get(req.params.id);
    if (!sr) return res.status(404).json({ error: 'Credit note / return not found' });
    const b = req.body || {};
    const returnDate = String(b.return_date || sr.return_date || '').trim();
    if (!returnDate) return res.status(400).json({ error: 'Return date is required' });
    const customerName = String(b.customer_name || sr.customer_name || 'Walk-in Customer').trim();
    const refundMode = ['cash', 'credit_note'].includes(b.refund_mode) ? b.refund_mode : (sr.refund_mode || 'cash');
    const notes = b.notes !== undefined ? String(b.notes || '').trim() : (sr.notes || '');
    const inItems = Array.isArray(b.items) ? b.items : null;

    try {
        const result = db.transaction(() => {
            let netAmount = Number(sr.net_amount || 0);
            if (inItems && inItems.length) {
                const isPosAuto = String(sr.notes || '').startsWith('POS Return in ');
                if (!isPosAuto) {
                    db.prepare("DELETE FROM stock_movements WHERE ref_type='sale_return' AND ref_id=?").run(sr.id);
                }
                const updItem = db.prepare('UPDATE sale_return_items SET units_returned=?, rate=?, total_amount=? WHERE id=? AND return_id=?');
                const insMov = db.prepare("INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,'sale_return','sale_return',?)");
                let sum = 0;
                for (const it of inItems) {
                    const row = db.prepare(`
                        SELECT sri.*, COALESCE(i.units_per_pack, 1) AS units_per_pack
                        FROM sale_return_items sri
                        LEFT JOIN items i ON i.id = sri.item_id
                        WHERE sri.id=? AND sri.return_id=?
                    `).get(Number(it.id), sr.id);
                    if (!row) continue;
                    const units = Math.max(0, Number(it.units_returned ?? row.units_returned ?? 0));
                    const rate = Math.max(0, Number(it.rate ?? row.rate ?? 0));
                    const upp = Math.max(1, Number(row.units_per_pack || 1));
                    const total = +((units / upp) * rate).toFixed(2);
                    updItem.run(units, rate, total, row.id, sr.id);
                    if (!isPosAuto && units > 0 && row.batch_id) {
                        insMov.run(row.batch_id, units, sr.id);
                    }
                    sum += total;
                }
                netAmount = Math.round(sum);
            }
            db.prepare('UPDATE sale_returns SET customer_name=?, return_date=?, refund_mode=?, notes=?, net_amount=? WHERE id=?')
                .run(customerName, returnDate, refundMode, notes, netAmount, sr.id);
            return { ok: true, id: sr.id, return_no: sr.return_no, net_amount: netAmount };
        })();
        res.json(result);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/sale-returns', (req, res) => {
    const b = req.body;
    if (!b.return_date) return res.status(400).json({ error: 'Return date is required' });
    if (!Array.isArray(b.items) || !b.items.length) return res.status(400).json({ error: 'At least one return item is required' });

    const lines = [];
    for (let i = 0; i < b.items.length; i++) {
        const l = b.items[i];
        const item = db.prepare('SELECT * FROM items WHERE id=?').get(l.item_id);
        const batch = db.prepare('SELECT * FROM batches WHERE id=? AND item_id=?').get(l.batch_id, l.item_id);
        if (!item || !batch) return res.status(400).json({ error: `Row ${i + 1}: valid item and batch required` });
        const units = Number(l.units_returned || 0);
        if (units <= 0) return res.status(400).json({ error: `Row ${i + 1}: units returned must be > 0` });
        const upp = Math.max(1, item.units_per_pack || 1);
        const rate = Number(l.rate || batch.mrp || item.sale_rate || 0);
        const total = (units / upp) * rate;
        lines.push({ item, batch, units, rate, gstPct: Number(l.gst_percent ?? item.gst_percent ?? 12), total });
    }

    const netAmount = Math.round(lines.reduce((s, l) => s + l.total, 0));
    try {
        const result = db.transaction(() => {
            const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM sale_returns').get().n;
            const returnNo = `CN-${String(nextId).padStart(4, '0')}`;
            const rRes = db.prepare(`INSERT INTO sale_returns (return_no, sale_id, customer_id, customer_name, return_date, net_amount, refund_mode, notes)
        VALUES (?,?,?,?,?,?,?,?)`).run(
                returnNo, b.sale_id || null, b.customer_id || null, String(b.customer_name || 'Walk-in Customer').trim(),
                b.return_date, netAmount, ['cash', 'credit_note'].includes(b.refund_mode) ? b.refund_mode : 'cash', String(b.notes || '').trim()
            );
            const returnId = Number(rRes.lastInsertRowid);
            const insItem = db.prepare(`INSERT INTO sale_return_items (return_id, item_id, batch_id, batch_no, expiry, units_returned, rate, gst_percent, total_amount) VALUES (?,?,?,?,?,?,?,?,?)`);
            const insMov = db.prepare(`INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)`);
            for (const l of lines) {
                insItem.run(returnId, l.item.id, l.batch.id, l.batch.batch_no, l.batch.expiry, l.units, l.rate, l.gstPct, +l.total.toFixed(2));
                insMov.run(l.batch.id, l.units, 'sale_return', 'sale_return', returnId);
            }
            return { id: returnId, return_no: returnNo, net_amount: netAmount };
        })();
        const saleBillNo = b.sale_id ? (db.prepare('SELECT bill_no FROM sales WHERE id=?').get(Number(b.sale_id))?.bill_no || '') : '';
        db.enqueueSync('sale_return', result.id, 'create', {
            return_no: result.return_no,
            sale_bill_no: saleBillNo,
            customer_name: String(b.customer_name || 'Walk-in Customer').trim(),
            return_date: b.return_date,
            refund_mode: ['cash', 'credit_note'].includes(b.refund_mode) ? b.refund_mode : 'cash',
            notes: String(b.notes || '').trim(),
            net_amount: netAmount,
            items: lines.map(l => ({
                item_sync_uuid: db.getSyncUuid('item', l.item.id),
                item: { name: l.item.name, company: l.item.company, pack: l.item.pack, gst_percent: l.item.gst_percent, units_per_pack: l.item.units_per_pack, mrp: l.item.mrp },
                batch_no: l.batch.batch_no, expiry: l.batch.expiry, units_returned: l.units,
                rate: l.rate, gst_percent: l.gstPct, total_amount: +l.total.toFixed(2),
            })),
        });
        res.json(result);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/purchase-returns', (req, res) => {
    const rows = db.prepare(`
    SELECT pr.*, pt.name AS supplier_name, (SELECT COUNT(*) FROM purchase_return_items pri WHERE pri.return_id = pr.id) AS item_count
    FROM purchase_returns pr JOIN parties pt ON pt.id = pr.supplier_id
    ORDER BY pr.return_date DESC, pr.id DESC LIMIT 200
  `).all();
    res.json(rows);
});

app.post('/api/purchase-returns', (req, res) => {
    const b = req.body;
    if (!b.supplier_id) return res.status(400).json({ error: 'Supplier is required' });
    if (!b.return_date) return res.status(400).json({ error: 'Return date is required' });
    if (!Array.isArray(b.items) || !b.items.length) return res.status(400).json({ error: 'At least one return item is required' });

    const lines = [];
    for (let i = 0; i < b.items.length; i++) {
        const l = b.items[i];
        const item = db.prepare('SELECT * FROM items WHERE id=?').get(l.item_id);
        const batch = db.prepare('SELECT * FROM batches WHERE id=? AND item_id=?').get(l.batch_id, l.item_id);
        if (!item || !batch) return res.status(400).json({ error: `Row ${i + 1}: valid item and batch required` });
        const units = Number(l.units_returned || 0);
        if (units <= 0) return res.status(400).json({ error: `Row ${i + 1}: units returned must be > 0` });
        const upp = Math.max(1, item.units_per_pack || 1);
        const rate = Number(l.rate || batch.purchase_rate || 0);
        const gstPct = Number(l.gst_percent ?? item.gst_percent ?? 12);
        const total = ((units / upp) * rate) * (1 + gstPct / 100);
        lines.push({ item, batch, units, rate, gstPct, total });
    }

    const netAmount = Math.round(lines.reduce((s, l) => s + l.total, 0));
    try {
        const result = db.transaction(() => {
            const stockStmt = db.prepare('SELECT COALESCE(SUM(qty), 0) AS stock FROM stock_movements WHERE batch_id=?');
            for (const l of lines) {
                const avail = stockStmt.get(l.batch.id).stock;
                if (l.units > avail) throw new Error(`Insufficient stock in batch ${l.batch.batch_no}: available ${avail}, requested ${l.units}`);
            }
            const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM purchase_returns').get().n;
            const returnNo = `DN-${String(nextId).padStart(4, '0')}`;
            const rRes = db.prepare(`INSERT INTO purchase_returns (return_no, purchase_id, supplier_id, return_date, net_amount, notes)
        VALUES (?,?,?,?,?,?)`).run(returnNo, b.purchase_id || null, b.supplier_id, b.return_date, netAmount, String(b.notes || '').trim());
            const returnId = Number(rRes.lastInsertRowid);
            const insItem = db.prepare(`INSERT INTO purchase_return_items (return_id, item_id, batch_id, batch_no, expiry, units_returned, rate, gst_percent, total_amount) VALUES (?,?,?,?,?,?,?,?,?)`);
            const insMov = db.prepare(`INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)`);
            for (const l of lines) {
                insItem.run(returnId, l.item.id, l.batch.id, l.batch.batch_no, l.batch.expiry, l.units, l.rate, l.gstPct, +l.total.toFixed(2));
                insMov.run(l.batch.id, -l.units, 'purchase_return', 'purchase_return', returnId);
            }
            return { id: returnId, return_no: returnNo, net_amount: netAmount };
        })();
        const saleBillNo = b.sale_id ? (db.prepare('SELECT bill_no FROM sales WHERE id=?').get(Number(b.sale_id))?.bill_no || '') : '';
        db.enqueueSync('sale_return', result.id, 'create', {
            return_no: result.return_no,
            sale_bill_no: saleBillNo,
            customer_name: String(b.customer_name || 'Walk-in Customer').trim(),
            return_date: b.return_date,
            refund_mode: ['cash', 'credit_note'].includes(b.refund_mode) ? b.refund_mode : 'cash',
            notes: String(b.notes || '').trim(),
            net_amount: netAmount,
            items: lines.map(l => ({
                item_sync_uuid: db.getSyncUuid('item', l.item.id),
                item: { name: l.item.name, company: l.item.company, pack: l.item.pack, gst_percent: l.item.gst_percent, units_per_pack: l.item.units_per_pack, mrp: l.item.mrp },
                batch_no: l.batch.batch_no, expiry: l.batch.expiry, units_returned: l.units,
                rate: l.rate, gst_percent: l.gstPct, total_amount: +l.total.toFixed(2),
            })),
        });
        res.json(result);
    } catch (e) {
        res.status(String(e.message).startsWith('Insufficient') ? 400 : 500).json({ error: e.message });
    }
});

app.post('/api/inventory/adjust', (req, res) => {
    const b = req.body;
    const batchId = Number(b.batch_id);
    const qtyDelta = Number(b.qty_delta || 0);
    const reason = ['expired', 'damaged', 'dump', 'adjustment'].includes(b.reason) ? b.reason : 'adjustment';
    if (!batchId || qtyDelta === 0) return res.status(400).json({ error: 'batch_id and non-zero qty_delta required' });

    const avail = db.prepare('SELECT COALESCE(SUM(qty), 0) AS stock FROM stock_movements WHERE batch_id=?').get(batchId).stock;
    if (avail + qtyDelta < 0) return res.status(400).json({ error: `Cannot reduce below 0 (available: ${avail})` });

    db.prepare(`INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)`)
        .run(batchId, qtyDelta, reason, 'adjustment', null);
    res.json({ ok: true, new_stock: avail + qtyDelta });
});

app.put('/api/inventory/batches/:id', (req, res) => {
    const batchId = Number(req.params.id);
    const batch = db.prepare('SELECT * FROM batches WHERE id=?').get(batchId);
    if (!batch) return res.status(404).json({ error: 'Batch not found' });

    const b = req.body;
    const batchNo = String(b.batch_no ?? batch.batch_no).trim() || batch.batch_no;
    const exp = b.expiry ? normalizeExpiry(b.expiry) : batch.expiry;
    if (!exp) return res.status(400).json({ error: 'Invalid expiry (use MM/YY or YYYY-MM)' });
    const mrp = Number(b.mrp ?? batch.mrp);
    const pr = Number(b.purchase_rate ?? batch.purchase_rate);
    const newStock = b.stock_units !== undefined ? Math.max(0, Number(b.stock_units)) : null;

    try {
        const result = db.transaction(() => {
            db.prepare('UPDATE batches SET batch_no=?, expiry=?, mrp=?, purchase_rate=? WHERE id=?')
                .run(batchNo, exp, mrp, pr, batchId);
            const cur = db.prepare('SELECT COALESCE(SUM(qty), 0) AS s FROM stock_movements WHERE batch_id=?').get(batchId).s;
            if (newStock !== null && Math.abs(newStock - cur) > 0.0001) {
                db.prepare('INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)')
                    .run(batchId, +(newStock - cur).toFixed(4), 'adjustment', 'manual_edit', null);
            }
            return { ok: true, stock_units: newStock !== null ? newStock : cur };
        })();
        res.json(result);
    } catch (e) {
        res.status(400).json({ error: e.message });
    }
});

// ---------- Accounting: Vouchers, Ledger & Books ----------
app.get('/api/vouchers', (req, res) => {
    const type = req.query.type;
    const q = `%${(req.query.q || '').trim()}%`;
    const rows = type
        ? db.prepare('SELECT * FROM vouchers WHERE voucher_type=? AND (voucher_no LIKE ? OR party_name LIKE ? OR notes LIKE ? OR mode LIKE ?) ORDER BY voucher_date DESC, id DESC LIMIT 200').all(type, q, q, q, q)
        : db.prepare('SELECT * FROM vouchers WHERE (voucher_no LIKE ? OR party_name LIKE ? OR notes LIKE ? OR mode LIKE ?) ORDER BY voucher_date DESC, id DESC LIMIT 200').all(q, q, q, q);
    res.json(rows);
});

app.post('/api/vouchers', (req, res) => {
    const b = req.body;
    if (!['receipt', 'payment', 'expense', 'contra'].includes(b.voucher_type)) return res.status(400).json({ error: 'Valid voucher_type required' });
    if (!b.voucher_date) return res.status(400).json({ error: 'Voucher date required' });
    const amount = Number(b.amount || 0);
    if (amount <= 0) return res.status(400).json({ error: 'Amount must be > 0' });

    let partyName = String(b.party_name || '').trim();
    if (b.party_id) {
        const pt = db.prepare('SELECT name FROM parties WHERE id=?').get(b.party_id);
        if (pt) partyName = pt.name;
    }
    const prefixes = { receipt: 'RCT-', payment: 'PAY-', expense: 'EXP-', contra: 'CNT-' };
    const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM vouchers').get().n;
    const voucherNo = `${prefixes[b.voucher_type]}${String(nextId).padStart(4, '0')}`;

    const r = db.prepare(`INSERT INTO vouchers (voucher_no, voucher_type, party_id, party_name, voucher_date, amount, mode, reference_no, notes)
    VALUES (?,?,?,?,?,?,?,?,?)`).run(
        voucherNo, b.voucher_type, b.party_id || null, partyName, b.voucher_date,
        +amount.toFixed(2), ['cash', 'bank', 'upi', 'cheque'].includes(b.mode) ? b.mode : 'cash',
        String(b.reference_no || '').trim(), String(b.notes || '').trim()
    );
    res.json({ id: r.lastInsertRowid, voucher_no: voucherNo });
});

app.delete('/api/vouchers/:id', (req, res) => {
    res.json({ changed: db.prepare('DELETE FROM vouchers WHERE id=?').run(req.params.id).changes });
});

app.get('/api/accounting/ledger', (req, res) => {
    const partyId = Number(req.query.party_id);
    if (!partyId) return res.status(400).json({ error: 'party_id required' });
    const party = db.prepare('SELECT * FROM parties WHERE id=?').get(partyId);
    if (!party) return res.status(404).json({ error: 'Party not found' });

    const entries = [];
    if (party.type === 'customer') {
        const sales = db.prepare('SELECT id, bill_no AS ref, bill_date AS dt, net_amount, paid_amount FROM sales WHERE customer_id=?').all(partyId);
        for (const s of sales) {
            entries.push({ date: s.dt, ref: s.ref, type: 'Sale Bill', debit: s.net_amount, credit: 0 });
            if (s.paid_amount > 0) entries.push({ date: s.dt, ref: s.ref, type: 'Bill Payment', debit: 0, credit: s.paid_amount });
        }
        const rets = db.prepare('SELECT return_no AS ref, return_date AS dt, net_amount FROM sale_returns WHERE customer_id=?').all(partyId);
        for (const r of rets) entries.push({ date: r.dt, ref: r.ref, type: 'Credit Note', debit: 0, credit: r.net_amount });
        const vchs = db.prepare("SELECT voucher_no AS ref, voucher_date AS dt, amount, mode FROM vouchers WHERE party_id=? AND voucher_type='receipt'").all(partyId);
        for (const v of vchs) entries.push({ date: v.dt, ref: v.ref, type: `Receipt (${v.mode})`, debit: 0, credit: v.amount });
    } else if (party.type === 'supplier') {
        const purs = db.prepare('SELECT id, bill_no AS ref, bill_date AS dt, net_amount, paid_amount FROM purchases WHERE supplier_id=?').all(partyId);
        for (const p of purs) {
            entries.push({ date: p.dt, ref: p.ref, type: 'Purchase Bill', debit: 0, credit: p.net_amount });
            if (p.paid_amount > 0) entries.push({ date: p.dt, ref: p.ref, type: 'Bill Paid', debit: p.paid_amount, credit: 0 });
        }
        const rets = db.prepare('SELECT return_no AS ref, return_date AS dt, net_amount FROM purchase_returns WHERE supplier_id=?').all(partyId);
        for (const r of rets) entries.push({ date: r.dt, ref: r.ref, type: 'Debit Note', debit: r.net_amount, credit: 0 });
        const vchs = db.prepare("SELECT voucher_no AS ref, voucher_date AS dt, amount, mode FROM vouchers WHERE party_id=? AND voucher_type='payment'").all(partyId);
        for (const v of vchs) entries.push({ date: v.dt, ref: v.ref, type: `Payment (${v.mode})`, debit: v.amount, credit: 0 });
    }

    entries.sort((a, b) => a.date.localeCompare(b.date));
    let bal = Number(party.opening_balance || 0);
    const rows = entries.map(e => {
        bal = +(bal + (party.type === 'customer' ? (e.debit - e.credit) : (e.credit - e.debit))).toFixed(2);
        return { ...e, balance: bal };
    });
    res.json({ party, opening_balance: Number(party.opening_balance || 0), closing_balance: bal, entries: rows });
});

app.get('/api/accounting/books', (req, res) => {
    const date = req.query.date || '';
    const whereSales = date ? 'WHERE bill_date=?' : '';
    const wherePur = date ? 'WHERE bill_date=?' : '';
    const whereVch = date ? 'WHERE voucher_date=?' : '';
    const arg = date ? [date] : [];

    const cashSales = db.prepare(`SELECT COALESCE(SUM(paid_amount), 0) AS n FROM sales ${whereSales ? whereSales + ' AND' : 'WHERE'} payment_mode='cash'`).get(...arg).n;
    const bankSales = db.prepare(`SELECT COALESCE(SUM(paid_amount), 0) AS n FROM sales ${whereSales ? whereSales + ' AND' : 'WHERE'} payment_mode IN ('upi','card','bank')`).get(...arg).n;
    const cashPur = db.prepare(`SELECT COALESCE(SUM(paid_amount), 0) AS n FROM purchases ${wherePur ? wherePur + ' AND' : 'WHERE'} payment_mode='cash'`).get(...arg).n;
    const bankPur = db.prepare(`SELECT COALESCE(SUM(paid_amount), 0) AS n FROM purchases ${wherePur ? wherePur + ' AND' : 'WHERE'} payment_mode='bank'`).get(...arg).n;

    const cashRct = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers ${whereVch ? whereVch + ' AND' : 'WHERE'} voucher_type='receipt' AND mode='cash'`).get(...arg).n;
    const bankRct = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers ${whereVch ? whereVch + ' AND' : 'WHERE'} voucher_type='receipt' AND mode!='cash'`).get(...arg).n;
    const cashPay = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers ${whereVch ? whereVch + ' AND' : 'WHERE'} voucher_type IN ('payment','expense') AND mode='cash'`).get(...arg).n;
    const bankPay = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers ${whereVch ? whereVch + ' AND' : 'WHERE'} voucher_type IN ('payment','expense') AND mode!='cash'`).get(...arg).n;

    const dayBook = [
        ...db.prepare(`SELECT bill_date AS date, bill_no AS ref, 'Sale' AS type, customer_name AS party, net_amount AS amount, payment_mode AS mode FROM sales ${whereSales} ORDER BY id DESC LIMIT 100`).all(...arg),
        ...db.prepare(`SELECT p.bill_date AS date, p.bill_no AS ref, 'Purchase' AS type, pt.name AS party, p.net_amount AS amount, p.payment_mode AS mode FROM purchases p JOIN parties pt ON pt.id=p.supplier_id ${wherePur} ORDER BY p.id DESC LIMIT 100`).all(...arg),
        ...db.prepare(`SELECT voucher_date AS date, voucher_no AS ref, voucher_type AS type, party_name AS party, amount, mode FROM vouchers ${whereVch} ORDER BY id DESC LIMIT 100`).all(...arg),
    ].sort((a, b) => b.date.localeCompare(a.date));

    res.json({
        cashBalance: +(cashSales + cashRct - cashPur - cashPay).toFixed(2),
        bankBalance: +(bankSales + bankRct - bankPur - bankPay).toFixed(2),
        dayBook,
    });
});

// ---------- Reports (GST, Schedule H1, Expiry, Profit) ----------
app.get('/api/reports/gst', (req, res) => {
    const from = req.query.from || '2000-01-01';
    const to = req.query.to || '2099-12-31';

    const outward = db.prepare(`
    SELECT si.gst_percent,
      COALESCE(SUM(si.taxable_amount), 0) AS taxable,
      COALESCE(SUM(si.cgst), 0) AS cgst,
      COALESCE(SUM(si.sgst), 0) AS sgst,
      COALESCE(SUM(si.igst), 0) AS igst,
      COALESCE(SUM(si.total_amount), 0) AS total
    FROM sale_items si
    JOIN sales s ON s.id = si.sale_id
    WHERE s.bill_type = 'gst' AND s.bill_date BETWEEN ? AND ?
    GROUP BY si.gst_percent
    ORDER BY si.gst_percent ASC
  `).all(from, to);

    const hsn = db.prepare(`
    SELECT COALESCE(NULLIF(i.hsn, ''), 'N/A') AS hsn, si.gst_percent,
      COALESCE(SUM(si.units_sold), 0) AS units,
      COALESCE(SUM(si.taxable_amount), 0) AS taxable,
      COALESCE(SUM(si.cgst + si.sgst + si.igst), 0) AS tax,
      COALESCE(SUM(si.total_amount), 0) AS total
    FROM sale_items si
    JOIN sales s ON s.id = si.sale_id
    JOIN items i ON i.id = si.item_id
    WHERE s.bill_type = 'gst' AND s.bill_date BETWEEN ? AND ?
    GROUP BY hsn, si.gst_percent
    ORDER BY taxable DESC
  `).all(from, to);

    const inward = db.prepare(`
    SELECT pi.gst_percent,
      COALESCE(SUM(pi.taxable_amount), 0) AS taxable,
      COALESCE(SUM(pi.cgst), 0) AS cgst,
      COALESCE(SUM(pi.sgst), 0) AS sgst,
      COALESCE(SUM(pi.igst), 0) AS igst,
      COALESCE(SUM(pi.total_amount), 0) AS total
    FROM purchase_items pi
    JOIN purchases p ON p.id = pi.purchase_id
    WHERE p.bill_date BETWEEN ? AND ?
    GROUP BY pi.gst_percent
    ORDER BY pi.gst_percent ASC
  `).all(from, to);

    res.json({ from, to, outward, hsn, inward });
});

app.get('/api/reports/schedule-h1', (req, res) => {
    const from = req.query.from || '2000-01-01';
    const to = req.query.to || '2099-12-31';
    const rows = db.prepare(`
    SELECT s.bill_date, s.bill_no, s.customer_name, s.customer_phone, s.doctor_name,
      i.name AS item_name, i.schedule, si.batch_no, si.expiry, si.units_sold, si.total_amount
    FROM sale_items si
    JOIN sales s ON s.id = si.sale_id
    JOIN items i ON i.id = si.item_id
    WHERE i.schedule IN ('H', 'H1', 'X', 'Narcotic') AND s.bill_date BETWEEN ? AND ?
    ORDER BY s.bill_date DESC, s.id DESC
  `).all(from, to);
    res.json(rows);
});

app.get('/api/reports/expiry', (req, res) => {
    const days = Math.max(0, parseInt(req.query.days || '90', 10) || 90);
    const cutoff = new Date(Date.now() + days * 86400000).toISOString().slice(0, 7);
    const rows = db.prepare(`
    SELECT b.id AS batch_id, i.name, i.company, i.pack, i.units_per_pack, i.rack,
      b.batch_no, b.expiry, b.mrp, b.purchase_rate,
      COALESCE(SUM(m.qty), 0) AS stock_units
    FROM batches b
    JOIN items i ON i.id = b.item_id
    JOIN stock_movements m ON m.batch_id = b.id
    WHERE i.active = 1
    GROUP BY b.id
    HAVING stock_units > 0 AND b.expiry != '1000-01' AND b.expiry <= ?
    ORDER BY b.expiry ASC, i.name ASC
  `).all(cutoff);
    res.json(rows);
});

app.get('/api/reports/profit', (req, res) => {
    const from = req.query.from || '2000-01-01';
    const to = req.query.to || '2099-12-31';
    const rows = db.prepare(`
    SELECT s.id, s.bill_no, s.bill_date, s.customer_name, s.net_amount,
      COALESCE(SUM((si.units_sold * 1.0 / CASE WHEN i.units_per_pack > 1 THEN i.units_per_pack ELSE 1 END) * b.purchase_rate), 0) AS cost_amount
    FROM sales s
    JOIN sale_items si ON si.sale_id = s.id
    JOIN batches b ON b.id = si.batch_id
    JOIN items i ON i.id = si.item_id
    WHERE s.bill_date BETWEEN ? AND ?
    GROUP BY s.id
    ORDER BY s.bill_date DESC, s.id DESC
  `).all(from, to).map(r => ({
        ...r,
        cost_amount: +Number(r.cost_amount || 0).toFixed(2),
        profit: +(Number(r.net_amount || 0) - Number(r.cost_amount || 0)).toFixed(2),
    }));
    res.json(rows);
});

// ---------- Phase 8: Hot Backup & Refill Reminders ----------
app.get('/api/backup', (req, res) => {
    const backupDir = path.join(__dirname, '..', 'data', 'backups');
    fs.mkdirSync(backupDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const filePath = path.join(backupDir, `pharmacy-${stamp}.db`);
    try {
        db.exec(`VACUUM INTO '${filePath.replace(/'/g, "''")}'`);
        res.download(filePath, `pharmacy-backup-${stamp}.db`);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

function buildZipBuffer(entries) {
    const localParts = [];
    const centralParts = [];
    let offset = 0;
    for (const ent of entries) {
        const nameBuf = Buffer.from(ent.name.replace(/\\/g, '/'), 'utf8');
        const raw = Buffer.isBuffer(ent.data) ? ent.data : Buffer.from(String(ent.data), 'utf8');
        const crc = zlib.crc32(raw) >>> 0;
        const comp = zlib.deflateRawSync(raw);

        const lh = Buffer.alloc(30);
        lh.writeUInt32LE(0x04034b50, 0);
        lh.writeUInt16LE(20, 4);
        lh.writeUInt16LE(0x0800, 6);
        lh.writeUInt16LE(8, 8);
        lh.writeUInt16LE(0, 10);
        lh.writeUInt16LE(0, 12);
        lh.writeUInt32LE(crc, 14);
        lh.writeUInt32LE(comp.length, 18);
        lh.writeUInt32LE(raw.length, 22);
        lh.writeUInt16LE(nameBuf.length, 26);
        lh.writeUInt16LE(0, 28);
        localParts.push(lh, nameBuf, comp);

        const ch = Buffer.alloc(46);
        ch.writeUInt32LE(0x02014b50, 0);
        ch.writeUInt16LE(20, 4);
        ch.writeUInt16LE(20, 6);
        ch.writeUInt16LE(0x0800, 8);
        ch.writeUInt16LE(8, 10);
        ch.writeUInt16LE(0, 12);
        ch.writeUInt16LE(0, 14);
        ch.writeUInt32LE(crc, 16);
        ch.writeUInt32LE(comp.length, 20);
        ch.writeUInt32LE(raw.length, 24);
        ch.writeUInt16LE(nameBuf.length, 28);
        ch.writeUInt16LE(0, 30);
        ch.writeUInt16LE(0, 32);
        ch.writeUInt16LE(0, 34);
        ch.writeUInt16LE(0, 36);
        ch.writeUInt32LE(0, 38);
        ch.writeUInt32LE(offset, 42);
        centralParts.push(ch, nameBuf);

        offset += lh.length + nameBuf.length + comp.length;
    }
    const cdBuf = Buffer.concat(centralParts);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(0, 4);
    eocd.writeUInt16LE(0, 6);
    eocd.writeUInt16LE(entries.length, 8);
    eocd.writeUInt16LE(entries.length, 10);
    eocd.writeUInt32LE(cdBuf.length, 12);
    eocd.writeUInt32LE(offset, 16);
    eocd.writeUInt16LE(0, 20);
    return Buffer.concat([...localParts, cdBuf, eocd]);
}

function tableToCsv(rows) {
    if (!rows.length) return '';
    const cols = Object.keys(rows[0]);
    const escCsv = v => {
        const s = v == null ? '' : String(v);
        return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const lines = [cols.map(escCsv).join(',')];
    for (const r of rows) lines.push(cols.map(c => escCsv(r[c])).join(','));
    return lines.join('\r\n');
}

const BACKUP_TABLES = [
    'items', 'parties', 'batches', 'stock_movements',
    'purchases', 'purchase_items', 'sales', 'sale_items',
    'sale_returns', 'sale_return_items', 'purchase_returns', 'purchase_return_items',
    'vouchers', 'purchase_orders', 'purchase_order_items', 'settings',
];

app.get('/api/backup/full', (req, res) => {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const folderName = `backup-${stamp}`;
    const backupFolder = path.join(__dirname, '..', 'data', 'backups', folderName);
    const csvFolder = path.join(backupFolder, 'csv');
    fs.mkdirSync(csvFolder, { recursive: true });
    const dbPath = path.join(backupFolder, 'pharmacy.db');
    try {
        db.exec(`VACUUM INTO '${dbPath.replace(/'/g, "''")}'`);
        const entries = [{ name: 'pharmacy.db', data: fs.readFileSync(dbPath) }];
        for (const tbl of BACKUP_TABLES) {
            const rows = db.prepare(`SELECT * FROM ${tbl}`).all();
            const csvText = tableToCsv(rows);
            fs.writeFileSync(path.join(csvFolder, `${tbl}.csv`), csvText, 'utf8');
            entries.push({ name: `csv/${tbl}.csv`, data: csvText });
        }
        const zipBuf = buildZipBuffer(entries);
        const zipName = `pharmacy-full-backup-${stamp}.zip`;
        res.setHeader('Content-Type', 'application/zip');
        res.setHeader('Content-Disposition', `attachment; filename="${zipName}"`);
        res.setHeader('X-Backup-Dir', `data/backups/${folderName}`);
        res.send(zipBuf);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/backup/restore', upload.single('file'), (req, res) => {
    if (!req.file || !req.file.buffer || req.file.buffer.length < 100) {
        return res.status(400).json({ error: 'Valid SQLite .db backup file is required' });
    }
    if (req.file.buffer.subarray(0, 16).toString('utf8') !== 'SQLite format 3\0') {
        return res.status(400).json({ error: 'Uploaded file is not a valid SQLite database (.db)' });
    }

    const { DatabaseSync } = require('node:sqlite');
    const backupDir = path.join(__dirname, '..', 'data', 'backups');
    fs.mkdirSync(backupDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const tmpPath = path.join(backupDir, `_restore_tmp_${stamp}.db`);
    const prePath = path.join(backupDir, `pre-restore-${stamp}.db`);

    try {
        fs.writeFileSync(tmpPath, req.file.buffer);
        const checkDb = new DatabaseSync(tmpPath, { readOnly: true });
        const srcTables = new Set(checkDb.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(r => r.name));
        checkDb.close();
        if (!srcTables.has('items') || !srcTables.has('sales')) {
            return res.status(400).json({ error: 'Backup .db is missing required pharmacy tables (items, sales)' });
        }

        db.exec(`VACUUM INTO '${prePath.replace(/'/g, "''")}'`);
        db.exec(`ATTACH DATABASE '${tmpPath.replace(/'/g, "''")}' AS src_db`);
        const restoreOrder = [
            'sale_return_items', 'sale_returns', 'purchase_return_items', 'purchase_returns',
            'sale_items', 'sales', 'purchase_order_items', 'purchase_orders',
            'purchase_items', 'purchases', 'stock_movements', 'batches',
            'vouchers', 'parties', 'items', 'settings', 'users',
        ];
        try {
            db.exec('PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE;');
            for (const tbl of restoreOrder) {
                if (!srcTables.has(tbl)) continue;
                const mainCols = db.prepare(`PRAGMA main.table_info(${tbl})`).all().map(c => c.name);
                const srcCols = new Set(db.prepare(`PRAGMA src_db.table_info(${tbl})`).all().map(c => c.name));
                const common = mainCols.filter(c => srcCols.has(c));
                if (!common.length) continue;
                const colList = common.map(c => `"${c}"`).join(',');
                db.exec(`DELETE FROM main."${tbl}";`);
                db.exec(`INSERT INTO main."${tbl}" (${colList}) SELECT ${colList} FROM src_db."${tbl}";`);
            }
            db.exec('COMMIT; PRAGMA foreign_keys = ON;');
        } catch (e) {
            try { db.exec('ROLLBACK; PRAGMA foreign_keys = ON;'); } catch { }
            throw e;
        } finally {
            try { db.exec('DETACH DATABASE src_db;'); } catch { }
        }

        const counts = {
            items: db.prepare('SELECT COUNT(*) AS n FROM items').get().n,
            sales: db.prepare('SELECT COUNT(*) AS n FROM sales').get().n,
            purchases: db.prepare('SELECT COUNT(*) AS n FROM purchases').get().n,
        };
        res.json({ ok: true, preBackup: `data/backups/pre-restore-${stamp}.db`, counts });
    } catch (e) {
        res.status(500).json({ error: 'Restore failed: ' + e.message });
    } finally {
        try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch { }
    }
});

app.get('/api/reports/refills', (req, res) => {
    const rows = db.prepare(`
    SELECT s.customer_name, s.customer_phone, MAX(s.bill_date) AS last_date,
      GROUP_CONCAT(DISTINCT i.name) AS medicines,
      COUNT(DISTINCT s.id) AS visits
    FROM sales s
    JOIN sale_items si ON si.sale_id = s.id
    JOIN items i ON i.id = si.item_id
    WHERE s.customer_phone != ''
    GROUP BY s.customer_phone, s.customer_name
    ORDER BY last_date DESC
    LIMIT 100
  `).all();
    res.json(rows);
});

app.get('/api/reports/mis', (req, res) => {
    const type = req.query.type || 'fast_moving';
    const from = req.query.from || '2000-01-01';
    const to = req.query.to || '2099-12-31';

    if (type === 'fast_moving') {
        const rows = db.prepare(`
      SELECT i.id, i.name, i.company, i.pack,
        COUNT(DISTINCT s.id) AS bills,
        COALESCE(SUM(si.units_sold), 0) AS units_sold,
        COALESCE(SUM(si.total_amount), 0) AS revenue
      FROM sale_items si
      JOIN sales s ON s.id = si.sale_id
      JOIN items i ON i.id = si.item_id
      WHERE s.bill_date BETWEEN ? AND ?
      GROUP BY i.id
      ORDER BY revenue DESC, units_sold DESC
      LIMIT 100
    `).all(from, to);
        return res.json(rows);
    }

    if (type === 'non_moving') {
        const rows = db.prepare(`
      SELECT i.id, i.name, i.company, i.pack, i.rack,
        COALESCE(SUM(m.qty), 0) AS stock_units,
        COALESCE(SUM((m.qty * 1.0 / CASE WHEN i.units_per_pack > 1 THEN i.units_per_pack ELSE 1 END) * b.purchase_rate), 0) AS stock_value
      FROM batches b
      JOIN items i ON i.id = b.item_id
      JOIN stock_movements m ON m.batch_id = b.id
      WHERE i.active = 1
        AND NOT EXISTS (
          SELECT 1 FROM sale_items si JOIN sales s ON s.id = si.sale_id
          WHERE si.item_id = i.id AND s.bill_date BETWEEN ? AND ?
        )
      GROUP BY i.id
      HAVING stock_units > 0
      ORDER BY stock_value DESC, stock_units DESC
      LIMIT 100
    `).all(from, to);
        return res.json(rows);
    }

    if (type === 'supplier_purchase') {
        const rows = db.prepare(`
      SELECT pt.id, pt.name AS supplier_name, pt.phone,
        COUNT(p.id) AS bills,
        COALESCE(SUM(p.net_amount), 0) AS total_purchase,
        COALESCE(SUM(p.paid_amount), 0) AS total_paid,
        COALESCE(SUM(p.net_amount - p.paid_amount), 0) AS balance
      FROM purchases p
      JOIN parties pt ON pt.id = p.supplier_id
      WHERE p.bill_date BETWEEN ? AND ?
      GROUP BY pt.id
      ORDER BY total_purchase DESC
      LIMIT 100
    `).all(from, to);
        return res.json(rows);
    }

    if (type === 'company_sales') {
        const rows = db.prepare(`
      SELECT COALESCE(NULLIF(i.company, ''), 'Unassigned') AS company,
        COUNT(DISTINCT s.id) AS bills,
        COALESCE(SUM(si.units_sold), 0) AS units_sold,
        COALESCE(SUM(si.total_amount), 0) AS revenue
      FROM sale_items si
      JOIN sales s ON s.id = si.sale_id
      JOIN items i ON i.id = si.item_id
      WHERE s.bill_date BETWEEN ? AND ?
      GROUP BY company
      ORDER BY revenue DESC
      LIMIT 100
    `).all(from, to);
        return res.json(rows);
    }

    if (type === 'daily_counter') {
        const rows = db.prepare(`
      SELECT bill_date,
        COUNT(*) AS bills,
        COALESCE(SUM(CASE WHEN payment_mode='cash' THEN net_amount ELSE 0 END), 0) AS cash_sales,
        COALESCE(SUM(CASE WHEN payment_mode IN ('upi','card','bank') THEN net_amount ELSE 0 END), 0) AS digital_sales,
        COALESCE(SUM(CASE WHEN payment_mode='credit' THEN net_amount ELSE 0 END), 0) AS credit_sales,
        COALESCE(SUM(net_amount), 0) AS total_sales
      FROM sales
      WHERE bill_date BETWEEN ? AND ?
      GROUP BY bill_date
      ORDER BY bill_date DESC
      LIMIT 120
    `).all(from, to);
        return res.json(rows);
    }

    res.status(400).json({ error: 'Unknown MIS report type' });
});

// ---------- Settings & Dashboard ----------
app.get('/api/settings', (req, res) => {
    const rows = db.prepare('SELECT key, value FROM settings').all();
    const obj = {};
    for (const r of rows) obj[r.key] = r.value;
    res.json(obj);
});

app.put('/api/settings', (req, res) => {
    const allowed = ['company_name', 'financial_year', 'gstin', 'dl_no', 'phone', 'address', 'state_code', 'invoice_prefix', 'purchase_prefix', 'print_format', 'tax_mode', 'theme', 'gemini_api_key'];
    const upsert = db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value');
    const tx = db.transaction(() => {
        for (const k of allowed) {
            if (req.body[k] !== undefined) upsert.run(k, String(req.body[k]).trim());
        }
    });
    tx();
    const rows = db.prepare('SELECT key, value FROM settings').all();
    const obj = {};
    for (const r of rows) obj[r.key] = r.value;
    res.json(obj);
});

app.get('/api/dashboard', (req, res) => {
    const period = req.query.period || 'all';
    let fromDate = '2000-01-01';
    let toDate = '2099-12-31';
    const localDt = (offset = 0) => {
        const d = new Date(Date.now() + offset * 86400000);
        return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    };
    if (period === 'today') { fromDate = localDt(0); toDate = fromDate; }
    else if (period === 'yesterday') { fromDate = localDt(-1); toDate = fromDate; }
    else if (period === 'month') fromDate = localDt(0).slice(0, 7) + '-01';
    else if (period === '30d') fromDate = localDt(-30);

    const itemsCount = db.prepare('SELECT COUNT(*) AS n FROM items WHERE active=1').get().n;
    const partyRows = db.prepare('SELECT type, COUNT(*) AS n FROM parties GROUP BY type').all();
    const parties = { customer: 0, supplier: 0, doctor: 0 };
    for (const r of partyRows) parties[r.type] = r.n;

    const stockAgg = db.prepare(`
    SELECT COALESCE(SUM((m.qty * 1.0 / CASE WHEN i.units_per_pack > 1 THEN i.units_per_pack ELSE 1 END) * b.purchase_rate), 0) AS stockValue
    FROM stock_movements m
    JOIN batches b ON b.id = m.batch_id
    JOIN items i ON i.id = b.item_id
  `).get();

    const lowStockItems = db.prepare(`
    SELECT i.id, i.name, i.company, i.pack, i.min_stock,
      COALESCE((SELECT SUM(m.qty) FROM stock_movements m JOIN batches b ON b.id=m.batch_id WHERE b.item_id=i.id), 0) AS stock
    FROM items i
    WHERE i.active=1 AND i.min_stock > 0
      AND COALESCE((SELECT SUM(m.qty) FROM stock_movements m JOIN batches b ON b.id=m.batch_id WHERE b.item_id=i.id), 0) <= i.min_stock
    ORDER BY stock ASC, i.name ASC
    LIMIT 15
  `).all();

    const nearExpiryBatches = db.prepare(`
    SELECT b.id, i.name, b.batch_no, b.expiry, SUM(m.qty) AS stock
    FROM batches b
    JOIN items i ON i.id = b.item_id
    JOIN stock_movements m ON m.batch_id = b.id
    WHERE i.active = 1
    GROUP BY b.id
    HAVING stock > 0 AND b.expiry != '1000-01' AND b.expiry <= strftime('%Y-%m', date('now', '+90 days'))
    ORDER BY b.expiry ASC
    LIMIT 15
  `).all();

    const purAgg = db.prepare(`SELECT COALESCE(SUM(net_amount), 0) AS total, COALESCE(SUM(net_amount - paid_amount), 0) AS unpaid FROM purchases WHERE bill_date BETWEEN ? AND ?`).get(fromDate, toDate);
    const purRetAgg = db.prepare(`SELECT COALESCE(SUM(net_amount), 0) AS total FROM purchase_returns WHERE return_date BETWEEN ? AND ?`).get(fromDate, toDate);
    const saleAgg = db.prepare(`SELECT COALESCE(SUM(net_amount), 0) AS total, COALESCE(SUM(CASE WHEN net_amount > paid_amount THEN net_amount - paid_amount ELSE 0 END), 0) AS recv FROM sales WHERE bill_date BETWEEN ? AND ?`).get(fromDate, toDate);
    const saleRetAgg = db.prepare(`SELECT COALESCE(SUM(net_amount), 0) AS total FROM sale_returns WHERE return_date BETWEEN ? AND ? AND notes NOT LIKE 'POS Return in %'`).get(fromDate, toDate);
    const costAgg = db.prepare(`
    SELECT COALESCE(SUM(
      CASE
        WHEN i.units_per_pack > 1 THEN (si.units_sold * 1.0 / i.units_per_pack) * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)
        WHEN si.total_amount > 0 AND COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0) > 0
          AND (si.units_sold * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)) > si.total_amount * 1.25
          AND COALESCE(NULLIF(b.mrp, 0), i.mrp, 0) > COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)
        THEN si.total_amount * (COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0) * 1.0 / COALESCE(NULLIF(b.mrp, 0), i.mrp, 1))
        WHEN si.total_amount > 0 AND COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0) > 0
          AND (si.units_sold * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)) > si.total_amount * 1.25
        THEN si.total_amount * 0.80
        ELSE si.units_sold * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)
      END
    ), 0) AS cogs
    FROM sale_items si
    JOIN sales s ON s.id = si.sale_id
    JOIN batches b ON b.id = si.batch_id
    JOIN items i ON i.id = si.item_id
    WHERE s.bill_date BETWEEN ? AND ?
  `).get(fromDate, toDate);

    const netSales = (saleAgg.total || 0) - (saleRetAgg.total || 0);
    const netPurchases = (purAgg.total || 0) - (purRetAgg.total || 0);

    const rctTotal = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers WHERE voucher_type='receipt' AND voucher_date BETWEEN ? AND ?`).get(fromDate, toDate).n;
    const payTotal = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers WHERE voucher_type='payment' AND voucher_date BETWEEN ? AND ?`).get(fromDate, toDate).n;
    const expTotal = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers WHERE voucher_type='expense' AND voucher_date BETWEEN ? AND ?`).get(fromDate, toDate).n;

    const cashSales = db.prepare(`SELECT COALESCE(SUM(paid_amount), 0) AS n FROM sales WHERE payment_mode='cash' AND bill_date BETWEEN ? AND ?`).get(fromDate, toDate).n;
    const bankSales = db.prepare(`SELECT COALESCE(SUM(paid_amount), 0) AS n FROM sales WHERE payment_mode IN ('upi','card','bank') AND bill_date BETWEEN ? AND ?`).get(fromDate, toDate).n;
    const cashPur = db.prepare(`SELECT COALESCE(SUM(paid_amount), 0) AS n FROM purchases WHERE payment_mode='cash' AND bill_date BETWEEN ? AND ?`).get(fromDate, toDate).n;
    const bankPur = db.prepare(`SELECT COALESCE(SUM(paid_amount), 0) AS n FROM purchases WHERE payment_mode='bank' AND bill_date BETWEEN ? AND ?`).get(fromDate, toDate).n;
    const cashRct = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers WHERE voucher_type='receipt' AND mode='cash' AND voucher_date BETWEEN ? AND ?`).get(fromDate, toDate).n;
    const bankRct = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers WHERE voucher_type='receipt' AND mode!='cash' AND voucher_date BETWEEN ? AND ?`).get(fromDate, toDate).n;
    const cashPay = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers WHERE voucher_type IN ('payment','expense') AND mode='cash' AND voucher_date BETWEEN ? AND ?`).get(fromDate, toDate).n;
    const bankPay = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS n FROM vouchers WHERE voucher_type IN ('payment','expense') AND mode!='cash' AND voucher_date BETWEEN ? AND ?`).get(fromDate, toDate).n;

    const saleTax = db.prepare(`SELECT COALESCE(SUM(cgst),0) AS cgst, COALESCE(SUM(sgst),0) AS sgst, COALESCE(SUM(igst),0) AS igst FROM sales WHERE bill_date BETWEEN ? AND ?`).get(fromDate, toDate);
    const monthlySales = db.prepare(`SELECT strftime('%Y-%m', bill_date) AS ym, COALESCE(SUM(net_amount), 0) AS total FROM sales WHERE bill_date BETWEEN ? AND ? GROUP BY ym ORDER BY ym DESC LIMIT 6`).all(fromDate, toDate).reverse();
    const monthlyPurchases = db.prepare(`SELECT strftime('%Y-%m', bill_date) AS ym, COALESCE(SUM(net_amount), 0) AS total FROM purchases WHERE bill_date BETWEEN ? AND ? GROUP BY ym ORDER BY ym DESC LIMIT 6`).all(fromDate, toDate).reverse();

    res.json({
        kpis: {
            netSales,
            netPurchases,
            grossProfit: netSales - (costAgg.cogs || 0),
            expenses: expTotal,
            stockValue: stockAgg.stockValue || 0,
            receivables: Math.max(0, (saleAgg.recv || 0) - rctTotal),
            payables: Math.max(0, (purAgg.unpaid || 0) - (purRetAgg.total || 0) - payTotal),
            cashBalance: +(cashSales + cashRct - cashPur - cashPay).toFixed(2),
            bankBalance: +(bankSales + bankRct - bankPur - bankPay).toFixed(2),
            cgstPayable: +(saleTax.cgst || 0).toFixed(2),
            sgstPayable: +(saleTax.sgst || 0).toFixed(2),
            igstPayable: +(saleTax.igst || 0).toFixed(2),
        },
        charts: { monthlySales, monthlyPurchases },
        counts: { items: itemsCount, ...parties },
        alerts: { lowStock: lowStockItems, nearExpiry: nearExpiryBatches },
    });
});

app.get('/api/reports/purchase-vs-sale-profit', (req, res) => {
    const mode = ['daily', 'weekly', 'monthly', 'yearly'].includes(String(req.query.mode || '').toLowerCase())
        ? String(req.query.mode).toLowerCase()
        : 'monthly';
    const refDate = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.date || '').trim())
        ? String(req.query.date).trim()
        : localDateYmd(0);
    const q = String(req.query.q || '').trim();
    const qLike = `%${q}%`;
    const purBillId = parseInt(req.query.purchase_id, 10) || 0;

    // If drilling down into a single purchase bill's medicines
    if (purBillId > 0) {
        const hdr = db.prepare(`
            SELECT p.*, pt.name AS supplier_name
            FROM purchases p
            LEFT JOIN parties pt ON pt.id = p.supplier_id
            WHERE p.id = ?
        `).get(purBillId);
        if (!hdr) return res.status(404).json({ error: 'Purchase bill not found' });
        const fromDate = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.from || '').trim()) ? String(req.query.from).trim() : `${String(hdr.bill_date || refDate).slice(0, 7)}-01`;
        const toDate = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.to || '').trim()) ? String(req.query.to).trim() : `${String(hdr.bill_date || refDate).slice(0, 7)}-31`;
        const medRows = db.prepare(`
            SELECT
                pi.id AS pi_id,
                pi.item_id,
                pi.batch_id,
                i.name AS item_name,
                i.pack,
                COALESCE(i.units_per_pack, 1) AS units_per_pack,
                pi.batch_no,
                pi.expiry,
                pi.qty,
                pi.free_qty,
                ((pi.qty + pi.free_qty) * COALESCE(i.units_per_pack, 1)) AS purchased_units,
                ROUND(pi.total_amount, 2) AS purchase_amount,
                ROUND(COALESCE(NULLIF(pi.purchase_rate, 0), b.purchase_rate, i.purchase_rate, 0), 2) AS purchase_rate,
                COALESCE((SELECT SUM(si.units_sold) FROM sale_items si JOIN sales s ON s.id = si.sale_id WHERE si.item_id = pi.item_id AND s.bill_date BETWEEN ? AND ?), 0) AS sold_units,
                ROUND(COALESCE((SELECT SUM(si.total_amount) FROM sale_items si JOIN sales s ON s.id = si.sale_id WHERE si.item_id = pi.item_id AND s.bill_date BETWEEN ? AND ?), 0), 2) AS sold_revenue,
                COALESCE((SELECT SUM(sm.qty) FROM stock_movements sm JOIN batches b2 ON b2.id = sm.batch_id WHERE b2.item_id = pi.item_id), 0) AS cur_stock_units
            FROM purchase_items pi
            JOIN items i ON i.id = pi.item_id
            LEFT JOIN batches b ON b.id = pi.batch_id
            WHERE pi.purchase_id = ?
            ORDER BY pi.id ASC
        `).all(fromDate, toDate, fromDate, toDate, purBillId).map(r => {
            const upp = Math.max(1, Number(r.units_per_pack || 1));
            const costOfSold = +((Number(r.sold_units || 0) / upp) * Number(r.purchase_rate || 0)).toFixed(2);
            const profit = +(Number(r.sold_revenue || 0) - costOfSold).toFixed(2);
            const marginPct = r.sold_revenue > 0 ? +((profit / r.sold_revenue) * 100).toFixed(1) : 0;
            return { ...r, cost_of_sold: costOfSold, profit, margin_pct: marginPct };
        });
        return res.json({ bill: hdr, items: medRows });
    }

    let fromDate = refDate, toDate = refDate, label = `Daily (${refDate})`;
    if (mode === 'weekly') {
        const dt = new Date(refDate + 'T00:00:00Z');
        dt.setUTCDate(dt.getUTCDate() - 6);
        fromDate = dt.toISOString().slice(0, 10);
        toDate = refDate;
        label = `Weekly (${fromDate} to ${toDate})`;
    } else if (mode === 'monthly') {
        const ym = refDate.slice(0, 7);
        fromDate = `${ym}-01`;
        toDate = `${ym}-31`;
        label = `Monthly (${ym})`;
    } else if (mode === 'yearly') {
        const yr = refDate.slice(0, 4);
        fromDate = `${yr}-01-01`;
        toDate = `${yr}-12-31`;
        label = `Yearly (${yr})`;
    }

    const purTotal = db.prepare(`SELECT COALESCE(SUM(net_amount), 0) AS t FROM purchases WHERE bill_date BETWEEN ? AND ?`).get(fromDate, toDate).t;
    const saleTotal = db.prepare(`SELECT COALESCE(SUM(net_amount), 0) AS t FROM sales WHERE bill_date BETWEEN ? AND ?`).get(fromDate, toDate).t;
    const cogsSql = `
        SELECT COALESCE(SUM(
            CASE
                WHEN i.units_per_pack > 1 THEN (si.units_sold * 1.0 / i.units_per_pack) * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)
                WHEN si.total_amount > 0 AND COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0) > 0
                    AND (si.units_sold * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)) > si.total_amount * 1.25
                    AND COALESCE(NULLIF(b.mrp, 0), i.mrp, 0) > COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)
                THEN si.total_amount * (COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0) * 1.0 / COALESCE(NULLIF(b.mrp, 0), i.mrp, 1))
                WHEN si.total_amount > 0 AND COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0) > 0
                    AND (si.units_sold * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)) > si.total_amount * 1.25
                THEN si.total_amount * 0.80
                ELSE si.units_sold * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)
            END
        ), 0) AS cogs
        FROM sale_items si
        JOIN sales s ON s.id = si.sale_id
        JOIN items i ON i.id = si.item_id
        LEFT JOIN batches b ON b.id = si.batch_id
        WHERE s.bill_date BETWEEN ? AND ?`;
    const cogsTotal = db.prepare(cogsSql).get(fromDate, toDate).cogs || 0;

    // Current month's Monthly Income (always shown on page)
    const curYm = refDate.slice(0, 7);
    const curMonthFrom = `${curYm}-01`, curMonthTo = `${curYm}-31`;
    const curMonthSale = db.prepare(`SELECT COALESCE(SUM(net_amount), 0) AS t FROM sales WHERE bill_date BETWEEN ? AND ?`).get(curMonthFrom, curMonthTo).t;
    const curMonthPur = db.prepare(`SELECT COALESCE(SUM(net_amount), 0) AS t FROM purchases WHERE bill_date BETWEEN ? AND ?`).get(curMonthFrom, curMonthTo).t;
    const curMonthCogs = db.prepare(cogsSql).get(curMonthFrom, curMonthTo).cogs || 0;
    const curMonthExp = db.prepare(`SELECT COALESCE(SUM(amount), 0) AS t FROM vouchers WHERE voucher_type='expense' AND voucher_date BETWEEN ? AND ?`).get(curMonthFrom, curMonthTo).t;

    // Single-pass aggregation of sales by item_id for [fromDate, toDate] (avoids 1500+ correlated subqueries)
    const salesByItem = new Map();
    for (const r of db.prepare(`
        SELECT si.item_id,
            SUM(si.units_sold) AS sold_units,
            SUM(si.total_amount) AS sold_revenue,
            SUM((si.units_sold * 1.0 / MAX(1, COALESCE(i.units_per_pack, 1))) * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0)) AS sold_cost
        FROM sale_items si
        JOIN sales s ON s.id = si.sale_id
        JOIN items i ON i.id = si.item_id
        LEFT JOIN batches b ON b.id = si.batch_id
        WHERE s.bill_date BETWEEN ? AND ?
        GROUP BY si.item_id
    `).all(fromDate, toDate)) {
        salesByItem.set(r.item_id, r);
    }

    // Purchase bills in period vs sales of those purchased items
    const qFilterSql = q ? `AND (p.bill_no LIKE ? OR p.supplier_bill_no LIKE ? OR pt.name LIKE ? OR EXISTS (SELECT 1 FROM purchase_items pi2 JOIN items i2 ON i2.id=pi2.item_id WHERE pi2.purchase_id=p.id AND i2.name LIKE ?))` : '';
    const qParams = q ? [qLike, qLike, qLike, qLike] : [];
    const rawBills = db.prepare(`
        SELECT p.id, p.bill_no, p.bill_date, p.supplier_bill_no, pt.name AS supplier_name,
               ROUND(p.net_amount, 2) AS purchase_net
        FROM purchases p
        LEFT JOIN parties pt ON pt.id = p.supplier_id
        WHERE p.bill_date BETWEEN ? AND ? ${qFilterSql}
        ORDER BY p.bill_date DESC, p.id DESC
        LIMIT 300
    `).all(fromDate, toDate, ...qParams);

    const billStatsMap = new Map();
    if (rawBills.length) {
        const billIds = rawBills.map(b => b.id);
        const placeholders = billIds.map(() => '?').join(',');
        const billItemRows = db.prepare(`
            SELECT pi.purchase_id, pi.item_id,
                   COUNT(*) AS line_cnt,
                   SUM((pi.qty + pi.free_qty) * COALESCE(i.units_per_pack, 1)) AS pur_units
            FROM purchase_items pi
            JOIN items i ON i.id = pi.item_id
            WHERE pi.purchase_id IN (${placeholders})
            GROUP BY pi.purchase_id, pi.item_id
        `).all(...billIds);
        for (const r of billItemRows) {
            let st = billStatsMap.get(r.purchase_id);
            if (!st) { st = { item_count: 0, purchased_units: 0, sold_units: 0, sold_revenue: 0, sold_cost: 0 }; billStatsMap.set(r.purchase_id, st); }
            st.item_count += Number(r.line_cnt || 0);
            st.purchased_units += Number(r.pur_units || 0);
            const si = salesByItem.get(r.item_id);
            if (si) {
                st.sold_units += Number(si.sold_units || 0);
                st.sold_revenue += Number(si.sold_revenue || 0);
                st.sold_cost += Number(si.sold_cost || 0);
            }
        }
    }
    const bills = rawBills.map(b => {
        const st = billStatsMap.get(b.id) || { item_count: 0, purchased_units: 0, sold_units: 0, sold_revenue: 0, sold_cost: 0 };
        const soldRev = +Number(st.sold_revenue || 0).toFixed(2);
        const soldCost = +Number(st.sold_cost || 0).toFixed(2);
        return {
            ...b,
            item_count: st.item_count,
            purchased_units: st.purchased_units,
            sold_units: st.sold_units,
            sold_revenue: soldRev,
            sold_cost: soldCost,
            profit: +(soldRev - soldCost).toFixed(2),
            diff: +(soldRev - Number(b.purchase_net || 0)).toFixed(2),
        };
    });

    // Medicine-wise purchase vs sale report for purchased items in period
    const medFilterSql = q ? `AND (i.name LIKE ? OR p.bill_no LIKE ? OR pt.name LIKE ?)` : '';
    const medParams = q ? [qLike, qLike, qLike] : [];
    const rawMeds = db.prepare(`
        SELECT
            pi.id AS pi_id,
            pi.item_id,
            p.id AS purchase_id,
            p.bill_no AS pur_bill_no,
            p.bill_date AS pur_date,
            pt.name AS supplier_name,
            i.name AS item_name,
            i.pack,
            COALESCE(i.units_per_pack, 1) AS units_per_pack,
            pi.batch_no,
            pi.expiry,
            ((pi.qty + pi.free_qty) * COALESCE(i.units_per_pack, 1)) AS purchased_units,
            ROUND(pi.total_amount, 2) AS purchase_amount,
            ROUND(COALESCE(NULLIF(pi.purchase_rate, 0), b.purchase_rate, i.purchase_rate, 0), 2) AS purchase_rate
        FROM purchase_items pi
        JOIN purchases p ON p.id = pi.purchase_id
        LEFT JOIN parties pt ON pt.id = p.supplier_id
        JOIN items i ON i.id = pi.item_id
        LEFT JOIN batches b ON b.id = pi.batch_id
        WHERE p.bill_date BETWEEN ? AND ? ${medFilterSql}
        ORDER BY p.bill_date DESC, pi.id DESC
        LIMIT 300
    `).all(fromDate, toDate, ...medParams);

    const stockByItem = new Map();
    if (rawMeds.length) {
        const medItemIds = [...new Set(rawMeds.map(m => m.item_id))];
        const ph = medItemIds.map(() => '?').join(',');
        for (const r of db.prepare(`
            SELECT b2.item_id, COALESCE(SUM(sm.qty), 0) AS qty
            FROM stock_movements sm
            JOIN batches b2 ON b2.id = sm.batch_id
            WHERE b2.item_id IN (${ph})
            GROUP BY b2.item_id
        `).all(...medItemIds)) {
            stockByItem.set(r.item_id, Number(r.qty || 0));
        }
    }
    const medicines = rawMeds.map(r => {
        const si = salesByItem.get(r.item_id);
        const soldUnits = si ? Number(si.sold_units || 0) : 0;
        const soldRevenue = si ? +Number(si.sold_revenue || 0).toFixed(2) : 0;
        const upp = Math.max(1, Number(r.units_per_pack || 1));
        const costOfSold = +((soldUnits / upp) * Number(r.purchase_rate || 0)).toFixed(2);
        const profit = +(soldRevenue - costOfSold).toFixed(2);
        const marginPct = soldRevenue > 0 ? +((profit / soldRevenue) * 100).toFixed(1) : 0;
        return {
            ...r,
            sold_units: soldUnits,
            sold_revenue: soldRevenue,
            cur_stock_units: stockByItem.get(r.item_id) || 0,
            cost_of_sold: costOfSold,
            profit,
            margin_pct: marginPct,
        };
    });

    // Monthly Income summary (last 12 months, cached 60s for instant Daily/Weekly/Monthly/Yearly switching)
    if (!global.__pspMonthlyCache || (Date.now() - global.__pspMonthlyCache.ts) > 60000) {
        const monthlyRows = db.prepare(`
            SELECT ym,
                ROUND(SUM(sale_amt), 2) AS sale_total,
                ROUND(SUM(pur_amt), 2) AS purchase_total,
                ROUND(SUM(cogs_amt), 2) AS cogs_total
            FROM (
                SELECT strftime('%Y-%m', bill_date) AS ym, net_amount AS sale_amt, 0 AS pur_amt, 0 AS cogs_amt FROM sales
                UNION ALL
                SELECT strftime('%Y-%m', bill_date) AS ym, 0 AS sale_amt, net_amount AS pur_amt, 0 AS cogs_amt FROM purchases
                UNION ALL
                SELECT strftime('%Y-%m', s.bill_date) AS ym, 0 AS sale_amt, 0 AS pur_amt,
                    (si.units_sold * 1.0 / MAX(1, COALESCE(i.units_per_pack, 1))) * COALESCE(NULLIF(b.purchase_rate, 0), i.purchase_rate, 0) AS cogs_amt
                FROM sale_items si
                JOIN sales s ON s.id = si.sale_id
                JOIN items i ON i.id = si.item_id
                LEFT JOIN batches b ON b.id = si.batch_id
            )
            WHERE ym IS NOT NULL
            GROUP BY ym
            ORDER BY ym DESC
            LIMIT 12
        `).all().map(m => ({
            month: m.ym,
            sale_total: Number(m.sale_total || 0),
            purchase_total: Number(m.purchase_total || 0),
            cogs_total: Number(m.cogs_total || 0),
            monthly_income: +(Number(m.sale_total || 0) - Number(m.cogs_total || 0)).toFixed(2),
            diff: +(Number(m.sale_total || 0) - Number(m.purchase_total || 0)).toFixed(2),
        }));
        global.__pspMonthlyCache = { ts: Date.now(), rows: monthlyRows };
    }
    const monthlyRows = global.__pspMonthlyCache.rows;

    res.json({
        summary: {
            mode,
            label,
            from_date: fromDate,
            to_date: toDate,
            total_purchase: +Number(purTotal || 0).toFixed(2),
            total_sale: +Number(saleTotal || 0).toFixed(2),
            total_cogs: +Number(cogsTotal || 0).toFixed(2),
            gross_profit: +(Number(saleTotal || 0) - Number(cogsTotal || 0)).toFixed(2),
            cash_diff: +(Number(saleTotal || 0) - Number(purTotal || 0)).toFixed(2),
            current_month_label: curYm,
            current_month_sale: +Number(curMonthSale || 0).toFixed(2),
            current_month_purchase: +Number(curMonthPur || 0).toFixed(2),
            current_month_income: +(Number(curMonthSale || 0) - Number(curMonthCogs || 0)).toFixed(2),
            current_month_net_income: +(Number(curMonthSale || 0) - Number(curMonthCogs || 0) - Number(curMonthExp || 0)).toFixed(2),
        },
        bills,
        medicines,
        monthly_income: monthlyRows,
    });
});

app.get('/api/dashboard/sales-summary', (req, res) => {
    const mode = req.query.mode || 'today';
    const localDt = (offset = 0) => {
        const d = new Date(Date.now() + offset * 86400000);
        return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    };
    let from = localDt(0), to = from, label = `Today (${from})`, days = 1;
    if (mode === 'yesterday') {
        from = localDt(-1); to = from; label = `Yesterday (${from})`; days = 1;
    } else if (mode === 'week') {
        from = localDt(-6); to = localDt(0); label = `This Week (${from} to ${to})`; days = 7;
    } else if (mode === '2m') {
        from = localDt(-59); to = localDt(0); label = `Last 2 Months (${from} to ${to})`; days = 60;
    } else if (mode === '3m') {
        from = localDt(-89); to = localDt(0); label = `Last 3 Months (${from} to ${to})`; days = 90;
    } else if (mode === '6m') {
        from = localDt(-179); to = localDt(0); label = `Last 6 Months (${from} to ${to})`; days = 180;
    } else if (mode === 'year') {
        from = localDt(-364); to = localDt(0); label = `Last 1 Year (${from} to ${to})`; days = 365;
    } else if (mode === 'range' && req.query.from && req.query.to) {
        from = req.query.from; to = req.query.to;
        if (from > to) { const tmp = from; from = to; to = tmp; }
        days = Math.max(1, Math.round((new Date(to) - new Date(from)) / 86400000) + 1);
        label = `Range (${from} to ${to})`;
    } else if (mode === 'date' && req.query.date) {
        from = req.query.date; to = req.query.date; label = `Date (${from})`; days = 1;
    } else if (mode === 'month') {
        const ym = (req.query.month || localDt(0).slice(0, 7));
        from = `${ym}-01`; to = `${ym}-31`; label = `Month (${ym})`;
        const todayYm = localDt(0).slice(0, 7);
        days = ym === todayYm ? Math.max(1, new Date().getDate()) : 30;
    }

    const summary = db.prepare(`
    SELECT COUNT(*) AS bills,
      COALESCE(SUM(net_amount), 0) AS total_sales,
      COALESCE(SUM(CASE WHEN payment_mode='cash' THEN net_amount ELSE 0 END), 0) AS cash_sales,
      COALESCE(SUM(CASE WHEN payment_mode IN ('upi','card','bank') THEN net_amount ELSE 0 END), 0) AS digital_sales,
      COALESCE(SUM(CASE WHEN payment_mode='credit' THEN net_amount ELSE 0 END), 0) AS credit_sales
    FROM sales WHERE bill_date BETWEEN ? AND ?
  `).get(from, to);

    const nowYm = localDt(0).slice(0, 7);
    const items = db.prepare(`
    SELECT i.id, i.name AS item_name, i.company, i.pack,
      CASE WHEN i.units_per_pack > 1 THEN i.units_per_pack ELSE 1 END AS units_per_pack,
      COUNT(DISTINCT s.id) AS bills,
      COALESCE(SUM(si.units_sold), 0) AS units_sold,
      COALESCE(SUM(si.units_sold * 1.0 / CASE WHEN i.units_per_pack > 1 THEN i.units_per_pack ELSE 1 END), 0) AS strips_sold,
      COALESCE(SUM(si.total_amount), 0) AS revenue,
      COALESCE((SELECT SUM(m.qty) FROM stock_movements m JOIN batches b ON b.id=m.batch_id WHERE b.item_id=i.id AND (b.expiry >= ? OR b.expiry = '1000-01')), 0) AS cur_stock_units
    FROM sale_items si
    JOIN sales s ON s.id = si.sale_id
    JOIN items i ON i.id = si.item_id
    WHERE s.bill_date BETWEEN ? AND ?
    GROUP BY i.id
    ORDER BY strips_sold DESC, revenue DESC
    LIMIT 250
  `).all(nowYm, from, to).map(r => {
        const upp = r.units_per_pack || 1;
        const avgStripsDay = r.strips_sold / days;
        const curStrips = Math.max(0, r.cur_stock_units / upp);
        const daysLeft = avgStripsDay > 0 ? (curStrips / avgStripsDay) : 999;
        const req15d = Math.max(0, Math.ceil((avgStripsDay * 15) - curStrips));
        return {
            ...r,
            avg_strips_day: +avgStripsDay.toFixed(2),
            cur_stock_strips: +curStrips.toFixed(2),
            days_left: daysLeft > 999 ? 999 : +daysLeft.toFixed(1),
            req_strips_15d: req15d,
        };
    });

    const totalUnits = items.reduce((s, r) => s + Number(r.units_sold || 0), 0);
    const totalStrips = items.reduce((s, r) => s + Number(r.strips_sold || 0), 0);
    res.json({ label, days, summary: { ...summary, total_units: +totalUnits.toFixed(2), total_strips: +totalStrips.toFixed(2) }, items });
});

// ---------- Offline-First GitHub Sync ----------
function getSyncConfig() {
    const s = getSettingsMap();
    return {
        device_id: (s.sync_device_id || 'desktop').trim() || 'desktop',
        repo: (s.sync_github_repo || '').trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '').replace(/^\/+|\/+$/g, ''),
        token: (s.sync_github_token || '').trim(),
        branch: (s.sync_github_branch || 'main').trim() || 'main',
        auto_startup: s.sync_auto_startup !== '0',
    };
}

async function githubRequest(cfg, method, repoPath, bodyObj = null) {
    const base = (process.env.SYNC_GITHUB_API_BASE || 'https://api.github.com').replace(/\/+$/, '');
    const url = `${base}/repos/${cfg.repo}/contents/${repoPath}${method === 'GET' ? `?ref=${encodeURIComponent(cfg.branch)}` : ''}`;
    const opts = {
        method,
        headers: {
            Authorization: `Bearer ${cfg.token}`,
            Accept: 'application/vnd.github+json',
            'User-Agent': 'ShreeKhodiyarPharmacy-Sync',
            'X-GitHub-Api-Version': '2022-11-28',
            ...(bodyObj ? { 'Content-Type': 'application/json' } : {}),
        },
        signal: AbortSignal.timeout(60000),
        ...(bodyObj ? { body: JSON.stringify(bodyObj) } : {}),
    };
    const r = await fetch(url, opts);
    if (r.status === 404) return { status: 404, data: null };
    const text = await r.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!r.ok) {
        const msg = (data && data.message) ? data.message : `GitHub HTTP ${r.status}`;
        throw new Error(msg);
    }
    return { status: r.status, data };
}

function summarizeChanges(changes) {
    const counts = {};
    for (const c of changes) counts[c.entity_type] = (counts[c.entity_type] || 0) + 1;
    const parts = Object.entries(counts).map(([k, v]) => `${v} ${k}${v > 1 ? 's' : ''}`);
    return parts.join(', ') || '0 changes';
}

function resolveOrCreateItemForSync(it, syncUuid = null) {
    if (syncUuid) {
        const lid = db.findLocalBySyncUuid('item', syncUuid);
        if (lid) return lid;
    }
    const name = String(it?.name || '').trim();
    const pack = String(it?.pack || '').trim();
    const company = String(it?.company || '').trim();
    let found = db.prepare('SELECT id FROM items WHERE LOWER(TRIM(name))=LOWER(?) AND LOWER(TRIM(pack))=LOWER(?) LIMIT 1').get(name, pack);
    if (!found && !pack) found = db.prepare('SELECT id FROM items WHERE LOWER(TRIM(name))=LOWER(?) LIMIT 1').get(name);
    if (found) {
        if (syncUuid) db.setSyncUuid('item', found.id, syncUuid);
        return found.id;
    }
    const upp = Math.max(1, parseInt(it?.units_per_pack || 1, 10) || 1);
    let safeBarcode = it?.barcode || null;
    if (safeBarcode && db.prepare('SELECT id FROM items WHERE barcode=? LIMIT 1').get(safeBarcode)) {
        safeBarcode = null;
    }
    const ins = db.prepare(`INSERT INTO items (name, company, pack, composition, hsn, gst_percent, mrp, schedule, rack, barcode, min_stock, units_per_pack, purchase_rate, sale_rate, discount_percent)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        name || 'Synced Item', company, pack, it?.composition || '', it?.hsn || '',
        Number(it?.gst_percent ?? 12), Number(it?.mrp || 0), it?.schedule || '', it?.rack || '',
        safeBarcode, Number(it?.min_stock || 0), upp,
        Number(it?.purchase_rate || 0), Number(it?.sale_rate || 0), Number(it?.discount_percent || 0)
    );
    const newId = Number(ins.lastInsertRowid);
    if (syncUuid) db.setSyncUuid('item', newId, syncUuid);
    return newId;
}

function resolveOrCreatePartyForSync(p, fallbackType = 'supplier', syncUuid = null) {
    if (!p || !p.name) return null;
    if (syncUuid) {
        const lid = db.findLocalBySyncUuid('party', syncUuid);
        if (lid) return lid;
    }
    const name = String(p.name).trim();
    const type = ['customer', 'supplier', 'doctor'].includes(p.type) ? p.type : fallbackType;
    const found = db.prepare('SELECT id FROM parties WHERE LOWER(TRIM(name))=LOWER(?) AND type=? LIMIT 1').get(name, type);
    if (found) {
        if (syncUuid) db.setSyncUuid('party', found.id, syncUuid);
        return found.id;
    }
    const ins = db.prepare(`INSERT INTO parties (name, type, phone, address, gstin, dl_no, credit_limit, credit_days, opening_balance, state_code)
      VALUES (?,?,?,?,?,?,?,?,?,?)`).run(
        name, type, p.phone || '', p.address || '', p.gstin || '', p.dl_no || '',
        Number(p.credit_limit || 0), parseInt(p.credit_days || 0, 10) || 0, Number(p.opening_balance || 0), (p.state_code || '').trim()
    );
    const newId = Number(ins.lastInsertRowid);
    if (syncUuid) db.setSyncUuid('party', newId, syncUuid);
    return newId;
}

function applySyncChange(ch) {
    const p = ch.payload || {};
    if (ch.entity_type === 'item') {
        if (ch.action === 'deactivate') {
            const lid = db.findLocalBySyncUuid('item', ch.sync_uuid)
                || db.prepare('SELECT id FROM items WHERE LOWER(TRIM(name))=LOWER(?) AND LOWER(TRIM(pack))=LOWER(?) LIMIT 1').get(String(p.name || '').trim(), String(p.pack || '').trim())?.id;
            if (lid) db.prepare('UPDATE items SET active=0 WHERE id=?').run(lid);
            return;
        }
        const lid = resolveOrCreateItemForSync(p, ch.sync_uuid);
        const upp = Math.max(1, parseInt(p.units_per_pack || 1, 10) || 1);
        db.prepare(`UPDATE items SET name=?, company=?, pack=?, composition=?, hsn=?, gst_percent=?, mrp=?, schedule=?, rack=?, barcode=?, min_stock=?, units_per_pack=?, purchase_rate=?, sale_rate=?, discount_percent=?, active=1 WHERE id=?`)
            .run(p.name, p.company || '', p.pack || '', p.composition || '', p.hsn || '', Number(p.gst_percent ?? 12), Number(p.mrp || 0), p.schedule || '', p.rack || '', p.barcode || null, Number(p.min_stock || 0), upp, Number(p.purchase_rate || 0), Number(p.sale_rate || 0), Number(p.discount_percent || 0), lid);
        return;
    }

    if (ch.entity_type === 'party') {
        const lid = resolveOrCreatePartyForSync(p, p.type || 'supplier', ch.sync_uuid);
        if (lid) {
            db.prepare(`UPDATE parties SET name=?, type=?, phone=?, address=?, gstin=?, dl_no=?, credit_limit=?, credit_days=?, opening_balance=?, state_code=? WHERE id=?`)
                .run(p.name, p.type || 'supplier', p.phone || '', p.address || '', p.gstin || '', p.dl_no || '', Number(p.credit_limit || 0), parseInt(p.credit_days || 0, 10) || 0, Number(p.opening_balance || 0), (p.state_code || '').trim(), lid);
        }
        return;
    }

    if (ch.entity_type === 'purchase' && ch.action === 'payment') {
        const netAmt = Number(p.net_amount || 0);
        const pid = db.findLocalBySyncUuid('purchase', ch.sync_uuid)
            || (p.bill_no ? db.prepare('SELECT id FROM purchases WHERE bill_no=? AND (? <= 0 OR ABS(net_amount - ?) < 1) LIMIT 1').get(String(p.bill_no), netAmt, netAmt)?.id : null)
            || (p.supplier_bill_no && p.bill_date ? db.prepare('SELECT id FROM purchases WHERE supplier_bill_no=? AND bill_date=? AND ABS(net_amount - ?) < 1 LIMIT 1').get(String(p.supplier_bill_no), String(p.bill_date), netAmt)?.id : null);
        if (pid) {
            const prev = db.prepare('SELECT p.id, p.bill_no, p.supplier_id, p.paid_amount, pt.name AS supplier_name FROM purchases p LEFT JOIN parties pt ON pt.id=p.supplier_id WHERE p.id=?').get(pid);
            const newPaid = Number(p.paid_amount || 0);
            const newMode = String(p.payment_mode || 'cash');
            db.prepare('UPDATE purchases SET paid_amount=?, payment_mode=? WHERE id=?').run(newPaid, newMode, pid);
            if (prev) {
                const delta = +(newPaid - Number(prev.paid_amount || 0)).toFixed(2);
                if (Math.abs(delta) > 0.01) {
                    logSupplierPayment({
                        supplier_id: prev.supplier_id,
                        supplier_name: prev.supplier_name || '',
                        bill_count: 1,
                        bill_nos: prev.bill_no || '',
                        amount_paid: delta,
                        payment_mode: newMode,
                        action_type: delta > 0 ? 'pay-all' : 'undo-pay-all',
                    });
                }
            }
        }
        return;
    }

    if (ch.entity_type === 'purchase' && ch.action === 'payment_snapshot') {
        const items = Array.isArray(p.items) ? p.items : [];
        const findByBillNoNet = db.prepare('SELECT id FROM purchases WHERE bill_no=? AND ABS(net_amount - ?) < 1 LIMIT 1');
        const findByFallback = db.prepare('SELECT id FROM purchases WHERE supplier_bill_no=? AND bill_date=? AND ABS(net_amount - ?) < 1 LIMIT 1');
        const updPay = db.prepare('UPDATE purchases SET paid_amount=?, payment_mode=? WHERE id=?');
        for (const it of items) {
            const pid = (it.u ? db.findLocalBySyncUuid('purchase', it.u) : null)
                || (it.b ? findByBillNoNet.get(String(it.b), Number(it.n || 0))?.id : null)
                || (it.sb && it.d ? findByFallback.get(String(it.sb), String(it.d), Number(it.n || 0))?.id : null);
            if (pid) updPay.run(Number(it.p || 0), String(it.m || 'cash'), pid);
        }
        return;
    }

    if (ch.entity_type === 'purchase' && (ch.action === 'create' || ch.action === 'update')) {
        let purchaseId = db.findLocalBySyncUuid('purchase', ch.sync_uuid);
        if (ch.action === 'create' && purchaseId) return;
        const supId = resolveOrCreatePartyForSync(p.supplier, 'supplier');
        if (ch.action === 'create' && !purchaseId && supId && p.supplier_bill_no && p.bill_date) {
            const existing = db.prepare('SELECT id FROM purchases WHERE supplier_id=? AND supplier_bill_no=? AND bill_date=? AND ABS(net_amount - ?) < 1 LIMIT 1')
                .get(supId, String(p.supplier_bill_no), String(p.bill_date), Number(p.net_amount || 0));
            if (existing) {
                if (ch.sync_uuid) db.setSyncUuid('purchase', existing.id, ch.sync_uuid);
                return;
            }
        }
        if (purchaseId && ch.action === 'update') {
            db.prepare("DELETE FROM stock_movements WHERE ref_type='purchase' AND ref_id=?").run(purchaseId);
            db.prepare('DELETE FROM purchase_items WHERE purchase_id=?').run(purchaseId);
            db.prepare(`UPDATE purchases SET supplier_id=?, supplier_bill_no=?, bill_date=?, bill_type=?, subtotal=?, discount_amount=?, cgst=?, sgst=?, igst=?, round_off=?, net_amount=?, payment_mode=?, paid_amount=?, notes=? WHERE id=?`)
                .run(
                    supId, p.supplier_bill_no || '', p.bill_date, p.bill_type || 'gst',
                    Number(p.subtotal || 0), Number(p.discount_amount || 0), Number(p.cgst || 0), Number(p.sgst || 0), Number(p.igst || 0),
                    Number(p.round_off || 0), Number(p.net_amount || 0), p.payment_mode || 'credit', Number(p.paid_amount || 0), p.notes || '', purchaseId
                );
        } else {
            let billNo = String(p.bill_no || '').trim();
            if (!billNo || db.prepare('SELECT id FROM purchases WHERE bill_no=?').get(billNo)) {
                const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM purchases').get().n;
                billNo = `${billNo ? billNo + '-' : 'PUR-'}${String(nextId).padStart(4, '0')}`;
            }
            const pRes = db.prepare(`INSERT INTO purchases (bill_no, supplier_id, supplier_bill_no, bill_date, bill_type, subtotal, discount_amount, cgst, sgst, igst, round_off, net_amount, payment_mode, paid_amount, notes)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
                billNo, supId, p.supplier_bill_no || '', p.bill_date, p.bill_type || 'gst',
                Number(p.subtotal || 0), Number(p.discount_amount || 0), Number(p.cgst || 0), Number(p.sgst || 0), Number(p.igst || 0),
                Number(p.round_off || 0), Number(p.net_amount || 0), p.payment_mode || 'credit', Number(p.paid_amount || 0), p.notes || ''
            );
            purchaseId = Number(pRes.lastInsertRowid);
            db.setSyncUuid('purchase', purchaseId, ch.sync_uuid);
        }

        const findBatch = db.prepare('SELECT id FROM batches WHERE item_id=? AND batch_no=? AND expiry=?');
        const insBatch = db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,?)');
        const updBatch = db.prepare('UPDATE batches SET mrp=?, purchase_rate=? WHERE id=?');
        const insItem = db.prepare(`INSERT INTO purchase_items (purchase_id, item_id, batch_id, batch_no, expiry, qty, free_qty, mrp, purchase_rate, discount_percent, gst_percent, taxable_amount, cgst, sgst, igst, total_amount)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
        const insMov = db.prepare('INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,?,?,?)');
        const updItemRates = db.prepare('UPDATE items SET mrp=CASE WHEN ?>0 THEN ? ELSE mrp END, purchase_rate=CASE WHEN ?>0 THEN ? ELSE purchase_rate END WHERE id=?');

        for (const l of (p.items || [])) {
            const itemId = resolveOrCreateItemForSync(l.item, l.item_sync_uuid);
            const upp = Math.max(1, parseInt(l.item?.units_per_pack || 1, 10) || 1);
            let batch = findBatch.get(itemId, l.batch_no, l.expiry);
            let batchId;
            if (!batch) batchId = Number(insBatch.run(itemId, l.batch_no, l.expiry, Number(l.mrp || 0), Number(l.purchase_rate || 0)).lastInsertRowid);
            else { batchId = batch.id; updBatch.run(Number(l.mrp || 0), Number(l.purchase_rate || 0), batchId); }
            insItem.run(purchaseId, itemId, batchId, l.batch_no, l.expiry, Number(l.qty || 0), Number(l.free_qty || 0), Number(l.mrp || 0), Number(l.purchase_rate || 0), Number(l.discount_percent || 0), Number(l.gst_percent || 0), Number(l.taxable_amount || 0), Number(l.cgst || 0), Number(l.sgst || 0), Number(l.igst || 0), Number(l.total_amount || 0));
            const unitsAdded = (Number(l.qty || 0) + Number(l.free_qty || 0)) * upp;
            insMov.run(batchId, unitsAdded, 'purchase', 'purchase', purchaseId);
            updItemRates.run(Number(l.mrp || 0), Number(l.mrp || 0), Number(l.purchase_rate || 0), Number(l.purchase_rate || 0), itemId);
        }
        return;
    }

    if (ch.entity_type === 'sale') {
        let saleId = db.findLocalBySyncUuid('sale', ch.sync_uuid)
            || (ch.action === 'payment' && p.bill_no ? db.prepare('SELECT id FROM sales WHERE bill_no=? LIMIT 1').get(String(p.bill_no))?.id : null);
        if (ch.action === 'payment') {
            if (saleId) {
                db.prepare('UPDATE sales SET paid_amount=?, payment_mode=? WHERE id=?')
                    .run(Number(p.paid_amount || 0), String(p.payment_mode || 'cash'), saleId);
            }
            return;
        }
        if (ch.action === 'delete') {
            if (saleId) {
                db.prepare("DELETE FROM stock_movements WHERE ref_type='sale' AND ref_id=?").run(saleId);
                db.prepare('DELETE FROM sale_items WHERE sale_id=?').run(saleId);
                db.prepare('DELETE FROM sales WHERE id=?').run(saleId);
            }
            return;
        }
        const custId = p.customer ? resolveOrCreatePartyForSync(p.customer, 'customer') : null;
        const docId = p.doctor ? resolveOrCreatePartyForSync(p.doctor, 'doctor') : null;
        if (saleId) {
            db.prepare("DELETE FROM stock_movements WHERE ref_type='sale' AND ref_id=?").run(saleId);
            db.prepare('DELETE FROM sale_items WHERE sale_id=?').run(saleId);
            db.prepare(`UPDATE sales SET customer_id=?, customer_name=?, customer_phone=?, doctor_id=?, doctor_name=?, bill_date=?, bill_type=?, tax_mode=?, subtotal=?, discount_amount=?, cgst=?, sgst=?, igst=?, round_off=?, other_amount=?, net_amount=?, payment_mode=?, paid_amount=?, notes=? WHERE id=?`)
                .run(custId, p.customer_name || 'Walk-in Customer', p.customer_phone || '', docId, p.doctor_name || '', p.bill_date, p.bill_type || 'gst', p.tax_mode || 'inclusive', Number(p.subtotal || 0), Number(p.discount_amount || 0), Number(p.cgst || 0), Number(p.sgst || 0), Number(p.igst || 0), Number(p.round_off || 0), Number(p.other_amount || 0), Number(p.net_amount || 0), p.payment_mode || 'cash', Number(p.paid_amount || 0), p.notes || '', saleId);
        } else {
            let billNo = String(p.bill_no || '').trim();
            if (!billNo || db.prepare('SELECT id FROM sales WHERE bill_no=?').get(billNo)) {
                const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM sales').get().n;
                billNo = `${billNo ? billNo + '-' : 'INV-'}${String(nextId).padStart(4, '0')}`;
            }
            const sRes = db.prepare(`INSERT INTO sales (bill_no, customer_id, customer_name, customer_phone, doctor_id, doctor_name, bill_date, bill_type, tax_mode, subtotal, discount_amount, cgst, sgst, igst, round_off, other_amount, net_amount, payment_mode, paid_amount, notes)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
                billNo, custId, p.customer_name || 'Walk-in Customer', p.customer_phone || '', docId, p.doctor_name || '', p.bill_date, p.bill_type || 'gst', p.tax_mode || 'inclusive',
                Number(p.subtotal || 0), Number(p.discount_amount || 0), Number(p.cgst || 0), Number(p.sgst || 0), Number(p.igst || 0), Number(p.round_off || 0), Number(p.other_amount || 0), Number(p.net_amount || 0),
                p.payment_mode || 'cash', Number(p.paid_amount || 0), p.notes || ''
            );
            saleId = Number(sRes.lastInsertRowid);
            db.setSyncUuid('sale', saleId, ch.sync_uuid);
        }
        const findBatch = db.prepare('SELECT id FROM batches WHERE item_id=? AND batch_no=? LIMIT 1');
        const insBatch = db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,0)');
        const insLine = db.prepare(`INSERT INTO sale_items (sale_id, item_id, batch_id, batch_no, expiry, qty_packs, units_sold, mrp, rate, discount_percent, gst_percent, taxable_amount, cgst, sgst, igst, total_amount)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
        const insMov = db.prepare("INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,'sale','sale',?)");
        for (const l of (p.items || [])) {
            const itemId = resolveOrCreateItemForSync(l.item, l.item_sync_uuid);
            const batchNo = String(l.batch_no || 'OPENING');
            const expiry = String(l.expiry || '2099-12');
            let b = findBatch.get(itemId, batchNo);
            const batchId = b ? b.id : Number(insBatch.run(itemId, batchNo, expiry, Number(l.mrp || 0)).lastInsertRowid);
            insLine.run(saleId, itemId, batchId, batchNo, expiry, Number(l.qty_packs || 0), Number(l.units_sold || 0), Number(l.mrp || 0), Number(l.sale_rate || 0), Number(l.discount_percent || 0), Number(l.gst_percent || 0), Number(l.taxable_amount || 0), Number(l.cgst || 0), Number(l.sgst || 0), Number(l.igst || 0), Number(l.total_amount || 0));
            insMov.run(batchId, -Number(l.units_sold || 0), saleId);
        }
        const syncedSale = db.prepare('SELECT * FROM sales WHERE id=?').get(saleId);
        if (syncedSale) {
            const existingAuto = db.prepare("SELECT id FROM sale_returns WHERE sale_id=? AND notes LIKE 'POS Return in %'").all(saleId);
            for (const r of existingAuto) {
                db.prepare('DELETE FROM sale_return_items WHERE return_id=?').run(r.id);
                db.prepare('DELETE FROM sale_returns WHERE id=?').run(r.id);
            }
            const negItems = db.prepare('SELECT si.*, b.batch_no AS bno, b.expiry AS bexp FROM sale_items si LEFT JOIN batches b ON b.id=si.batch_id WHERE si.sale_id=? AND si.units_sold < 0').all(saleId);
            if (negItems.length) {
                const retNet = +negItems.reduce((s, x) => s + Math.abs(Number(x.total_amount || 0)), 0).toFixed(2);
                const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM sale_returns').get().n;
                const returnNo = `RET-${String(nextId).padStart(4, '0')}`;
                const refundMode = syncedSale.payment_mode === 'credit' ? 'credit_note' : 'cash';
                const rRes = db.prepare(`INSERT INTO sale_returns (return_no, sale_id, customer_id, customer_name, return_date, net_amount, refund_mode, notes)
                    VALUES (?,?,?,?,?,?,?,?)`).run(
                    returnNo, saleId, syncedSale.customer_id || null, syncedSale.customer_name || 'Walk-in Customer',
                    syncedSale.bill_date, retNet, refundMode, `POS Return in ${syncedSale.bill_no}`
                );
                const srId = Number(rRes.lastInsertRowid);
                const insRetItem = db.prepare('INSERT INTO sale_return_items (return_id, item_id, batch_id, batch_no, expiry, units_returned, rate, gst_percent, total_amount) VALUES (?,?,?,?,?,?,?,?,?)');
                for (const x of negItems) {
                    insRetItem.run(srId, x.item_id, x.batch_id, x.bno || x.batch_no || '', x.bexp || x.expiry || '', Math.abs(Number(x.units_sold || 0)), Number(x.rate || 0), Number(x.gst_percent || 0), +Math.abs(Number(x.total_amount || 0)).toFixed(2));
                }
            }
        }
        return;
    }

    if (ch.entity_type === 'sale_return') {
        const existingId = db.findLocalBySyncUuid('sale_return', ch.sync_uuid);
        if (existingId) return;
        const saleId = p.sale_bill_no ? (db.prepare('SELECT id FROM sales WHERE bill_no=? LIMIT 1').get(String(p.sale_bill_no))?.id || null) : null;
        const nextId = db.prepare('SELECT COALESCE(MAX(id), 0) + 1 AS n FROM sale_returns').get().n;
        let returnNo = String(p.return_no || '').trim();
        if (!returnNo || db.prepare('SELECT id FROM sale_returns WHERE return_no=?').get(returnNo)) {
            returnNo = `CN-${String(nextId).padStart(4, '0')}`;
        }
        const rRes = db.prepare(`INSERT INTO sale_returns (return_no, sale_id, customer_id, customer_name, return_date, net_amount, refund_mode, notes)
            VALUES (?,?,?,?,?,?,?,?)`).run(
            returnNo, saleId, null, String(p.customer_name || 'Walk-in Customer').trim(),
            p.return_date, Number(p.net_amount || 0), String(p.refund_mode || 'cash'), String(p.notes || '').trim()
        );
        const returnId = Number(rRes.lastInsertRowid);
        db.setSyncUuid('sale_return', returnId, ch.sync_uuid);
        const findBatch = db.prepare('SELECT id FROM batches WHERE item_id=? AND batch_no=? LIMIT 1');
        const insBatch = db.prepare('INSERT INTO batches (item_id, batch_no, expiry, mrp, purchase_rate) VALUES (?,?,?,?,0)');
        const insItem = db.prepare('INSERT INTO sale_return_items (return_id, item_id, batch_id, batch_no, expiry, units_returned, rate, gst_percent, total_amount) VALUES (?,?,?,?,?,?,?,?,?)');
        const insMov = db.prepare("INSERT INTO stock_movements (batch_id, qty, reason, ref_type, ref_id) VALUES (?,?,'sale_return','sale_return',?)");
        for (const l of (p.items || [])) {
            const itemId = resolveOrCreateItemForSync(l.item, l.item_sync_uuid);
            const batchNo = String(l.batch_no || 'OPENING');
            const expiry = String(l.expiry || '2099-12');
            let b = findBatch.get(itemId, batchNo);
            const batchId = b ? b.id : Number(insBatch.run(itemId, batchNo, expiry, Number(l.rate || 0)).lastInsertRowid);
            const units = Math.abs(Number(l.units_returned || 0));
            insItem.run(returnId, itemId, batchId, batchNo, expiry, units, Number(l.rate || 0), Number(l.gst_percent || 0), Number(l.total_amount || 0));
            if (units > 0) insMov.run(batchId, units, returnId);
        }
        return;
    }

    throw new Error(`Unsupported sync action: ${ch.entity_type}:${ch.action} (update app first)`);
}

async function pushSyncToGithub() {
    const cfg = getSyncConfig();
    if (!cfg.repo || !cfg.token) throw new Error('Configure GitHub Repo and Token in Sync settings first');
    const pending = db.prepare('SELECT * FROM sync_outbox WHERE synced_at IS NULL ORDER BY id ASC').all();
    if (!pending.length) return { pushed: 0, message: 'No pending local changes to push' };

    const batchId = `${Date.now()}-${crypto.randomUUID().slice(0, 8)}`;
    const changes = pending.map(r => ({
        sync_uuid: r.sync_uuid,
        entity_type: r.entity_type,
        action: r.action,
        payload: JSON.parse(r.payload_json || '{}'),
        created_at: r.created_at,
    }));
    const doc = { batch_id: batchId, device_id: cfg.device_id, created_at: new Date().toISOString(), changes };
    const remotePath = `sync/${cfg.device_id}/${batchId}.json`;
    await githubRequest(cfg, 'PUT', remotePath, {
        message: `Sync push from ${cfg.device_id} (${changes.length} changes)`,
        content: Buffer.from(JSON.stringify(doc, null, 2), 'utf8').toString('base64'),
        branch: cfg.branch,
    });

    const summary = summarizeChanges(changes);
    db.transaction(() => {
        const upd = db.prepare("UPDATE sync_outbox SET synced_at=datetime('now') WHERE id=?");
        for (const r of pending) upd.run(r.id);
        db.prepare('INSERT INTO sync_history (batch_id, direction, device_id, remote_path, summary, record_count, status) VALUES (?,?,?,?,?,?,?)')
            .run(batchId, 'push', cfg.device_id, remotePath, summary, changes.length, 'ok');
    })();
    return { pushed: changes.length, batch_id: batchId, remote_path: remotePath, summary };
}

async function pullSyncFromGithub() {
    const cfg = getSyncConfig();
    if (!cfg.repo || !cfg.token) throw new Error('Configure GitHub Repo and Token in Sync settings first');
    const root = await githubRequest(cfg, 'GET', 'sync');
    if (root.status === 404 || !Array.isArray(root.data)) return { pulled: 0, batches: 0, message: 'No remote sync data found yet' };

    let totalPulled = 0, batchesApplied = 0;
    const devFolders = root.data.filter(d => d.type === 'dir' && d.name !== cfg.device_id);
    for (const folder of devFolders) {
        const filesRes = await githubRequest(cfg, 'GET', folder.path);
        if (!Array.isArray(filesRes.data)) continue;
        const jsonFiles = filesRes.data.filter(f => f.type === 'file' && f.name.endsWith('.json')).sort((a, b) => a.name.localeCompare(b.name));
        for (const f of jsonFiles) {
            const batchId = f.name.replace(/\.json$/i, '');
            if (db.prepare('SELECT 1 FROM sync_applied WHERE batch_id=?').get(batchId)) continue;
            const fileRes = await githubRequest(cfg, 'GET', f.path);
            if (!fileRes.data || !fileRes.data.content) continue;
            const parsed = JSON.parse(Buffer.from(fileRes.data.content, 'base64').toString('utf8'));
            const changes = Array.isArray(parsed.changes) ? parsed.changes : [];
            const srcDevice = parsed.device_id || folder.name;
            if (srcDevice === cfg.device_id) continue;

            try {
                db.transaction(() => {
                    for (const ch of changes) applySyncChange(ch);
                    db.prepare('INSERT OR IGNORE INTO sync_applied (batch_id, device_id) VALUES (?,?)').run(batchId, srcDevice);
                    db.prepare('INSERT INTO sync_history (batch_id, direction, device_id, remote_path, summary, record_count, status) VALUES (?,?,?,?,?,?,?)')
                        .run(batchId, 'pull', srcDevice, f.path, summarizeChanges(changes), changes.length, 'ok');
                })();
                totalPulled += changes.length;
                batchesApplied++;
            } catch (batchErr) {
                console.error(`Sync batch ${batchId} failed:`, batchErr.message);
                try {
                    db.prepare('INSERT INTO sync_history (batch_id, direction, device_id, remote_path, summary, record_count, status) VALUES (?,?,?,?,?,?,?)')
                        .run(batchId, 'pull', srcDevice, f.path, `Error: ${String(batchErr.message).slice(0, 180)}`, changes.length, 'error');
                } catch {}
            }
        }
    }
    return { pulled: totalPulled, batches: batchesApplied, message: batchesApplied ? `Pulled ${totalPulled} changes from ${batchesApplied} batch(es)` : 'Already up to date' };
}

app.get('/api/sync/status', (req, res) => {
    const cfg = getSyncConfig();
    const pendingCount = db.prepare('SELECT COUNT(*) AS n FROM sync_outbox WHERE synced_at IS NULL').get().n;
    const history = db.prepare('SELECT * FROM sync_history ORDER BY id DESC LIMIT 100').all();
    res.json({
        device_id: cfg.device_id,
        repo: cfg.repo,
        branch: cfg.branch,
        auto_startup: cfg.auto_startup,
        has_token: Boolean(cfg.token),
        token_preview: cfg.token ? `${cfg.token.slice(0, 4)}••••${cfg.token.slice(-4)}` : '',
        pending_count: pendingCount,
        history,
    });
});

app.put('/api/sync/config', (req, res) => {
    const b = req.body || {};
    const upd = db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)');
    if (b.device_id !== undefined) upd.run('sync_device_id', String(b.device_id || 'desktop').trim() || 'desktop');
    if (b.repo !== undefined) upd.run('sync_github_repo', String(b.repo || '').trim());
    if (b.branch !== undefined) upd.run('sync_github_branch', String(b.branch || 'main').trim() || 'main');
    if (b.auto_startup !== undefined) upd.run('sync_auto_startup', b.auto_startup ? '1' : '0');
    if (b.token && String(b.token).trim()) upd.run('sync_github_token', String(b.token).trim());
    res.json({ ok: true });
});

let syncInFlight = false;
let autoSyncTimer = null;
let syncPullRevision = 0;

app.get('/api/sync/revision', (req, res) => {
    res.json({ sync_revision: syncPullRevision });
});

async function runAutoSync({ pull = true, push = true } = {}) {
    if (syncInFlight) return;
    const cfg = getSyncConfig();
    if (!cfg.auto_startup || !cfg.repo || !cfg.token) return;
    syncInFlight = true;
    try {
        if (pull) {
            const p = await pullSyncFromGithub();
            if (p.pulled) {
                syncPullRevision++;
                console.log(`Auto-sync pull: ${p.message}`);
            }
        }
        if (push) {
            const pending = db.prepare('SELECT COUNT(*) AS n FROM sync_outbox WHERE synced_at IS NULL').get().n;
            if (pending > 0) {
                const r = await pushSyncToGithub();
                if (r.pushed) console.log(`Auto-sync push: ${r.summary}`);
            }
        }
    } catch (e) {
        console.error('Auto-sync error:', e.message);
    } finally {
        syncInFlight = false;
    }
}

function scheduleAutoSync() {
    if (autoSyncTimer) clearTimeout(autoSyncTimer);
    autoSyncTimer = setTimeout(() => {
        autoSyncTimer = null;
        runAutoSync({ pull: true, push: true });
    }, 1500);
}

db.onEnqueueSync = scheduleAutoSync;

app.post('/api/sync/push', async (req, res) => {
    try { res.json(await pushSyncToGithub()); }
    catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/sync/pull', async (req, res) => {
    try { res.json(await pullSyncFromGithub()); }
    catch (e) { res.status(500).json({ error: e.message }); }
});

function buildPurchaseSyncPayloadById(purchaseId) {
    const p = db.prepare('SELECT * FROM purchases WHERE id=?').get(purchaseId);
    if (!p) return null;
    const sup = db.prepare('SELECT id, name, type, phone, gstin, state_code FROM parties WHERE id=?').get(p.supplier_id);
    if (!sup) return null;
    const lines = db.prepare(`
        SELECT pi.*, i.name AS item_name, i.company AS item_company, i.pack AS item_pack,
               i.gst_percent AS item_gst_percent, i.units_per_pack AS item_units_per_pack
        FROM purchase_items pi
        LEFT JOIN items i ON i.id = pi.item_id
        WHERE pi.purchase_id = ?
        ORDER BY pi.id ASC
    `).all(purchaseId);
    return {
        bill_no: p.bill_no,
        supplier: { name: sup.name, type: sup.type || 'supplier', phone: sup.phone || '', gstin: sup.gstin || '', state_code: sup.state_code || '' },
        bill_type: p.bill_type || 'gst',
        supplier_bill_no: p.supplier_bill_no || '',
        bill_date: p.bill_date,
        payment_mode: p.payment_mode || 'credit',
        paid_amount: Number(p.paid_amount || 0),
        notes: p.notes || '',
        subtotal: Number(p.subtotal || 0),
        discount_amount: Number(p.discount_amount || 0),
        cgst: Number(p.cgst || 0),
        sgst: Number(p.sgst || 0),
        igst: Number(p.igst || 0),
        round_off: Number(p.round_off || 0),
        net_amount: Number(p.net_amount || 0),
        items: lines.filter(l => l.item_name).map(l => ({
            item_sync_uuid: db.getSyncUuid('item', l.item_id),
            item: {
                name: l.item_name,
                company: l.item_company || '',
                pack: l.item_pack || '',
                gst_percent: Number(l.item_gst_percent ?? l.gst_percent ?? 12),
                units_per_pack: Math.max(1, parseInt(l.item_units_per_pack || 1, 10) || 1),
            },
            batch_no: l.batch_no,
            expiry: l.expiry,
            qty: Number(l.qty || 0),
            free_qty: Number(l.free_qty || 0),
            mrp: Number(l.mrp || 0),
            purchase_rate: Number(l.purchase_rate || 0),
            discount_percent: Number(l.discount_percent || 0),
            gst_percent: Number(l.gst_percent || 0),
            taxable_amount: Number(l.taxable_amount || 0),
            cgst: Number(l.cgst || 0),
            sgst: Number(l.sgst || 0),
            igst: Number(l.igst || 0),
            total_amount: Number(l.total_amount || 0),
        })),
    };
}

app.post('/api/sync/push-purchase-payments', async (req, res) => {
    try {
        const cfg = getSyncConfig();
        if (!cfg.repo || !cfg.token) throw new Error('Configure GitHub Repo and Token in Sync settings first');
        const rows = db.prepare(`
            SELECT p.bill_no AS b, p.supplier_bill_no AS sb, p.bill_date AS d,
                   ROUND(p.net_amount, 2) AS n, ROUND(p.paid_amount, 2) AS p, p.payment_mode AS m,
                   m.sync_uuid AS u
            FROM purchases p
            LEFT JOIN sync_map m ON m.entity_type='purchase' AND m.local_id=p.id
            ORDER BY p.id ASC
        `).all();
        const items = rows.map(r => ({
            b: r.b || '',
            sb: r.sb || '',
            d: r.d || '',
            n: Number(r.n || 0),
            p: Number(r.p || 0),
            m: r.m || 'credit',
            ...(r.u ? { u: r.u } : {}),
        }));
        const recentRows = db.prepare("SELECT id FROM purchases WHERE bill_date >= '2026-12-15' ORDER BY id ASC").all();
        const recentChanges = [];
        for (const r of recentRows) {
            const payload = buildPurchaseSyncPayloadById(r.id);
            if (!payload) continue;
            const uuid = db.getSyncUuid('purchase', r.id);
            recentChanges.push({
                sync_uuid: uuid,
                entity_type: 'purchase',
                action: 'create',
                payload,
                created_at: new Date().toISOString(),
            });
        }
        const batchId = `${Date.now()}-${crypto.randomUUID().slice(0, 8)}`;
        const changes = [
            ...recentChanges,
            {
                sync_uuid: `pur-pay-snap-${batchId}`,
                entity_type: 'purchase',
                action: 'payment_snapshot',
                payload: { items },
                created_at: new Date().toISOString(),
            },
        ];
        const doc = { batch_id: batchId, device_id: cfg.device_id, created_at: new Date().toISOString(), changes };
        const remotePath = `sync/${cfg.device_id}/${batchId}.json`;
        await githubRequest(cfg, 'PUT', remotePath, {
            message: `Sync purchase payment snapshot from ${cfg.device_id} (${items.length} bills)`,
            content: Buffer.from(JSON.stringify(doc), 'utf8').toString('base64'),
            branch: cfg.branch,
        });
        const summary = `payment snapshot (${items.length} bills)`;
        db.prepare('INSERT INTO sync_history (batch_id, direction, device_id, remote_path, summary, record_count, status) VALUES (?,?,?,?,?,?,?)')
            .run(batchId, 'push', cfg.device_id, remotePath, summary, items.length, 'ok');
        res.json({ ok: true, pushed: items.length, batch_id: batchId, summary, message: `Pushed ${items.length} purchase payment statuses to GitHub. Now click Pull on your other PC!` });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/sync/now', async (req, res) => {
    try {
        const pull = await pullSyncFromGithub();
        const push = await pushSyncToGithub();
        res.json({ pull, push });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.delete('/api/sync/history/:id', async (req, res) => {
    try {
        const row = db.prepare('SELECT * FROM sync_history WHERE id=?').get(req.params.id);
        if (!row) return res.status(404).json({ error: 'Sync history entry not found' });
        const cfg = getSyncConfig();
        let cloudDeleted = false;
        if (row.remote_path && cfg.repo && cfg.token) {
            try {
                const info = await githubRequest(cfg, 'GET', row.remote_path);
                if (info.status !== 404 && info.data && info.data.sha) {
                    await githubRequest(cfg, 'DELETE', row.remote_path, {
                        message: `Remove sync batch ${row.batch_id} for security`,
                        sha: info.data.sha,
                        branch: cfg.branch,
                    });
                    cloudDeleted = true;
                }
            } catch (e) {
                if (!req.query.localOnly) return res.status(500).json({ error: `Cloud delete failed: ${e.message}` });
            }
        }
        db.prepare('DELETE FROM sync_history WHERE id=?').run(row.id);
        res.json({ ok: true, cloud_deleted: cloudDeleted });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/sync/purge-cloud', async (req, res) => {
    try {
        const cfg = getSyncConfig();
        if (!cfg.repo || !cfg.token) return res.status(400).json({ error: 'GitHub sync is not configured' });
        const root = await githubRequest(cfg, 'GET', 'sync');
        let deleted = 0;
        if (root.status !== 404 && Array.isArray(root.data)) {
            for (const folder of root.data.filter(d => d.type === 'dir')) {
                const filesRes = await githubRequest(cfg, 'GET', folder.path);
                if (!Array.isArray(filesRes.data)) continue;
                for (const f of filesRes.data.filter(x => x.type === 'file')) {
                    await githubRequest(cfg, 'DELETE', f.path, {
                        message: `Purge sync file ${f.name} for security`,
                        sha: f.sha,
                        branch: cfg.branch,
                    });
                    deleted++;
                }
            }
        }
        db.prepare('DELETE FROM sync_history').run();
        res.json({ ok: true, deleted });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/sync/disconnect', (req, res) => {
    const upd = db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)');
    upd.run('sync_github_repo', '');
    upd.run('sync_github_token', '');
    db.prepare('DELETE FROM sync_outbox').run();
    db.prepare('DELETE FROM sync_history').run();
    res.json({ ok: true });
});

function findSystemBrowser() {
    const browserCandidates = [
        'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
        'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
        'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
        'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    ];
    return browserCandidates.find(p => fs.existsSync(p)) || null;
}

function generatePdfFromHtml(html) {
    return new Promise((resolve, reject) => {
        const browser = findSystemBrowser();
        if (!browser) return reject(new Error('Edge or Chrome not found for PDF export'));
        const uid = `${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
        const tmpHtml = path.join(os.tmpdir(), `bill_${uid}.html`);
        const tmpPdf = path.join(os.tmpdir(), `bill_${uid}.pdf`);
        const tmpProf = path.join(os.tmpdir(), `prof_${uid}`);
        fs.writeFileSync(tmpHtml, html, 'utf8');
        const fileUrl = 'file:///' + tmpHtml.replace(/\\/g, '/');
        execFile(browser, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${tmpProf}`, '--no-pdf-header-footer', `--print-to-pdf=${tmpPdf}`, fileUrl], { timeout: 25000 }, err => {
            try {
                if (!fs.existsSync(tmpPdf)) return reject(err || new Error('PDF generation failed'));
                resolve(fs.readFileSync(tmpPdf));
            } finally {
                try { fs.unlinkSync(tmpHtml); } catch {}
                try { fs.unlinkSync(tmpPdf); } catch {}
                try { fs.rmSync(tmpProf, { recursive: true, force: true }); } catch {}
            }
        });
    });
}

app.post('/api/sales/:id/pdf', async (req, res) => {
    const html = String((req.body && req.body.html) || '');
    if (!html.trim()) return res.status(400).json({ error: 'Bill HTML is required' });
    try {
        const pdfBuf = await generatePdfFromHtml(html);
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="Bill_${req.params.id}.pdf"`);
        res.send(pdfBuf);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// ---------- Direct WhatsApp PDF Sending (whatsapp-web.js) ----------
const waSessionDir = path.join(__dirname, '..', 'runtime', 'wa_session');
const waState = { client: null, status: 'disconnected', qrDataUrl: null, phone: '', error: '' };

process.on('unhandledRejection', err => {
    const msg = String(err && (err.stack || err.message || err));
    if (msg.includes('wa_session') || msg.includes('EBUSY') || msg.includes('whatsapp-web.js') || msg.includes('Protocol error')) {
        console.error('WhatsApp async error (caught):', err.message || err);
        waState.status = 'disconnected';
        waState.qrDataUrl = null;
        waState.client = null;
        waState.error = err.message || 'WhatsApp connection interrupted';
        return;
    }
    console.error('Unhandled rejection:', err);
});

function cleanStaleWaLock() {
    if (process.platform === 'win32') {
        try {
            const { execFileSync } = require('child_process');
            const escapedDir = waSessionDir.replace(/'/g, "''");
            execFileSync('powershell.exe', [
                '-NoProfile', '-Command',
                `Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { ($_.Name -eq 'chrome.exe' -or $_.Name -eq 'msedge.exe') -and $_.CommandLine -like '*wa_session*' -and $_.CommandLine -like '*${escapedDir.slice(-24)}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`
            ], { timeout: 6000, windowsHide: true });
        } catch {}
    }
    const sessionSub = path.join(waSessionDir, 'session');
    for (const f of ['lockfile', 'SingletonLock', 'SingletonCookie', 'SingletonSocket']) {
        try {
            const p = path.join(sessionSub, f);
            if (fs.existsSync(p)) fs.unlinkSync(p);
        } catch {}
    }
}

function startWhatsAppClient() {
    if (waState.client) return;
    const { Client, LocalAuth } = require('whatsapp-web.js');
    const QRCode = require('qrcode');
    const browser = findSystemBrowser();
    if (!browser) {
        waState.status = 'error';
        waState.error = 'Chrome or Edge not found on this PC';
        return;
    }
    cleanStaleWaLock();
    waState.status = 'initializing';
    waState.error = '';
    waState.qrDataUrl = null;
    const client = new Client({
        authStrategy: new LocalAuth({ dataPath: waSessionDir }),
        puppeteer: {
            executablePath: browser,
            headless: true,
            args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--disable-background-timer-throttling', '--disable-renderer-backgrounding'],
        },
    });
    waState.client = client;
    client.on('qr', async qr => {
        try {
            waState.qrDataUrl = await QRCode.toDataURL(qr, { width: 240, margin: 1 });
            waState.status = 'qr';
        } catch {}
    });
    client.on('ready', () => {
        waState.status = 'ready';
        waState.qrDataUrl = null;
        waState.error = '';
        waState.phone = client.info && client.info.wid ? client.info.wid.user : '';
    });
    client.on('auth_failure', async msg => {
        waState.status = 'error';
        waState.error = msg || 'WhatsApp authentication failed';
        waState.client = null;
        try { await client.destroy(); } catch {}
    });
    client.on('disconnected', async () => {
        waState.status = 'disconnected';
        waState.qrDataUrl = null;
        waState.phone = '';
        waState.client = null;
        try { await client.destroy(); } catch {}
    });
    client.initialize().catch(e => {
        waState.status = 'error';
        waState.error = e.message || 'WhatsApp init failed';
        waState.client = null;
    });
}

async function sendWaMessageSafe(chatId, content, options = undefined) {
    const isDetachedErr = err => /detached frame|execution context was destroyed|target closed|session closed|protocol error|not opened/i.test(String(err?.message || err || ''));
    const trySend = async () => {
        if (waState.status !== 'ready' || !waState.client) {
            throw Object.assign(new Error('WhatsApp is not connected. Please scan the QR code first.'), { needsAuth: true });
        }
        if (waState.client.pupPage && typeof waState.client.pupPage.isClosed === 'function' && waState.client.pupPage.isClosed()) {
            throw new Error('Attempted to use detached Frame (page closed)');
        }
        return options ? waState.client.sendMessage(chatId, content, options) : waState.client.sendMessage(chatId, content);
    };
    try {
        return await trySend();
    } catch (e) {
        if (!isDetachedErr(e)) throw e;
        // Reconnect WhatsApp browser automatically and retry once
        const old = waState.client;
        waState.client = null;
        waState.status = 'disconnected';
        if (old) { try { await old.destroy(); } catch {} }
        startWhatsAppClient();
        const deadline = Date.now() + 20000;
        while (Date.now() < deadline && waState.status !== 'ready' && waState.status !== 'qr' && waState.status !== 'error') {
            await new Promise(r => setTimeout(r, 500));
        }
        if (waState.status !== 'ready' || !waState.client) {
            throw Object.assign(new Error('WhatsApp browser frame refreshed/disconnected. Reconnecting — please try again in a few seconds (or re-link WhatsApp if QR appears).'), { needsAuth: waState.status === 'qr' });
        }
        return await trySend();
    }
}

app.get('/api/whatsapp/status', (req, res) => {
    res.json({ status: waState.status, qrDataUrl: waState.qrDataUrl, phone: waState.phone, error: waState.error });
});

app.post('/api/whatsapp/connect', (req, res) => {
    try {
        startWhatsAppClient();
        res.json({ status: waState.status, qrDataUrl: waState.qrDataUrl, phone: waState.phone, error: waState.error });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/whatsapp/disconnect', async (req, res) => {
    try {
        const c = waState.client;
        waState.client = null;
        if (c) {
            try { await c.destroy(); } catch {}
        }
        waState.status = 'disconnected';
        waState.qrDataUrl = null;
        waState.phone = '';
        waState.error = '';
        setTimeout(() => {
            try { fs.rmSync(waSessionDir, { recursive: true, force: true }); } catch {}
        }, 400);
        res.json({ ok: true });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// ---------- Customer Auto-Reminders ----------
app.get('/api/reminders', (req, res) => {
    const q = String(req.query.q || '').trim().toLowerCase();
    const filter = String(req.query.filter || 'all');
    const dateFrom = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.from || '').trim()) ? String(req.query.from).trim() : '';
    const dateTo = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.to || '').trim()) ? String(req.query.to).trim() : '';
    const sort = String(req.query.sort || 'next_asc');
    const today = localDateYmd(0);
    const todayMs = new Date(today + 'T00:00:00').getTime();

    const allReminders = db.prepare('SELECT * FROM customer_reminders ORDER BY next_reminder_date ASC, id DESC').all().map(r => {
        const nextMs = /^\d{4}-\d{2}-\d{2}$/.test(r.next_reminder_date) ? new Date(r.next_reminder_date + 'T00:00:00').getTime() : todayMs;
        const daysLeft = Math.round((nextMs - todayMs) / 86400000);
        return { ...r, days_left: daysLeft, is_due: Boolean(r.auto_enabled && r.next_reminder_date && r.next_reminder_date <= today) };
    });
    const dueCount = allReminders.filter(r => r.is_due).length;

    const reminders = allReminders.filter(r => {
        if (filter === 'due' && !r.is_due) return false;
        if (filter === 'enabled' && !r.auto_enabled) return false;
        if (filter === 'disabled' && r.auto_enabled) return false;
        if (dateFrom && (!r.next_reminder_date || r.next_reminder_date < dateFrom)) return false;
        if (dateTo && (!r.next_reminder_date || r.next_reminder_date > dateTo)) return false;
        if (q) {
            const hay = `${r.customer_name} ${r.customer_phone} ${r.last_bill_no} ${r.medicines_summary} ${r.notes}`.toLowerCase();
            if (!hay.includes(q)) return false;
        }
        return true;
    }).sort((a, b) => {
        if (sort === 'created_desc') return (b.id - a.id);
        if (sort === 'created_asc') return (a.id - b.id);
        if (sort === 'next_desc') return String(b.next_reminder_date || '').localeCompare(String(a.next_reminder_date || '')) || (b.id - a.id);
        if (sort === 'bill_desc') return String(b.last_bill_date || '').localeCompare(String(a.last_bill_date || '')) || (b.id - a.id);
        if (sort === 'bill_asc') return String(a.last_bill_date || '').localeCompare(String(b.last_bill_date || '')) || (a.id - b.id);
        if (sort === 'name_asc') return String(a.customer_name || '').localeCompare(String(b.customer_name || ''));
        return String(a.next_reminder_date || '').localeCompare(String(b.next_reminder_date || '')) || (b.id - a.id);
    });

    // Also fetch distinct mobile-number customers from sales & parties not yet in customer_reminders
    const existingPhones = new Set(allReminders.map(r => normPhoneDigits(r.customer_phone)));
    const mobileMap = new Map();
    const saleCusts = db.prepare(`
        SELECT s.id AS sale_id, s.bill_no, s.bill_date, s.customer_name, s.customer_phone,
               (SELECT GROUP_CONCAT(i.name, ', ') FROM sale_items si JOIN items i ON i.id=si.item_id WHERE si.sale_id=s.id) AS meds
        FROM sales s
        WHERE LENGTH(TRIM(s.customer_phone)) >= 10
        ORDER BY s.bill_date DESC, s.id DESC
        LIMIT 1500
    `).all();
    for (const s of saleCusts) {
        const ph = normPhoneDigits(s.customer_phone);
        if (!ph || existingPhones.has(ph) || mobileMap.has(ph)) continue;
        mobileMap.set(ph, {
            customer_name: s.customer_name || 'Customer',
            customer_phone: ph,
            last_sale_id: s.sale_id,
            last_bill_no: s.bill_no || '',
            last_bill_date: s.bill_date || '',
            medicines_summary: String(s.meds || '').slice(0, 180),
        });
    }
    const partyCusts = db.prepare("SELECT name, phone FROM parties WHERE type='customer' AND LENGTH(TRIM(phone)) >= 10 ORDER BY id DESC LIMIT 500").all();
    for (const pt of partyCusts) {
        const ph = normPhoneDigits(pt.phone);
        if (!ph || existingPhones.has(ph) || mobileMap.has(ph)) continue;
        mobileMap.set(ph, {
            customer_name: pt.name || 'Customer',
            customer_phone: ph,
            last_sale_id: null,
            last_bill_no: '',
            last_bill_date: '',
            medicines_summary: '',
        });
    }
    let mobileCustomers = [...mobileMap.values()];
    if (dateFrom) mobileCustomers = mobileCustomers.filter(c => c.last_bill_date && c.last_bill_date >= dateFrom);
    if (dateTo) mobileCustomers = mobileCustomers.filter(c => c.last_bill_date && c.last_bill_date <= dateTo);
    if (q) {
        mobileCustomers = mobileCustomers.filter(c => `${c.customer_name} ${c.customer_phone} ${c.last_bill_no} ${c.medicines_summary}`.toLowerCase().includes(q));
    }
    mobileCustomers.sort((a, b) => {
        if (sort === 'bill_asc' || sort === 'next_asc') return String(a.last_bill_date || '').localeCompare(String(b.last_bill_date || ''));
        if (sort === 'name_asc') return String(a.customer_name || '').localeCompare(String(b.customer_name || ''));
        return String(b.last_bill_date || '').localeCompare(String(a.last_bill_date || ''));
    });

    res.json({ reminders, mobile_customers: mobileCustomers, due_count: dueCount, today });
});

app.post('/api/reminders', (req, res) => {
    const b = req.body || {};
    const phone = normPhoneDigits(b.customer_phone);
    if (!phone) return res.status(400).json({ error: 'Valid 10-digit mobile number is required' });
    const days = Math.max(1, Math.min(365, parseInt(b.reminder_days || 30, 10) || 30));
    const baseDate = /^\d{4}-\d{2}-\d{2}$/.test(String(b.last_bill_date || '')) ? b.last_bill_date : localDateYmd(0);
    const id = upsertCustomerReminder({
        customer_name: b.customer_name || 'Customer',
        customer_phone: phone,
        last_sale_id: b.last_sale_id || null,
        last_bill_no: b.last_bill_no || '',
        last_bill_date: baseDate,
        medicines_summary: b.medicines_summary || '',
        reminder_days: days,
        auto_enabled: b.auto_enabled !== undefined ? (b.auto_enabled ? 1 : 0) : 1,
        notes: b.notes || '',
    });
    if (b.next_reminder_date && /^\d{4}-\d{2}-\d{2}$/.test(b.next_reminder_date)) {
        db.prepare('UPDATE customer_reminders SET next_reminder_date=? WHERE id=?').run(b.next_reminder_date, id);
    }
    if (b.notes !== undefined) {
        db.prepare('UPDATE customer_reminders SET notes=? WHERE id=?').run(String(b.notes || ''), id);
    }
    res.json({ ok: true, id });
});

app.patch('/api/reminders/:id', (req, res) => {
    const row = db.prepare('SELECT * FROM customer_reminders WHERE id=?').get(req.params.id);
    if (!row) return res.status(404).json({ error: 'Reminder not found' });
    const b = req.body || {};
    const name = b.customer_name !== undefined ? String(b.customer_name || '').trim() : row.customer_name;
    const phone = b.customer_phone !== undefined ? (normPhoneDigits(b.customer_phone) || row.customer_phone) : row.customer_phone;
    const days = b.reminder_days !== undefined ? Math.max(1, Math.min(365, parseInt(b.reminder_days, 10) || 30)) : row.reminder_days;
    const baseDate = /^\d{4}-\d{2}-\d{2}$/.test(row.last_bill_date) ? row.last_bill_date : localDateYmd(0);
    const nextDate = (b.next_reminder_date && /^\d{4}-\d{2}-\d{2}$/.test(b.next_reminder_date))
        ? b.next_reminder_date
        : (b.reminder_days !== undefined ? addDaysYmd(baseDate, days) : row.next_reminder_date);
    const autoEnabled = b.auto_enabled !== undefined ? (b.auto_enabled ? 1 : 0) : row.auto_enabled;
    const meds = b.medicines_summary !== undefined ? String(b.medicines_summary || '') : row.medicines_summary;
    const notes = b.notes !== undefined ? String(b.notes || '') : row.notes;
    db.prepare(`UPDATE customer_reminders SET customer_name=?, customer_phone=?, reminder_days=?, next_reminder_date=?, auto_enabled=?, medicines_summary=?, notes=?, updated_at=datetime('now') WHERE id=?`)
        .run(name, phone, days, nextDate, autoEnabled, meds, notes, row.id);
    res.json({ ok: true });
});

app.post('/api/reminders/bulk-days', (req, res) => {
    const b = req.body || {};
    const ids = Array.isArray(b.ids) ? b.ids.map(Number).filter(n => n > 0) : [];
    if (!ids.length) return res.status(400).json({ error: 'Select at least one customer' });
    const days = b.reminder_days !== undefined ? Math.max(1, Math.min(365, parseInt(b.reminder_days, 10) || 30)) : null;
    const today = localDateYmd(0);
    db.transaction(() => {
        for (const id of ids) {
            const row = db.prepare('SELECT * FROM customer_reminders WHERE id=?').get(id);
            if (!row) continue;
            const useDays = days !== null ? days : row.reminder_days;
            const baseDate = /^\d{4}-\d{2}-\d{2}$/.test(row.last_bill_date) ? row.last_bill_date : today;
            const nextDate = days !== null ? addDaysYmd(baseDate, useDays) : row.next_reminder_date;
            const autoEn = b.auto_enabled !== undefined ? (b.auto_enabled ? 1 : 0) : row.auto_enabled;
            db.prepare(`UPDATE customer_reminders SET reminder_days=?, next_reminder_date=?, auto_enabled=?, updated_at=datetime('now') WHERE id=?`)
                .run(useDays, nextDate, autoEn, id);
        }
    })();
    res.json({ ok: true, updated: ids.length });
});

app.post('/api/reminders/bulk-enable', (req, res) => {
    const b = req.body || {};
    const customers = Array.isArray(b.customers) ? b.customers : [];
    if (!customers.length) return res.status(400).json({ error: 'Select at least one mobile-number customer' });
    const days = Math.max(1, Math.min(365, parseInt(b.reminder_days || 30, 10) || 30));
    let count = 0;
    db.transaction(() => {
        for (const c of customers) {
            const id = upsertCustomerReminder({
                customer_name: c.customer_name,
                customer_phone: c.customer_phone,
                last_sale_id: c.last_sale_id || null,
                last_bill_no: c.last_bill_no || '',
                last_bill_date: c.last_bill_date || localDateYmd(0),
                medicines_summary: c.medicines_summary || '',
                reminder_days: days,
                auto_enabled: 1,
            });
            if (id) count++;
        }
    })();
    res.json({ ok: true, count });
});

app.post('/api/reminders/:id/mark-reminded', (req, res) => {
    const row = db.prepare('SELECT * FROM customer_reminders WHERE id=?').get(req.params.id);
    if (!row) return res.status(404).json({ error: 'Reminder not found' });
    const today = localDateYmd(0);
    const nextDate = addDaysYmd(today, row.reminder_days || 30);
    db.prepare(`UPDATE customer_reminders SET last_reminded_at=datetime('now'), next_reminder_date=?, updated_at=datetime('now') WHERE id=?`)
        .run(nextDate, row.id);
    res.json({ ok: true, next_reminder_date: nextDate });
});

app.post('/api/reminders/send-whatsapp', async (req, res) => {
    const b = req.body || {};
    const ids = Array.isArray(b.ids) ? b.ids.map(Number).filter(n => n > 0) : [];
    if (!ids.length) return res.status(400).json({ error: 'Select at least one customer' });
    const settings = getSettingsMap();
    const storeName = settings.company_name || 'SHREE KHODIYAR MEDICAL';
    const today = localDateYmd(0);
    const waReady = waState.status === 'ready' && waState.client;
    const sent = [], waLinks = [], errors = [];

    for (const id of ids) {
        const row = db.prepare('SELECT * FROM customer_reminders WHERE id=?').get(id);
        if (!row) continue;
        const phone = normPhoneDigits(row.customer_phone);
        if (!phone) continue;
        const medsPart = row.medicines_summary ? ` (${row.medicines_summary})` : '';
        const custName = row.customer_name || 'Customer';
        const text = `Hello ${custName},\nGentle reminder from *${storeName}*: your medicines${medsPart} may be due for refill. Please visit or message us to reorder. Thank you!\n\nનમસ્તે ${custName},\n*${storeName}* તરફથી નમ્ર યાદ: તમારી દવાઓ${medsPart} ફરીથી લેવાનો સમય થઈ ગયો છે. નવો ઓર્ડર કરવા માટે અમારી દુકાને આવો અથવા અમને મેસેજ કરો. આભાર!`;
        const waDigits = '91' + phone;
        if (waReady) {
            try {
                await sendWaMessageSafe(`${waDigits}@c.us`, text);
                const nextDate = addDaysYmd(today, row.reminder_days || 30);
                db.prepare(`UPDATE customer_reminders SET last_reminded_at=datetime('now'), next_reminder_date=?, updated_at=datetime('now') WHERE id=?`).run(nextDate, row.id);
                sent.push({ id: row.id, phone: waDigits, name: row.customer_name });
            } catch (e) {
                errors.push(`${row.customer_name}: ${e.message}`);
            }
        } else {
            waLinks.push({ id: row.id, phone: waDigits, name: row.customer_name, url: `https://wa.me/${waDigits}?text=${encodeURIComponent(text)}` });
        }
    }
    res.json({ ok: true, mode: waReady ? 'direct' : 'links', sent, wa_links: waLinks, errors });
});

app.delete('/api/reminders/:id', (req, res) => {
    db.prepare('DELETE FROM customer_reminders WHERE id=?').run(req.params.id);
    res.json({ ok: true });
});

app.post('/api/whatsapp/send-bill', async (req, res) => {
    try {
        if (waState.status !== 'ready' || !waState.client) {
            return res.status(409).json({ needsAuth: true, error: 'WhatsApp is not connected. Please scan the QR code first.' });
        }
        const { phone, html, billNo, caption } = req.body || {};
        const digits = String(phone || '').replace(/\D/g, '');
        if (digits.length < 10) return res.status(400).json({ error: 'Valid 10-digit WhatsApp number required' });
        if (!html || !String(html).trim()) return res.status(400).json({ error: 'Bill HTML required' });
        const waDigits = digits.length === 10 ? ('91' + digits) : (digits.length === 11 && digits.startsWith('0') ? ('91' + digits.slice(1)) : digits);

        const pdfBuf = await generatePdfFromHtml(String(html));
        const { MessageMedia } = require('whatsapp-web.js');
        const media = new MessageMedia('application/pdf', pdfBuf.toString('base64'), `${billNo || 'Bill'}.pdf`);
        const chatId = `${waDigits}@c.us`;
        await sendWaMessageSafe(chatId, media, { caption: caption || '' });
        res.json({ ok: true, to: waDigits });
    } catch (e) {
        res.status(e.needsAuth ? 409 : 500).json({ needsAuth: Boolean(e.needsAuth), error: e.message || 'Failed to send WhatsApp PDF' });
    }
});

// ---------- App Code Auto-Update from GitHub ----------
const APP_GITHUB_REPO = 'HarshMoradiya111/Shree_Khodiyar_Pharmacy';
const APP_GITHUB_BRANCH = 'main';

function runCmdAsync(cmd, args, cwd) {
    return new Promise((resolve, reject) => {
        execFile(cmd, args, { cwd, timeout: 120000, windowsHide: true }, (err, stdout, stderr) => {
            if (err) return reject(new Error((stderr || stdout || err.message || '').trim()));
            resolve({ stdout: String(stdout || '').trim(), stderr: String(stderr || '').trim() });
        });
    });
}

app.get('/api/system/check-update', async (req, res) => {
    const appRoot = path.join(__dirname, '..');
    const hasGit = fs.existsSync(path.join(appRoot, '.git'));
    if (!hasGit) return res.json({ available: false, behind: 0, latest_message: '', latest_sha: '' });
    try {
        await runCmdAsync('git', ['fetch', 'origin', APP_GITHUB_BRANCH], appRoot);
        const { stdout: cntStr } = await runCmdAsync('git', ['rev-list', '--count', `HEAD..origin/${APP_GITHUB_BRANCH}`], appRoot);
        const behind = parseInt(cntStr || '0', 10) || 0;
        let latest_message = '', latest_sha = '';
        if (behind > 0) {
            const { stdout: msgStr } = await runCmdAsync('git', ['log', '-1', '--pretty=%s', `origin/${APP_GITHUB_BRANCH}`], appRoot);
            const { stdout: shaStr } = await runCmdAsync('git', ['rev-parse', '--short', `origin/${APP_GITHUB_BRANCH}`], appRoot);
            latest_message = msgStr || '';
            latest_sha = shaStr || '';
        }
        res.json({ available: behind > 0, behind, latest_message, latest_sha });
    } catch {
        res.json({ available: false, behind: 0, latest_message: '', latest_sha: '' });
    }
});

app.post('/api/system/update-app', async (req, res) => {
    const appRoot = path.join(__dirname, '..');
    const hasGit = fs.existsSync(path.join(appRoot, '.git'));
    try {
        let method = 'git';
        let output = '';
        let updated = false;
        let restartNeeded = false;

        if (hasGit) {
            try {
                const { stdout } = await runCmdAsync('git', ['pull', '--ff-only', 'origin', APP_GITHUB_BRANCH], appRoot);
                output = stdout || 'Already up to date.';
                updated = !/already up to date/i.test(output);
                restartNeeded = updated && /(src\/|package\.json)/i.test(output);
            } catch (gitErr) {
                if (!/not recognized|enoent/i.test(gitErr.message)) throw gitErr;
                method = 'zip';
            }
        } else {
            method = 'zip';
        }

        if (method === 'zip') {
            const zipUrl = `https://github.com/${APP_GITHUB_REPO}/archive/refs/heads/${APP_GITHUB_BRANCH}.zip`;
            const tmpDir = path.join(os.tmpdir(), `skm-update-${Date.now()}`);
            const psScript = `
                $ErrorActionPreference = 'Stop'
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                New-Item -ItemType Directory -Force -Path '${tmpDir.replace(/'/g, "''")}' | Out-Null
                $zipFile = Join-Path '${tmpDir.replace(/'/g, "''")}' 'main.zip'
                Invoke-WebRequest -UseBasicParsing -Uri '${zipUrl}' -OutFile $zipFile -TimeoutSec 60
                Expand-Archive -Path $zipFile -DestinationPath '${tmpDir.replace(/'/g, "''")}' -Force
                $srcRoot = Get-ChildItem '${tmpDir.replace(/'/g, "''")}' -Directory | Select-Object -First 1
                if (-not $srcRoot) { throw 'Extracted folder not found' }
                foreach ($item in @('src','public','Start_Pharmacy.bat','Start_Pharmacy.ps1','package.json','README.md')) {
                    $p = Join-Path $srcRoot.FullName $item
                    if (Test-Path $p) { Copy-Item -Path $p -Destination '${appRoot.replace(/'/g, "''")}' -Recurse -Force }
                }
                Remove-Item -Path '${tmpDir.replace(/'/g, "''")}' -Recurse -Force -ErrorAction SilentlyContinue
            `;
            await runCmdAsync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', psScript], appRoot);
            output = 'Downloaded and applied latest code from GitHub.';
            updated = true;
            restartNeeded = true;
        }

        res.json({ ok: true, method, updated, restartNeeded, output });

        if (restartNeeded) {
            setTimeout(() => {
                try {
                    const { spawn } = require('child_process');
                    const child = spawn(process.execPath, [path.join(appRoot, 'src', 'server.js')], {
                        cwd: appRoot,
                        detached: true,
                        stdio: 'ignore',
                        windowsHide: true,
                    });
                    child.unref();
                } catch {}
                process.exit(0);
            }, 600);
        }
    } catch (e) {
        res.status(500).json({ error: e.message || 'Failed to update from GitHub' });
    }
});

const PORT = process.env.PORT || 3000;
if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Pharmacy app running at http://localhost:${PORT}`);
        if (fs.existsSync(path.join(waSessionDir, 'session'))) {
            try { startWhatsAppClient(); } catch {}
        }
        const cfg = getSyncConfig();
        if (cfg.auto_startup && cfg.repo && cfg.token) {
            runAutoSync({ pull: true, push: true });
        }
        setInterval(() => {
            runAutoSync({ pull: true, push: true });
        }, 30000).unref();
    });
}
module.exports = app;
