'use strict';
/**
 * billTable.js - layout-independent purchase-bill table handling.
 *
 * A bill photo is read into a "source table": the columns exactly as printed
 * (any number of them, any names) and every row as an array of strings.
 * Nothing is dropped. From that table we
 *   1. map the columns we know (name, batch, qty, rate, ...) to your item fields,
 *   2. keep every other column in item.extra,
 *   3. check the bill's own arithmetic and report rows that do not add up,
 *   4. save the whole table with the purchase so bill history shows it as printed.
 */

// ---------------------------------------------------------------- number helpers
function cleanNumberText(s) {
  return String(s ?? '')
    .replace(/[\u20b9$%]/g, '')
    .replace(/(?<=\d)\s+(?=\d)/g, '')       // "1 868.00" -> "1868.00"
    .replace(/,(?=\d{3}(\D|$))/g, '')       // thousands comma
    .replace(/,/g, '.')
    .trim();
}
function toNumber(s, fallback = null) {
  const t = cleanNumberText(s);
  if (/^[oO0.]+$/.test(t) && t) return 0;   // "ooo" read for 0.00
  const m = /-?\d+(?:\.\d+)?/.exec(t);
  return m ? parseFloat(m[0]) : fallback;
}

// ---------------------------------------------------------------- column roles
const norm = h => String(h || '').toLowerCase().replace(/[^a-z0-9%]/g, '');

/** Decide what a printed header means. Returns a role or null (= keep as extra). */
function roleOf(header, allHeaders = []) {
  const t = norm(header);
  if (!t) return null;
  const hasQtyCol = allHeaders.some(h => /^(qty|pqty|billedqty|qnty)$/.test(norm(h)));
  if (/^(sr|srno|sno|sn|slno|no)$/.test(t)) return 'sr';
  if (/^(particulars?|description|desc|item|itemname|product|productname|productdescription|itemdescription|nameofproduct|nameofitem|nameofmedicine|particularsofgoods|descriptionofgoods|goodsdescription|medicine|medicinename|medname|prodname|drug|name)$/.test(t)) return 'name';
  if (/^(pack|packing|packsize|unit|uom)$/.test(t)) return 'pack';
  if (t === 'quantity') return hasQtyCol ? 'pack' : 'qty';   // "Quantity" is the pack size when a separate "Qty." exists
  if (/^(mfg|mfr|mfgby|comp|company|manufacturer)$/.test(t)) return 'mfg';
  if (/^(hsn|hsncode|hsncd|hsnsac)$/.test(t)) return 'hsn';
  if (/^(batch|batchno|batchnumber|lot|lotno)$/.test(t)) return 'batch';
  if (/^(exp|expiry|expdt|expdate|expirydate)$/.test(t)) return 'exp';
  if (/^(mrp|mrp|price|mrpinr)$/.test(t)) return 'mrp';
  if (/^(rate|prate|purrate|purchaserate|ptr|pts|netrate)$/.test(t)) return 'rate';
  if (/^(qty|pqty|billedqty|qnty|quantityqty)$/.test(t)) return 'qty';
  if (/^(free|freeqty|fqty|fq|sch|scheme)$/.test(t)) return 'free';
  if (/^(dis|disc|discount|disper|discper|dis%|disc%|discount%)$/.test(t)) return 'disc_pct';
  if (/^(disamt|discamt|discountamt|discountamount|disamount|discamount)$/.test(t)) return 'disc_amt';
  if (/^(gst|gst%|gstper|tax%|taxper)$/.test(t)) return 'gst_pct';
  if (/^(gstamt|gstamount|taxamt|taxamount)$/.test(t)) return 'gst_amt';
  if (/^(grossamount|grossamt|gross)$/.test(t)) return 'gross';
  if (/^(netamount|netamt|net)$/.test(t)) return 'net';
  if (/^(amount|amt|total|value|totalamount)$/.test(t)) return 'amount';
  return null;
}

function mapColumns(columns) {
  const map = {};
  columns.forEach((h, i) => {
    const role = roleOf(h, columns);
    if (role && map[role] === undefined) map[role] = i;
  });
  return map;
}

// ---------------------------------------------------------------- table -> items
function parseExpiry(s) {
  const m = /(0?[1-9]|1[0-2])\s*[\/\-.]\s*(20\d{2}|\d{2})\b/.exec(String(s || ''));
  if (!m) return '';
  return `${String(parseInt(m[1], 10)).padStart(2, '0')}/${m[2].slice(-2)}`;
}

/**
 * @param {string[]} columns  headers exactly as printed
 * @param {string[][]} rows   body rows
 * @returns {{items: object[], map: object}}
 */
function tableToItems(columns, rows) {
  const map = mapColumns(columns);
  const cell = (r, role) => (map[role] === undefined ? '' : String(r[map[role]] ?? '').trim());
  const num = (r, role, d = null) => (map[role] === undefined ? d : toNumber(r[map[role]], d));
  const mapped = new Set(Object.values(map));

  const items = [];
  rows.forEach((r, idx) => {
    const name = cell(r, 'name');
    if (!name) return;                                  // footer / blank
    const freeQty = num(r, 'free', 0) || 0;
    let qty = num(r, 'qty', null);
    const gross = num(r, 'gross');
    let rate = num(r, 'rate');
    const amount = num(r, 'amount') ?? num(r, 'net') ?? gross;
    const taxableIdx = columns.findIndex(c => /^taxable/i.test(String(c || '').trim()));
    const taxableVal = taxableIdx >= 0 ? toNumber(r[taxableIdx]) : null;
    // Free-only line item: if Free > 0 and printed Taxable/Amount is explicitly 0, keep Qty = 0 so Amount stays 0.00
    if (freeQty > 0 && ((amount !== null && amount === 0) || (taxableVal !== null && taxableVal === 0))) {
      qty = 0;
    }
    if ((rate === null || rate <= 0) && amount > 0 && qty > 0) rate = +(amount / qty).toFixed(2);

    let discPct = num(r, 'disc_pct');
    const discAmt = num(r, 'disc_amt');
    if ((discPct === null || discPct <= 0) && discAmt > 0) {
      const base = gross > 0 ? gross : (qty || 0) * (rate || 0);
      if (base > 0) discPct = +((discAmt / base) * 100).toFixed(2);
    }

    const missing = [];
    const batch = cell(r, 'batch').replace(/\s+/g, '').toUpperCase();
    const expiry = parseExpiry(cell(r, 'exp'));
    if (qty === null) missing.push('qty');
    if (!batch) missing.push('batch_no');
    if (!expiry) missing.push('expiry');
    const gstPct = num(r, 'gst_pct');
    if (gstPct === null) missing.push('gst_percent');

    // every column that has no field of its own stays with the row, as printed
    const extra = {};
    columns.forEach((h, i) => {
      if (!mapped.has(i) || ['hsn', 'mfg', 'disc_amt', 'gross', 'gst_amt', 'net', 'amount'].includes(
        Object.keys(map).find(k => map[k] === i))) {
        if (String(r[i] ?? '').trim()) extra[h] = String(r[i]).trim();
      }
    });

    items.push({
      source_row: idx + 1,
      name,
      pack: cell(r, 'pack'),
      hsn: cell(r, 'hsn'),
      batch_no: batch,
      expiry,
      qty: qty === null ? (freeQty > 0 ? 0 : 1) : qty,
      free_qty: freeQty,
      mrp: num(r, 'mrp', 0) || 0,
      purchase_rate: rate || 0,
      discount_percent: discPct || 0,
      gst_percent: gstPct,            // null when the bill has no GST column: never invent 12%
      missing,                        // fields the bill did not print - UI should ask, not guess
      extra,
    });
  });
  return { items, map };
}

// ---------------------------------------------------------------- checks
/** Returns a list of {row, problem}. An empty list means the bill adds up. */
function validateTable(columns, rows, printedTotal = null) {
  const map = mapColumns(columns);
  const n = (r, role) => (map[role] === undefined ? null : toNumber(r[map[role]]));
  const problems = [];
  let netSum = 0, netCount = 0;
  const tol = 0.06;

  rows.forEach((r, i) => {
    const row = map.sr !== undefined && /^\d+$/.test(String(r[map.sr]).trim()) ? Number(r[map.sr]) : i + 1;
    const qty = n(r, 'qty'), rate = n(r, 'rate'), gross = n(r, 'gross');
    const dis = n(r, 'disc_amt') ?? 0;
    const net = n(r, 'net') ?? n(r, 'amount');
    const gstAmt = n(r, 'gst_amt') ?? 0;
    if (qty !== null && rate !== null && gross !== null && Math.abs(qty * rate - gross) > tol) {
      problems.push({ row, problem: `qty ${qty} x rate ${rate} = ${(qty * rate).toFixed(2)}, bill shows gross ${gross}` });
    }
    if (gross !== null && net !== null && map.net !== undefined && Math.abs(gross - dis + gstAmt - net) > tol) {
      problems.push({ row, problem: `gross ${gross} - discount ${dis} + GST ${gstAmt} = ${(gross - dis + gstAmt).toFixed(2)}, bill shows net ${net}` });
    }
    // an empty key cell means the reader could not see it - never let that pass as a real value
    for (const role of ['name', 'qty', 'rate', 'mrp', 'net', 'amount', 'gross']) {
      if (map[role] !== undefined && !String(r[map[role]] ?? '').trim()) {
        problems.push({ row, problem: `${columns[map[role]]} is empty - could not be read from the photo` });
      }
    }
    const mrp = n(r, 'mrp');
    if (mrp !== null && rate !== null && rate > mrp + 0.01) {
      problems.push({ row, problem: `rate ${rate} is higher than MRP ${mrp}` });
    }
    if (net !== null) { netSum += net; netCount++; }
  });

  if (map.sr !== undefined) {
    const serials = rows.map(r => parseInt(String(r[map.sr]).trim(), 10)).filter(Number.isFinite);
    for (let k = 1; k < serials.length; k++) {
      if (serials[k] !== serials[k - 1] + 1) problems.push({ row: serials[k], problem: `serial numbers jump from ${serials[k - 1]} to ${serials[k]} - a row may be missing` });
    }
  }
  if (printedTotal !== null && netCount) {
    // bills round the final total, so allow up to Rs 1 difference
    if (Math.abs(netSum - printedTotal) > 1.0) {
      problems.push({ row: null, problem: `rows add up to ${netSum.toFixed(2)} but the bill total is ${printedTotal}` });
    }
  }
  return problems;
}

// ---------------------------------------------------------------- CSV (as printed)
function toCsv(columns, rows) {
  const esc = v => {
    const s = String(v ?? '');
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return [columns, ...rows].map(r => r.map(esc).join(',')).join('\n');
}

// ---------------------------------------------------------------- vision-model prompt
const TABLE_PROMPT = [
  'You are reading a photo of a supplier / distributor purchase bill. Return strict JSON only (no markdown).',
  'Schema: {"supplier_name":"","supplier_bill_no":"","bill_date":"YYYY-MM-DD","printed_total":0,',
  '"columns":["..."],"rows":[["..."]],"footer_rows":[["..."]]}',
  'Rules:',
  '1. "columns" is the table header EXACTLY as printed, left to right, every column, in the bill\'s own words (e.g. "M.R.P", "Dis %", "GST Amt"). Do not rename, merge, drop or add columns. If a header spans two lines, join it with a space.',
  '2. "rows" has one array per printed table row, top to bottom, every row (do not skip any, do not merge two rows). Each array has exactly as many strings as "columns". Copy each cell exactly as printed, including decimals ("109.20", "0.00"), batch numbers and dates. Use "" for an empty cell.',
  '3. Wrapped text inside one cell (e.g. a medicine name on two lines) belongs to that one row.',
  '4. "footer_rows" are total / summary lines printed under the table (same array shape, "" for empty cells). "printed_total" is the bill\'s grand total as a number, or 0 if none is printed.',
  '5. supplier_bill_no is the invoice / bill number printed on the bill (it contains digits), not a state or address. Distinguish digit 0 from letter O in numbers.',
].join('\n');

/** Parse the model's JSON into a clean source table. Throws if the shape is unusable. */
function parseModelTable(raw) {
  let obj = typeof raw === 'string' ? JSON.parse(raw.replace(/^```(?:json)?|```$/g, '').trim()) : raw;
  const columns = (obj.columns || []).map(c => String(c ?? '').trim());
  if (columns.length < 2) throw new Error('No table columns were read from the bill');
  const fit = r => {
    const a = (Array.isArray(r) ? r : []).map(v => String(v ?? '').trim());
    while (a.length < columns.length) a.push('');
    return a.slice(0, columns.length).concat(a.length > columns.length ? [] : []);
  };
  const rows = (obj.rows || []).map(fit).filter(r => r.some(Boolean));
  const footer = (obj.footer_rows || []).map(fit).filter(r => r.some(Boolean));
  return {
    header: {
      supplier_name: String(obj.supplier_name || '').trim(),
      supplier_bill_no: String(obj.supplier_bill_no || '').trim(),
      bill_date: String(obj.bill_date || '').trim(),
    },
    printed_total: Number(obj.printed_total) || null,
    columns, rows, footer,
  };
}

// ---------------------------------------------------------------- bill history storage
function ensureSourceTable(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS purchase_source_tables (
    purchase_id  INTEGER PRIMARY KEY,
    engine       TEXT,
    columns_json TEXT NOT NULL,
    rows_json    TEXT NOT NULL,
    footer_json  TEXT,
    header_json  TEXT,
    warnings_json TEXT,
    created_at   TEXT DEFAULT (datetime('now'))
  )`);
}
function saveSourceTable(db, purchaseId, t) {
  db.prepare(`INSERT OR REPLACE INTO purchase_source_tables
    (purchase_id, engine, columns_json, rows_json, footer_json, header_json, warnings_json)
    VALUES (?,?,?,?,?,?,?)`).run(
    purchaseId, t.engine || '', JSON.stringify(t.columns), JSON.stringify(t.rows),
    JSON.stringify(t.footer || []), JSON.stringify(t.header || {}), JSON.stringify(t.warnings || []));
}
function loadSourceTable(db, purchaseId) {
  const r = db.prepare('SELECT * FROM purchase_source_tables WHERE purchase_id=?').get(purchaseId);
  if (!r) return null;
  return {
    engine: r.engine, columns: JSON.parse(r.columns_json), rows: JSON.parse(r.rows_json),
    footer: JSON.parse(r.footer_json || '[]'), header: JSON.parse(r.header_json || '{}'),
    warnings: JSON.parse(r.warnings_json || '[]'),
  };
}

module.exports = {
  toNumber, roleOf, mapColumns, tableToItems, validateTable, toCsv,
  TABLE_PROMPT, parseModelTable, ensureSourceTable, saveSourceTable, loadSourceTable,
};
