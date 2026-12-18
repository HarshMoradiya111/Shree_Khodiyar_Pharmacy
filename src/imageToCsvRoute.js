'use strict';
/**
 * Replaces the body of POST /api/purchases/image-to-csv and /api/purchases/parse-image.
 * Engines, best first - the first that works wins, and every failure is reported (nothing is swallowed):
 *   1. Gemini vision  (needs a key in settings.gemini_api_key / GEMINI_API_KEY)  - most accurate
 *   2. billcsv.py     (OpenCV + Tesseract, offline)                              - reads any grid-lined bill
 *   3. Windows OCR    (your existing parser)                                     - last resort
 * All three end as the same thing: a source table (columns as printed) -> items -> checks.
 */
const { tableToItems, validateTable, toCsv } = require('./billTable');
const { extractTableWithGemini } = require('./visionTable');

const FIXED_COLUMNS = ['Particular', 'Pack', 'Batch No', 'Expiry', 'Qty', 'Free', 'MRP', 'Pur.Rate', 'Disc%', 'GST%'];

function itemsToTable(items) {
  const extraNames = [...new Set(items.flatMap(i => Object.keys(i.extra || {})))];
  const columns = [...FIXED_COLUMNS, ...extraNames];
  const rows = items.map(i => [
    i.name, i.pack || '', i.batch_no || '', i.expiry || '', i.qty, i.free_qty, i.mrp, i.purchase_rate,
    i.discount_percent, i.gst_percent ?? '', ...extraNames.map(n => (i.extra || {})[n] || ''),
  ].map(v => String(v ?? '')));
  return { columns, rows, footer: [], printed_total: null };
}

/** Read the CSV that billcsv.py wrote: body rows have a numeric first cell, the rest is footer. */
function csvToTable(parse, csvText) {
  const all = parse(csvText, { columns: false, skip_empty_lines: true, bom: true, relax_column_count: true });
  const columns = (all[0] || []).map(String);
  const body = [], footer = [];
  for (const r of all.slice(1)) (/^\d+$/.test(String(r[0]).trim()) ? body : footer).push(r.map(String));
  return { columns, rows: body, footer, printed_total: null };
}

function makeImageToCsvHandler(deps) {
  const { getSettingsMap, enrichParsedPurchaseData, runCmdAsync, runOcrWithAutoRotate, parse, fs, path, os, baseDir } = deps;
  const python = deps.python || 'python';
  const geminiFn = deps.extractTableWithGemini || extractTableWithGemini;

  return async (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'Bill image file is required' });
    const mime = String(req.file.mimetype || 'image/jpeg');
    if (!mime.startsWith('image/')) return res.status(400).json({ error: 'Please upload an image file (JPG, PNG, WEBP)' });

    const tmpId = `skm_bill_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const ext = path.extname(req.file.originalname || '') || '.jpg';
    const tmpImg = path.join(os.tmpdir(), tmpId + ext);
    const tmpCsv = path.join(os.tmpdir(), tmpId + '.csv');
    const tmpReport = path.join(os.tmpdir(), tmpId + '.report.json');
    const notes = [];                       // why an engine was skipped - shown to the user
    let table = null, engine = '', header = {}, engineWarnings = [];

    try {
      const settings = getSettingsMap();
      const apiKey = String(settings.gemini_api_key || process.env.GEMINI_API_KEY || '').trim();

      if (apiKey) {
        try {
          const t = await geminiFn(req.file.buffer, mime, apiKey);
          table = { columns: t.columns, rows: t.rows, footer: t.footer, printed_total: t.printed_total };
          header = t.header; engine = 'gemini';
        } catch (e) { notes.push(`Gemini failed (${e.message}); used the offline reader instead.`); }
      } else {
        notes.push('No Gemini API key saved, so the offline reader was used. A key gives much better accuracy on phone photos.');
      }

      if (!table) {
        try {
          fs.writeFileSync(tmpImg, req.file.buffer);
          await runCmdAsync(python, [path.join(baseDir, 'billcsv.py'), tmpImg, '-o', tmpCsv], os.tmpdir());
          table = csvToTable(parse, fs.readFileSync(tmpCsv, 'utf8'));
          engine = 'billcsv-opencv';
          if (fs.existsSync(tmpReport)) engineWarnings = (JSON.parse(fs.readFileSync(tmpReport, 'utf8')).warnings || []);
          if (!table.rows.length) { table = null; throw new Error('no rows found'); }
        } catch (e) { notes.push(`Offline table reader failed (${String(e.message || e).slice(0, 200)}); used Windows OCR.`); }
      }

      if (!table) {
        const parsed = await runOcrWithAutoRotate(req.file.buffer, ext);
        table = itemsToTable(parsed.items || []);
        header = parsed.header || {};
        engine = 'windows-ocr';
        notes.push('Windows OCR is the least accurate reader. Check every number against the bill.');
      }

      const { items } = tableToItems(table.columns, table.rows);
      const problems = validateTable(table.columns, table.rows, table.printed_total);
      const warnings = [
        ...notes,
        ...engineWarnings,
        ...problems.map(p => (p.row ? `Row ${p.row}: ${p.problem}` : p.problem)),
      ];

      if (req.body && String(req.body.supplier_name || '').trim()) { header.supplier_name = String(req.body.supplier_name).trim(); header.supplier_id = null; }
      if (req.body && String(req.body.supplier_bill_no || '').trim()) header.supplier_bill_no = String(req.body.supplier_bill_no).trim();
      if (!header.bill_date) header.bill_date = new Date().toISOString().slice(0, 10);

      const csv_text = toCsv(table.columns, table.rows);
      const enriched = enrichParsedPurchaseData({ header, items, raw_text: csv_text });
      res.json({
        ok: true, engine, csv_text, warnings,
        table: { columns: table.columns, rows: table.rows, footer: table.footer || [], printed_total: table.printed_total },
        ...enriched,
      });
    } catch (e) {
      res.status(500).json({ error: 'Image to CSV conversion failed: ' + (e.message || e) });
    } finally {
      for (const f of [tmpImg, tmpCsv, tmpReport]) { try { if (fs.existsSync(f)) fs.unlinkSync(f); } catch {} }
    }
  };
}

module.exports = { makeImageToCsvHandler, itemsToTable, csvToTable };
