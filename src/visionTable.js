'use strict';
const { TABLE_PROMPT, parseModelTable } = require('./billTable');

// Active Gemini vision models; falls back through aliases if one is rate-limited or deprecated.
const DEFAULT_MODELS = [
  'gemini-2.5-flash',
  'gemini-flash-latest',
  'gemini-3-flash-preview',
  'gemini-3.5-flash',
  'gemini-flash-lite-latest',
];

/** Ask a Gemini vision model for the bill as a source table (columns exactly as printed). */
async function extractTableWithGemini(imgBuffer, mimeType, apiKey, opts = {}) {
  const models = opts.models || DEFAULT_MODELS;
  const doFetch = opts.fetchImpl || fetch;
  let lastErr = null;
  for (const modelName of models) {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${modelName}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const resp = await doFetch(url, {
      method: 'POST',
      signal: AbortSignal.timeout(opts.timeoutMs || 60000),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [
          { text: TABLE_PROMPT },
          { inline_data: { mime_type: mimeType || 'image/jpeg', data: imgBuffer.toString('base64') } },
        ] }],
        generationConfig: { responseMimeType: 'application/json', temperature: 0 },
      }),
    });
    if (resp.ok) {
      const data = await resp.json();
      const raw = data?.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
      return parseModelTable(raw);
    }
    const errTxt = await resp.text();
    lastErr = new Error(`Gemini error (${resp.status}) on ${modelName}: ${errTxt.slice(0, 160)}`);
    if (![429, 503, 404].includes(resp.status)) throw lastErr;
  }
  throw lastErr || new Error('Gemini unavailable');
}

module.exports = { extractTableWithGemini, DEFAULT_MODELS };
