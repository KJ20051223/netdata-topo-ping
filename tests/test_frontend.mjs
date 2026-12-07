import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const html = fs.readFileSync(path.join(ROOT, 'frontend', 'index.html'), 'utf8');

// 1. Validate all inline <script> blocks compile cleanly
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);
assert.ok(scripts.length >= 1, 'Expected inline scripts in frontend/index.html');
scripts.forEach((src, i) => {
  const tmp = path.join(ROOT, `tests/.tmp_script_${i}.js`);
  fs.writeFileSync(tmp, src, 'utf8');
  try { execFileSync(process.execPath, ['--check', tmp], { stdio: 'pipe' }); }
  finally { fs.rmSync(tmp, { force: true }); }
});
console.log(`[OK] frontend/index.html JS syntax check (${scripts.length} blocks)`);

// 2. Verify key audit fixes exist in frontend/index.html
assert.match(html, /item\.warnMs\s*=/, 'normalizeConfig must preserve warnMs');
assert.match(html, /item\.badMs\s*=/, 'normalizeConfig must preserve badMs');
assert.match(html, /sanitizeExportConfig/, 'exportBakedHtml / share URL must sanitize sensitive hosts');
assert.match(html, /hashPreviewMode/, '#cfg= must enter read-only preview mode');
assert.match(html, /pal\.pillGood/, 'renderTopology must use theme palette for pill text');
assert.match(html, /MAX_STEPS\s*=\s*8000/, 'enumerateChainRoutes must cap DFS steps');
assert.match(html, /failW\s*=\s*\(sTo/, 'parseData must compute continuous failure weights');
console.log('[OK] frontend audit fix assertions passed');

// 3. Test demo/preview_server.js handles POST /api/probes/topology & malformed JSON without crashing
const port = 18923;
const srv = spawn(process.execPath, [path.join(ROOT, 'demo', 'preview_server.js')], {
  env: { ...process.env, PORT: String(port), ADMIN_TOKEN: 'testtok' },
  stdio: 'pipe'
});
await new Promise(r => setTimeout(r, 400));
try {
  const r1 = await fetch(`http://127.0.0.1:${port}/api/probes/topology`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer testtok' },
    body: JSON.stringify({ nodes: [{ id: 'a', name: 'A' }], edges: [] })
  });
  assert.equal(r1.status, 200);
  const r2 = await fetch(`http://127.0.0.1:${port}/api/probes`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer testtok' },
    body: '{invalid json'
  });
  assert.equal(r2.status, 400);
  const r3 = await fetch(`http://127.0.0.1:${port}/api/v3/data?contexts=portcheck.status&after=-300`);
  assert.equal(r3.status, 200);
  console.log('[OK] demo/preview_server.js topology POST & malformed JSON test passed');
} finally {
  srv.kill();
}
