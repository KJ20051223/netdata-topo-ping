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
assert.doesNotMatch(html, /pal\.pillDef/, 'pal.pillDef typo must not exist');
assert.match(html, /if\s*\(!hashPreviewMode\)\s*try\s*\{\s*localStorage\.setItem/, 'hashPreviewMode must not overwrite localStorage');
assert.match(html, /function trafficAuthHeaders/, 'traffic fetches must attach auth header when admin unlocked');
assert.match(html, /nodeIdSet\.has\(e\.from\)\s*&&\s*nodeIdSet\.has\(e\.to\)\s*&&\s*e\.from\s*!==\s*e\.to/, 'syncDiscoveredProbes must not overwrite valid user-edited edge endpoints');
assert.match(html, /data-swap-edge/, 'edge quick editor must support one-click direction swap');
assert.match(html, /data-allow-private-ips/, 'frontend must expose allowPrivateIps admin toggle');
assert.match(html, /\/api\/probes\/settings/, 'frontend must persist settings via /api/probes/settings');
assert.match(html, /data-edit-agent/, 'agents tab must allow editing machines including parent');
assert.match(html, /data-edit-probe/, 'userping tab must allow editing existing probes');
assert.match(html, /data-move-mini/, 'mini-grid must support touch-friendly manual sorting');
assert.match(html, /function reorderEdgeOrder/, 'mini-grid and editor must share edge reorder logic');
assert.match(html, /item\.staticMs\s*=/, 'normalizeConfig must preserve staticMs');
assert.match(html, /name="staticMs"/, 'static edge form must expose staticMs input');
assert.match(html, /let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;/, 'computeLayout must compute tight bounds from actual node positions');
assert.match(html, /const nw = 138, nh = 54,/, 'computeLayout must use compact mobile vertical card dimensions');
assert.match(html, /function applyPageLayout/, 'frontend must implement applyPageLayout for modular page composition');
assert.match(html, /function setPageEditMode/, 'frontend must expose WYSIWYG page layout edit mode');
assert.match(html, /data-block="workspace"/, 'canvas workspace must be wrapped as a unified rearrangeable block');
assert.match(html, /SAFE_ROLES\s*=\s*new Set\(\['user',\s*'entry',\s*'relay',\s*'relay_exit',\s*'exit'\]\)/, 'SAFE_ROLES must include relay_exit');
assert.match(html, /filterNode\.role === 'relay_exit' \? \[\] : \[activeFilter\]/, 'filtering a relay_exit node must walk upstream only');
assert.match(html, /nodeMap\?\.get\(u\)\?\.role === 'relay_exit'/, 'enumerateChainRoutes must record relay_exit as a terminal route as well as relay');
console.log('[OK] frontend audit fix assertions passed');
assert.ok(html.includes('getNodeIntraStatus') && html.includes('detectNodeIntraPlan') && html.includes('nf-intra-on') && html.includes('pop-intra-on') && html.includes('node-intra-g'), 'node auto-detect intra-line latency UI must be present');
assert.ok(html.indexOf('let config = loadConfig();') > html.indexOf('const PAGE_BLOCK_IDS ='), 'loadConfig() must run after PAGE_BLOCK_IDS/SAFE_ID_RE to avoid TDZ');
assert.ok(html.includes('cloneInitialFallback') && html.includes('!viewState.fitted && nodes.length'), 'online cold load must not flash 4-node demo template');
assert.ok(html.includes('applySiteBranding') && html.includes('compressLogoFile') && html.includes('id="site-favicon"') && html.includes('id="brand-form"'), 'custom site logo and title branding UI must be present');
assert.ok(html.includes('.edge-g[data-state="warn"].hi .edge-path') && html.includes('.edge-g[data-state="bad"].hi .edge-path'), 'highlighted warn/bad edges must preserve their status color');
assert.ok(html.includes('rttDispState') && html.includes('tcpFailState') && html.includes('lossState') && html.includes('class="pill-loss"'), 'rtt, tcp failure, and icmp loss must be colored independently');
assert.ok(html.includes('window.__PREFETCH') && html.includes('hydrateLiveSnapshot') && html.includes('const PERIOD = 5000'), 'head prefetch, 0ms snapshot hydrate, and 5s low-CPU poll must be present');
assert.ok(html.includes('nodePenalty') && html.indexOf('<g class="layer-pills">') > html.indexOf('<g class="layer-nodes">'), 'edge pills must avoid node boxes and render above node cards');

// 3. Test demo/preview_server.js handles POST /api/probes/topology, bad JSON, bad URI, and hides token/host
const port = 18923;
const srv = spawn(process.execPath, [path.join(ROOT, 'demo', 'preview_server.js')], {
  env: { ...process.env, PORT: String(port), ADMIN_TOKEN: 'secret_demo_tok' },
  stdio: 'pipe'
});
await new Promise(r => setTimeout(r, 400));
try {
  const r0 = await fetch(`http://127.0.0.1:${port}/api/probes`);
  assert.equal(r0.status, 401);
  assert.ok(!(await r0.text()).includes('secret_demo_tok'), '401 must never leak ADMIN_TOKEN');
  const r1 = await fetch(`http://127.0.0.1:${port}/api/probes/topology`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer secret_demo_tok' },
    body: JSON.stringify({ nodes: [{ id: 'a', name: 'A' }], edges: [] })
  });
  assert.equal(r1.status, 200);
  const rAdd = await fetch(`http://127.0.0.1:${port}/api/probes`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer secret_demo_tok' },
    body: JSON.stringify({ key: 'p1', host: '203.0.113.55', port: 54321, name: 'Test' })
  });
  assert.equal(rAdd.status, 200);
  const metaTxt = await (await fetch(`http://127.0.0.1:${port}/api/probes/meta`)).text();
  assert.ok(!metaTxt.includes('203.0.113.55') && !metaTxt.includes('54321'), '/api/probes/meta must not leak host or port');
  const r2 = await fetch(`http://127.0.0.1:${port}/api/probes`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer secret_demo_tok' },
    body: '{invalid json'
  });
  assert.equal(r2.status, 400);
  const rBadUri = await fetch(`http://127.0.0.1:${port}/api/probes/%E0%A4%A`, {
    method: 'DELETE',
    headers: { 'Authorization': 'Bearer secret_demo_tok' }
  });
  assert.equal(rBadUri.status, 400);
  const r3 = await fetch(`http://127.0.0.1:${port}/api/v3/data?contexts=portcheck.status&after=-300`);
  assert.equal(r3.status, 200);
  console.log('[OK] demo/preview_server.js topology POST, meta scrubbing & bad URI tests passed');
} finally {
  srv.kill();
}
