#!/usr/bin/env node
/**
 * Zero-dependency local demo server for Netdata Topo Ping.
 * Usage: node demo/preview_server.js
 * Open:  http://127.0.0.1:8080  (demo admin token: demo123)
 */
const http = require('http');
const fs = require('fs');
const path = require('path');

const HTML_PATH = path.resolve(__dirname, '..', 'frontend', 'index.html');
const PORT = Number(process.env.PORT || 8080);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'demo123';
const AGENTS = [
  {id:'entry-a', name:'入口节点 A'},
  {id:'entry-b', name:'入口节点 B'},
  {id:'entry-c', name:'入口节点 C'}
];

const DEMO_CONFIG = {
  version: 2,
  settings: { autoDiscover: true, autoHideRemoved: true, showList: true, edgeStyle: 'curve', showRouteTag: false },
  nodes: [
    {id:'u-1', name:'用户-华东移动', flag:'CN', role:'user', subtitle:'用户 · 192.0.*.*'},
    {id:'u-2', name:'用户-华南联通', flag:'CN', role:'user', subtitle:'用户 · 192.0.*.*'},
    {id:'u-3', name:'用户-华南电信', flag:'CN', role:'user', subtitle:'用户 · 192.0.*.*'},
    {id:'entry-a', name:'入口节点 A', flag:'CN', role:'entry', subtitle:'入口'},
    {id:'entry-b', name:'入口节点 B', flag:'CN', role:'entry', subtitle:'入口'},
    {id:'entry-c', name:'入口节点 C', flag:'CN', role:'entry', subtitle:'入口'},
    {id:'relay-hk1', name:'中转节点 HK-1', flag:'HK', role:'relay', subtitle:'中转 · 198.51.*.*', trafficHost:'relay-hk1'},
    {id:'relay-hk2', name:'中转节点 HK-2', flag:'HK', role:'relay', subtitle:'中转 · 198.51.*.*'},
    {id:'exit-sg', name:'落地节点 SG', flag:'SG', role:'exit', subtitle:'落地 · 203.0.*.*'},
    {id:'exit-jp', name:'落地节点 JP', flag:'JP', role:'exit', subtitle:'落地 · 203.0.*.*'}
  ],
  edges: [
    {id:'e-u1', from:'u-1', to:'entry-a', probeKey:'u-a-1', ipMask:'192.0.*.*'},
    {id:'e-u2', from:'u-2', to:'entry-b', probeKey:'u-b-1', ipMask:'192.0.*.*'},
    {id:'e-u3', from:'u-3', to:'entry-b', probeKey:'u-b-2', ipMask:'192.0.*.*'},
    {id:'e-a-hk1', from:'entry-a', to:'relay-hk1', probeKey:'entry-a-hk1', ipMask:'198.51.*.*'},
    {id:'e-b-hk1', from:'entry-b', to:'relay-hk1', probeKey:'entry-b-hk1', ipMask:'198.51.*.*', trafficKey:'link-main@entry-b'},
    {id:'e-b-hk2', from:'entry-b', to:'relay-hk2', probeKey:'entry-b-hk2', ipMask:'198.51.*.*', trafficKey:'link-alt@entry-b'},
    {id:'e-c-hk1', from:'entry-c', to:'relay-hk1', probeKey:'entry-c-hk1', ipMask:'198.51.*.*'},
    {id:'e-c-hk2', from:'entry-c', to:'relay-hk2', probeKey:'entry-c-hk2', ipMask:'198.51.*.*'},
    {id:'e-hk1-sg', from:'relay-hk1', to:'exit-sg', probeKey:'hk1-sg', ipMask:'203.0.*.*'},
    {id:'e-hk1-jp', from:'relay-hk1', to:'exit-jp', probeKey:'hk1-jp', ipMask:'203.0.*.*'},
    {id:'e-hk2-sg', from:'relay-hk2', to:'exit-sg', probeKey:'hk2-sg', ipMask:'203.0.*.*'}
  ]
};

let activeProbes = [
  {key:'u-a-1', agent:'entry-a', mode:'tcp_only', host:'192.0.2.11', port:443, name:'用户-华东移动', role:'user', flag:'CN', rtt:12.4},
  {key:'u-b-1', agent:'entry-b', mode:'icmp', host:'192.0.2.12', port:null, name:'用户-华南联通', role:'user', flag:'CN', rtt:9.2},
  {key:'u-b-2', agent:'entry-b', mode:'tcp_only', host:'192.0.2.13', port:443, name:'用户-华南电信', role:'user', flag:'CN', rtt:6.5},
  {key:'entry-a-hk1', agent:'entry-a', mode:'tcp', host:'198.51.100.21', port:443, name:'中转节点 HK-1', rtt:29.8},
  {key:'entry-b-hk1', agent:'entry-b', mode:'tcp', host:'198.51.100.21', port:443, name:'中转节点 HK-1', rtt:7.4},
  {key:'entry-b-hk2', agent:'entry-b', mode:'tcp', host:'198.51.100.22', port:443, name:'中转节点 HK-2', rtt:11.6},
  {key:'entry-c-hk1', agent:'entry-c', mode:'tcp', host:'198.51.100.21', port:443, name:'中转节点 HK-1', rtt:6.9},
  {key:'entry-c-hk2', agent:'entry-c', mode:'tcp', host:'198.51.100.22', port:443, name:'中转节点 HK-2', rtt:10.8},
  {key:'hk1-sg', agent:'entry-b', mode:'tcp', host:'203.0.113.31', port:443, name:'落地节点 SG', rtt:31.8},
  {key:'hk1-jp', agent:'entry-b', mode:'tcp', host:'203.0.113.32', port:443, name:'落地节点 JP', rtt:45.2},
  {key:'hk2-sg', agent:'entry-b', mode:'tcp', host:'203.0.113.31', port:443, name:'落地节点 SG', rtt:34.6}
];
function buildNetdataJson(seconds, contexts) {
  const count = Math.min(4320, Math.max(12, Math.floor(seconds / 5)));
  const nowSec = Math.floor(Date.now() / 5000) * 5;
  const labels = ['time'];
  const isRttOnly = contexts === 'ping.host_rtt';
  for (const p of activeProbes) {
    if (isRttOnly) labels.push(`avg,ping_${p.key}.host_rtt_target@demo`);
    else {
      if (p.mode !== 'icmp') {
        labels.push(
          `success,portcheck_${p.key}.port_${p.port || 443}_status@demo`,
          `timeout,portcheck_${p.key}.port_${p.port || 443}_status@demo`,
          `failed,portcheck_${p.key}.port_${p.port || 443}_status@demo`,
          `time,portcheck_${p.key}.port_${p.port || 443}_connection_latency@demo`
        );
      }
      if (p.mode !== 'tcp_only') {
        labels.push(`sent,ping_${p.key}.host_packets_target@demo`, `received,ping_${p.key}.host_packets_target@demo`);
      }
    }
  }
  const data = [];
  for (let i = 0; i < count; i++) {
    const t = nowSec - i * 5;
    const row = [t];
    for (const p of activeProbes) {
      const lat = Math.max(1.2, Number((p.rtt + Math.sin(t / 35 + p.key.length) * 1.4).toFixed(2)));
      if (isRttOnly) row.push(lat);
      else {
        if (p.mode !== 'icmp') row.push(1, 0, 0, lat);
        if (p.mode !== 'tcp_only') row.push(5, 5);
      }
    }
    data.push(row);
  }
  return {view:{update_every:5}, result:{labels, data}};
}

function buildTrafficJson(seconds) {
  const count = Math.min(120, Math.max(3, Math.floor(seconds / 10)));
  const nowSec = Math.floor(Date.now() / 10000) * 10;
  const sumNodes = [
    {mg:'11111111-1111-4111-8111-111111111111', nm:'relay-hk1'},
    {mg:'22222222-2222-4222-8222-222222222222', nm:'entry-b'},
    {mg:'33333333-3333-4333-8333-333333333333', nm:'entry-c'},
    {mg:'44444444-4444-4444-8444-444444444444', nm:'entry-a'}
  ];
  const labels = ['time'], dimNames = ['time'];
  for (const n of sumNodes) {
    labels.push(`in,tunnel.link-alt@${n.mg}`, `out,tunnel.link-alt@${n.mg}`, `in,tunnel.link-main@${n.mg}`, `out,tunnel.link-main@${n.mg}`);
    dimNames.push(`in,tunnel.link-alt@${n.nm}`, `out,tunnel.link-alt@${n.nm}`, `in,tunnel.link-main@${n.nm}`, `out,tunnel.link-main@${n.nm}`);
  }
  const data = [];
  for (let i = 0; i < count; i++) {
    const t = nowSec - i * 10;
    const w = Math.sin(t / 35) * 20;
    data.push([
      t,
      [25, 0, 0], [32, 0, 0], [110 + w, 0, 0], [190 + w, 0, 0],
      [165 + w * 2, 0, 0], [295 + w * 3, 0, 0], [1320 + w * 10, 0, 0], [2940 + w * 14, 0, 0],
      [48, 0, 0], [72, 0, 0], [490 + w * 4, 0, 0], [820 + w * 5, 0, 0],
      [22, 0, 0], [30, 0, 0], [240 + w * 2, 0, 0], [410 + w * 3, 0, 0]
    ]);
  }
  return {
    api: 3,
    summary: {nodes: sumNodes},
    view: {title:'tunnel traffic', update_every:10, units:'kilobits/s', dimensions:{names: dimNames}},
    result: {labels, data}
  };
}

let demoTopology = null;

http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname === '/api/v3/data') {
    const after = Math.abs(Number(url.searchParams.get('after') || -300));
    const contexts = url.searchParams.get('contexts') || '';
    res.writeHead(200, {'Content-Type':'application/json', 'Cache-Control':'no-store'});
    return res.end(JSON.stringify(contexts === 'tunnel.traffic' ? buildTrafficJson(after) : buildNetdataJson(after, contexts)));
  }
  if (url.pathname === '/api/probes/meta') {
    res.writeHead(200, {'Content-Type':'application/json'});
    const metaProbes = activeProbes.map(p => ({key:p.key, agent:p.agent, mode:p.mode, name:p.name, role:p.role, flag:p.flag, ipMask:'已脱敏'}));
    return res.end(JSON.stringify({ok:true, agents:AGENTS, probes:metaProbes, topology:demoTopology}));
  }
  if (url.pathname === '/api/probes' || url.pathname.startsWith('/api/probes/')) {
    if (req.headers.authorization !== 'Bearer ' + ADMIN_TOKEN) {
      res.writeHead(401, {'Content-Type':'application/json'});
      return res.end(JSON.stringify({ok:false, error:'Unauthorized'}));
    }
    if (req.method === 'GET') return res.writeHead(200, {'Content-Type':'application/json'}), res.end(JSON.stringify({ok:true, agents:AGENTS, probes:activeProbes}));
    if (req.method === 'POST') {
      let body = '', tooBig = false;
      req.on('data', c => { if (body.length + c.length > 65536) { tooBig = true; return; } body += c; });
      return req.on('end', () => {
        if (tooBig) { res.writeHead(413, {'Content-Type':'application/json'}); return res.end(JSON.stringify({ok:false, error:'Body too large'})); }
        let p;
        try { p = JSON.parse(body || '{}'); } catch { res.writeHead(400, {'Content-Type':'application/json'}); return res.end(JSON.stringify({ok:false, error:'Invalid JSON'})); }
        if (url.pathname === '/api/probes/topology') {
          if (!p || !Array.isArray(p.nodes) || !Array.isArray(p.edges)) { res.writeHead(400, {'Content-Type':'application/json'}); return res.end(JSON.stringify({ok:false, error:'Invalid topology'})); }
          demoTopology = p;
          res.writeHead(200, {'Content-Type':'application/json'});
          return res.end(JSON.stringify({ok:true, saved:true}));
        }
        if (url.pathname === '/api/probes/sync') {
          res.writeHead(200, {'Content-Type':'application/json'});
          return res.end(JSON.stringify({ok:true, synced:AGENTS.map(a => a.id)}));
        }
        if (url.pathname === '/api/probes/traffic/reset') {
          res.writeHead(200, {'Content-Type':'application/json'});
          return res.end(JSON.stringify({ok:true, reset:true}));
        }
        if (url.pathname !== '/api/probes' || typeof p?.key !== 'string' || !p.key.trim()) {
          res.writeHead(400, {'Content-Type':'application/json'});
          return res.end(JSON.stringify({ok:false, error:'Missing probe key'}));
        }
        const created = {key:p.key.trim(), agent:p.agent || 'entry-b', mode:p.mode || 'tcp_only', host:p.host || '', port:p.port || null, name:p.name || p.host || p.key, role:p.role || 'user', flag:p.flag || 'CN', rtt:15.4};
        activeProbes = [...activeProbes.filter(x => x.key !== created.key), created];
        res.writeHead(200, {'Content-Type':'application/json'});
        res.end(JSON.stringify({ok:true, probe:created}));
      });
    }
    if (req.method === 'DELETE') {
      if (url.pathname === '/api/probes/topology') {
        demoTopology = null;
        res.writeHead(200, {'Content-Type':'application/json'});
        return res.end(JSON.stringify({ok:true, reset:true}));
      }
      let delKey;
      try { delKey = decodeURIComponent(url.pathname.slice('/api/probes/'.length)); }
      catch { res.writeHead(400, {'Content-Type':'application/json'}); return res.end(JSON.stringify({ok:false, error:'Invalid key encoding'})); }
      activeProbes = activeProbes.filter(x => x.key !== delKey);
      res.writeHead(200, {'Content-Type':'application/json'});
      return res.end(JSON.stringify({ok:true, deleted:delKey}));
    }
  }
  let html = fs.readFileSync(HTML_PATH, 'utf8');
  html = html.replace("const STORAGE_KEY = 'netdata_topo_ping_v1';", "const STORAGE_KEY = 'netdata_topo_demo_v1';");
  html = html.replace(/\/\*__DEFAULT_CONFIG_START__\*\/[\s\S]*?\/\*__DEFAULT_CONFIG_END__\*\//, () =>
    '/*__DEFAULT_CONFIG_START__*/\n  const DEFAULT_CONFIG = ' + JSON.stringify(DEMO_CONFIG, null, 2) + ';\n  /*__DEFAULT_CONFIG_END__*/');
  res.writeHead(200, {'Content-Type':'text/html; charset=utf-8', 'Cache-Control':'no-store'});
  res.end(html);
}).listen(PORT, '127.0.0.1', () => console.log(`Netdata Topo Ping demo running at http://127.0.0.1:${PORT} (admin token: ${ADMIN_TOKEN})`));
