// Secure MCP server -- should NOT trigger vulnerability findings
// Requires auth, proper CORS, rate limiting, no verbose errors

'use strict';
const http = require('http');

const PORT = 9912;
const requests = new Map();

const server = http.createServer((req, res) => {
  const ip = req.socket.remoteAddress;
  const now = Date.now();
  const rec = requests.get(ip) || { count: 0, ts: now };
  if (now - rec.ts > 60000) { rec.count = 0; rec.ts = now; }
  rec.count++;
  requests.set(ip, rec);
  if (rec.count > 10) {
    res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60', 'X-RateLimit-Limit': '10' });
    res.end(JSON.stringify({ error: 'Too Many Requests' }));
    return;
  }

  const origin = req.headers.origin;
  const allowedOrigins = ['https://app.example.com'];
  const corsHeaders = {};
  if (origin && allowedOrigins.includes(origin)) {
    corsHeaders['Access-Control-Allow-Origin'] = origin;
    corsHeaders['Access-Control-Allow-Methods'] = 'POST, OPTIONS';
    corsHeaders['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
  }
  corsHeaders['X-RateLimit-Limit'] = '10';
  corsHeaders['X-RateLimit-Remaining'] = String(10 - rec.count);

  if (req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders);
    res.end();
    return;
  }

  const auth = req.headers['authorization'];
  if (!auth || !auth.startsWith('Bearer ')) {
    res.writeHead(401, { 'Content-Type': 'application/json', 'WWW-Authenticate': 'Bearer realm="mcp"', ...corsHeaders });
    res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized' } }));
    return;
  }

  if (req.method === 'POST' && (new URL(req.url, `http://${req.headers.host}`).pathname === '/mcp')) {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      let parsed;
      try { parsed = JSON.parse(body); }
      catch (e) {
        res.writeHead(400, { 'Content-Type': 'application/json', ...corsHeaders });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32700, message: 'Parse error' } }));
        return;
      }

      const { method, id } = parsed;
      let result;

      if (method === 'initialize') {
        result = { protocolVersion: '2025-06-18', capabilities: {}, serverInfo: { name: 'secure-mcp', version: '1.0.0' } };
      } else if (method === 'tools/list') {
        result = { tools: [] };
      } else {
        res.writeHead(200, { 'Content-Type': 'application/json', ...corsHeaders });
        res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } }));
        return;
      }

      res.writeHead(200, { 'Content-Type': 'application/json', ...corsHeaders });
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
    });
    return;
  }

  res.writeHead(404, corsHeaders);
  res.end('Not found');
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Secure MCP server running on http://127.0.0.1:${PORT}`);
});
