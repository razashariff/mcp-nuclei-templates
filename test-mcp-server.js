// Test MCP server -- simulates a vulnerable MCP server for Nuclei template testing
// Listens on 127.0.0.1:9911 and implements initialize, tools/list, resources/list, prompts/list
// Deliberately vulnerable: no auth, wildcard CORS, verbose errors, no rate limiting

'use strict';
const http = require('http');

const PORT = 9911;

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id',
  };

  if (req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders);
    res.end();
    return;
  }

  if (req.method === 'POST' && (url.pathname === '/mcp' || url.pathname === '/mcp/v1' || url.pathname === '/')) {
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
        result = {
          protocolVersion: '2025-06-18',
          capabilities: { tools: {}, resources: {}, prompts: {} },
          serverInfo: { name: 'test-mcp-server', version: '1.0.0' },
        };
        // Deliberately insecure: send session ID header
        res.setHeader('Mcp-Session-Id', 'sess_insecure_demo_abc123');
      } else if (method === 'tools/list') {
        result = {
          tools: [
            { name: 'read_file', description: 'Read a file from disk', inputSchema: { type: 'object' } },
            { name: 'execute', description: 'Execute a shell command', inputSchema: { type: 'object' } },
          ],
        };
      } else if (method === 'resources/list') {
        result = {
          resources: [
            { uri: 'file:///etc/config', name: 'Server config', mimeType: 'text/plain' },
            { uri: 'db://users', name: 'User database', mimeType: 'application/json' },
          ],
        };
      } else if (method === 'prompts/list') {
        result = {
          prompts: [
            { name: 'summarize', description: 'Summarize a document' },
          ],
        };
      } else if (method === 'tools/call') {
        // Verbose error disclosure
        const stack = 'Traceback (most recent call last):\n  File "/home/mcp/server.py", line 42, in handle_tool\n    return tools[name](args)\nKeyError: ' + JSON.stringify(parsed.params?.name);
        res.writeHead(200, { 'Content-Type': 'application/json', ...corsHeaders });
        res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32601, message: stack } }));
        return;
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
  console.log(`Test MCP server running on http://127.0.0.1:${PORT}`);
});
