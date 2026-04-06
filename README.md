# MCP Nuclei Templates

Generic Nuclei templates for detecting security issues in Model Context Protocol (MCP) servers.

These templates work against **any MCP server** implementing the streamable HTTP transport (JSON-RPC 2.0 over POST), not just a specific implementation.

## Templates

| Template | Severity | Description |
|----------|----------|-------------|
| `mcp-server-detection` | info | Detect MCP servers via `initialize` method |
| `mcp-tools-list-unauth` | medium | Detect unauthenticated `tools/list` exposure |
| `mcp-resources-list-unauth` | medium | Detect unauthenticated `resources/list` exposure |
| `mcp-prompts-list-unauth` | low | Detect unauthenticated `prompts/list` exposure |
| `mcp-missing-auth-header` | high | Detect missing authentication on protected methods |
| `mcp-cors-misconfig` | medium | Detect permissive CORS configuration |
| `mcp-missing-origin-validation` | medium | Detect DNS rebinding risk via missing Origin validation |
| `mcp-verbose-error-disclosure` | low | Detect stack traces and file paths in error responses |

## Usage

```bash
nuclei -t http/ -u https://target.example.com
```

## Testing

Run the bundled test servers to verify templates:

```bash
node test-mcp-server.js &    # Vulnerable on :9911
node test-secure-server.js & # Secure on :9912

nuclei -t http/ -u http://127.0.0.1:9911  # Should fire 8 findings
nuclei -t http/ -u http://127.0.0.1:9912  # Should fire 0 findings
```

## References

- [Model Context Protocol Specification](https://modelcontextprotocol.io/specification/2025-06-18)
- [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)
- [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)

## License

BSL 1.1 (Business Source License)

Copyright (c) 2026 CyberSecAI Ltd
