# DomScan SDKs

Public home for the official DomScan API client libraries.

## Official SDKs

| Language | Package | GitHub distribution |
| --- | --- | --- |
| [Node.js / TypeScript](./node) | `@domscan/sdk` | Release tarball |
| [Python](./python) | `domscan-sdk` | Release source archive and wheel |
| [Go](./go) | `github.com/estevecastells/domscan-sdk/go` | Tagged Go module |
| [Ruby](./ruby) | `domscan-sdk` | Release gem |
| [PHP](./php) | `estevecastells/domscan-sdk` | Composer artifact archive |
| [Java](./java) | `net.domscan:domscan-sdk-java` | Release JAR |
| [C#](./csharp) | `DomScan.Sdk` | Release NuGet package |
| [Kotlin](./kotlin) | `net.domscan:domscan-sdk-kotlin` | Release JAR |
| [Swift](./swift) | `DomScan` | Tagged Swift package |
| [Rust](./rust) | `domscan-sdk` | Tagged Git dependency and crate archive |

Package registry publication varies by language. Each language README documents a working GitHub installation path for this release.

## Included Resources

- [API Docs](https://domscan.net/docs)
- [OpenAPI spec](https://domscan.net/v1/openapi.json)
- [Swagger spec](https://domscan.net/v1/swagger.json)
- [Postman collection](https://domscan.net/v1/postman.json)
- [MCP integration](https://domscan.net/mcp-domain-checker)

## Notes

- These SDKs are generated from DomScan's internal API registry and synced into this public repository.
- The public packages currently cover 120 public non-session endpoints across availability, DNS, WHOIS, security, pricing, recipes, and intelligence workflows.
- The committed `manifest/endpoints.json` file is the public endpoint source used to render the generated SDK packages in this repository.
- Run `node scripts/generate-sdks.mjs` after updating the manifest. Continuous integration verifies that generated clients stay current.

## Related DomScan repositories

- **[domscan-mcp](https://github.com/estevecastells/domscan-mcp)** — Hosted MCP server wrapper for Claude, Cursor, VS Code, Codex and other AI agents
- **[domscan-cli](https://github.com/estevecastells/domscan-cli)** — Official command-line client for the DomScan Domain Intelligence API
- **[whois-parser-next](https://github.com/estevecastells/whois-parser-next)** — Community-maintained Ruby WHOIS parser sponsored by DomScan
- **[awesome-domain-intelligence](https://github.com/estevecastells/awesome-domain-intelligence)** — Curated list of tools, APIs and datasets for DNS, WHOIS/RDAP, SSL and brand protection
