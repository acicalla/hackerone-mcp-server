# Changelog

## 0.2.0 — 2026-12-02

Hardening and scope-gate features on top of upstream
`AxiomSec/hackerone-mcp-server` at commit `c14342b`, which was audited and
found free of backdoors or data exfiltration.

### Fixed
- `search_scopes` returned out-of-scope assets with nothing marking them as
  such. It now returns in-scope assets only by default and flags every hit.
- The server did not start on a fresh install: `mcp>=1.2.0` resolved to
  `mcp` 2.x, which removed `mcp.server.fastmcp`. Dependencies are now bounded
  (`mcp>=1.30,<2`) and pinned exactly in `requirements.lock`.
- A tracked `.env` file invited committing a real API token. It is now
  `.env.example`; real credentials live outside the repository.

### Security
- Credentials are only sent to the API origin. A pagination `next` link to
  another host, or to plain HTTP, is refused; redirects are not followed.
- Program handles and report ids are validated before being placed in a URL
  path.
- `.env` in the current working directory is no longer read. Credentials come
  from `H1_ENV_FILE`, `~/.config/hackerone-mcp/env`, or the environment.
- Cache files are written mode 0600 in a 0700 directory.
- Results that contain third-party text carry an explicit untrusted-content
  notice.

### Added
- `scope.py`: default-deny matcher for hosts, URLs, IPs and CIDRs.
- `check_in_scope` tool and `hackerone-mcp check` command (exit 0 / 1 / 2).
- `get_engagement_rules` tool and `hackerone-mcp rules` command.
- `snapshot_engagement_rules` tool and `rules --snapshot`: timestamped,
  SHA-256-hashed evidence of the rules at test time.
- `get_scope_exclusions` tool.
- `H1_SCOPE_TTL` (default 300 s) so scope data is fresher than other cache.
- `H1_EVIDENCE_DIR`.

### Removed
- `get_balance`, `list_earnings`: payment data is not needed for testing.
- `raw_get`: a generic authenticated GET defeats a defined tool surface.
- The unofficial website GraphQL client (with its browser user-agent), and
  the two tools that depended on it (`list_cwe_types`, `search_directory`).
  `search_disclosed_reports` now uses the official `hackers/hacktivity`
  endpoint; `get_program_weaknesses` covers weakness names.

### Changed
- `search_disclosed_reports` takes `page` instead of `from_`, has no `sort`
  parameter, and returns the API's fields as given.
