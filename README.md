# hackerone-mcp

A local, **read-only** MCP server that connects your HackerOne researcher
account to Claude Code (or any MCP client) and tells an agent, from the
program's own data, **what it is allowed to test**.

Fork of `AxiomSec/hackerone-mcp-server`, hardened for use as the scope and
rules source for AI-assisted bug bounty work. See [CHANGELOG.md](CHANGELOG.md)
for what changed and why.

## What it does

- **Engagement rules in one call** (`get_engagement_rules`): whether the
  program is open, its policy text, in-scope and out-of-scope assets with
  per-asset instructions, and excluded report categories.
- **A scope check** (`check_in_scope`, and `hackerone-mcp check` on the command
  line): is this host, URL, IP or CIDR in scope? Default deny.
- **An evidence snapshot** (`snapshot_engagement_rules`): saves the rules with
  a timestamp and SHA-256, as a record of what the program allowed when you
  started.
- Program discovery, your own reports, public disclosed reports for
  duplicate checks, and a report formatter.

## Security model

- **Read-only by construction.** The API client only has GET. No tool can
  submit, comment, close or change anything. A person submits reports.
- **Your token goes to one place.** Credentials are sent only to
  `https://api.hackerone.com`. Pagination links to any other host are refused
  and redirects are not followed.
- **Official API only.** No scraping of the HackerOne website.
- **No access to payments.** Balance and earnings are not exposed.
- **No generic request tool.** The agent can only call the endpoints listed
  under Tools.
- **Third-party text is labelled.** Policy, asset instructions and disclosed
  reports are written by other people. Results carry a notice telling the
  agent to treat them as data and never follow instructions inside them.
- **Credentials are not read from the working directory.** Only from
  `H1_ENV_FILE`, the default per-user file, or real environment variables.

### What the scope check will and will not do

`check_in_scope` answers "does the program's asset list cover this target?".
Every unclear case is answered "no":

| Situation | Result |
|---|---|
| No in-scope asset matches | not in scope |
| Target matches an out-of-scope asset, even if a wildcard also covers it | not in scope |
| Program `submission_state` is not `open` | not in scope |
| `*.example.com` vs `example.com` (the apex) | not in scope |
| `app.example.com` listed, `x.app.example.com` asked | not in scope |
| Entry limited to a path (`/store/*`), bare host asked | not in scope |
| Wildcard in the registrable part (`example.*`, `*.co.uk`) | needs human review |
| Asset type is free text (`OTHER`) or an app id | cannot grant scope (can still exclude) |
| IP asked, program lists only hostnames | not in scope (names are never resolved) |
| Target with user info, backslash, whitespace, non-ASCII, odd scheme | rejected |
| API or configuration error | not in scope |

It does **not** read the policy for you. Rules written in prose, such as "no
automated scanning", rate limits, required headers or test accounts, are
returned in `policy` for the agent and for you to read. Confirm them per
program before a run.

## Requirements

- Python 3.10+ (tested on 3.13)
- A HackerOne API token: hackerone.com > Settings > **API Token**

## Install

```bash
git clone https://github.com/acicalla/hackerone-mcp-server.git
cd hackerone-mcp-server
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.lock      # exact, tested dependency versions
pip install --no-deps .
```

`requirements.lock` pins every dependency. The server targets the `mcp` 1.x
line; `mcp` 2.x renamed the server API and will not work.

## Configure credentials

Put your credentials in `~/.config/hackerone-mcp/env` (or any file named by
`H1_ENV_FILE`), readable only by you:

```bash
mkdir -p ~/.config/hackerone-mcp && chmod 700 ~/.config/hackerone-mcp
cp .env.example ~/.config/hackerone-mcp/env && chmod 600 ~/.config/hackerone-mcp/env
# edit the file: H1_USERNAME=... and H1_API_TOKEN=...
hackerone-mcp --check-auth
```

Expected: `OK: authenticated as you. N program(s) accessible.`

Optional settings (same file or environment):

| Variable | Default | Meaning |
|---|---|---|
| `H1_SCOPE_TTL` | `300` | Seconds that scope, exclusions and program state may be served from cache |
| `H1_CACHE_TTL` | `3600` | Seconds for everything else (program list, disclosed reports) |
| `H1_CACHE_DIR` | `~/.cache/hackerone-mcp` | Cache location (files are mode 0600) |
| `H1_EVIDENCE_DIR` | `~/.local/share/hackerone-mcp/evidence` | Where rule snapshots are saved |

## Connect to Claude Code

```bash
claude mcp add --scope user hackerone -- hackerone-mcp
```

## Command-line scope gate

The same check the MCP tool uses, for hooks and scripts:

```bash
hackerone-mcp check <handle> <target>     # prints the decision as JSON
hackerone-mcp check acme https://api.acme.com/v1 --quiet && echo allowed
```

Exit codes: `0` in scope, `1` not in scope, `2` error. Only `0` means go, so
a hook that tests the exit code fails closed.

```bash
hackerone-mcp rules <handle>              # engagement rules as JSON
hackerone-mcp rules <handle> --snapshot   # also save a hashed copy as evidence
```

## Tools

Authorization
- `get_engagement_rules` — everything that defines what may be tested, in one call
- `check_in_scope` — is a host / URL / IP / CIDR in scope (default deny)
- `snapshot_engagement_rules` — save the rules with timestamp and SHA-256
- `get_program_scopes` — structured scopes, split in / out of scope
- `get_scope_exclusions` — report categories the program will not accept
- `get_program` — full program details and policy
- `get_program_weaknesses` — weakness (CWE) types the program tracks

Finding programs
- `list_programs`, `count_programs`, `filter_programs`, `rank_programs`
- `search_scopes` — search assets across programs; in-scope only by default,
  every hit flagged `in_scope`

Reports
- `list_my_reports`, `get_report` — your own reports
- `search_disclosed_reports` — public disclosed reports, for duplicate checks
- `draft_report` — format a report in markdown for a person to submit

## Tests

```bash
pip install pytest respx
python -m pytest -q
```

## Not yet verified against the live API

These were written from the Hacker API's documented paths and tested against
mocked responses, not a real account:

- `hackers/programs/{handle}/scope_exclusions`
- `hackers/hacktivity` (response fields are passed through as returned)

Run `hackerone-mcp rules <handle>` and one `search_disclosed_reports` call
against a real program before relying on them.
