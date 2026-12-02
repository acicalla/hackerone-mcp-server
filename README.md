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
- **Bulk import** (`hackerone-mcp sync`): pulls every program your account can
  access and writes each one's valid hosts, restrictions and submission
  requirements to a file, unattended and inside the API rate limits.
- **Submission requirements** (`get_submission_requirements`) and a
  **pre-flight check** (`preflight_report`) for a drafted report.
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
| `H1_PROGRAMS_DIR` | `~/.local/share/hackerone-mcp/programs` | Where `sync` writes per-program files |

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

## Import every program (bulk sync)

```bash
hackerone-mcp sync                      # every open program your account can access
hackerone-mcp sync --select invited     # only programs you joined by invitation
hackerone-mcp sync --select assigned    # invited or bookmarked
hackerone-mcp sync --handles acme,beta  # specific programs
```

Other options: `--select bounty|bookmarked`, `--include-closed`, `--force`,
`--max-age-hours N` (default 24), `--limit N`, `--out DIR`.

It runs to completion on its own. Requests are spaced to HackerOne's
documented limits (600 reads a minute; 50 a minute for structured scopes), so
expect a little over a second per program. A program that fails is recorded
and skipped. Programs synced within the last 24 hours are not fetched again,
so an interrupted run can simply be restarted.

Output, under `H1_PROGRAMS_DIR`:

- `index.json`: one line per program with status, counts and file path.
- `<handle>/requirements.json`, containing:
  - `targets_in_scope`: `hosts`, `wildcards`, `networks`, `path_limited`,
    plus `needs_human_review` (over-broad wildcards) and `non_network_assets`
    (mobile apps, source code and so on)
  - `targets_out_of_scope`: the same lists for excluded assets
  - `reportable_assets`: each in-scope asset with its `structured_scope_id`,
    bounty eligibility, `max_severity` and the program's instruction text
  - `not_accepted`: out-of-scope assets and excluded report categories
  - `accepted_weaknesses`: the weakness types the program recognises
  - `policy`: the full policy text
  - `program_flags` and `your_history`

These files are a planning snapshot. Before sending traffic, use
`check_in_scope` or `hackerone-mcp check`, which read current scope.

## Watch for new programs and new assets (scheduled)

```bash
hackerone-mcp watch            # run from cron or a systemd timer
```

Each run compares your accessible programs with the previous run and reports:

- **New programs** that appeared in your list (newly public, or private ones
  whose invitation you accepted).
- **Reopened programs** that went from paused or closed to open.
- **Recently launched** programs (`started_accepting_at` within `--new-days`,
  default 14).
- **New assets** added to existing programs since the last run. Fresh scope
  on an old program is as untested as a new program.

Anything new is synced immediately, so its `requirements.json` is on disk.
Results go to `H1_PROGRAMS_DIR/watch/<timestamp>.json` and `watch/latest.json`;
the `get_new_programs` tool returns the latest. The first run only records a
baseline.

Options: `--scope-watch all|assigned|none`, `--new-days N`, `--no-sync`,
`--quiet` (print only when something is new).

Example crontab entry, every six hours:

```
17 */6 * * * H1_ENV_FILE=$HOME/.config/hackerone-mcp/env $HOME/.local/bin/hackerone-mcp watch --quiet >> $HOME/bb/logs/watch.log 2>&1
```

Set `H1_NOTIFY_WEBHOOK` to an `https://` Slack or Discord webhook to be pinged
when something is new. Private program names are confidential, so the ping
counts them without naming them. The webhook call carries no HackerOne
credentials.

**About enrolling.** The Hacker API has no enroll or accept-invitation
action. Public programs need none: once open, you can test and report.
Private programs require accepting the invitation on hackerone.com, after
which the next watch run picks them up.

## Check what has already been reported

`get_prior_reports <handle>` returns, for one program:

- resolved reports listed on hacktivity, including undisclosed ones (weakness
  class, severity and bounty are visible; details are not),
- counts by weakness and by severity, so heavily reported bug classes stand
  out before any testing time is spent,
- your own reports on that program and their states.

`preflight_report` uses the same data: it lists resolved reports in the same
weakness class and warns if you already filed one there.

What it cannot show: other researchers' reports that are still open, or that
a program keeps off hacktivity. No API exposes those, so a duplicate is always
possible. Being early on new programs and new assets is the practical defence.

## Tools

Authorization
- `get_engagement_rules` — everything that defines what may be tested, in one call
- `check_in_scope` — is a host / URL / IP / CIDR in scope (default deny)
- `snapshot_engagement_rules` — save the rules with timestamp and SHA-256
- `get_submission_requirements` — what a report must satisfy: reportable
  assets and ids, severity caps, excluded categories, accepted weaknesses,
  required fields, policy
- `preflight_report` — check a drafted report against those requirements;
  returns `ready`, `blockers`, `warnings`, the ids to file under, and public
  reports that may be duplicates
- `get_core_ineligible_findings` — HackerOne's platform-wide do-not-hunt
  list (see below)
- `get_program_scopes` — structured scopes, split in / out of scope
- `get_scope_exclusions` — report categories the program will not accept
- `get_program` — full program details and policy
- `get_program_weaknesses` — weakness (CWE) types the program tracks

Finding programs
- `list_programs`, `count_programs`, `filter_programs`, `rank_programs`
- `search_scopes` — search assets across programs; in-scope only by default,
  every hit flagged `in_scope`

Reports
- `get_prior_reports` — what is already known to be reported on a program
- `get_new_programs` — the latest scheduled watch result
- `list_my_reports`, `get_report` — your own reports
- `search_disclosed_reports` — public disclosed reports, for duplicate checks
- `draft_report` — format a report in markdown for a person to submit

## Core Ineligible Findings (do-not-hunt list)

HackerOne publishes a platform-wide list of finding types that bug bounty
and VDP programs do not accept by default. The API does not provide it, so a
summary is bundled in `src/hackerone_mcp/core_ineligible.py`, from
https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings
(article last updated 2025-05-19; summarised 2026-12-02).

- It is included in every `get_submission_requirements` result and every
  synced `requirements.json`, under `not_accepted.platform_core_ineligible`.
- Three groups are `do_not_hunt`: do not spend testing effort on them; they
  are reportable only with a working exploit that shows real impact.
- One group is `never_attempt`: denial of service, social engineering,
  disruptive actions against real users, physical attacks.
- `preflight_report` flags a draft whose title or weakness looks like one of
  these. That is a keyword match, so it warns rather than decides, except for
  the `never_attempt` group, which blocks.
- A program's policy overrides the list in either direction. Re-check the
  article occasionally, since this copy does not update itself.

## Tests

```bash
pip install pytest respx
python -m pytest -q
```

## API coverage

Checked against the Hacker API documentation at https://api.hackerone.com/
on 2026-12-02.

| Hacker API endpoint | Here |
|---|---|
| `GET /hackers/programs` | `list_programs`, `count_programs`, `filter_programs`, `rank_programs`, `sync` |
| `GET /hackers/programs/{handle}` | `get_program`, `get_engagement_rules` |
| `GET /hackers/programs/{handle}/structured_scopes` | `get_program_scopes`, `check_in_scope`, `search_scopes` |
| `GET /hackers/programs/{handle}/scope_exclusions` | `get_scope_exclusions`, `get_engagement_rules` |
| `GET /hackers/programs/{handle}/weaknesses` | `get_program_weaknesses`, `get_submission_requirements` |
| `GET /hackers/hacktivity` | `search_disclosed_reports`, `get_prior_reports`, `preflight_report` |
| `GET /hackers/me/reports`, `GET /hackers/reports/{id}` | `list_my_reports`, `get_report`, `get_prior_reports` |
| `GET /hackers/payments/balance`, `/earnings`, `/payouts` | Left out on purpose (financial data) |
| `POST /hackers/reports` | Left out on purpose (a person submits) |
| `/hackers/report_intents` (create, read, update, delete, submit, attachments) | Left out on purpose (writes to your account) |

The Hacker API has no endpoint for HackerOne Pentest engagements or for
pending invitations. Private programs you have joined appear in the program
list and can be selected with `--select invited`.

The Customer API in the same documentation (`/customer-resources`) is for
organizations that run programs and uses a different kind of token. A
researcher account cannot use it.

Everything here has been tested against mocked responses built from that
documentation, not against a live account. Run `hackerone-mcp --check-auth`
and `hackerone-mcp sync --limit 3` with your token before relying on it.
