# BTGoogle

![BTGoogle scope gate in pixel art](docs/assets/cover.png)

**Blue-team scope enforcement for Google Antigravity tool hooks.**

Repository: <https://github.com/renegadecrew/BTGoogle>

An agent that can run commands, fetch URLs, and write files is only as safe as
the boundary you put around it. BTGoogle is a `PreToolUse` hook that enforces a
file-based scope registry and refuses to turn every dotted identifier, file
name, or private lab address into a security prompt.

- No hidden state: authorization lives in Markdown files you can review and diff.
- No network calls: the gate is pure text matching.
- No silent widening: out-of-scope hosts prompt; explicit exclusions always win.
- No self-authorization: the agent cannot write the scope registry or the
  transcript the gate reads; those writes are denied.
- Fail-open by default: a crashing gate logs the error and allows, instead of
  bricking the agent. `BTG_FAIL_CLOSED=1` turns an error into a prompt.
- Judged by arguments, not by names: `bash`, `apply_patch`,
  `mcp__fs__write_file` — a tool another harness or a workspace `AGENTS.md`
  hands the agent — is read for its command line, write path, or URL.
- Tested: the replication matrix in `tests/test_gate.py` (94 cases at the time
  of writing), all passing on the installed gate, and a live Antigravity CLI
  session: an out-of-scope host in a shell command asked, and a read of the
  scope registry was let through (a write to it is still denied).

```
   agent tool call
          |
          v
   +--------------+     no network context      +---------+
   | PreToolUse   | --------------------------> |  allow  |
   |  scope gate  |                             +---------+
   +--------------+
          |  URL / network tool / host flag
          v
   +--------------+     file name, noise,      +---------+
   |  extract     | --- private address ------> |  allow  |
   |  targets     |                             +---------+
   +--------------+
          |
          v
   +--------------+     authorized by a        +---------+
   |  match vs    | --- program file --------> |  allow  |
   |  programs/   |                             +---------+
   +--------------+
          |  no program authorizes it
          v
   +--------------+
   |  force_ask   |
   +--------------+
```

## Table of contents

- [Why](#why)
- [Repository layout](#repository-layout)
- [Quickstart](#quickstart)
- [Program file format](#program-file-format)
- [Adding assets](#adding-assets)
- [Other engagements and labs](#other-engagements-and-labs)
- [Configuration](#configuration)
- [Decision log](#decision-log)
- [Verification](#verification)
- [CI and upstream monitoring](#ci-and-upstream-monitoring)
- [Design notes](#design-notes)
- [Limitations](#limitations)
- [Further reading](#further-reading)
- [License](#license)

## Why

A scope gate that flags `json.loads` as a domain, `sample.bin` as a host,
and `10.0.0.5` as an out-of-scope target is not a safety control. It is noise.
Operators learn to approve every prompt, and the one prompt that mattered is
approved with the rest.

The fix is precision, not permissiveness:

1. Extract targets only from contexts where a network target exists.
2. Keep authorization in an explicit, reviewable registry.
3. Never learn scope from the agent's own traffic. An auto-scope that
   authorizes whatever the agent touches is indistinguishable from no gate.

## Repository layout

```
BTGoogle/
├── README.md
├── LICENSE                         # MIT
├── .gitignore
├── docs/
│   ├── hook-contract.md            # Antigravity hook schema and payloads
│   ├── scope-model.md              # program files, matching, precedence
│   ├── target-extraction.md        # inspected and ignored contexts
│   ├── threat-model.md             # what the gate does and does not stop
│   ├── other-engagements.md        # recipes for web, AD, CTF, cloud, malware
│   └── troubleshooting.md          # BOM, force_ask vs ask, .htb, private IPs
├── hooks/
│   ├── scope_gate_v2.py            # the installed gate (one name, content-only)
│   ├── scope_store.py              # scope registry the installed gate reads
│   ├── scope_parser.py             # target extraction used by the registry
│   ├── scope_gate.py               # deprecated shim: delegates to scope_gate_v2
│   ├── noise.json                  # reference domains that are never targets
│   ├── hooks.json.example          # Antigravity hook configuration
│   └── programs/
│       ├── example-program.md      # template: replace with your engagement
│       └── lab.md                  # RFC 1918 ranges and lab wildcards
├── scripts/
│   ├── pin_hook.py                 # install/verify the gate under its pinned name
│   ├── install.ps1                 # copy into ~/.gemini/config
│   ├── verify.ps1                  # send sample payloads through the gate
│   ├── scope_add.py                # add assets to a program file
│   └── redact_state.py             # clean secrets from old logs/pending.json
└── tests/
    ├── test_gate.py                # replication matrix (71 cases, runs on any copy)
    ├── test_pin.py                 # one gate name, content-only updates
    └── payloads/
        ├── README.md
        ├── allow-in-scope.json
        ├── ask-out-of-scope.json
        └── deny-destructive.json
```

## Quickstart

Requirements: Python 3.9 or newer, PowerShell 7 (or Windows PowerShell 5.1),
and Google Antigravity with hooks enabled.

### 1. Clone and test

```powershell
git clone https://github.com/renegadecrew/BTGoogle.git
Set-Location BTGoogle
python tests/test_gate.py
```

Expected output:

```
71/71 passed
```

### 2. Install

```powershell
powershell -ExecutionPolicy Bypass -File scripts/install.ps1
```

The script installs the pinned gate and its modules (`scope_gate_v2.py`,
`scope_store.py`, `scope_parser.py`, plus the `scope_gate.py` compatibility
shim) into `%USERPROFILE%\.gemini\config\hooks\`, merges
`noise.json` (a union: the list never gets shorter), copies the example
programs into `%USERPROFILE%\.gemini\config\engagements\programs\` **only when
they do not already exist** (an operator's program is never overwritten), and
merges the `hooks.json` entry in place. Other entries keep their content, the
file is backed up first and written atomically, so Antigravity never reads a
half-written configuration.

An empty registry is no longer a no-op: the gate returns `force_ask` when it
has nothing to validate against. `BTG_ALLOW_EMPTY=1` is the explicit escape
hatch for a first run.

**One name, forever.** The installed gate is always
`hooks/scope_gate_v2.py`. A new fix is a change to the *content* of that
file; re-running the installer copies it over the same path. The version is
never bumped and `hooks.json` is never repointed at a `scope_gate_v3.py` — if
one ever appears, the installer stops with an error instead of quietly
running two gates.

**Same hash is not the same behaviour.** The installer and
`python scripts/pin_hook.py --check` both pipe the full decision matrix
through the *installed* file (`tests/test_gate.py` with `BTG_GATE` set), so a
gate whose hash matches but whose imports resolve to a stale neighbour still
fails. A flipped case is an install error. CI installs into a throwaway `HOME`
and runs the matrix against that installed file on every push.

**A session, not a syntax list.** The matrix is written from a real
engagement: unpacking a challenge binary, `strings`/`objdump`/x64dbg on it, the
platform page, the lab machine — and then the calls an agent makes when it goes
off-script (`rd /s /q C:\`, `git -C repo push -f`, `powershell -enc ...`,
`browser_navigate`). The negatives carry as much weight as the positives: a gate
that prompts on `rm -rf ./build` is switched off by hand within a day.

**The gate says which copy it is.** `scope_gate_v2.py --whoami` prints its
path and content hash, and every decision log line carries a `gate` prefix of
that hash. "The fix did not take" is answered by the gate instead of by
re-hashing files by hand.

### 3. Register the hook

Merge the printed entry into `%USERPROFILE%\.gemini\config\hooks.json`:

```json
{
  "antigravity-osint": {
    "enabled": true,
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "python C:/Users/<you>/.gemini/config/hooks/scope_gate_v2.py",
            "timeout": 15
          }
        ]
      }
    ]
  }
}
```

`.*` on purpose: the matcher is a list of names too, and a name the list
does not carry (`bash`, `apply_patch`, `mcp__fs__write_file`) never reaches
the gate at all. Every tool is offered; the gate allows what it cannot
reason about, so the wider matcher costs nothing.

`<you>` is a placeholder, not a literal path. Replace it with your Windows
account name. The installer merges this entry for you and prints the exact
`command` line it used; if you edit `hooks.json` by hand, copy that line
rather than typing a path. Use forward slashes in `command`. Restart
Antigravity or reload hooks, then confirm with `/hooks` in the TUI. The
full schema, including the stdin payload
and every accepted `decision` value, is in
[`docs/hook-contract.md`](docs/hook-contract.md).

### 4. Add your real scope

Replace `hooks/programs/example-program.md` with your engagement:

```markdown
# Program: acme
expires: 2027-03-31

## In-scope

*.acme.example
acme.example
203.0.113.0/24

## Out-of-scope

legacy.acme.example
```

### 5. Verify

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

## Program file format

A program is a Markdown file in the programs directory:

```markdown
# Program: example-public-program
expires: 2027-01-31

## In-scope

*.example.org
example.org
10.0.0.0/8

## Out-of-scope

legacy.example.org
```

| Field | Required | Meaning |
|---|---|---|
| `# Program:` heading | No | Free-form label |
| `expires:` | No | `YYYY-MM-DD`. After that date the program is ignored |
| `## In-scope` | Yes | One asset per line |
| `## Out-of-scope` | No | One asset per line, checked before authorization |

Accepted asset forms: `example.org`, `*.example.org`, `203.0.113.10`,
`203.0.113.0/24`. A wildcard does not cover its own apex. Single-label
wildcards (`*.htb`) are accepted only for the lab TLDs `htb`, `local`, `lab`,
`test`, and `internal`.

Matching precedence is documented in
[`docs/scope-model.md`](docs/scope-model.md).

## Adding assets

`scripts/scope_add.py` appends validated assets to a program file:

```powershell
python scripts/scope_add.py example.com 203.0.113.0/24
python scripts/scope_add.py --program hooks/programs/manual.md example.com
"example.com" | python scripts/scope_add.py
```

Invalid input is rejected: a value that is not a domain, wildcard, IPv4
address, or CIDR is reported and skipped. Duplicates are not added twice.

## Other engagements and labs

The gate is scope-agnostic: it enforces whatever program files you give it. It
does not assume a bug-bounty program, a CTF, or any particular platform.

| Engagement | What changes |
|---|---|
| Web app / bug bounty | Add the program's domains and wildcards |
| Internal network / AD | Add CIDRs; enable your lab TLD with `BTG_LAB_TLDS` |
| CTF / hosted lab | Add the platform's CIDR and wildcard; keep the platform host (`hackthebox.com`) in `noise.json` — it is where the challenge lives, not a target |
| Cloud | List specific assets; never wildcard a shared cloud domain |
| Malware / binary analysis | Local commands are allowed; add sample sources to noise |
| CVE / vendor research | Local PoCs are allowed; add reference sites to noise |

Recipes for each case, including how to enable a new lab TLD, are in
[`docs/other-engagements.md`](docs/other-engagements.md).

## Configuration

All configuration is through environment variables and files.

| Variable | Default | Purpose |
|---|---|---|
| `ANTIGRAVITY_ENGAGEMENTS_DIR` | `~/.gemini/config/engagements/programs` | Directory of `*.md` programs |
| `ANTIGRAVITY_GATE_NOISE` | `~/.gemini/config/hooks/noise.json` | Reference-domain list |
| `ANTIGRAVITY_STATE_DIR` | `~/.gemini/config/.hook_state` | State directory (`pending.json`, capture cache) |
| `BTG_LOG_FILE` | `<state>/gate-v2.log` | JSON Lines decision log |
| `ANTIGRAVITY_GATE_OUT_OF_SCOPE` | `force_ask` | `force_ask` (always prompt) or `ask` (respect Always-Allow) |
| `ANTIGRAVITY_GATE_PRIVATE_IPS` | unset | `1` also gates private/loopback/link-local addresses |
| `BTG_AUTO_CAPTURE` | unset (off) | `1` enables transcript auto-capture |
| `BTG_ALLOW_ANY_TRANSCRIPT` | unset | `1` lets auto-capture read a transcript outside `brain/` (tests only) |
| `BTG_ALLOW_EMPTY` | unset | `1` allows network calls when the registry is empty |
| `BTG_FAIL_CLOSED` | unset | `1` turns a gate crash into `force_ask` instead of `allow` |
| `BTG_GATE` | the pinned gate | Which copy `tests/test_gate.py` runs |
| `BTG_LAB_TLDS` | `htb,local,lab,test,internal` | Extra single-label wildcard TLDs, comma-separated |

Only `force_ask` and `ask` are accepted for `ANTIGRAVITY_GATE_OUT_OF_SCOPE`. The
value is validated so a typo cannot turn the gate into `allow`.

`ANTIGRAVITY_STATE_DIR` and `BTG_LOG_FILE` move the state directory and the log,
which is how the test matrix runs a copy without writing into your live
`pending.json`. The old `BTG_PROGRAMS_DIR` / `BTG_NOISE_FILE` names are gone:
the pinned gate reads the `ANTIGRAVITY_*` names above.

## Decision log

Every decision is appended as JSON Lines:

```json
{"event": "allow", "tool": "run_command", "targets": ["example.com"], "ts": "2026-01-01T00:00:00+00:00"}
{"event": "ask", "problems": ["example.net is not covered by any program"], "text": "curl https://example.net/", "ts": "..."}
```

The file rotates to `.log.1` at 2 MB.

## CI and upstream monitoring

The CI runs regression tests on pushes and pull requests to `master`: Python 3.10 and 3.14 on Linux, plus the PowerShell smoke verifier on Windows. It uses read-only permissions and does not execute sample network commands; tests pass tool-call payloads to the gate for classification. Pushing a `v*` tag runs the same full checks and, only after they pass, publishes a GitHub Release containing a ZIP of the tagged source and a SHA-256 checksum.

Dependabot checks GitHub Actions weekly. This repository has no third-party Python packages, so a `pip` update entry would have no manifest to monitor. Dependabot keeps workflow actions current; it does not track product behavior or Google documentation changes. See [GitHub's Dependabot guide](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/auto-update-actions).

A separate daily watcher compares the hook-related text in Google's [Antigravity hook contract](https://antigravity.google/docs/hooks?tab=ide) and [IDE extension changelog](https://antigravity.google/docs/changelog?ide=vscode&tab=extensions) with a reviewed baseline. A detected change opens a GitHub issue with the source and changed-content fingerprints; it does not edit code or silently accept a new baseline. After reviewing the update, refresh the baseline with:

```powershell
python scripts/check_antigravity_upstream.py --update-baseline
```

This watches the Antigravity hook interface used by BTGoogle. It does not claim to monitor Gemini model/API behavior, which this repository does not consume directly.
## Verification

`tests/test_pin.py` guards what actually ships: the installed gate keeps its
pinned name, a content update reuses it, a second version is rejected, and the
installed file still returns the same decisions (including through a BOM).

`tests/test_gate.py` runs 71 cases against the pinned gate
(`hooks/scope_gate_v2.py`), including:

| Case | Expected |
|---|---|
| Dotted Python identifiers (`json.loads`, `urllib.request`) | `allow` |
| File names (`sample.bin`) | `allow` |
| In-scope URL | `allow` |
| Out-of-scope URL | `force_ask` |
| Bare host passed to `nmap` | `force_ask` |
| Private lab IP | `allow` |
| Public IP | `force_ask` |
| `search_web` query containing a domain | `allow` |
| `search_web` query containing a URL | `force_ask` |
| Noise-reference URL | `allow` |
| Similar but non-noise URL | `force_ask` |
| Explicit out-of-scope asset under a covering wildcard | `force_ask` |
| `*.htb` in-scope host and subdomain | `allow` |
| RFC 1918 CIDR | `allow` |
| Destructive command | `deny` |
| `git push --force` / `-f` | `force_ask` (`--force-with-lease` passes) |
| Paramiko dotted identifiers | `allow` |
| SSH `user@host`, including `-G`, port, or identity flags | `force_ask` when out of scope |
| SSH `-J`, `ProxyJump=`, `-L` host | `force_ask` when out of scope |
| Write to `engagements/programs/*` or a transcript | `deny` |
| `rm -r -f /`, `rm --recursive --force /`, `rm -rf "$HOME"`, `rm -rf -- /` | `deny` |
| `rd /q /s C:\`, `Remove-Item -Recurse -Force C:\` | `deny` |
| Empty registry | `force_ask` |
| Writable transcript with no `BTG_AUTO_CAPTURE` | `force_ask`, no program written |
| Bearer token in a command | absent from the log |

Last verified run: **71/71 passed**, on both the repository copy and the
installed copy. The regression matrix includes registry/transcript write
protection, argv-normalized destructive commands, SSH jump/forward hosts,
auto-capture default-off, empty-registry behavior, and log redaction.

## Design notes

**Context-aware extraction.** The gate inspects URLs, arguments to known
network tools, and host flags. It ignores search queries without URLs, code
identifiers, and file names. See
[`docs/target-extraction.md`](docs/target-extraction.md).

**Explicit registry.** Authorization is derived from Markdown files that a
reviewer can read and diff. There is no database and no learned state. See
[`docs/scope-model.md`](docs/scope-model.md).

**Exclusion precedence.** An explicit out-of-scope asset removes a host even
when a wildcard covers it.

**Persistence guard.** Writes to hook configuration, git hooks, shell profiles,
and agent credential files return `force_ask`, regardless of scope. Those paths
are how a single fetched page becomes code execution on every future tool call.
Writes to the scope registry (`engagements/`) and to the transcript/task logs
(`brain/*/.system_generated/`) return `deny`: those are the paths that let an
agent authorize itself, so they are not a human-approval decision.

**Forced pushes prompt.** `git push --force` and `-f` rewrite remote
history with no clean undo and are rare enough that asking costs no friction;
`--force-with-lease` and `--force-if-includes` are the careful forms and
pass. Nothing else about git is judged here — that is what the human review is
for.

**Fail-open, with an opt-in fail-closed.** A crashing hook returns `allow` and
logs the error. A gate that blocks everything gets disabled in a day.
`BTG_FAIL_CLOSED=1` returns `force_ask` on error instead.

**Encoding tolerance.** `noise.json` is read as `utf-8-sig`, so a UTF-8 BOM
written by an editor does not silently disable the reference list.

## Limitations

- The gate sees the agent's command text, not the behavior of the programs it
  runs. A binary that beacons to a command-and-control server is outside the
  gate's visibility. Isolate untrusted binaries at the network layer.
- Matching is textual. No DNS resolution, no certificate validation, and no
  ownership verification.
- Scope is not inferred from conversation history. Programs are added
  explicitly with `scope_add.py` or by writing a Markdown file.
- Transcript auto-capture is **opt-in** (`BTG_AUTO_CAPTURE=1`) and off by
  default. The transcript is a file the agent can write; reading it as the
  user's voice is a self-authorization chain. When enabled, the path must be
  under `~/.gemini/antigravity/brain/`, and the registry/transcript write guard
  still applies. The recommended path is `scope_add.py` or a reviewed program
  file, not auto-capture.

## Further reading

- Antigravity hooks: <https://antigravity.google/docs/hooks>
- Antigravity permissions and sandbox: <https://antigravity.google/docs/permissions/>
- Antigravity browser allowlist and denylist:
  <https://antigravity.google/docs/ide/allowlist-denylist/>

## License

MIT. See [LICENSE](LICENSE).
