# SELF-CHECK — @dsh-wireshark/plugin

Every check below was run from `<bundle-root>\`
on this machine (Node v26.13.0, Python 3.13.17). The transcript is the verbatim stdout
of `python run-selfcheck.py`; regenerate it with that one command.

Files in this directory that exist only for verification, and are deliberately absent from
`package.json` `files` so a packed bundle does not ship them:

| File | Purpose |
|---|---|
| `selfcheck.mjs` | 71-assertion behavior harness (guard scope, denials, playbook text, tool-surface trim, doctor report shape and its arithmetic, `apply()` on a fake context) |
| `check-manifests.py` | YAML + JSON parse and shape assertions |
| `run-selfcheck.py` | Runs both plus `node --check` and prints the transcript below |
| `selfcheck-transcript.txt` | Saved copy of that transcript |
| `sample-doctor.mjs` | Renders one `/wireshark-doctor` report from the shipped `cordis.patch.yml` |

## The three mandatory checks, on their own

```console
$ node --check index.js
[exit code: 0]

$ python -c "import yaml; yaml.safe_load(open('cordis.patch.yml', encoding='utf-8'))"
[exit code: 0]

$ python -c "import json; json.load(open('package.json', encoding='utf-8'))"
[exit code: 0]
```

`check-manifests.py` performs those last two with assertions on the parsed shape rather than
a bare parse, and reports `== 0 failing assertion(s) ==`.

## Full transcript

```text
### 1. JavaScript syntax: node --check index.js
$ node --check index.js
[exit code: 0]

### 2. JavaScript syntax: node --check selfcheck.mjs
$ node --check selfcheck.mjs
[exit code: 0]

### 3. YAML and JSON parse: python check-manifests.py
$ python check-manifests.py
== YAML: cordis.patch.yml ==
ok   parsed: 1 document(s)
ok   top-level node is a list: list
ok   entry has exactly the `insert` op: ['insert']
ok   row id/name: id='wireshark-dsh' name='@dsh-wireshark/plugin'
ok   config.serverName: 'wireshark'
ok   config.allowedRoots is a 2-string list: ['<work>', '<captures>']
ok   config.indexDir ends with \index: '<work>\\index'
ok   config.relativeTo: '<workspace>'
ok   config.writeGuardEnabled is bool true: True
ok   config.hideBrokenTools is bool true: True
ok   config.hiddenTools is the 5 recorded raw names: ['wireshark_read_packets', 'wireshark_flow_graph', 'wireshark_decrypt_wpa', 'wireshark_geoip_enrich', 'wireshark_yara_scan']
ok   config.hiddenTools carries no mcp__ prefix: ['wireshark_read_packets', 'wireshark_flow_graph', 'wireshark_decrypt_wpa', 'wireshark_geoip_enrich', 'wireshark_yara_scan']

== JSON: package.json ==
ok   parsed
ok   name is @dsh-wireshark/plugin: '@dsh-wireshark/plugin'
ok   version is 1.0.0: '1.0.0'
ok   private is true: True
ok   type is module: 'module'
ok   exports has .: './index.js'
ok   exports has ./locale/*.json: './locale/*.json'
ok   exports has ./icon: './icon.svg'
ok   exports['.'] is ./index.js: './index.js'
ok   dsh.bundle.patch is ./cordis.patch.yml: './cordis.patch.yml'
ok   files lists index.js, patch, locales, docs, icon: ['index.js', 'cordis.patch.yml', 'locale/*.json', 'docs', 'icon.svg']

== JSON: locale/en.json, locale/zh.json ==
ok   locale/en.json parsed
ok     meta.title is a non-empty string
ok     meta.description is a non-empty string
ok     meta.detail is a non-empty string
ok     meta.detail is docs/DETAIL.md: 'docs/DETAIL.md'
ok     declared detail file exists: 'docs/DETAIL.md'
ok   locale/zh.json parsed
ok     meta.title is a non-empty string
ok     meta.description is a non-empty string
ok     meta.detail is a non-empty string
ok     meta.detail is docs/DETAIL.md: 'docs/DETAIL.md'
ok     declared detail file exists: 'docs/DETAIL.md'

== 0 failing assertion(s) ==
[exit code: 0]

### 4. Behavior harness: node selfcheck.mjs
$ node selfcheck.mjs
# 1. guard scope: only the 13 write tools are inspected
ok   WRITE_TOOLS has exactly 13 entries and matches the recorded dump
ok   every one of the 41 read-only tools returns undefined even with an out-of-root path
ok   an unrelated or non-wireshark tool name returns undefined

# 2. guard denials: out-of-root writes on the 13 write tools
ok   each caller-path write tool is denied outside the roots, with structured identity
ok   wireshark_index and wireshark_case accept no caller path and are never denied
ok   in-root writes on both roots are allowed
ok   a .. traversal that escapes a root is denied
ok   a Windows device path or alternate data stream is denied with its own code
ok   empty, missing, or non-string path arguments leave the call alone (the server owns its own schema errors)
ok   critical casing and separators: a root prefix that is not a directory boundary is denied
ok   an empty allowedRoots list denies every caller-path write
ok   prototype keys and near-miss names are not mistaken for guarded tools
ok   a frozen execution object and a string-array path argument are handled

# 3. slash command names and grammar
ok   the six playbook command names equal the recorded set
ok   every command name satisfies the dsh-commands grammar /^[a-z][a-z0-9_-]*$/u

# 4. playbook rendering
ok   /wireshark-audit renders a playbook naming only recorded tools in the public namespace
ok   /wireshark-perf renders a playbook naming only recorded tools in the public namespace
ok   /wireshark-incident renders a playbook naming only recorded tools in the public namespace
ok   /wireshark-overview renders a playbook naming only recorded tools in the public namespace
ok   /wireshark-hypothesis renders a playbook naming only recorded tools in the public namespace
ok   /wireshark-alert renders a playbook naming only recorded tools in the public namespace
ok   /wireshark-alert requires the IOC field
ok   /wireshark-hypothesis works without a hypothesis and quotes one when given

# 5. command input errors never throw
ok   /wireshark-audit rejects empty input with a usage line instead of throwing
ok   /wireshark-audit rejects a missing file and an out-of-root file
ok   /wireshark-perf rejects empty input with a usage line instead of throwing
ok   /wireshark-perf rejects a missing file and an out-of-root file
ok   /wireshark-incident rejects empty input with a usage line instead of throwing
ok   /wireshark-incident rejects a missing file and an out-of-root file
ok   /wireshark-overview rejects empty input with a usage line instead of throwing
ok   /wireshark-overview rejects a missing file and an out-of-root file
ok   /wireshark-hypothesis rejects empty input with a usage line instead of throwing
ok   /wireshark-hypothesis rejects a missing file and an out-of-root file
ok   /wireshark-alert rejects empty input with a usage line instead of throwing
ok   /wireshark-alert rejects a missing file and an out-of-root file

# 6. apply() on a fake context
ok   apply() registers the guard plus all seven commands
ok   the guard registered by apply() denies an out-of-root write
ok   registered handlers return CommandResult shapes
ok   apply() survives a context without commands or without tools.guard
ok   apply() survives an empty or hostile config

# 7. /wireshark-doctor report
ok   doctor separates registered from effective and states the identity
ok   an agent scope without the filter makes the identity fail loudly
ok   doctor flags an unguarded new writer and a missing connection

# 8. bundle files referenced by the manifest exist
ok   package.json exports and files resolve on disk
ok   the icon is a single self-contained 36x36 SVG with no script, style, text, or image element

# 9. tool-surface trim (hiddenTools)
ok   the five default hidden names are exactly the ones the eval measured
ok   every default hidden name carries a recorded reason
ok   defaults: the trimmer hides all five once the server registers them
ok   hiddenTools=[] registers no restriction at all
ok   hideBrokenTools=false registers no restriction, even with names configured
ok   a name the server does not register is skipped, not thrown
ok   nothing registered yet: no restriction, no throw, retried later
ok   a scoped restrict() failure is logged and does not propagate
ok   re-application REPLACES the filter instead of stacking another one
ok   forget() drops bookkeeping only; the agent scope owns the real unwind
ok   one agent cannot disturb another agent's filter
ok   re-entrant sync (tools/change fired by our own restrict) does not recurse or stack
ok   apply() registers the trimmer and reacts to tools/change and agent events
ok   doctor reports hidden tools, reasons, and the restore switch
ok   doctor says "none" when the trim is switched off
ok   describe() aggregates over 12 agents without listing their names
ok   doctor stays one line even with 12 agents, and reports the aggregate
ok   an inconsistency names at most 3 agents then "… and N more"
ok   a configured name absent from this profile is reported as not present, not as effective
ok   doctor reports nothing applied when no configured name is registered
ok   hiddenTools accepts public names and delimited strings
ok   resolveHiddenTools splits registered from missing without throwing
ok   an unreachable agent registry degrades silently and the trim waits for agent/created
ok   doctor reports the post-trim effective surface with its own split
ok   the shipped cordis.patch.yml config yields the documented doctor numbers
ok   the two doctor sections agree: hidden + effective = registered

# 71 checks, 0 failed; exit code 0
[exit code: 0]

### summary: 4 steps, 0 failed
```

## How "replace, not stack" is verified

`tools.restrict()` appends one entry to the scope layer's `AnonymousEntries` and returns a
disposer that deletes **exactly that one symbol-keyed entry**
(`dsh-scope/lib/index.js:98`). Visibility is an AND over every live filter
(`ToolLayer.admits()` in `dsh-tools/lib/index.js:388`: a name is dropped if *any* filter's
`deny` contains it). So a leaked filter keeps hiding a tool that the current config wants
restored — stacking is a correctness bug, not just a leak.

The harness models both facts in `fakeTools()`: `restrict()` throws for an unregistered
name, and each call pushes a distinct entry whose disposer removes only itself.
`visibleAfter(filters, names)` reproduces the AND, so the tests can assert on real
visibility rather than on call counts alone.

Three checks establish replacement:

1. **`re-application REPLACES the filter instead of stacking another one`** — three
   `sync()` calls on an unchanged surface leave `scopedFilters.length === 1` and exactly one
   `restrict()` call; then removing `wireshark_flow_graph` from the registry and calling
   `sync()` again leaves one filter that **no longer denies** it (a stacked stale filter
   would still deny it, and the assertion checks `deny` membership, not just the count).
   Re-adding the name returns to one filter with five entries.
2. **`re-entrant sync ... does not recurse or stack`** — the fake's `restrict()` calls
   `sync()` again before returning, mirroring the real `tools/change` that `ScopedLayers`
   emits from inside `restrict()`. The result is still one filter: the second pass recomputes
   the same list because the existence probe reads the *global* view, which a scoped
   restriction never hides, and takes the "already applied" branch.
3. **`apply() registers the trimmer and reacts to tools/change and agent events`** — the
   whole wiring: no filter before any tool exists, one after `agent/created`, still one after
   a redundant `tools/change`, and the filter untouched on `agent/disposed` (the agent scope
   owns that unwind, so lifting it there would race the framework).

`WeakMap`–`WeakSet` bookkeeping is covered by `forget() drops bookkeeping only` and
`one agent cannot disturb another agent's filter`.

## How the doctor report stays readable

`## Hidden tools` used to print every hidden name once per agent, which grew with the number
of conversations. It now aggregates:

- **`describe() aggregates over 12 agents without listing their names`** — with 12 live agent
  scopes, `describe()` reports `agents: 12`, `effective: 12`, `expected` of 5 names, and empty
  `mismatches`; the serialized result must not contain any agent id.
- **`doctor stays one line even with 12 agents, and reports the aggregate`** — runs the real
  `apply()`, drives 12 `agent/created` events, and asserts the whole section is exactly 8
  lines (status + header + 5 reasons + restore hint) with no agent id anywhere in it.
- **`an inconsistency names at most 3 agents then "… and N more"`** — 5 agents whose scoped
  `restrict()` throws produce `active in 0 of 5 agent scope(s)`, a failure line per agent
  capped at 3, and `… and 2 more`; the agent-id count in the section is asserted to be 3.
- **`a configured name absent from this profile is reported as not present, not as effective`**
  — the five names minus `wireshark_read_packets` (what `--profile analysis` advertises) give
  `effective: 4/5 hidden` and the label
  `wireshark_read_packets [configured, not present in this profile]`, with the other four
  unlabelled and no inconsistency reported.
- **`doctor reports nothing applied when no configured name is registered`** — an empty tool
  surface gives `configured, not applied: none of the 5 configured names is registered in
  this profile` rather than a misleading `0/5 hidden`.

## How the report's two counts are kept consistent

An earlier revision printed `5/5 hidden` in one section and `41/41` + `13/13 visible` with
"matches exactly (54)" in another. The numbers came from the global registration view, which a
scoped restriction never changes — correct data under a wording that claimed a 54-tool
callable surface. Four checks now hold the two sections to one story:

- **`doctor separates registered from effective and states the identity`** — asserts the
  `registered by the server: 54 … (41 read-only + 13 write)` line, the classification line
  ending in `independent of the trim`, and that the old `classified read-only visible` and
  `matches the recorded measurement exactly` strings are gone.
- **`doctor reports the post-trim effective surface with its own split`** — runs the real trim
  for one agent and requires `hidden by this bundle: 5 (1 write, 4 read-only)`,
  `effective for an agent scope: 49 of 54 (37 read-only + 12 write)` and
  `consistency: 54 registered − 5 hidden = 49 effective — holds`; then verifies against the
  live deny set that 49 names and 12 write tools really survive, and that the line names no
  agent.
- **`the two doctor sections agree: hidden + effective = registered`** — three surface shapes
  (all 54; `--profile analysis` without `read_packets`; nothing hidden present) each parsed
  back out of the rendered text, requiring `effective = registered − hidden`, the expected
  hidden count, the `— holds` consistency line, and — when nothing is hidden — that no
  `INCONSISTENT` is invented.
- **`an agent scope without the filter makes the identity fail loudly`** — a throwing
  `restrict()` yields `0 of 1 agent scope(s) carry it; the rest see all 54` and an explicit
  `INCONSISTENT: 1 agent scope(s) do not carry the filter, so their effective surface is 54,
  not 49`.
- **`the shipped cordis.patch.yml config yields the documented doctor numbers`** — parses the
  real patch (YAML anchored on indented keys, so a comment cannot be mistaken for a value),
  runs `apply()` with it, and pins the exact numbers quoted in `docs/DETAIL.md`.

## What these checks do not cover

- **This harness never installs anything.** The assertions run against a stand-in Cordis
  context, not a loaded plugin. Activation, locale resolution in Plugin Manager, and rendered
  icons remain outside what `selfcheck.mjs` can see.
- **`agent.ctx.tools.restrict()` was confirmed by reading `dsh-tools` and `dsh-scope` source**
  and by the fake reproducing its documented disposer and AND semantics. The real call has
  since been exercised in a live DSH by the operator (see "Live acceptance" below), but not by
  this harness.
- **No live MCP round trip here.** The guard is tested with synthesised `exec.arguments`; the
  server's own `WIRESHARK_MCP_ALLOWED_DIRS` check is not re-tested by these assertions.
- **`tools/change` ordering is assumed, not observed.** The tests drive the listener
  directly; the real emission timing relative to MCP registration is inferred from
  `ScopedLayers.effect()`.
- **Playbook text is checked structurally** (every referenced tool name is one of the
  recorded 54, in the public namespace, with the target path present), not compared
  word-for-word against `prompts.py`.
- **Hidden-tool reasons are quoted, not re-measured.** `eval/tool-matrix.md` produced them;
  this bundle does not probe the venv, so the doctor's text stays true only for the
  environment that file describes.

## Live acceptance

Reported by the operator after installing this bundle in a real DSH, and not reproducible
from this harness. Recorded here because it closes several of the gaps above:

- `mcp__wireshark__wireshark_read_packets`, `…_flow_graph`, and `…_geoip_enrich` failed with
  `unknown tool "mcp__wireshark__<name>"` — the scoped restriction really removes them from
  the model-facing surface.
- `wireshark_aggregate` and `wireshark_get_capabilities` kept working, so the trim does not
  disturb the tools it does not name.
- `wireshark_filter_save` aimed at `C:\Windows\Temp` was refused by the write guard with the
  allowed-roots hint, so the guard fires inside the real pipeline.
- `/wireshark-doctor` and `/wireshark-audit` both rendered in the GUI.
- The scoped-`restrict` conclusion held, including reading `agents` through `reflect.get`.
