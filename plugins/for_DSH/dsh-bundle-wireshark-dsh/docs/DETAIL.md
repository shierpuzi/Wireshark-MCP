# wireshark-dsh

A Host-side bundle that compensates for three gaps in the `@deepseek-ai/dsh-mcp-client`
bridge to `wireshark-mcp`. The upstream MCP server is not modified.

## Why this bundle exists

All three gaps were confirmed against the installed sources and a live server, not inferred:

| Gap | Evidence |
|---|---|
| The server publishes six MCP prompts, but the client bridges only tools and resources, so `prompts/list` is unreachable from DSH. | `dsh-mcp-client/src/index.ts` and `src/tools.ts` never call `prompts/list`; `wireshark_mcp/prompts.py` defines `security_audit`, `performance_analysis`, `incident_response`, `traffic_overview`, `analyze_with_hypothesis`, `investigate_alert`. |
| All 54 tools carry MCP annotations, but the client keeps only name/description/inputSchema/outputSchema, so the 13 `readOnlyHint: false` tools are indistinguishable from the 41 read-only ones. | `createMcpToolDefinition` in `src/tools.ts` projects those four fields only; `wireshark_mcp/tool_annotations.py` sets `read_only_hint` per tool. |
| Five tools either cannot succeed here or lose nearly all their output to DSH's 16,000-character result cap, yet the model still sees and calls them. | `eval/tool-matrix.md` — 54 tools called for real; `read_packets` 74,468 → 16,000 chars, `flow_graph` 5,000,000 → 16,000, `decrypt_wpa` fails on every passphrase, `geoip_enrich` and `yara_scan` are `DependencyMissing`. |

## What the plugin does

`index.js` exports `apply(ctx, config)`, `inject = ['commands', 'tools']`, and `name`.

### 1. Prompts become slash commands

Seven commands are registered through `ctx.commands.register()`. Each handler returns
`{ kind: 'success', text }` with the playbook as text, or `{ kind: 'error', text }`; it
never throws, so a bad invocation cannot break the composer.

| Command | Server prompt | Input |
|---|---|---|
| `/wireshark-audit` | `security_audit` | `<pcap path>` |
| `/wireshark-perf` | `performance_analysis` | `<pcap path>` |
| `/wireshark-incident` | `incident_response` | `<pcap path>` |
| `/wireshark-overview` | `traffic_overview` | `<pcap path>` |
| `/wireshark-hypothesis` | `analyze_with_hypothesis` | `<pcap path> [\| <hypothesis>]` |
| `/wireshark-alert` | `investigate_alert` | `<pcap path> \| <ioc> [\| <ioc type>]` |
| `/wireshark-doctor` | — (new, read-only self-report) | none |

The step text follows the upstream prompt, with one rewrite: every `wireshark_<tool>(...)`
call becomes the model-facing `mcp__wireshark__wireshark_<tool>` name plus its JSON
arguments, which is the only spelling the model can actually call. `/wireshark-alert`
requires the IOC field and says so when it is missing. Command results are rendered by the
UI and are not submitted as a model message; a playbook is therefore a checklist you run
next, not a prompt that starts a turn by itself.

`incident_response` upstream branches on whether write tools are enabled. This bundle never
disables them, so the object-export branch is emitted; the write guard below still confines
`dest_dir`.

Input handling for all six playbook commands:

- Empty or whitespace-only input → `Usage: /<name> <grammar>`, kind `error`.
- A relative path resolves against `relativeTo`; the resolved path must sit inside
  `allowedRoots`.
- The file must exist and be a regular file; otherwise `Not found: …` or `Not a file: …`.

### 2. A write guard for the 13 file-writing tools

`ctx.tools.guard()` registers one monotonic guard. It is narrow on purpose:

1. The tool name must be `mcp__<serverName>__<raw>` for the configured namespace; any other
   name returns `undefined` before any path work happens.
2. `<raw>` must be one of the 13 write tools; the 41 read-only tools return `undefined` and
   are never affected.
3. Only the arguments that name a caller-chosen location are checked:

| Tool | Checked arguments |
|---|---|
| `wireshark_merge_pcaps` | `output_file` |
| `wireshark_text2pcap_import` | `input_text_file`, `output_file` |
| `wireshark_capture` | `output_file` |
| `wireshark_filter_save` | `output_file` |
| `wireshark_editcap_trim` | `output_file` |
| `wireshark_editcap_split` | `output_prefix` |
| `wireshark_editcap_time_shift` | `output_file` |
| `wireshark_editcap_deduplicate` | `output_file` |
| `wireshark_extract_frames` | `output_file` |
| `wireshark_export_objects` | `dest_dir` |
| `wireshark_yara_scan` | `dest_dir` |
| `wireshark_index` | none — writes only into the server's own index directory |
| `wireshark_case` | none — writes only into a server-managed case directory |

A denial is returned as `{ reason, info: { name: 'WiresharkWriteDenied', code } }` with
`code` either `WRITE_OUTSIDE_ALLOWED_DIRS` or `WRITE_UNSAFE_PATH` (a Windows device path or
an alternate data stream). Because a guard has no "allow" result, no later `pre-execute`
listener can turn the denial back into permission.

Path comparison resolves the real path of the nearest existing ancestor before comparing,
so a `..` traversal, a junction, or a symlinked root cannot escape a configured root, and a
sibling directory that merely shares a textual prefix (`…\out-sibling` vs `…\out`) is not
treated as inside. Windows matching is case-insensitive; other platforms are exact.

An argument that is absent, empty, non-string, or not a string array leaves the call alone:
the server validates its own schema, and the guard does not guess. Setting
`allowedRoots: []` closes every caller-path write tool.

`wireshark_text2pcap_import.input_text_file` is the one checked argument that is an *input*
path. It is included because the server confines capture reads to the same roots, so a text
dump outside them would be rejected one step later anyway; refusing it early names the
policy instead of returning the server's generic `PermissionDenied`.

The guard name match is exact: `mcp__<serverName>__<raw>` must equal the generated public
name. A padded, re-cased, or unknown name is not inspected, and neither is a prototype key
such as `mcp__wireshark__constructor` — the path table is consulted with `Object.hasOwn`,
so an inherited property cannot be mistaken for a guarded tool.

## 3. Tool-surface trim

The model pays for every tool it can see: a call it wastes learning that a tool cannot
work here is a call it did not spend on the capture. Five tools are removed from the
surface, each because a measurement says it cannot pay for itself:

| Hidden tool | Why |
|---|---|
| `wireshark_read_packets` | Marked `[DEPRECATED]` by the server itself; a real call returns 74,468 chars while DSH receives 16,000 (78.5% lost). `get_packet_list` + `get_packet_details` cover it. |
| `wireshark_flow_graph` | One call can return 5,000,000 chars; DSH receives 16,000 (99.7% lost). A single call spends a large part of the context. |
| `wireshark_decrypt_wpa` | Fails for every passphrase. The server builds `-o 'uat:80211_keys:"wpa-pwd:<pass>:<ssid>",1'`, which tshark 4.6.10 rejects as an invalid value; the `"wpa-pwd","<pass>:<ssid>"` field/value form is accepted, so this is a server bug DSH cannot patch. |
| `wireshark_geoip_enrich` | No `geoip2` package and no GeoLite2 mmdb in this venv, so every call returns `success: false` with `DependencyMissing`. |
| `wireshark_yara_scan` | No `yara-python` package in this venv, so every call returns `DependencyMissing`. The bundled rules are present; only the library is missing. |

### How it is applied

`ctx.tools.restrict({ deny })` is the only supported way to shrink the visible surface, and
it has two properties this plugin has to respect:

1. **It rejects unknown names.** MCP tools register asynchronously, so at activation time
   the names may not exist yet. The plugin therefore probes `ctx.tools.get(name)` for each
   candidate and puts only the hits in `deny`. If nothing is registered, or the config hides
   nothing, **no restriction is registered at all** — an empty filter would itself throw.
2. **It requires a scoped context.** `restrict()` on the plugin's own context throws
   `tools.restrict() requires a scoped context (agent.ctx)`. The filter is therefore
   installed on each agent's own context: `agent.ctx.tools.restrict(...)`.

The class of tools the model can see is per agent, so the plugin installs one filter per
live agent and keeps them in step:

- `agent/created` applies the filter to a newly composed agent.
- `tools/change` recomputes on every registration, unregistration, or restriction change,
  then re-applies. This is the event that makes the trim work when MCP connects *after*
  plugin activation, and it is also how the trim follows a server profile switch that
  withdraws names.
- `agent/disposed` drops the plugin's bookkeeping only. The agent scope owns its
  restriction and unwinds it during that scope's own teardown.

The initial sweep over live agents uses the non-injecting service lookup, because `agents`
is not in this plugin's `inject` list and may not exist in every composition. Without a
reachable registry the sweep does nothing and the trim simply waits for `agent/created`,
which every agent passes through.

### Reapplication replaces, it does not stack

`restrict()` appends one entry to the scope's `AnonymousEntries` and returns a disposer
that deletes **exactly that one entry**. Two live filters both have to admit a name
(`ToolLayer.admits()` ANDs them), so a leaked stale filter would keep a tool hidden after
the config restored it.

The plugin therefore lifts the previous filter *before* installing the next one, and skips
work entirely when the computed `deny` list is unchanged. Three consequences, each asserted
in `selfcheck.mjs`:

- Two consecutive `sync()` calls on an unchanged surface leave exactly one filter and make
  exactly one `restrict()` call.
- When the surface loses a name, the new filter no longer denies it — the old filter is
  gone, not shadowed.
- `tools/change` fires as a result of the plugin's own `restrict()` call. The re-entrant
  pass computes the same deny list (the probe reads the *global* view, which a scoped
  restriction never hides) and takes the "already applied" branch, so it neither recurses
  nor stacks.

The bookkeeping is a `WeakMap` keyed by the agent, so a disposed agent cannot leak an entry,
and a `WeakSet` guard cuts re-entrant passes.

### Restoring a tool

- One tool: delete its raw name from `hiddenTools`.
- All five: set `hideBrokenTools: false`, which registers no restriction at all and logs a
  warning. Use it after installing `geoip2` + a GeoLite2 mmdb or `yara-python`, since those
  two become usable as soon as the dependency exists.
- `hiddenTools` accepts raw names (`wireshark_flow_graph`), public names
  (`mcp__wireshark__wireshark_flow_graph`), a string array, or one string split on `;` / `,`.
  A name the server does not currently register is skipped, not an error: switching to
  `--profile analysis` removes `read_packets`, and that must not break anything.

Everything here fails soft: a rejected name, a missing scoped service, or a throwing
`restrict()` is logged with `ctx.logger.warn` and skipped. None of it can stop DSH booting.

### A configured name that this profile does not advertise

Configured and present are different things, and the report keeps them apart. A name in
`hiddenTools` that the running profile does not register is **not** counted as hidden: it
cannot be hidden, because the model never sees it. Under `--profile analysis`, for example,
`wireshark_read_packets` is absent, so:

- the status line reads `effective: 4/5 hidden` rather than `5/5`, and
- that one entry is labelled `wireshark_read_packets [configured, not present in this
  profile]` inside the reason list.

When no configured name is registered at all, the status line says `configured, not
applied: none of the 5 configured names is registered in this profile`. The reason lines
still print, because they describe why the tool is on the list, not whether it exists.

This is asserted by `a configured name absent from this profile is reported as not present,
not as effective` in `selfcheck.mjs`, which drives the real `apply()` with the five names
minus `read_packets` and checks both the `4/5` count and the label — and that the other four
carry no such label.

### Report shape

`/wireshark-doctor` reports two different surfaces and never conflates them:

| Section | Answers | Source |
|---|---|---|
| `## Hidden tools` | What this bundle removes, and why, one line per configured name. | The trimmer's own deny list. |
| `## Live tool surface` → *registered* | What the server put on the table. **Not** what the model can call. | `ctx.tools.definitions()` with no scope, which reads the global view; a scoped restriction never hides anything from it. |
| `## Live tool surface` → *hidden* / *effective* / *consistency* | What the model actually sees, derived from the two above. | `registered − hidden`, plus the recorded 41/13 split for the breakdown. |

The read-only/write split of the effective surface is computed, not re-counted, so it cannot
disagree with the deny list: four hidden read-only tools and one hidden write tool
(`yara_scan`) turn 41 + 13 into 37 + 12 = 49. The identity
`registered − hidden = effective` is checked and printed as `consistency: … — holds`.

The classification line deliberately says **"registration list only, independent of the trim"**.
It reports whether the 54 recorded tools are all registered and none is unclassified; it is
not a claim that 54 tools are callable. An earlier revision printed
`classification matches the recorded measurement exactly (41 + 13 = 54)` next to
`5/5 hidden`, which read as a contradiction in the same report.

Anything that breaks the identity is printed as `INCONSISTENT:` with the reason, never
silently omitted:

- an agent scope that did not take the filter, so its real surface is the full registration
  list rather than the trimmed one;
- a hidden split larger than what was registered (an unclassified hidden name has no known
  read-only/write side);
- `hidden + absent ≠ configured` (a name that is neither hidden nor reported absent).

`## Hidden tools` also stays bounded by the number of agents:

| Line | When |
|---|---|
| One status line | Always. `active in N agent scope(s); effective: X/Y hidden`, or `active in N of M agent scope(s)` when some scope could not take the filter, or `ready, not applied yet` / `configured, not applied`. |
| One header + one line per configured name | Always: the five reasons are the useful content. |
| One block of at most 3 agent lines, then `… and N more` | Only when a scope is inconsistent: no filter yet, a deny list that does not match the configuration, or a remembered failure with its message. |

Per-agent rows are not printed for the healthy case because the deny list is identical in
every agent scope by construction — repeating five names per agent would grow the report
linearly with the number of conversations and add nothing. `describe()` returns
`{ expected, missing, agents, effective, mismatches }` for the same reason: the names appear
once as `expected`, and `mismatches` carries only the agents that differ. Asserted at 12
agents by `describe() aggregates over 12 agents without listing their names` and `doctor
stays one line even with 12 agents`, which also pins the `## Hidden tools` section to exactly
8 lines.

`sample-doctor.mjs` renders a whole report from the shipped `cordis.patch.yml` (it parses the
real patch, so the sample cannot drift); use it when you need the current output verbatim.

## Configuration

The row in `cordis.patch.yml`:

```yaml
- id: wireshark-dsh
  name: '@dsh-wireshark/plugin'
  config:
    serverName: wireshark
    allowedRoots: ['<work>', '<captures>']
    indexDir: '<work>\index'
    relativeTo: '<workspace>'
    writeGuardEnabled: true
    hideBrokenTools: true
    hiddenTools:
      - 'wireshark_read_packets'
      - 'wireshark_flow_graph'
      - 'wireshark_decrypt_wpa'
      - 'wireshark_geoip_enrich'
      - 'wireshark_yara_scan'
```

| Key | Default | Meaning |
|---|---|---|
| `serverName` | `wireshark` | Must match the `@dsh-wireshark/connection` row's `serverName`; it is the `mcp__<serverName>__` prefix both halves use. Must match `[A-Za-z0-9_-]{1,32}`. |
| `allowedRoots` | `…\work`, `…\captures` | Write roots and the roots a command's capture path must sit in. A string array, or one string split on `;` / `,`. Empty array = deny every caller-path write. |
| `indexDir` | `<first root>\index` | Reported by `/wireshark-doctor`; also flagged when it is outside every allowed root. |
| `relativeTo` | process cwd | Base for relative paths in command input and tool arguments. |
| `writeGuardEnabled` | `true` | `false` registers no guard and logs a warning. |
| `hiddenTools` | the five names above | Raw server names removed from the tool surface. Empty array = register no restriction. |
| `hideBrokenTools` | `true` | Master switch for the trim. `false` registers no restriction at all, whatever `hiddenTools` says, and logs a warning. |

A malformed row never fails boot: each key is validated, a rejected value logs a warning
and falls back to its default.

The server's own `WIRESHARK_MCP_ALLOWED_DIRS` still applies, so keep the two lists in step.
This guard is the DSH-side half: it fires before the tool body runs, while the server's
check fires inside it, and the server also confines capture *reads* to its list.

## Failure behavior

- `ctx.commands` missing → one warning, no commands registered, plugin stays loaded.
- `ctx.tools.guard` missing → one warning, no guard, commands still registered.
- `ctx.tools.get`/`restrict` missing → one warning, no trim, guard and commands still work.
- `writeGuardEnabled: false` → one warning naming the consequence.
- `hideBrokenTools: false` or `hiddenTools: []` → one warning, no restriction registered.
- A registration that throws is caught and logged per command, so one failure cannot stop
  the rest.
- Because `inject` names `commands` and `tools`, a composition lacking either service
  leaves this plugin pending rather than half-loaded.

## `/wireshark-doctor`

Read-only report of: whether `commands`, `tools.guard`, and `tools.restrict` are available;
`serverName`; each allowed root and its canonical form; the index directory plus whether it
is writable by policy; `relativeTo`; the hidden tools as one aggregate status line plus a
one-line reason each, with any inconsistent agent scope named (at most three, then
`… and N more`); then two clearly separated counts for the tool surface — what the server
**registered**, and what is **effective** after the trim, with the recorded 41/13 split and a
`registered − hidden = effective` consistency line. The classification line covers the
registration list only and says so. It always names the two ways to restore a hidden tool.

`/wireshark-doctor` output for this machine's shipped config, five live agent scopes,
generated by `sample-doctor.mjs`:

```text
# wireshark-dsh doctor

## Services
- commands: available
- tools.guard: available
- tools.restrict: available
- plugin config: writeGuardEnabled=true, hideBrokenTools=true

## Policy
- serverName: wireshark (public names are mcp__wireshark__<tool>)
- allowedRoots: 
  - <work>
  - <captures>
- indexDir: <work>\index
- relativeTo: <workspace>
- guarded write tools: 13; read-only tools recorded as unguarded: 41

## Hidden tools
- active in 5 agent scope(s); effective: 5/5 hidden
- configured (5 raw names):
  - wireshark_read_packets: marked DEPRECATED by the server itself, and a real call returns 74,468 chars while DSH receives 16,000 (78.5% lost); get_packet_list + get_packet_details cover it
  - wireshark_flow_graph: one call can return 5,000,000 chars and DSH receives 16,000 (99.7% lost), so a single call spends a large part of the context
  - wireshark_decrypt_wpa: fails for every passphrase: the server builds -o "uat:80211_keys:"wpa-pwd:<pass>:<ssid>",1", which tshark 4.6.10 rejects as an invalid value
  - wireshark_geoip_enrich: fails unconditionally here: no geoip2 package and no GeoLite2 mmdb, so every call is DependencyMissing
  - wireshark_yara_scan: fails unconditionally here: no yara-python package, so every call is DependencyMissing
- restore one: remove its raw name from hiddenTools. Restore all: set hideBrokenTools=false.

## Live tool surface
- registered by the server: 54 mcp__wireshark__ tools (41 read-only + 13 write)
- classification check: no unclassified tool; all 54 recorded tools are registered — the recorded 41 read-only + 13 write split still applies (registration list only, independent of the trim)
- hidden by this bundle: 5 (1 write, 4 read-only)
- effective for an agent scope: 49 of 54 (37 read-only + 12 write), all 5 agent scope(s)
- consistency: 54 registered − 5 hidden = 49 effective — holds

## Source of the classification
- `wireshark_mcp/tool_annotations.py` (WRITE_TOOLS allowlist) and a live `tools/list` dump saved as `out/tool-classes.md` in this workspace.
- Hidden-tool reasons: `eval/tool-matrix.md`, sections 3, 4 and 8.4.
- A hidden tool's read-only/write split comes from the recorded classification, not from a live annotation read: dsh-mcp-client drops `readOnlyHint`.
```

## Recorded classification

`WRITE_TOOLS` copies the server's explicit allowlist in
`wireshark_mcp/tool_annotations.py`. `READ_ONLY_TOOLS` copies the remaining
`read_only_hint=True` tools. Both were confirmed against a live `tools/list` dump of 54
tools saved as `out/tool-classes.md` in this workspace. `wireshark_index` is the one write
tool that is not `destructiveHint: true`; the server marks it "writes only its own cache".

## Hidden-tool provenance

The five default names and their reasons come from `eval/tool-matrix.md`, which called all
54 tools for real against this machine's server (Node v26.13.0, `--profile full`,
`WIRESHARK_MCP_MAX_RESULT_CHARS=16000`). Sections 3, 4, and 8.4 own the cap measurements,
the broken `-o` form, the missing dependencies, and the recommendation to turn these tools
off. The same file is why the write guard exists (section 8.5).

## Provenance of the playbook text

Step order, filters, and output sections are taken from
`wireshark_mcp/prompts.py`; only the call syntax is rewritten. The wording is paraphrased
where the upstream text named a raw tool, because the model must see the namespaced name.

## Known limits

- The commands do not start a model turn. Each returns text the UI shows; you decide
  whether to hand it to the agent.
- The guard covers tool *arguments*. A write the server performs from its own
  configuration (its index directory, its case directory) is not a caller choice and is
  not inspected.
- The guard cannot stop a shell tool or a Python script from writing wherever the OS allows;
  it only constrains calls to the 13 namespaced tools.
- The trim hides tools; it does not unregister them. A scoped restriction masks them from
  the model, so a direct `ctx.tools.execute()` call or another agent without the filter
  could still reach one.
- The trim is per agent and starts from `agent/created`. An agent that already existed
  before this plugin loaded is picked up by the initial sweep when the agent registry is
  reachable, and otherwise on its next `tools/change`.
- Only English playbooks are shipped. `/wireshark-doctor` and all playbooks are English;
  the bundle's locale files localize the Plugin Manager metadata only.
- No command declares `input.attachments`, so the executor rejects a submission that carries
  composer images or files with an error before the handler runs. The input is plain text;
  paths are typed, not attached.
- A `pre-execute` listener that runs *before* the guard can still ask for approval, but
  cannot undo a guard denial.
- Hidden-tool reasons describe this machine's venv. A host with `geoip2` and `yara-python`
  installed should drop those two names from `hiddenTools`, and the reason text will still
  claim they fail — the doctor quotes the recorded measurement, not a live probe.

## Self-checks

Run from this package's root. All three mandatory checks and the behavior harness pass on
Node v26.13.0 and Python 3.13.17; the full transcript is in `SELF-CHECK.md`.

```console
$ node --check index.js
[exit code: 0]

$ python check-manifests.py          # yaml.safe_load_all + json.load with shape assertions
== YAML: cordis.patch.yml ==
ok   parsed: 1 document(s)
ok   top-level node is a list: list
ok   entry has exactly the `insert` op: ['insert']
ok   row id/name: id='wireshark-dsh' name='@dsh-wireshark/plugin'
ok   config.serverName: 'wireshark'
ok   config.allowedRoots is a 2-string list: ['<work>', '<captures>']
ok   config.writeGuardEnabled is bool true: True
ok   config.hideBrokenTools is bool true: True
ok   config.hiddenTools is the 5 recorded raw names: ['wireshark_read_packets', 'wireshark_flow_graph', 'wireshark_decrypt_wpa', 'wireshark_geoip_enrich', 'wireshark_yara_scan']
== JSON: package.json ==
ok   parsed
ok   name is @dsh-wireshark/plugin: '@dsh-wireshark/plugin'
ok   version is 1.0.0: '1.0.0'
ok   dsh.bundle.patch is ./cordis.patch.yml: './cordis.patch.yml'
== JSON: locale/en.json, locale/zh.json ==
ok   locale/en.json parsed / ok   locale/zh.json parsed (meta.detail → docs/DETAIL.md exists)
== 0 failing assertion(s) ==
[exit code: 0]

$ node selfcheck.mjs
# 67 checks, 0 failed; exit code 0
[exit code: 0]
```

The bare forms of the two Python checks:

```console
$ python -c "import yaml; yaml.safe_load(open('cordis.patch.yml', encoding='utf-8'))"
[exit code: 0]
$ python -c "import json; json.load(open('package.json', encoding='utf-8'))"
[exit code: 0]
```

`selfcheck.mjs`, `check-manifests.py`, `run-selfcheck.py`, `selfcheck-transcript.txt`, and
`SELF-CHECK.md` are verification-only and are not in `package.json` `files`, so a packed
bundle ships none of them; a linked local directory still shows them next to the sources.

Nothing here was installed by the self-check: activation in Plugin Manager and rendered icons
remain unverified by `selfcheck.mjs`. The rest has since been confirmed in a live DSH — the
trim makes `read_packets`, `flow_graph`, and `geoip_enrich` fail as `unknown tool` while
`aggregate` and `get_capabilities` still work, the guard refuses `filter_save` into
`C:\Windows\Temp`, and `/wireshark-doctor` and `/wireshark-audit` render in the GUI.

