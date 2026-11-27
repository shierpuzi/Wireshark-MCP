# DeepSeek Harness plugin bundles — `plugins/for_DSH/`

Two DSH plugin bundles that wire `wireshark-mcp` into
[DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness), plus the compensation a DSH
model needs because the harness bridge does not forward everything this server publishes.

> **Tested on DeepSeek Harness `0.2.2-rc.5` only. No other DSH version was tested.**
> DSH is pre-release software: its plugin loader, MCP bridge and permission pipeline can each change
> between builds, and any of them can invalidate part of what these bundles do.

## The two bundles

| Bundle | Kind | What it does |
|---|---|---|
| `dsh-bundle-wireshark-mcp/` | configuration only, no code | Inserts one `@deepseek-ai/dsh-mcp-client` row that runs the stdio server. Supplies the 54-tool surface as `mcp__wireshark__*`. |
| `dsh-bundle-wireshark-dsh/` | Host plugin (`index.js`) | Compensates for three gaps the bridge leaves open — see below. |

Install the first if you only want the tools. Install both if you want the slash commands, the
pre-dispatch write guard and the trimmed tool surface as well.

## What the Host plugin adds

**1. The six MCP prompts become slash commands.** `dsh-mcp-client` forwards `tools/list` and
`resources/*` but not `prompts/list`, so the server's `security_audit`, `performance_analysis`,
`incident_response`, `traffic_overview`, `analyze_with_hypothesis` and `investigate_alert` prompts are
unreachable from a DSH model. Each is re-published as a command whose text is the same playbook with
the tool names rewritten to the `mcp__wireshark__*` form the model can actually call:

| Command | Server prompt |
|---|---|
| `/wireshark-audit <pcap>` | `security_audit` |
| `/wireshark-perf <pcap>` | `performance_analysis` |
| `/wireshark-incident <pcap>` | `incident_response` |
| `/wireshark-overview <pcap>` | `traffic_overview` |
| `/wireshark-hypothesis <pcap> [\| <hypothesis>]` | `analyze_with_hypothesis` |
| `/wireshark-alert <pcap> \| <ioc> [\| <ioc type>]` | `investigate_alert` |
| `/wireshark-doctor` | — (new, read-only self-report) |

**2. A pre-dispatch write guard.** The bridge keeps only name, description and schemas, so MCP
annotations are dropped and the 13 tools that write files look identical to the 41 read-only ones.
The plugin registers a `ctx.tools.guard()` denial that fires only for those 13, and only when a
path argument (`output_file`, `output_prefix`, `dest_dir`, `input_text_file`) resolves outside the
configured `allowedRoots`. Read-only tools are never inspected.

**3. A trimmed tool surface.** Five tools are unusable or badly lossy against TShark 4.6.10, so a
scoped `ctx.tools.restrict()` hides them and is reapplied whenever the registration set changes:
`read_packets` (deprecated, 86.9% of its payload lost to the result cap), `flow_graph` (up to
99.7% lost), `decrypt_wpa` (its `80211_keys` flag is rejected for every passphrase), and
`geoip_enrich` / `yara_scan` (both `DependencyMissing` here). `hideBrokenTools: false` restores all
five; the setting exists because the last three are fixable by installing the extras.

`/wireshark-doctor` reports all three: which services answered, the effective roots and index
directory, why each hidden tool is hidden, and whether `registered − hidden = effective` still holds.

## Before installing: fill in the placeholders

The shipped YAML and the README in each bundle use placeholders so the repository does not carry one
machine's drive layout. **Both bundles will refuse to work until you replace them** — a `command` of
`<venv>\Scripts\python.exe` is not a program.

| Placeholder | Replace with |
|---|---|
| `<venv>` | The virtualenv holding `wireshark-mcp`, e.g. `C:\wireshark-mcp\.venv` |
| `<wireshark>` | The Wireshark install directory holding `tshark.exe` and its five companions |
| `<captures>` | An existing directory with your `.pcap` / `.pcapng` inputs (read-mostly) |
| `<work>` | An existing writable directory for derived captures, exports and the index |
| `<workspace>` | Any existing directory; used as the child process `cwd` and the base for relative command paths |
| `<bundle-root>` | Wherever you cloned or linked these bundles |

In `dsh-bundle-wireshark-mcp/cordis.patch.yml`, keep `serverName: wireshark` unless you also change
it in the other bundle — the plugin matches on that name. In `dsh-bundle-wireshark-dsh/cordis.patch.yml`,
`allowedRoots` should list the same two directories as `WIRESHARK_MCP_ALLOWED_DIRS`, otherwise the
two fences disagree and one of them will reject a write the other allows.

## Installing

Through DSH's plugin manager, pointing at the bundle directory:

```text
plugin_manager action=install_bundle target=<absolute path to dsh-bundle-wireshark-mcp>
plugin_manager action=install_bundle target=<absolute path to dsh-bundle-wireshark-dsh>
```

Then restart or refresh the session and run `/wireshark-doctor`. Expect it to report `commands:
available`, `tools.guard: available`, `34` registered minus `5` hidden for `core`, or `54` minus `5`
for `full`, with `consistency: … holds`.

Verify the fence in both directions before trusting it: a `filter_save` into `<work>` should succeed,
and the same call into `C:\Windows\Temp` should fail with `WIRESHARK_MCP_ALLOWED_DIRS`-style refusal
naming the configured roots.

## Self-checks

`dsh-bundle-wireshark-dsh/selfcheck.mjs` runs 71 assertions against the plugin without DSH: the guard
scope, the 13 denials, command grammar, playbook rendering, `apply()` on hostile configs, the doctor
report and the trim identity.

```
node selfcheck.mjs
```

In this portable copy the 15 assertions that need a real capture file report `SKIP` and are counted
separately in the summary (`56 passed, 15 skipped, 0 failed`). Point `PCAP_DIR` at a directory with
`syn_scan_burst.pcap` to run them.

`check-manifests.py` and `run-selfcheck.py` do the same for the YAML and JSON manifests.

## Limits, stated plainly

- **One DSH version.** `0.2.2-rc.5`. The scoped-restriction trick in particular depends on DSH
  refusing a context-global `tools.restrict()`; a build that changes that refusal changes this plugin.
- **One engine.** TShark 4.6.10 on Windows x64. The hidden-tool list follows from that engine's
  behaviour. Re-check `decrypt_wpa`, `read_packets` and `flow_graph` after any engine upgrade — the
  first one may simply start working.
- **`tools/change` timing is inferred.** The tests drive the listener directly; the real emission
  order was not instrumented. What is measured is the end state: with the plugin installed, the five
  hidden tools answer `unknown tool` and the other 49 work.
- **Icon and detail page rendering** in DSH's Plugin Manager was not visually verified.
- The Host plugin reads `ctx.agents` through `ctx.reflect.get('agents', false)` rather than declaring
  the injection, because `inject` is fixed at load and a missing service would leave the fiber
  pending. If DSH makes `agents` a hard dependency of this pattern, that line should become a normal
  injection.

## What is not here

The skills adapted for DSH live in [`skills/for_DSH/`](../../skills/for_DSH/), not in this directory.
The two defects this work found upstream are proposed separately and are **not** required for these
bundles: the `decrypt_wpa` command construction and the line-oriented result cap. Until they land,
the bundles document and work around both.
