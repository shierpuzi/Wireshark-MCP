---
name: wireshark-dsh-operations
description: >-
  Install, configure, verify and repair the Wireshark MCP server inside DeepSeek Harness: which
  bundle and profile to use, how the mcp__wireshark__* tool namespace is produced, ALLOWED_DIRS and
  the fail-closed write fence, the DuckDB index directory and how to clean it, the 300 s call timeout
  and 16,000-character result cap, what to do when the tools are missing or the server will not
  start, the "capture succeeded with 0 packets" trap, degraded behaviour on a Wireshark engine below
  3.6, and how to read the four MCP resources. Use whenever the question is about the DSH wiring
  itself — installation, profile choice, environment variables, paths, permissions, timeouts,
  capability checks, upgrading Wireshark or wireshark-mcp, or a tool that fails for an
  infrastructure reason. Not for analysing a capture (use wireshark-traffic-analysis) and not for
  running tshark commands by hand (use tshark-cli-analysis).
---

# Wireshark MCP operations inside DeepSeek Harness

This skill is about the pipe, not the packets. Everything below was measured on Windows 11 with
TShark **4.6.10**, `wireshark-mcp` **4.0.0** installed with the `[index]` extra (DuckDB) in a
dedicated venv, Python 3.13.17 and Npcap 0.9983, driven from **DeepSeek Harness 0.2.2-rc.5**
(`web` profile). **That is the only DSH version tested**; anything below that depends on how DSH
wires plugins or bridges MCP may differ on another build.

Paths appear as placeholders because the absolute locations are machine-specific. Substitute your
own, then read every occurrence the same way:

| Placeholder | What it means |
|---|---|
| `<wireshark>` | The Wireshark install directory holding `tshark.exe` and the other five CLIs |
| `<venv>` | The virtualenv where `wireshark-mcp` is installed |
| `<captures>` | Read-mostly root holding the `.pcap` / `.pcapng` inputs |
| `<work>` | Writable root for derived captures, exports, TSVs and the index |
| `<bundle>` | Directory holding the DSH bundle(s) from this repository |
| `<skills>` | Wherever this skill's folder was copied into the DSH skills directory |

All the numeric results below — timings, sizes, row counts, exit codes — are measurements, not
placeholders. They came from this one environment and will shift on different hardware.

## 1. What is installed, and where

| Part | Path | Notes |
|---|---|---|
| Wireshark / TShark 4.6.10 | `<wireshark>` | `tshark.exe`, `capinfos.exe`, `mergecap.exe`, `editcap.exe`, `dumpcap.exe`, `text2pcap.exe`. **Not on `PATH`** — the installer does not add it. |
| wireshark-mcp 4.0.0 + `[index]` | `<venv>` | Run as `<venv>\Scripts\python.exe -u -m wireshark_mcp.server serve --profile full` |
| DSH connection bundle | `<bundle>/dsh-bundle-wireshark-mcp` | A configuration-only bundle: it inserts one `@deepseek-ai/dsh-mcp-client` row and contains no code. |
| Capture roots | `<captures>`, `<work>` | Inputs and outputs; the only paths the MCP tools will read or write. |
| Index directory | `<work>\index` | DuckDB files, one per indexed capture path (§5). |

The server name is `wireshark`, which is why every tool surfaces to the model as
`mcp__wireshark__<raw name>` — `mcp__wireshark__wireshark_aggregate`, not the server-side short form.
The double word is DSH's `mcp__<server>__<rawName>` contract, not a mistake in this repository.

DSH is **not** in the upstream installer's client-detection list (21 entries on this build, verified with
`python -m wireshark_mcp clients`), so `wireshark-mcp install` will never wire it up. DSH is served by
the bundle route: `plugin_manager` with `install_bundle`, target
`<bundle>/dsh-bundle-wireshark-mcp`. Do not hand-edit `$DSH_HOME` profile files to
fake a client config.

The CLI has these subcommands, all run through the venv interpreter:
`serve` (what the bundle starts), `install` / `update` / `uninstall` (other clients only), `doctor`
(toolchain + client diagnostics), `config` (print a manual config snippet) and `clients` (list detected
clients). `config` is the one worth knowing when someone needs to wire this server somewhere else: it
prints the command/args/env block instead of guessing at it.

## 2. Profiles: pick the smallest surface that answers the question

`--profile` is an argument of the server command inside `cordis.patch.yml`. Measured surface sizes:

| Profile | Tools | What it removes | Remaining disk-writing tools |
|---|---|---|---|
| `full` (default) | 54 | nothing | all 13 |
| `analysis` | 42 | live capture + interface listing, and 10 caller-directed writing tools | `mcp__wireshark__wireshark_case`, `mcp__wireshark__wireshark_index` only |
| `core` | 34 | the above plus eight advanced tools (listed below) | `mcp__wireshark__wireshark_case`, `mcp__wireshark__wireshark_index` only |

The eight advanced tools that only `core` removes:
`mcp__wireshark__wireshark_decode_as`, `mcp__wireshark__wireshark_decrypt_tls`,
`mcp__wireshark__wireshark_decrypt_wpa`, `mcp__wireshark__wireshark_flow_graph`,
`mcp__wireshark__wireshark_get_capabilities`, `mcp__wireshark__wireshark_get_packet_bytes`,
`mcp__wireshark__wireshark_scan_file_signatures`, `mcp__wireshark__wireshark_set_protocol_prefs`.

Two consequences worth knowing before choosing:

- `core` removes `mcp__wireshark__wireshark_get_capabilities`, which is the tool you use to prove the
  engine is healthy. A "minimal context" profile that cannot self-diagnose is a bad trade for an
  operations install.
- `analysis` looks like "read-only", but it still advertises `mcp__wireshark__wireshark_index` and
  `mcp__wireshark__wireshark_case`, which write to the index directory and the case directory. Neither
  tool takes a caller-chosen output path, so neither can be aimed outside the allowed roots — that is
  why upstream excludes only the ten caller-directed writers from `analysis`.

Cost of `full`: the whole `tools/list` payload is ≈ **17.3 KB** of `name` + `description` +
`inputSchema` on **every request round** (10.7 KB schema + 5.0 KB prose). Connection plus tool
enumeration measured ≈ **640 ms** (647 / 634 / 638 ms over three cold starts). Both are fixed costs;
if the session is offline-analysis-only, `analysis` reclaims a quarter of the tool-list bytes at the
price of live capture and the ten writer tools.

## 3. The environment block that matters

The bundle sets these; change them in `cordis.patch.yml`, not in a shell profile, so DSH always
starts the server with the same environment.

```yaml
env:
  WIRESHARK_MCP_TSHARK_PATH: '<wireshark>\tshark.exe'
  WIRESHARK_MCP_CAPINFOS_PATH: '<wireshark>\capinfos.exe'
  WIRESHARK_MCP_MERGECAP_PATH: '<wireshark>\mergecap.exe'
  WIRESHARK_MCP_EDITCAP_PATH: '<wireshark>\editcap.exe'
  WIRESHARK_MCP_DUMPCAP_PATH: '<wireshark>\dumpcap.exe'
  WIRESHARK_MCP_TEXT2PCAP_PATH: '<wireshark>\text2pcap.exe'
  WIRESHARK_MCP_ALLOWED_DIRS: '<work>,<captures>'
  WIRESHARK_MCP_INDEX_DIR: '<work>\index'
  WIRESHARK_MCP_MAX_RESULT_CHARS: '16000'
```

| Variable | Default when unset | Effect |
|---|---|---|
| `WIRESHARK_MCP_TSHARK_PATH` … `_TEXT2PCAP_PATH` (six) | discovery on `PATH` | Because the installer does not touch `PATH`, leaving these unset resolves to an old install or to nothing. Pin all six. |
| `WIRESHARK_MCP_ALLOWED_DIRS` | unset = **all writes disabled** | Comma-separated roots. Read paths are confined too, so a capture outside these roots is unreadable by the tools. |
| `WIRESHARK_MCP_INDEX_DIR` | `~\.wireshark-mcp\index` | Unset, DuckDB scratch lands in the user profile. Point it at the workspace `out\index`. |
| `WIRESHARK_MCP_INDEX_TIMEOUT` | 1800 s, clamped 30–7200 | Index build budget inside the server. Indexed queries have their own fixed deadlines: 60 s per SQL query (200 rows returned per query) and 600 s for a timeline/diff/export pass. |
| `WIRESHARK_MCP_CASE_DIR` | first allowed root + `\.wireshark-mcp-cases` | Where `mcp__wireshark__wireshark_case` stores case files; must itself resolve inside an allowed root. |
| `WIRESHARK_MCP_MAX_RESULT_CHARS` | 8000, minimum 512 | Truncation point for one tool result. Configured to 16000 here. |
| `WIRESHARK_MCP_AGGREGATE_SCAN_LIMIT` | 1,000,000, clamped 1,000–10,000,000 | Row ceiling for the tshark aggregation path only. The indexed path is fixed at 50,000,000. |
| `WIRESHARK_MCP_AGGREGATE_TIMEOUT` | server default | Aggregation budget inside the server. |

## 4. ALLOWED_DIRS and the fail-closed write fence

With `WIRESHARK_MCP_ALLOWED_DIRS` set to the two workspace roots, all four fences behave as follows
(all four observed on this installation, not inferred):

| Situation | Result |
|---|---|
| Write inside an allowed root | succeeds |
| Write outside, e.g. `C:\Windows\Temp\x.pcapng` | `{"success": false, "error": {"type": "PermissionDenied", "message": "Access denied: output path is outside allowed directories"}}`, and DSH marks the call failed |
| **Read** outside, e.g. `input_file = C:\Windows\win.ini` | `{"type": "PermissionDenied", "message": "Access denied: path is outside allowed directories"}` — reads are confined too |
| `WIRESHARK_MCP_ALLOWED_DIRS` removed | every write, temp write and case write returns `PermissionDenied` ("File writes are disabled. Set WIRESHARK_MCP_ALLOWED_DIRS …"). Fail closed, not fail open. |

Windows-specific hardening comes for free: `\\?\` and `\\.\` device paths, reserved device names
(`CON`, `NUL`, `COM1`…) and NTFS alternate-data-stream paths are rejected as `InvalidParameter`
before the directory check runs.

Practical rule for any session: put derived captures, exports and index files under
`<work>`. To analyse captures living elsewhere, **widen the root** in
`cordis.patch.yml` and restart the server — never copy a capture somewhere just to dodge the fence,
and never treat a `PermissionDenied` as "the file is broken".

## 5. Index directory: growth, reuse and cleanup

`mcp__wireshark__wireshark_index` writes one DuckDB file per capture **path**: the file name is
`<sha256-of-the-absolute-path[:24]>.duckdb` in `WIRESHARK_MCP_INDEX_DIR`. The build also records the
capture's size, mtime and content SHA-256 inside `index_meta`, and a later lookup reuses the file only
while those still match — so a modified capture silently invalidates its own index (`stale`), and a
capture moved to a different path produces a second index file. Measured sizes: a small sample capture
→ 1.3 MB, a 290 MB / 1,769,472-packet capture → 13.6 MB (≈5% of the capture). The same directory also
receives:

- `.build-<uuid>/` — per-build scratch (a TSV export plus a temporary DuckDB), removed in a `finally`
  block whether the build succeeded or failed, so a crash leaves nothing here;
- `.spill/<uuid>/` — DuckDB temp files for a query that exceeds the 2 GB in-memory limit, removed when
  the connection closes;
- `exports/<name>/` — Parquet output from `mcp__wireshark__wireshark_index(action="export")`
  (`packets`, `flows`, `captures`), written through a temporary `.<name>-<uuid>/` sibling and renamed
  into place.

Because the file name is derived from the capture path, re-indexing an unchanged capture reuses the
existing file; re-indexing an edited capture rebuilds it; and the same capture copied to a new location
leaves the old file behind as dead weight. Cleanup is therefore safe and simple:

```powershell
# run while no session is querying that index
Remove-Item '<work>\index\*.duckdb' -Force
Remove-Item '<work>\index\.spill' -Recurse -Force
Remove-Item '<work>\index\exports' -Recurse -Force
```

Deleting an index costs one rebuild (56 s for the 290 MB capture) and nothing else — no evidence is
lost, because every index is derived from a capture that still exists. Do not delete the index
directory itself while a session is actively querying; expect the running query to fail and require a
re-index. Before deleting anything, `mcp__wireshark__wireshark_index(action="status")` lists what the
server currently considers fresh, stale or missing, so a cleanup does not have to be blind.

Measured payoff for rebuilding instead of fighting the tshark path:

| Path | Query | Time | Ceiling |
|---|---|---|---|
| tshark | `group_by=ip.dst` on 1.77M packets | 8,740 ms | ❌ `LimitExceeded` at 1,000,000 rows |
| index build | `mcp__wireshark__wireshark_index`, once | 56,184 ms | 1,769,472 packets indexed, 0 rejected |
| index | the same query | **81 ms** | 50,000,000 rows, `coverage.source = "index"` |

## 6. Timeouts, result size, and the two different kinds of truncation

- DSH `mcp-client` allows **60 s per `tools/call`** by default; the bundle raises `toolCallTimeoutMs`
  to **300,000 ms** because a DuckDB index build or a whole-capture statistic does not fit in 60 s.
  `startupTimeoutMs` is 120,000 ms and `failOnStartupError` is `false`, so a broken server can never
  block DSH from booting — the tools simply do not appear.
- A 300 s timeout is a boundary, not evidence: when a call dies at the timeout, narrow the scope and
  retry once; do not conclude the capture has no such traffic.

### Truncation is structural for aggregates and destructive for text

One result is capped at `WIRESHARK_MCP_MAX_RESULT_CHARS` (8000 by default, 16000 here), but **what the
cap does to your data depends on the tool**, and only one of the two behaviours is safe.

**Safe — `mcp__wireshark__wireshark_aggregate` truncates structurally.** It returns JSON with
`groups_total` and `groups_returned` next to `truncated`, so the cap can only drop whole groups and it
tells you it did. Measured on the 8431-packet `out\dsh_live.pcapng` with `group_by="ip.dst"`,
`top_k=5`:

```text
"matched_packets": 8310, "groups_total": 40, "groups_returned": 5, "truncated": true,
"coverage": {"status": "complete", "scanned": 8310, "limit": 1000000, "source": "tshark"}
```

40 groups existed, 5 came back, the totals still describe the whole capture. Use `top_k` freely to keep
responses small; raise it (or add `sort_by`/`distinct`) to see more. This is the tool to reach for when
you want a bounded answer about a big capture.

**Destructive — the text tools lose rows in the middle, and their footer lies.** The server implements
the cap with `smart_truncate` (`wireshark_mcp/tools/formatting.py`): it keeps a head, inserts
`[... N chars omitted, use offset for pagination ...]`, and keeps at most the last 500 characters.
Rows in the middle are gone, and the row count printed in the footer is the **requested** page size, not
what survived. Measured on the same capture, `mcp__wireshark__wireshark_get_packet_list`:

| `limit` | result | rows actually delivered | footer |
|---:|---|---:|---|
| 100 | 11,097 chars, not capped | 99 | `[Showing 100/8432 lines. Next: offset=100]` |
| 200 | exactly 16,000 chars, `truncated: true` | **142** — frames 1–139, then 197–199; 58 rows missing | `[Showing 200/8432 lines. Next: offset=200]` |
| 500 | exactly 16,000 chars, `truncated: true` | **143** — frames 1–139, then 496–499, the first cut mid-line | `[Showing 500/8432 lines. Next: offset=500]` |

So `limit=500` silently discarded about 70% of the page while still advertising 500 lines. The rules
that follow:

1. **`mcp__wireshark__wireshark_get_packet_list`: keep `limit` ≤ 100.** That page fits under the cap
   and is lossless. Do not raise it to "get more per call" — you get *fewer* rows per call.
2. **Never derive a total from paged text.** A footer that says `Showing 500/8432` is not 500 rows in
   hand and not proof that 8432 frames were enumerable. For a total use
   `mcp__wireshark__wireshark_aggregate`, `mcp__wireshark__wireshark_get_file_info`, or a SQL
   `count(*)` through `mcp__wireshark__wireshark_index(action="query")`.
3. **Count what you actually received.** Look for the `[... N chars omitted ...]` marker and for
   `truncated: true` before using any count from a text tool, and compare the frame numbers at the head
   and the tail — a jump means rows were cut out of the middle.
4. **`mcp__wireshark__wireshark_follow_stream` has the same defect** at its default page size: with
   `limit_lines=200` every page reported `Displaying 200 lines` while delivering 146–187 lines, and
   `offset_lines` still advanced by 200, so the missing lines can never be fetched. Use a small
   `limit_lines`, or read the stream with the `tshark -z follow,...` form where nothing is capped.

### Two text tools that are worst-case by design

| Tool | Real output | Delivered | Loss | Verdict |
|---|---:|---:|---|---|
| `mcp__wireshark__wireshark_read_packets` | 121,287 chars measured at `limit=50` on the 25-packet `pcaps\syn_scan_burst.pcap` (another capture in this workspace measured 74,468) | 15,939 of that (the whole envelope is 16,000) | 86.9% (78.5% on the smaller measurement) | Self-labelled `[DEPRECATED]` in its own description. Keep `limit` at 1–2 packets if you must use it, and prefer `mcp__wireshark__wireshark_get_packet_list` / `mcp__wireshark__wireshark_get_packet_details` |
| `mcp__wireshark__wireshark_flow_graph` | up to 5,000,000 chars | 16,000 | 99.7% | Only when a time-sequence diagram is genuinely the answer, and expect head + tail with a hole in between — not a graph you can count on |

The loss ratio depends on packet size, so treat both figures as ranges rather than constants: what does
not change is that these two tools keep roughly 16 KB of a payload that can be one or two orders of
magnitude larger, with the middle removed.

`mcp__wireshark__wireshark_extract_fields` sits in between: `limit=100` is lossless (~5.4k chars),
`limit=200` is lossless (~10.8k), `limit≥500` gets capped and loses rows. Keep it at ≤ 200 lines, and
remember the header counts as a line.

## 7. Tools that cannot work on this installation

Three tools fail on every call here for reasons that no argument can fix. Recognise them instead of
retrying.

| Tool | Failure | Cause and workaround |
|---|---|---|
| `mcp__wireshark__wireshark_decrypt_wpa` | `ExecutionError` — `tshark: Invalid -o flag "<redacted>": 80211_keys:1: invalid value: wpa-pwd:<pass>:<ssid>` (exit 1) | Server bug, unconditional: it builds `-o uat:80211_keys:"wpa-pwd:<pass>:<ssid>",1`, which TShark 4.6.10 rejects. Two forms verified by hand on this install: the above fails (exit 1), and `-o 'uat:80211_keys:"wpa-pwd","<pass>:<ssid>"'` succeeds (exit 0, dissection proceeds). Use the CLI (`tshark-cli-analysis`) — do not retry the tool with other passwords or SSIDs |
| `mcp__wireshark__wireshark_geoip_enrich` | `success:false`, `type: DependencyMissing` — `geoip2 library not installed. Install with: pip install wireshark-mcp[geoip]` | Neither the `geoip2` package nor a GeoLite2 mmdb is installed. Installing the extra is not enough: the tool then needs `GeoLite2-City.mmdb` in `~\.wireshark-mcp\geoip\` or `GEOIP_DB_PATH`, and without it reports `type: DatabaseMissing` |
| `mcp__wireshark__wireshark_yara_scan` | `success:false`, `type: DependencyMissing` — `yara-python library not installed. Install with: pip install wireshark-mcp[yara]` | `yara-python` is absent. Bundled rules ship with the server, so only the package is missing; after installing it the tool works |

Both dependency failures are honest: `success: false` with a typed error, surfaced by DSH as a normal
tool error. Nothing is silently reported as "no findings" — which is exactly why a *clean* result from
any other detector should still not be read as "none of this exists".

`mcp__wireshark__wireshark_decrypt_tls` and `mcp__wireshark__wireshark_verify_ssl_decryption` are a
different case: they need a keylog file you supply, not a missing package, so a correct call can succeed.

## 8. When the tools are missing or the server will not start

Work top-down; every step is cheap and eliminates a whole class of cause.

1. **Are the tools advertised at all?** If `mcp__wireshark__*` does not exist in the session, the
   client row is not installed or the server failed to start. `failOnStartupError: false` means a
   start failure is silent by design.
2. **Run the server by hand** and read stderr — this is the fastest signal:
   ```powershell
   & '<venv>\Scripts\python.exe' -u -m wireshark_mcp.server serve --profile full
   ```
   A missing dependency, a bad interpreter path or a broken venv shows up here in plain text.
3. **Check the toolchain**: `python -m wireshark_mcp doctor` from the venv, with the six
   `WIRESHARK_MCP_*_PATH` variables set. On this machine it reported all six suite binaries `[OK]`,
   `Preferred capture backend : dumpcap`, and three detected client configs (none of them DSH). Inside a
   session the same facts come from `mcp__wireshark__wireshark_get_capabilities` or the
   `wireshark://capabilities` resource.
4. **Check the venv interpreter path** in `cordis.patch.yml` still exists; a moved or upgraded venv
   breaks the `command:` line without any other symptom.
5. **Check for a `PYTHONIOENCODING` problem**: paths with non-ASCII characters and Windows code pages
   are the classic cause of a server that starts and then emits garbage. The bundle sets
   `PYTHONIOENCODING=utf-8` and `PYTHONUNBUFFERED=1`; keep them.
6. **Re-install the bundle** with `plugin_manager` (`install_bundle`, same target). Editing profile
   YAML by hand is not the supported path.

A useful distinction when triaging a failing call: a **tool-level** error comes back as a normal
result with `success: false` plus an error `type` (`PermissionDenied`, `FileNotFound`,
`LimitExceeded`, `InvalidParameter`); an **infrastructure-level** failure means no result at all —
the tool is missing, or the call dies at the timeout.

## 9. The "capture succeeded but contains 0 packets" trap

Measured on this host: `mcp__wireshark__wireshark_capture` on the `以太网` (Ethernet) adapter with
traffic produced 8,431 packets / 5.2 MB in 5 s, while the same call on the disconnected `WLAN`
adapter returned `success: true` and a capture file with **0 packets**.

So the `success` field answers "the writer ran", not "the network had traffic". Verification that
actually works, in order:

1. `mcp__wireshark__wireshark_get_file_info` on the produced file and read the packet count;
2. `mcp__wireshark__wireshark_stats_protocol_hierarchy` — an empty hierarchy on a non-empty file means
   a decode problem, an empty file means no traffic;
3. `dumpcap -D` (`<wireshark>\dumpcap.exe -D`) to see the interface list; Npcap
   0.9983 exposes about eleven interfaces including Loopback, and the numbering is not stable across
   boots — match by name, not by index.

Never report "the network was idle" from a `success: true` capture. Report the packet count and the
interface, or report the check as not done.

## 10. Engine version: below Wireshark 3.6 it degrades silently

`wireshark-mcp` requires Wireshark 3.6 or newer. This machine originally had 3.0.6 (2019) installed at
`C:\Program Files\Wireshark`, and every call still *succeeded* — with hollow answers:

- `mcp__wireshark__wireshark_open_file` → *"Detailed file metadata unavailable (capinfos not installed
  or file summary failed)"*
- `mcp__wireshark__wireshark_quick_analysis` → `[W] Could not read file info`

After installing 4.6.10 the same calls returned full capinfos metadata (SHA-256, packet count, rate,
interface list). The lesson is the diagnostic rule: **"the server connects" does not mean "the tools
work"**. Verify with `mcp__wireshark__wireshark_get_capabilities` — it reports `available` plus the
version string for all six binaries (`(v4.6.10-0-geac916f07299)` here). Any binary reported
`available: false` explains exactly which specialized tool will fail.

Two optional extras fail loudly rather than silently, and both are **not installed** here:
`mcp__wireshark__wireshark_extract_fingerprints` / `mcp__wireshark__wireshark_geoip_enrich` need a
GeoLite2 database, and `mcp__wireshark__wireshark_yara_scan` needs the `yara-python` extra. Expect a
dependency error, not an empty result.

## 11. Reading the MCP resources (and why the prompts are not here)

The server publishes four readable resources and one template. They are not injected into the model
context automatically; read one when you actually need it:

```text
list_mcp_resources(server="wireshark")
   wireshark://reference/display-filters   display-filter cheatsheet
   wireshark://reference/protocol-fields   common field names
   wireshark://guide/usage                 recommended analysis workflows
   wireshark://capabilities                machine-readable toolchain status

read_mcp_resource(server="wireshark", uri="wireshark://capabilities")

list_mcp_resource_templates(server="wireshark")
   wireshark://cases/{case_id}             one investigation case file as JSON
```

`wireshark://capabilities` is the operations answer to "is this install healthy": the same six-binary
`available` / `requirement` / `purpose` table that `mcp__wireshark__wireshark_get_capabilities` returns,
without spending a tool call. The one difference is that the **resource omits the version strings** —
when you need to prove the engine version, call the tool and read its `version` fields
(`(v4.6.10-0-geac916f07299)` here).

DSH's MCP client bridges **resources**, not **prompts**. The server's six MCP prompts
(`security_audit`, `performance_analysis`, `incident_response`, `traffic_overview`,
`analyze_with_hypothesis`, `investigate_alert`) are therefore unreachable as prompts here. This
workspace supplies them as slash commands instead — `/wireshark-audit`, `/wireshark-perf`,
`/wireshark-incident`, `/wireshark-overview`, `/wireshark-hypothesis`, `/wireshark-alert` — each taking
a pcap path and expanding into the same step-by-step script with the tool names rewritten to
`mcp__wireshark__*`.

Those commands, and one read-only self-check `/wireshark-doctor` that reports which services answered,
the effective write roots and index directory, and whether the live tool surface still matches the
recorded 41-read-only / 13-writing split, come from the companion bundle `@local/wireshark-dsh`
(source: `<bundle>/dsh-bundle-wireshark-dsh`). That bundle also registers a pre-call
guard that rejects the 13 writing tools when a path argument resolves outside the configured roots, so
the same fence exists before the server is even asked. **Both only work once that bundle is installed**;
if `/wireshark-doctor` is not a recognised command, the bundle is absent and the server-side fence in
§4 is the only one in force.

Two related gaps follow from the same client limitation, and both are handled in skill prose rather
than by patching the server:

- Tool annotations (`readOnlyHint`, `destructiveHint`) are dropped by `dsh-mcp-client`, so **41
  read-only and 13 writing tools look identical** to the permission layer. A strict approval preset
  will therefore prompt on read-only tools too; configure rules by `mcp__wireshark__*` name, not by
  annotation. The 13 writing tools are
  `mcp__wireshark__wireshark_merge_pcaps`, `mcp__wireshark__wireshark_text2pcap_import`,
  `mcp__wireshark__wireshark_capture`, `mcp__wireshark__wireshark_filter_save`,
  `mcp__wireshark__wireshark_editcap_trim`, `mcp__wireshark__wireshark_editcap_split`,
  `mcp__wireshark__wireshark_editcap_time_shift`, `mcp__wireshark__wireshark_editcap_deduplicate`,
  `mcp__wireshark__wireshark_index`, `mcp__wireshark__wireshark_extract_frames`,
  `mcp__wireshark__wireshark_case`, `mcp__wireshark__wireshark_export_objects` and
  `mcp__wireshark__wireshark_yara_scan`; their write-path parameters are `output_file`,
  `output_prefix`, `dest_dir` and `input_text_file` (plus the read-side `pcap_file`, `input_file`
  and `input_files`).
- Server `instructions` do not enter the model context, so the analysis discipline has to come from a
  skill (`wireshark-traffic-analysis`) rather than from the server itself.

## 12. Upgrade and re-verify checklist

After upgrading Wireshark or `wireshark-mcp`:

1. `mcp__wireshark__wireshark_get_capabilities` — all six binaries `available`, version matches the
   new engine.
2. `mcp__wireshark__wireshark_open_file` on one known capture — real metadata, not "Detailed file
   metadata unavailable".
3. `mcp__wireshark__wireshark_aggregate` on a small capture — a plausible count, `coverage` present.
4. `mcp__wireshark__wireshark_index` then the same aggregate — `coverage.source = "index"` and the
   same numbers (this is the check that catches a broken DuckDB extra).
5. `mcp__wireshark__wireshark_filter_save` into `out\`, then once into `C:\Windows\Temp` — success then
   `PermissionDenied`. This proves the fence is still armed.
6. `mcp__wireshark__wireshark_list_interfaces`, then a 3 s capture on an interface that carries
   traffic — non-zero packet count from `mcp__wireshark__wireshark_get_file_info`.
7. Confirm the tool count matches the profile you intended (54 / 42 / 34). A mismatch means the
   `--profile` argument or the installed bundle changed.
8. `/wireshark-doctor` — the DSH-side self-check from `@local/wireshark-dsh`: services answered, write
   roots, index directory, and whether the live surface still matches the recorded 41/13 split. If the
   command is unknown, that bundle is not installed and step 5 is the only fence test you have.
9. Re-check the three known-bad tools after an upgrade, because they are the ones most likely to be
   fixed by a new server version: `mcp__wireshark__wireshark_decrypt_wpa` (was it still rejected with
   `Invalid -o flag`?), `mcp__wireshark__wireshark_geoip_enrich` and `mcp__wireshark__wireshark_yara_scan`
   (still `DependencyMissing`?). Also re-measure one `mcp__wireshark__wireshark_get_packet_list` page:
   if a `limit=200` page now returns about 200 rows instead of 142, the truncation defect is fixed and the
   ≤100 rule in §6 can be relaxed.

If step 1 or 2 fails while everything else works, you are on an engine older than 3.6 or a `PATH`
that resolves to an old install — fix that before trusting any analysis result.
