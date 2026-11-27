# DeepSeek Harness skills — `skills/for_DSH/`

Adapted copies of this repository's two packet-analysis skills, plus one new operations skill,
rewritten for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (DSH) instead of
the CLI agent clients the originals targeted.

> **Tested on DeepSeek Harness `0.2.2-rc.5` only. No other DSH version was tested.**

## Why this is not inside `skills/`

`skills/` is the canonical skill tree for the Codex and Claude Code plugin manifests
(`.codex-plugin/plugin.json`, `.claude-plugin/plugin.json`, both declare `"skills": "./skills/"`),
and `scripts/sync_skills.py` mirrors it into `.agents/skills`, `.github/skills` and `.claude/skills`.
A DSH skill carries `mcp__wireshark__*` tool names that those clients cannot resolve, so putting it
there would ship a skill that misinstructs their models. `for_DSH/` is a direct subdirectory without
its own `SKILL.md`, which keeps it out of the generated `skills/manifest.json` and out of every
discovery mirror while the files still live in the repository.

## What is here

| Path | Use it for |
|---|---|
| `wireshark-traffic-analysis/` | Investigating a capture through the Wireshark MCP server wired into DSH: what is in it, who talked to whom, why a DNS lookup or connection failed, scanning/beaconing/credential-exposure leads, BLE and industrial protocols. Carries the evidence rubric (`confirmed` / `likely` / `candidate` / `unresolved`). |
| `tshark-cli-analysis/` | Driving `tshark` and its companion binaries from a DSH terminal: offline dissection, live capture, filters, statistics, stream following, conversion, export, Lua/extcap, pipelines, batch runs. Includes three standard-library Python helpers. |
| `wireshark-dsh-operations/` | The DSH wiring itself: install layout, profile choice, `ALLOWED_DIRS` and the fail-closed write fence, the DuckDB index directory, timeouts and the result ceiling, "the tools are missing", the empty-live-capture trap, engines below 3.6, and reading the MCP resources. |

## What changed relative to `skills/`

The investigation structure, reference set and evidence discipline are preserved. What was rewritten:

- **Every tool name is `mcp__<serverName>__<raw>`** — `mcp__wireshark__wireshark_aggregate`, the only
  spelling a DSH model can call. 191 prefixed references, no bare names.
- **No other-client assumptions.** `.agents` / `.github` / `.claude` mirrors, `agents/openai.yaml`,
  `CLAUDE.md` and the `claude mcp add` style setup steps are gone. Installation is
  `plugin_manager` → `install_bundle`.
- **`$skill_dir` became `$DSH_HOME\skills\...`**, and bash-only constructs (`pipefail`, `PIPESTATUS`)
  are marked as such, because a DSH terminal on Windows is PowerShell.
- **Placeholders instead of one machine's paths.** `<wireshark>`, `<venv>`, `<captures>`, `<work>`,
  `<bundle>`, `<skills>` — every file states what each one stands for. Numbers, timings and exit
  codes are measurements from one install and are marked as such.
- **Three measured defects are documented with workarounds**: `wireshark_decrypt_wpa` fails on every
  passphrase against TShark 4.6.10; `wireshark_read_packets` and `wireshark_flow_graph` lose most of
  their payload to the result ceiling; `get_packet_list` silently drops rows from the middle of a
  page while its footer still reports the requested page size.

## Installing into DSH

DSH discovers skills under `$DSH_HOME/skills/`. Copy the three folders there and keep each
`references/` and `scripts/` directory beside its `SKILL.md`:

```powershell
$dst = Join-Path $env:DSH_HOME 'skills'
Copy-Item '.\skills\for_DSH\wireshark-traffic-analysis' $dst -Recurse -Force
Copy-Item '.\skills\for_DSH\tshark-cli-analysis'        $dst -Recurse -Force
Copy-Item '.\skills\for_DSH\wireshark-dsh-operations'   $dst -Recurse -Force
```

Then restart or refresh the session and confirm the three names appear in the skill catalog. The
skills also assume the MCP server is wired up (see `wireshark-dsh-operations`); without it the
`mcp__wireshark__*` tools do not exist and only `tshark-cli-analysis` still applies.

## Scope and limitations

- Written against DSH `0.2.2-rc.5`. DSH is pre-release: its skill discovery, plugin loader and MCP
  bridge can each change between builds, and any of them can invalidate part of this text.
- Windows only in the sense that the measured install was Windows 11 23H2 x64 with TShark 4.6.10.
  The skills avoid bash-only syntax and say so where it matters, but macOS and Linux were not tested.
- The DSH-side compensation plugin (slash commands for the six MCP prompts, a write guard, and a
  tool-surface trim) is not included here; it is a separate bundle that depends on DSH's plugin API.
