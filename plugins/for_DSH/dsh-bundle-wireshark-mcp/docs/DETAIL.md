# Wireshark MCP in DSH

Configuration-only bundle: it inserts one `@deepseek-ai/dsh-mcp-client` row and adds no
code. Tools appear to the model as `mcp__wireshark__<tool>` (54 tools on the `full` profile).

## Components installed on this machine

| Part | Location |
|---|---|
| Wireshark / TShark 4.6.10 (Wireshark + TShark components, no GUI shortcuts required) | `<wireshark>` |
| wireshark-mcp 4.0.0 + `[index]` extra (DuckDB) in a dedicated venv | `<venv>` |
| Capture input / output roots used by this bundle | `<captures>`, `<work>` |

The Wireshark installer does not add its directory to `PATH`, so the bundle pins every
suite binary through `WIRESHARK_MCP_*_PATH`.

## Configuration that matters

- `serverName: wireshark` — the model-facing namespace.
- `WIRESHARK_MCP_ALLOWED_DIRS` — every file-creating tool fails closed without it; once set
  it also confines capture reads. Widen it before analysing captures outside these roots.
- `toolCallTimeoutMs: 300000` — a DuckDB index build or a large `wireshark_aggregate` on a
  multi-GB capture exceeds the client default of 60 s.
- `--profile full` — `analysis` or `core` shrink the advertised surface when live capture or
  file writes are unwanted.
- `failOnStartupError: false` — a broken server leaves DSH booting without these tools.

## Notes and limits

- Npcap is the packet driver; live capture needs an interface that carries traffic (an
  idle/disconnected adapter yields an empty capture even though the tool reports success).
- MCP prompts and resources from this server are reachable through the resources bridge,
  not as model tools; the tools are the supported surface.
- The repository's own `skills/` playbooks can be copied into `~/.dsh/skills` if the
  analysis rubrics are wanted; they are not installed by this bundle.
