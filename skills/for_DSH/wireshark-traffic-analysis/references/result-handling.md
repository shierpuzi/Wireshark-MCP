# Result handling

Use this reference when deciding whether a result supports a conclusion or how to recover from a failed query.

| Result condition | Interpretation and next action |
|---|---|
| Protocol error or `success: false` | Execution failed. Preserve the error and affected scope; do not convert it into zero packets. Correct the identified cause before retrying. |
| Success with missing coverage | Completeness is unknown. Inspect limits and tool semantics before claiming a total or absence. |
| Complete scan, Top-K output | Global totals may be usable if the underlying aggregation is exact. Returned groups are not all groups. |
| Partial scan or capped cardinality | Counts may be lower bounds and rankings may be biased. Narrow to an explicit relevant scope or partition into disjoint windows, verifying each part. |
| Empty valid result | No matches for this exact query and observed scope. It does not prove no compromise, no traffic outside the window, or no encrypted activity. |
| Invalid JSON, contradictory metadata, or broken pagination | Result contract is unreliable. Do not invent a total or a continuation token; retry with a smaller explicit query or report the limitation. |

## DSH-specific result conditions

| Condition | Meaning here |
|---|---|
| `mcp__wireshark__wireshark_aggregate` returns `truncated: true` with `groups_total` > `groups_returned` | **Structural** truncation: whole groups were dropped, the capture-wide totals are still exact. Safe — raise `top_k` for more groups. |
| Text result of exactly 16,000 characters with `"truncated": true` | **Destructive** truncation: a head and a 500-character tail survive, the middle is gone, and the footer's `Showing N` is the *requested* page size, not the delivered count. Recount the rows you actually hold. |
| `[... N chars omitted, use offset for pagination ...]` in the body | The rows between the marker are unrecoverable from this page. Judge whether the head/tail frames are adjacent; a jump means rows were cut. |
| `mcp__wireshark__wireshark_get_packet_list` with `limit` ≥ 200 | ~142 rows delivered regardless of the requested size. Use `limit` ≤ 100 (99 rows, 11,097 chars, lossless). |
| `mcp__wireshark__wireshark_read_packets` | Self-labelled `[DEPRECATED]`; 15,939 of 121,287 characters delivered at `limit=50` on a 25-packet capture (78.5% loss on a smaller one). Prefer `get_packet_list` / `get_packet_details`. |
| `mcp__wireshark__wireshark_flow_graph` | Up to 5,000,000 characters, 99.7% lost. Only when a sequence diagram is the answer; expect head and tail only. |
| `LimitExceeded` naming 1,000,000 rows | The tshark scan ceiling for `mcp__wireshark__wireshark_aggregate` on this build. Build the index with `mcp__wireshark__wireshark_index`, then repeat the same query (ceiling becomes 50,000,000 rows). |
| `ExecutionError` — `Invalid -o flag … 80211_keys:1: invalid value: wpa-pwd:…` | `mcp__wireshark__wireshark_decrypt_wpa` is broken for every input on TShark 4.6.10 (server builds the `-o` argument with a `,1` suffix the engine rejects). Do not retry with another passphrase; decrypt with `tshark -o 'uat:80211_keys:"wpa-pwd","<pass>:<ssid>"'`. |
| `success:false`, `type: "DependencyMissing"` | `mcp__wireshark__wireshark_geoip_enrich` (no `geoip2`, no GeoLite2 mmdb) and `mcp__wireshark__wireshark_yara_scan` (no `yara-python`) cannot run on this install. An honest failure — never record it as "no indicators found". |
| `PermissionDenied` with `Access denied: output path is outside allowed directories` | A write tool aimed outside `pcaps`/`out`. Change the output path; do not retry the same call. |
| Call aborted near 300 s | The DSH client timeout. Index builds and huge statistics need a narrower scope or a longer `toolCallTimeoutMs`. |
| `success: true` with an empty capture | Live capture on an interface without traffic. Confirm with `mcp__wireshark__wireshark_get_file_info`, do not read it as "no traffic on the network". |

Check both envelope and nested result metadata. `truncated` can describe scan limits, output limits, or aggregation limits; determine which before using the numbers. Returned records must agree with returned counts. Preserve the global denominator and confirm that continuation does not skip records. A `has_more` flag without a usable continuation is not a pagination implementation.

The current `mcp__wireshark__wireshark_extract_fields` TSV path paginates output lines, including the header. `limit=1, offset=0` can return only a header with truncation, not an empty matching scope. Budget for the header plus evidence rows; on subsequent line-offset pages retain the original header for parsing. If a narrowly filtered query returns only a header with truncation, increase its line budget without broadening the filter. Other tools use different row/packet/line units: inspect their schemas and actual output rather than assuming all limits mean packets.

On timeout or resource limits, change the query: reduce selected fields, narrow an explicitly reported time/host scope, or use a supported statistic. Do not repeat an identical failing query or silently increase limits. If splitting time windows, use non-overlapping boundaries. Counts can be summed only for disjoint packet sets; distinct counts cannot generally be summed across partitions.

For unknown fields or missing tools, inspect the available schema/capabilities once and choose a supported equivalent. For permission or missing input failures, identify what is needed; do not treat another backend as a way around the boundary. Stop when progress requires unavailable data or permissions.

Packets, extracted rows, field occurrences, unique values, and conversations have different denominators. One packet can contribute to multiple protocol layers or field occurrences. Do not add protocol-hierarchy percentages or split literal commas into values without a defined occurrence encoding. If byte sums or latency percentiles are unsupported, report that limitation rather than substituting packet counts.
