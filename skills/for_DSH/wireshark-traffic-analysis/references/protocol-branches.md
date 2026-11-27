# Specialized protocol branches

Load one relevant section. Confirm registered protocol values, fields, profile and installed engine capabilities first. These notes do not make every analysis mode available on every server.

## DSH notes for these branches

- Available `protocol` values come from the running server revision; call the tool and read the error
  rather than guessing a new value.
- **WLAN/WPA decryption is unavailable through MCP on this install.**
  `mcp__wireshark__wireshark_decrypt_wpa` fails for every passphrase/SSID pair: it builds
  `-o uat:80211_keys:"wpa-pwd:<pass>:<ssid>",1` and TShark 4.6.10 rejects it as `Invalid -o flag …
  80211_keys:1: invalid value`. Decrypt with the CLI instead —
  `tshark -o wlan.enable_decryption:TRUE -o 'uat:80211_keys:"wpa-pwd","<pass>:<ssid>"'` — and see
  `tshark-cli-analysis`. Do not burn calls retrying the MCP tool.
- `mcp__wireshark__wireshark_geoip_enrich` needs a GeoLite2 database *and* the `geoip2` package, and
  `mcp__wireshark__wireshark_yara_scan` needs the `yara-python` extra. Neither is installed here, so both
  answer `success:false` with `type: "DependencyMissing"` — a failed capability, never evidence of
  absence.
- The sample captures for these branches ship with the evaluation workspace:
  `<captures>\ble_advertising.pcap`, `ble_gatt_h4.pcap`,
  `ble_pairing_h4.pcap`. Point `pcap_file` at those for a shape check before running a real capture.
- BLE and protocol-branch tools are read-only; the only write risk in this file is exporting objects
  or frames, which must stay inside the `out` root.

## BLE

Use `mcp__wireshark__wireshark_analyze_protocol`: `ble` for raw overview, `ble_devices` for advertisers, `ble_scan_activity` for scanners, `ble_gatt_timeline` for ATT operations, `ble_connections` for connection sessions, or `ble_pairing` for SMP negotiation. Start with `limit=20`; expand for missing evidence, not every recommendation.

In multi-link GATT results, use each event's `connection` and `server` with `handle_maps`; attribute handles are not global across peers or reconnections. Advertising presence is not proof of a connection or paired identity. Encrypted link data and incomplete discovery constrain characteristic attribution. Preserve address type and capture link type.

## TLS, QUIC and HTTP/2

Use the available TLS handshake mode for handshake metadata. QUIC/HTTP2-specific capabilities vary; inspect schemas/resources instead of inventing `protocol` values. For direct execution explicitly selected by the user, the CLI skill covers native stream/substream facilities.

Do not equate TCP sessions with HTTP/2 requests, or UDP 5-tuples with QUIC connection identity. HTTP/2 multiplexes streams; QUIC can migrate between addresses. Pair stream IDs with their parent connection and retain request/response direction. Verify decryption by application-layer fields, not key-file existence. Encrypted handshakes and payloads limit observable claims.

## Industrial and IoT

Use only advertised modes such as `modbus`, `s7comm`, or `mqtt`; verify exact field names. Associate request/response identifiers, endpoint roles, operation, object/register/topic and frame/time. Polling and telemetry can explain periodicity. A write request is not proof a physical process changed; distinguish request, acknowledgement and externally observed state. Packet investigation does not authorize active probing or control commands.

## Adding a branch

Add a branch only with a concrete user question, source-backed field/selector semantics, a minimal query, known false interpretations, and a deterministic or appropriately licensed fixture. Test cited tool names/protocol values and execute the minimal query against the target engine. Record version/platform limits; do not copy a static full protocol registry into the main skill.
