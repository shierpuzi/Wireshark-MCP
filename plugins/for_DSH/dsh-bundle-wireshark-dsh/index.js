/**
 * `@dsh-wireshark/plugin` — DSH-side compensation for two gaps in the
 * `wireshark-mcp` bridge.
 *
 * 1. **Prompts → slash commands.** The MCP server publishes six prompts
 *    (`security_audit`, `performance_analysis`, `incident_response`,
 *    `traffic_overview`, `analyze_with_hypothesis`, `investigate_alert`), but
 *    `@deepseek-ai/dsh-mcp-client` bridges only tools and resources, so
 *    `prompts/list` is unreachable from DSH. This plugin re-publishes each
 *    prompt as a `/wireshark-*` command whose result text is the same staged
 *    playbook, with tool names rewritten to the model-facing
 *    `mcp__<serverName>__<rawName>` namespace.
 * 2. **Tool annotations → write guard.** Every one of the 54 tools carries MCP
 *    annotations, but the bridge keeps only name/description/inputSchema/
 *    outputSchema; the 13 `readOnlyHint: false` tools are indistinguishable
 *    from the 41 read-only ones. `ctx.tools.guard()` registers a monotonic
 *    denial that only fires for those 13 write tools when a caller-chosen path
 *    argument falls outside the configured write roots.
 *
 * Pure ESM, no third-party imports (Node built-ins only), no TypeScript.
 *
 * @module @dsh-wireshark/plugin
 */

import fs from 'node:fs'
import path from 'node:path'

/** Cordis plugin display name. */
export const name = 'wireshark-dsh'

/**
 * Required services. `tools` backs the annotation guard; `commands` backs the
 * prompt compensation. A composition without one of them leaves this fiber
 * pending (Cordis never starts an unsatisfied plugin) instead of failing boot.
 */
export const inject = ['commands', 'tools']

/* -------------------------------------------------------------------------- */
/* Tool tables — measured, not inferred                                        */
/* -------------------------------------------------------------------------- */

/**
 * The 13 tools that create or overwrite files, taken verbatim from the live
 * server's `WRITE_TOOLS` allowlist
 * (`wireshark_mcp/tool_annotations.py`) and confirmed against
 * `<work>\\tool-classes.md`, which was dumped from a
 * live `tools/list`: 54 tools, 41 `readOnlyHint: true`, 13 writes.
 *
 * @type {ReadonlyArray<string>}
 */
const WRITE_TOOLS = Object.freeze([
  'wireshark_merge_pcaps',
  'wireshark_text2pcap_import',
  'wireshark_capture',
  'wireshark_filter_save',
  'wireshark_editcap_trim',
  'wireshark_editcap_split',
  'wireshark_editcap_time_shift',
  'wireshark_editcap_deduplicate',
  'wireshark_index',
  'wireshark_extract_frames',
  'wireshark_case',
  'wireshark_export_objects',
  'wireshark_yara_scan',
])

/**
 * The 41 tools whose `readOnlyHint` is `true`, from the same measurement. Kept
 * only so `/wireshark-doctor` can compare the live surface with the recorded
 * classification instead of restating a hard-coded total.
 *
 * @type {ReadonlyArray<string>}
 */
const READ_ONLY_TOOLS = Object.freeze([
  'wireshark_get_capabilities',
  'wireshark_get_file_info',
  'wireshark_list_interfaces',
  'wireshark_aggregate',
  'wireshark_stats_protocol_hierarchy',
  'wireshark_stats_endpoints',
  'wireshark_stats_conversations',
  'wireshark_stats_io_graph',
  'wireshark_stats_expert_info',
  'wireshark_stats_service_response_time',
  'wireshark_get_packet_list',
  'wireshark_get_packet_details',
  'wireshark_get_packet_bytes',
  'wireshark_get_packet_context',
  'wireshark_read_packets',
  'wireshark_extract_fields',
  'wireshark_search_packets',
  'wireshark_follow_stream',
  'wireshark_quick_analysis',
  'wireshark_decode_as',
  'wireshark_set_protocol_prefs',
  'wireshark_decrypt_tls',
  'wireshark_decrypt_wpa',
  'wireshark_flow_graph',
  'wireshark_analyze_protocol',
  'wireshark_analyze_tcp_health',
  'wireshark_detect_arp_spoofing',
  'wireshark_detect_beaconing',
  'wireshark_detect_dns_tunnel',
  'wireshark_detect_dos_attack',
  'wireshark_detect_exfiltration',
  'wireshark_detect_port_scan',
  'wireshark_detect_protocol_anomalies',
  'wireshark_extract_credentials',
  'wireshark_extract_dns_queries',
  'wireshark_extract_fingerprints',
  'wireshark_extract_http_requests',
  'wireshark_geoip_enrich',
  'wireshark_scan_file_signatures',
  'wireshark_verify_ssl_decryption',
  'wireshark_open_file',
])

/**
 * Which arguments of each write tool name a caller-chosen location. Only these
 * 13 entries are inspected; every other tool name returns `undefined` before
 * any path work happens, so the 41 read-only tools are untouched.
 *
 * `wireshark_index` writes only into the server's own index directory and
 * `wireshark_case` writes into a server-managed case directory, so neither
 * accepts a caller path; they stay listed so the table covers all 13.
 *
 * @type {Readonly<Record<string, ReadonlyArray<string>>>}
 */
const WRITE_TOOL_PATH_PARAMS = Object.freeze({
  wireshark_merge_pcaps: ['output_file'],
  wireshark_text2pcap_import: ['input_text_file', 'output_file'],
  wireshark_capture: ['output_file'],
  wireshark_filter_save: ['output_file'],
  wireshark_editcap_trim: ['output_file'],
  wireshark_editcap_split: ['output_prefix'],
  wireshark_editcap_time_shift: ['output_file'],
  wireshark_editcap_deduplicate: ['output_file'],
  wireshark_index: [],
  wireshark_extract_frames: ['output_file'],
  wireshark_case: [],
  wireshark_export_objects: ['dest_dir'],
  wireshark_yara_scan: ['dest_dir'],
})

/** Structured identity recorded on a guard denial. */
const DENIAL_NAME = 'WiresharkWriteDenied'
const CODE_OUTSIDE = 'WRITE_OUTSIDE_ALLOWED_DIRS'
const CODE_UNSAFE = 'WRITE_UNSAFE_PATH'

/* -------------------------------------------------------------------------- */
/* Defaults and configuration                                                   */
/* -------------------------------------------------------------------------- */

/**
 * Default write roots: the two directories this machine's `wireshark-mcp` row
 * already declares through `WIRESHARK_MCP_ALLOWED_DIRS`. They are defaults, not
 * policy — override `allowedRoots` in the row config.
 *
 * @type {ReadonlyArray<string>}
 */
const DEFAULT_ALLOWED_ROOTS = Object.freeze([
  '<work>',
  '<captures>',
])

/** Default server namespace; must match the `dsh-mcp-client` row's `serverName`. */
const DEFAULT_SERVER_NAME = 'wireshark'

/**
 * Tools removed from the model-facing surface by default. Raw server names; the
 * plugin adds the `mcp__<serverName>__` prefix itself.
 *
 * Every entry is backed by a measurement in
 * `eval/tool-matrix.md`: two tools lose most of
 * their payload to the 16,000-character result cap, and three cannot succeed on
 * this machine at all. A tool the model can see but cannot use costs a call
 * before it learns that, so hiding them is cheaper than describing them.
 *
 * @type {ReadonlyArray<string>}
 */
const DEFAULT_HIDDEN_TOOLS = Object.freeze([
  'wireshark_read_packets',
  'wireshark_flow_graph',
  'wireshark_decrypt_wpa',
  'wireshark_geoip_enrich',
  'wireshark_yara_scan',
])

/**
 * One line per default hidden tool saying why, quoted by `/wireshark-doctor`.
 * Keys are raw server names; a name absent here gets a generic line.
 *
 * @type {Readonly<Record<string, string>>}
 */
const HIDDEN_TOOL_REASONS = Object.freeze({
  wireshark_read_packets:
    'marked DEPRECATED by the server itself, and a real call returns 74,468 chars while DSH receives 16,000 (78.5% lost); get_packet_list + get_packet_details cover it',
  wireshark_flow_graph:
    'one call can return 5,000,000 chars and DSH receives 16,000 (99.7% lost), so a single call spends a large part of the context',
  wireshark_decrypt_wpa:
    'fails for every passphrase: the server builds -o "uat:80211_keys:"wpa-pwd:<pass>:<ssid>",1", which tshark 4.6.10 rejects as an invalid value',
  wireshark_geoip_enrich:
    'fails unconditionally here: no geoip2 package and no GeoLite2 mmdb, so every call is DependencyMissing',
  wireshark_yara_scan:
    'fails unconditionally here: no yara-python package, so every call is DependencyMissing',
})

/**
 * @typedef {object} WiresharkDshConfig
 * @property {string} serverName MCP client namespace (`mcp__<serverName>__<raw>`).
 * @property {ReadonlyArray<string>} allowedRoots Absolute write roots; empty = deny every write.
 * @property {string} indexDir Directory reported by `/wireshark-doctor` as the capture index.
 * @property {string} relativeTo Base for relative paths in command input and tool arguments.
 * @property {boolean} writeGuardEnabled Whether the annotation guard is registered.
 * @property {ReadonlyArray<string>} hiddenTools Raw server names to remove from the tool surface.
 * @property {boolean} hideBrokenTools Master switch for the surface trim.
 */

/**
 * Normalize raw row config, warning about anything rejected. Never throws: a
 * malformed row must not take the plugin down.
 *
 * @param {unknown} raw Row config from `cordis.patch.yml`.
 * @param {{ warn: (...args: unknown[]) => void }} logger Plugin logger.
 * @returns {WiresharkDshConfig}
 */
function normalizeConfig(raw, logger) {
  /** @type {Record<string, unknown>} */
  const config = raw !== null && typeof raw === 'object' ? /** @type {Record<string, unknown>} */ (raw) : {}

  let serverName = DEFAULT_SERVER_NAME
  if (config.serverName !== undefined) {
    if (typeof config.serverName === 'string' && /^[A-Za-z0-9_-]{1,32}$/u.test(config.serverName)) {
      serverName = config.serverName
    } else {
      logger.warn('wireshark-dsh: config.serverName must match [A-Za-z0-9_-]{1,32}; using %s', DEFAULT_SERVER_NAME)
    }
  }

  /** @type {string[]} */
  let allowedRoots = [...DEFAULT_ALLOWED_ROOTS]
  if (config.allowedRoots !== undefined) {
    /** @type {unknown} */
    const value = config.allowedRoots
    /** @type {string[] | undefined} */
    let list
    if (Array.isArray(value)) {
      list = value.filter((entry) => typeof entry === 'string')
      if (list.length !== value.length) logger.warn('wireshark-dsh: config.allowedRoots entries must be strings; non-strings dropped')
    } else if (typeof value === 'string') {
      list = value.split(/[;,]/u)
    } else {
      logger.warn('wireshark-dsh: config.allowedRoots must be a string array or a delimited string; using defaults')
    }
    if (list !== undefined) {
      allowedRoots = list.map((entry) => entry.trim()).filter((entry) => entry !== '')
    }
  }

  const indexDir = typeof config.indexDir === 'string' && config.indexDir.trim() !== ''
    ? config.indexDir.trim()
    : path.join(allowedRoots[0] ?? DEFAULT_ALLOWED_ROOTS[0], 'index')

  let relativeTo = process.cwd()
  if (config.relativeTo !== undefined) {
    if (typeof config.relativeTo === 'string' && config.relativeTo.trim() !== '') relativeTo = config.relativeTo.trim()
    else logger.warn('wireshark-dsh: config.relativeTo must be a non-empty string; using the process cwd')
  }

  let writeGuardEnabled = true
  if (config.writeGuardEnabled !== undefined) {
    if (typeof config.writeGuardEnabled === 'boolean') writeGuardEnabled = config.writeGuardEnabled
    else logger.warn('wireshark-dsh: config.writeGuardEnabled must be a boolean; keeping it enabled')
  }

  /** @type {string[]} */
  let hiddenTools = [...DEFAULT_HIDDEN_TOOLS]
  if (config.hiddenTools !== undefined) {
    /** @type {unknown} */
    const value = config.hiddenTools
    /** @type {string[] | undefined} */
    let list
    if (Array.isArray(value)) {
      list = value.filter((entry) => typeof entry === 'string')
      if (list.length !== value.length) logger.warn('wireshark-dsh: config.hiddenTools entries must be strings; non-strings dropped')
    } else if (typeof value === 'string') {
      list = value.split(/[;,]/u)
    } else {
      logger.warn('wireshark-dsh: config.hiddenTools must be a string array or a delimited string; using defaults')
    }
    if (list !== undefined) {
      const cleaned = list.map((entry) => entry.trim()).filter((entry) => entry !== '')
      // Accept a name written with the public prefix as well, so a copy-pasted
      // `mcp__wireshark__x` behaves like `x` instead of silently matching nothing.
      hiddenTools = cleaned.map((entry) => {
        const prefix = `mcp__${serverName}__`
        return entry.startsWith(prefix) ? entry.slice(prefix.length) : entry
      })
    }
  }

  let hideBrokenTools = true
  if (config.hideBrokenTools !== undefined) {
    if (typeof config.hideBrokenTools === 'boolean') hideBrokenTools = config.hideBrokenTools
    else logger.warn('wireshark-dsh: config.hideBrokenTools must be a boolean; keeping it enabled')
  }

  return Object.freeze({
    serverName,
    allowedRoots: Object.freeze(allowedRoots),
    indexDir,
    relativeTo,
    writeGuardEnabled,
    hiddenTools: Object.freeze(hiddenTools),
    hideBrokenTools,
  })
}

/* -------------------------------------------------------------------------- */
/* Path containment                                                            */
/* -------------------------------------------------------------------------- */

/**
 * Canonical form of a path that may not exist yet: the real path of the nearest
 * existing ancestor with the remaining segments re-appended. Resolving the
 * ancestor is what makes a junction or symlinked root behave the same as the
 * literal root.
 *
 * @param {string} target Absolute path.
 * @returns {string} Canonical path, or the lexical absolute path when no ancestor exists.
 */
function canonicalPath(target) {
  const absolute = path.resolve(target)
  /** @type {string[]} */
  const tail = []
  let current = absolute
  for (;;) {
    try {
      const real = fs.realpathSync.native(current)
      return tail.length === 0 ? real : path.join(real, ...tail.reverse())
    } catch {
      const parent = path.dirname(current)
      if (parent === current) return absolute
      tail.push(path.basename(current))
      current = parent
    }
  }
}

/**
 * Compare two already-canonical paths with platform casing rules.
 *
 * @param {string} canonical Child path.
 * @param {string} root Canonical root.
 * @returns {boolean} Whether `canonical` is `root` or below it.
 */
function isWithin(canonical, root) {
  const child = process.platform === 'win32' ? canonical.toLowerCase() : canonical
  const parent = process.platform === 'win32' ? root.toLowerCase() : root
  if (child === parent) return true
  const separator = path.sep
  return child.startsWith(parent.endsWith(separator) ? parent : parent + separator)
}

/**
 * Reject Windows device paths and alternate data streams, which the server
 * itself refuses before touching the filesystem.
 *
 * @param {string} target Path text as the caller wrote it.
 * @returns {boolean} Whether the text is a device path or carries an ADS.
 */
function isUnsafeWindowsPath(target) {
  if (process.platform !== 'win32') return false
  if (/^\\\\[.?]\\/u.test(target) || /^\\\\\.\\/u.test(target)) return true
  return target.replace(/^[A-Za-z]:/u, '').includes(':')
}

/**
 * @typedef {object} PathVerdict
 * @property {string} code Structured error code.
 * @property {string} message Model-facing explanation.
 */

/**
 * Decide whether one caller-supplied path may be written.
 *
 * @param {string} target Path text from the tool arguments.
 * @param {WiresharkDshConfig} config Normalized config.
 * @returns {PathVerdict | undefined} A verdict when denied, `undefined` when allowed.
 */
function checkWritablePath(target, config) {
  if (isUnsafeWindowsPath(target)) {
    return { code: CODE_UNSAFE, message: `${JSON.stringify(target)} is a Windows device path or carries an alternate data stream` }
  }
  if (config.allowedRoots.length === 0) {
    return { code: CODE_OUTSIDE, message: 'no write root is configured, so every file-writing tool is refused' }
  }
  const resolved = path.isAbsolute(target) ? target : path.resolve(config.relativeTo, target)
  const canonical = canonicalPath(resolved)
  for (const root of config.allowedRoots) {
    if (isWithin(canonical, canonicalPath(root))) return undefined
  }
  return {
    code: CODE_OUTSIDE,
    message: `${JSON.stringify(target)} resolves to ${canonical}, outside the write roots ${config.allowedRoots.map((root) => `"${root}"`).join(', ')}`,
  }
}

/* -------------------------------------------------------------------------- */
/* The write guard                                                             */
/* -------------------------------------------------------------------------- */

/**
 * Split a public tool name back into its MCP namespace and raw name.
 *
 * @param {unknown} toolName Public tool name such as `mcp__wireshark__wireshark_capture`.
 * @param {string} serverName Configured namespace.
 * @returns {string | undefined} The raw server-side name, or `undefined` for any other tool.
 */
function rawToolName(toolName, serverName) {
  if (typeof toolName !== 'string') return undefined
  const prefix = `mcp__${serverName}__`
  return toolName.startsWith(prefix) ? toolName.slice(prefix.length) : undefined
}

/**
 * Build the monotonic guard. It runs after `tools/pre-execute`, returns a
 * denial for an out-of-root write and `undefined` for everything else.
 *
 * The guard is intentionally narrow: a tool whose raw name is not one of the 13
 * write tools is not inspected at all, so no read-only call can be denied here.
 *
 * @param {WiresharkDshConfig} config Normalized config.
 * @returns {(execution: unknown) => undefined | { reason: string, info: { name: string, code: string } }}
 */
function createWriteGuard(config) {
  return (execution) => {
    const record = execution !== null && typeof execution === 'object'
      ? /** @type {Record<string, unknown>} */ (execution)
      : {}
    const raw = rawToolName(record.name, config.serverName)
    if (raw === undefined) return undefined
    if (!Object.hasOwn(WRITE_TOOL_PATH_PARAMS, raw)) return undefined
    const params = WRITE_TOOL_PATH_PARAMS[raw]
    if (params.length === 0) return undefined

    const args = record.arguments !== null && typeof record.arguments === 'object'
      ? /** @type {Record<string, unknown>} */ (record.arguments)
      : undefined
    if (args === undefined) return undefined

    for (const param of params) {
      /** @type {unknown} */
      const value = args[param]
      /** @type {string[]} */
      const candidates = typeof value === 'string'
        ? [value]
        : Array.isArray(value)
          ? value.filter((entry) => typeof entry === 'string')
          : []
      for (const candidate of candidates) {
        const text = candidate.trim()
        if (text === '') continue
        const verdict = checkWritablePath(text, config)
        if (verdict !== undefined) {
          return {
            reason: `wireshark-dsh: refusing ${raw} because its \`${param}\` argument ${verdict.message}. `
              + 'Pick a path inside a configured write root, or change the bundle row\'s allowedRoots.',
            info: { name: DENIAL_NAME, code: verdict.code },
          }
        }
      }
    }
    return undefined
  }
}

/* -------------------------------------------------------------------------- */
/* Tool-surface trim                                                          */
/* -------------------------------------------------------------------------- */

/**
 * Compute the deny list for the current tool surface.
 *
 * `tools.restrict()` throws when a name is not a currently registered *global*
 * tool, and MCP tools register asynchronously — possibly after this plugin
 * activates. So every candidate is probed first and only the hits are returned;
 * an empty result means "register no restriction at all".
 *
 * The probe runs through the plugin's own unscoped `tools.get(name)`, which
 * reads the global view. Restrictions made in an agent scope never hide a tool
 * from that view, so re-probing after applying a restriction still sees the
 * tool: the candidate set depends only on registration, not on what is already
 * hidden. That is what makes re-application converge instead of oscillating.
 *
 * @param {any} tools Tools service (unscoped view).
 * @param {WiresharkDshConfig} config Normalized config.
 * @returns {{ deny: string[], missing: string[] }} Public names to hide, and names not registered.
 */
function resolveHiddenTools(tools, config) {
  /** @type {string[]} */
  const deny = []
  /** @type {string[]} */
  const missing = []
  for (const raw of config.hiddenTools) {
    const publicName = `mcp__${config.serverName}__${raw}`
    let present = false
    try {
      present = tools.get(publicName) !== undefined
    } catch {
      present = false
    }
    if (present) deny.push(publicName)
    else missing.push(raw)
  }
  return { deny, missing }
}

/**
 * List live agents without requiring an `agents` injection.
 *
 * `apply` injects only `commands` and `tools`; `agents` belongs to
 * `@deepseek-ai/dsh-agent` and may not be present in every composition. The
 * ordinary property read is tried first, then Cordis's documented non-injecting
 * `ctx.reflect.get(name, false)`. A composition with neither yields no agents
 * and the trim waits for `agent/created`, which is the path every agent passes
 * through anyway.
 *
 * @param {any} ctx Plugin context.
 * @returns {any[]} Live agents, or an empty array when the registry is unreachable.
 */
function listAgents(ctx) {
  try {
    const direct = ctx?.agents
    if (direct !== undefined && typeof direct.list === 'function') return direct.list()
  } catch {
    // Not injected here: fall through to the reflection lookup.
  }
  try {
    const reflected = ctx?.reflect?.get?.('agents', false)
    if (reflected !== undefined && typeof reflected.list === 'function') return reflected.list()
  } catch {
    // No registry in this composition.
  }
  return []
}

/**
 * Keep one deny-filter installed per live agent, replacing it as the surface changes.
 *
 * Two package facts shape this:
 *
 * - `tools.restrict()` rejects a context-global call ("requires a scoped context"),
 *   so the filter is installed on each agent's own context: `agent.ctx.tools`.
 * - A restriction is an `AnonymousEntries` entry whose disposer deletes exactly
 *   that one symbol keyed entry. Disposing the previous filter before installing
 *   the next therefore *replaces* it; two filters would both have to admit a name,
 *   so leaving a stale one behind would keep hiding a tool the new config restored.
 *
 * `tools/change` fires for registrations, unregistrations, and restriction
 * changes — including the one this function just made. Re-entry is harmless
 * because the candidate set is restriction-independent: the second pass computes
 * the same names and takes the "already applied" branch.
 *
 * @param {any} ctx Plugin context, used for the unscoped existence probe.
 * @param {WiresharkDshConfig} config Normalized config.
 * @param {{ warn: (...args: unknown[]) => void }} logger Plugin logger.
 * @returns {{
 *   sync: (agent: any) => void,
 *   forget: (agent: any) => void,
 *   syncAll: () => void,
 *   describe: () => {
 *     expected: string[],
 *     missing: string[],
 *     agents: number,
 *     effective: number,
 *     mismatches: Array<{ agent: string, detail: string }>,
 *   },
 * }}
 */
function createSurfaceTrimmer(ctx, config, logger) {
  /** @type {WeakMap<object, { dispose: (() => void) | undefined, deny: string[], label: string }>} */
  const applied = new WeakMap()
  /** @type {WeakMap<object, { reason: string, label: string }>} Agents we could not restrict. */
  const skipped = new WeakMap()
  /** @type {WeakSet<object>} Agents currently being synced, to cut re-entrant passes. */
  const syncing = new WeakSet()
  /** @type {string[]} */
  let lastMissing = []

  /** A stable, human-readable name for one agent in the doctor report. */
  const labelOf = (agent) => {
    try {
      const id = agent?.session?.header?.id ?? agent?.id
      return typeof id === 'string' && id !== '' ? id : '(unnamed agent)'
    } catch {
      return '(unnamed agent)'
    }
  }

  /** Drop one agent's restriction, tolerating an already-torn-down context. */
  const dispose = (agent) => {
    const state = applied.get(agent)
    if (state === undefined) return
    applied.delete(agent)
    try {
      state.dispose?.()
    } catch (cause) {
      logger.warn('wireshark-dsh: could not lift a tool restriction: %o', cause)
    }
  }

  return {
    sync(agent) {
      if (agent === null || typeof agent !== 'object') return
      if (syncing.has(agent)) return
      syncing.add(agent)
      try {
        const resolved = resolveHiddenTools(ctx.tools, config)
        lastMissing = resolved.missing
        const previous = applied.get(agent)
        const unchanged = previous !== undefined
          && previous.deny.length === resolved.deny.length
          && previous.deny.every((name, index) => name === resolved.deny[index])

        if (resolved.deny.length === 0) {
          // Nothing to hide (or nothing registered yet): hold no filter at all
          // rather than an empty one, which `restrict()` would reject anyway.
          if (previous !== undefined) dispose(agent)
          skipped.delete(agent)
          return
        }
        if (unchanged) return

        // Replace, never stack: the previous filter is lifted first, so the agent
        // scope holds at most one filter from this plugin at any moment.
        if (previous !== undefined) dispose(agent)
        const scoped = agent.ctx?.tools
        if (scoped === undefined || typeof scoped.restrict !== 'function') {
          logger.warn('wireshark-dsh: agent has no scoped tools service; tool-surface trim skipped for one agent')
          skipped.set(agent, { reason: 'no scoped tools service on this agent', label: labelOf(agent) })
          return
        }
        try {
          const handle = scoped.restrict({ deny: resolved.deny })
          if (typeof handle !== 'function') {
            // Every shipped restrict() returns its ctx.effect disposer. A handle
            // that is not callable means an incompatible tools service: record the
            // filter so the unchanged-surface path does not re-apply it endlessly,
            // and say so, because this one cannot be lifted on a later change.
            logger.warn('wireshark-dsh: tools.restrict() returned no disposer; this agent\'s trim cannot be replaced later')
          }
          applied.set(agent, {
            dispose: typeof handle === 'function' ? handle : undefined,
            deny: resolved.deny,
            label: labelOf(agent),
          })
          skipped.delete(agent)
        } catch (cause) {
          logger.warn('wireshark-dsh: tools.restrict() failed; tool-surface trim skipped for one agent: %o', cause)
          skipped.set(agent, {
            reason: `tools.restrict() failed: ${cause instanceof Error ? cause.message : String(cause)}`,
            label: labelOf(agent),
          })
        }
      } finally {
        syncing.delete(agent)
      }
    },
    forget(agent) {
      // The agent's scope owns the restriction and unwinds it during disposal, so
      // only our bookkeeping is dropped here: calling the stored disposer again
      // would race the framework's own teardown for no benefit.
      if (agent === null || typeof agent !== 'object') return
      applied.delete(agent)
      skipped.delete(agent)
    },
    syncAll() {
      const agents = listAgents(ctx)
      if (agents.length === 0) return
      for (const agent of agents) this.sync(agent)
    },
    /**
     * Aggregate the per-agent state so a read-only report stays one glance.
     *
     * Per agent it reports only whether the installed filter exactly equals the
     * deny list the current surface implies; the names themselves are identical
     * across agents by construction, so repeating them per agent would grow the
     * report linearly with the number of live agents and say nothing new.
     *
     * @returns {{ expected: string[], missing: string[], agents: number, effective: number,
     *   mismatches: Array<{ agent: string, detail: string }> }}
     */
    describe() {
      const resolved = resolveHiddenTools(ctx.tools, config)
      const live = listAgents(ctx)
      /** @type {Array<{ agent: string, detail: string }>} */
      const mismatches = []
      let effective = 0
      for (const agent of live) {
        const state = applied.get(agent)
        const failure = skipped.get(agent)
        const matches = state !== undefined
          && state.deny.length === resolved.deny.length
          && state.deny.every((name, index) => name === resolved.deny[index])
        if (matches) {
          effective += 1
          continue
        }
        const label = state?.label ?? failure?.label ?? labelOf(agent)
        if (failure !== undefined) {
          mismatches.push({ agent: label, detail: failure.reason })
          continue
        }
        if (state === undefined) {
          if (resolved.deny.length > 0) mismatches.push({ agent: label, detail: 'no filter installed yet' })
          continue
        }
        mismatches.push({ agent: label, detail: `deny ${state.deny.length} ≠ ${resolved.deny.length}` })
      }
      return { expected: resolved.deny, missing: resolved.missing, agents: live.length, effective, mismatches }
    },
  }
}

/* -------------------------------------------------------------------------- */
/* Prompt playbooks (rewritten from wireshark_mcp/prompts.py)                   */
/* -------------------------------------------------------------------------- */

/**
 * @typedef {object} ToolWriter
 * @property {(raw: string, args?: Record<string, unknown>) => string} call Render one model-facing tool call.
 */

/**
 * Build the call renderer for the configured namespace.
 *
 * @param {string} serverName Configured namespace.
 * @returns {ToolWriter}
 */
function createToolWriter(serverName) {
  const prefix = `mcp__${serverName}__`
  return {
    call: (raw, args) => (args === undefined ? `\`${prefix}${raw}\`` : `\`${prefix}${raw}\` with \`${JSON.stringify(args)}\``),
  }
}

/**
 * Playbook body for `/wireshark-audit` — from the server's `security_audit` prompt.
 *
 * @param {string} pcap Target capture.
 * @param {ToolWriter} tool Namespace renderer.
 * @returns {string}
 */
function securityAudit(pcap, tool) {
  return [
    'You are a senior network security analyst performing a comprehensive security audit on a pcap file.',
    '',
    `**Target file**: \`${pcap}\``,
    '',
    'Follow this systematic workflow. Every tool is reached through the DSH MCP namespace; use the exact name given and pass the JSON arguments verbatim.',
    '',
    '## Step 1: Reconnaissance',
    `- Call ${tool.call('wireshark_open_file', { pcap_file: pcap })} first for capture-wide context and tool recommendations.`,
    `- Call ${tool.call('wireshark_get_file_info', { pcap_file: pcap })} to understand capture duration, packet count, and file type.`,
    `- Call ${tool.call('wireshark_stats_protocol_hierarchy', { pcap_file: pcap })} to see overall protocol distribution.`,
    `- Call ${tool.call('wireshark_stats_endpoints', { pcap_file: pcap })} to identify all communicating hosts.`,
    '',
    '## Step 2: Credential Exposure',
    `- Call ${tool.call('wireshark_extract_credentials', { pcap_file: pcap })} to find any plaintext credentials.`,
    `- Call ${tool.call('wireshark_aggregate', { pcap_file: pcap, display_filter: 'ip', group_by: 'ip.src', distinct: 'ip.dst,tcp.dstport' })} to rank broad fan-out across the full capture.`,
    '',
    '## Step 3: Attack Pattern Detection',
    `- Call ${tool.call('wireshark_detect_port_scan', { pcap_file: pcap })} to check for scanning activity.`,
    `- Call ${tool.call('wireshark_detect_dns_tunnel', { pcap_file: pcap })} to check for DNS tunneling.`,
    `- Call ${tool.call('wireshark_detect_dos_attack', { pcap_file: pcap })} to identify DoS patterns.`,
    '',
    '## Step 4: Protocol Deep Dive',
    `- Call ${tool.call('wireshark_analyze_protocol', { pcap_file: pcap, protocol: 'tls_handshakes' })} to analyze TLS security.`,
    `- Call ${tool.call('wireshark_extract_http_requests', { pcap_file: pcap })} to review HTTP activity.`,
    `- Call ${tool.call('wireshark_extract_dns_queries', { pcap_file: pcap })} to review DNS queries.`,
    '',
    '## Step 5: Anomaly Review',
    `- Call ${tool.call('wireshark_stats_expert_info', { pcap_file: pcap })} for anomalies.`,
    `- Call ${tool.call('wireshark_detect_beaconing', { pcap_file: pcap })} for periodic C2 callbacks.`,
    `- Call ${tool.call('wireshark_detect_protocol_anomalies', { pcap_file: pcap })} for known protocols on non-standard ports.`,
    '',
    '## Output',
    'Create a structured security report in Markdown with:',
    '- Executive Summary (risk level: Critical/High/Medium/Low/Info)',
    '- Findings table (ID, Severity, Description, Evidence)',
    '- Detailed analysis for each finding',
    '- Remediation recommendations',
  ].join('\n')
}

/**
 * Playbook body for `/wireshark-perf` — from the server's `performance_analysis` prompt.
 *
 * @param {string} pcap Target capture.
 * @param {ToolWriter} tool Namespace renderer.
 * @returns {string}
 */
function performanceAnalysis(pcap, tool) {
  return [
    'You are a network performance engineer analyzing traffic for performance issues.',
    '',
    `**Target file**: \`${pcap}\``,
    '',
    '## Step 1: Overview',
    `- Call ${tool.call('wireshark_open_file', { pcap_file: pcap })} first for capture-wide context and tool recommendations.`,
    `- Call ${tool.call('wireshark_get_file_info', { pcap_file: pcap })} for capture metadata.`,
    `- Call ${tool.call('wireshark_stats_io_graph', { pcap_file: pcap, interval: 1 })} to visualize traffic patterns.`,
    `- Call ${tool.call('wireshark_aggregate', { pcap_file: pcap, display_filter: 'ip', group_by: 'ip.src', time_bucket_seconds: 60 })} to quantify source activity over time.`,
    '',
    '## Step 2: Connection Analysis',
    `- Call ${tool.call('wireshark_stats_conversations', { pcap_file: pcap, type: 'tcp' })} to see TCP conversations.`,
    `- Call ${tool.call('wireshark_stats_endpoints', { pcap_file: pcap, type: 'tcp' })} for endpoint traffic stats.`,
    '',
    '## Step 3: TCP Health',
    `- Call ${tool.call('wireshark_analyze_tcp_health', { pcap_file: pcap })} to find retransmissions, resets, zero windows.`,
    `- Call ${tool.call('wireshark_stats_expert_info', { pcap_file: pcap })} for protocol-level warnings.`,
    '',
    '## Step 4: Application Performance',
    `- Call ${tool.call('wireshark_stats_service_response_time', { pcap_file: pcap, protocol: 'http' })} for HTTP response times.`,
    `- Call ${tool.call('wireshark_extract_http_requests', { pcap_file: pcap })} to review request patterns.`,
    '',
    '## Step 5: DNS Performance',
    `- Call ${tool.call('wireshark_extract_dns_queries', { pcap_file: pcap })} to check DNS resolution.`,
    '',
    '## Output',
    'Create a performance analysis report with:',
    '- Summary (overall health: Good/Degraded/Poor)',
    '- Traffic volume and pattern analysis',
    '- TCP health metrics (retransmission rate, RTT estimates)',
    '- Application response time analysis',
    '- Bottleneck identification',
    '- Optimization recommendations',
  ].join('\n')
}

/**
 * Playbook body for `/wireshark-incident` — from the server's `incident_response`
 * prompt. The upstream prompt branches on whether write tools are enabled; this
 * bundle's row never disables them, so the object-export branch is used, and the
 * write guard still confines `dest_dir` to an allowed root.
 *
 * @param {string} pcap Target capture.
 * @param {ToolWriter} tool Namespace renderer.
 * @returns {string}
 */
function incidentResponse(pcap, tool) {
  return [
    'You are a SOC analyst investigating a potential security incident from a network capture.',
    '',
    `**Target file**: \`${pcap}\``,
    '',
    '## Phase 1: Triage (5 minutes)',
    `- Call ${tool.call('wireshark_open_file', { pcap_file: pcap })} first for capture-wide context and tool recommendations.`,
    `- Call ${tool.call('wireshark_get_file_info', { pcap_file: pcap })} — when was this captured? how long?`,
    `- Call ${tool.call('wireshark_stats_protocol_hierarchy', { pcap_file: pcap })} — any unusual protocols?`,
    `- Call ${tool.call('wireshark_stats_endpoints', { pcap_file: pcap })} — identify all hosts involved.`,
    '',
    '## Phase 2: IOC Extraction (10 minutes)',
    `- Call ${tool.call('wireshark_stats_endpoints', { pcap_file: pcap })} — get the host inventory for SIEM correlation.`,
    `- Call ${tool.call('wireshark_extract_dns_queries', { pcap_file: pcap })} — check for DGA domains.`,
    `- Call ${tool.call('wireshark_detect_dns_tunnel', { pcap_file: pcap })} — check for command & control.`,
    `- Call ${tool.call('wireshark_aggregate', { pcap_file: pcap, display_filter: 'dns.flags.response == 0', group_by: 'ip.src', distinct: 'dns.qry.name', time_bucket_seconds: 60 })} to build a DNS activity timeline.`,
    '',
    '## Phase 3: Attack Analysis (15 minutes)',
    `- Call ${tool.call('wireshark_detect_port_scan', { pcap_file: pcap })} — was there reconnaissance?`,
    `- Call ${tool.call('wireshark_extract_http_requests', { pcap_file: pcap })} — any malicious URLs?`,
    `- Call ${tool.call('wireshark_extract_credentials', { pcap_file: pcap })} — credential theft?`,
    `- Call ${tool.call('wireshark_analyze_protocol', { pcap_file: pcap, protocol: 'tls_handshakes' })} — suspicious certificates?`,
    '',
    '## Phase 4: Impact Assessment',
    `- Call ${tool.call('wireshark_detect_exfiltration', { pcap_file: pcap })} — outbound data volume anomalies.`,
    `- Call ${tool.call('wireshark_detect_beaconing', { pcap_file: pcap })} — periodic C2 callbacks.`,
    `- Call ${tool.call('wireshark_follow_stream')} on suspicious conversations for payload analysis.`,
    `- Call ${tool.call('wireshark_export_objects')} to extract any transferred files; \`dest_dir\` must stay inside an allowed write root or the write guard refuses the call.`,
    '',
    '## Output: Incident Report',
    '- Incident Timeline (first seen → last activity)',
    '- Affected hosts and services',
    '- IOC list (IPs, domains, hashes)',
    '- Attack narrative (what happened, in order)',
    '- Severity assessment (Critical/High/Medium/Low)',
    '- Immediate containment recommendations',
  ].join('\n')
}

/**
 * Playbook body for `/wireshark-overview` — from the server's `traffic_overview` prompt.
 *
 * @param {string} pcap Target capture.
 * @param {ToolWriter} tool Namespace renderer.
 * @returns {string}
 */
function trafficOverview(pcap, tool) {
  return [
    'Provide a concise overview of the network traffic in the capture file.',
    '',
    `**Target file**: \`${pcap}\``,
    '',
    `1. Call ${tool.call('wireshark_open_file', { pcap_file: pcap })} for capture-wide context and recommended tools.`,
    `2. Call ${tool.call('wireshark_get_file_info', { pcap_file: pcap })} for capture metadata.`,
    `3. Call ${tool.call('wireshark_stats_protocol_hierarchy', { pcap_file: pcap })} for protocol breakdown.`,
    `4. Call ${tool.call('wireshark_stats_endpoints', { pcap_file: pcap })} for top talkers.`,
    `5. Call ${tool.call('wireshark_stats_conversations', { pcap_file: pcap })} for communication pairs.`,
    `6. Call ${tool.call('wireshark_stats_io_graph', { pcap_file: pcap })} for the traffic timeline.`,
    `7. Call ${tool.call('wireshark_aggregate', { pcap_file: pcap, display_filter: 'ip', group_by: 'ip.src', distinct: 'ip.dst' })} for a full-capture source distribution.`,
    '',
    'Summarize: what type of traffic is this? What are the main hosts communicating? Any anomalies visible at a glance?',
  ].join('\n')
}

/**
 * Playbook body for `/wireshark-hypothesis` — from the server's
 * `analyze_with_hypothesis` prompt.
 *
 * @param {string} pcap Target capture.
 * @param {ToolWriter} tool Namespace renderer.
 * @param {string} hypothesis Optional starting hypothesis.
 * @returns {string}
 */
function analyzeWithHypothesis(pcap, tool, hypothesis) {
  const seed = hypothesis === ''
    ? '\nNo initial hypothesis provided — form one after the reconnaissance phase.\n'
    : `\n**Initial hypothesis**: "${hypothesis}"\n\nStart by evaluating this hypothesis.\n`
  return [
    'You are a senior network analyst using the scientific method to investigate traffic.',
    '',
    `**Target file**: \`${pcap}\``,
    seed,
    '## Methodology: Hypothesis-Driven Analysis',
    '',
    '### Phase 1: Reconnaissance (gather baseline facts)',
    `- Call ${tool.call('wireshark_open_file', { pcap_file: pcap })} for capture-wide context and tool recommendations.`,
    `- Call ${tool.call('wireshark_get_file_info', { pcap_file: pcap })} for capture metadata.`,
    `- Call ${tool.call('wireshark_stats_protocol_hierarchy', { pcap_file: pcap })} for protocol distribution.`,
    `- Call ${tool.call('wireshark_stats_endpoints', { pcap_file: pcap })} to identify communicating hosts.`,
    '',
    '### Phase 2: Form Hypothesis',
    'Based on the reconnaissance data, state a clear, falsifiable hypothesis about what is happening in this traffic. Examples:',
    '- "Host X is exfiltrating data to external server Y via DNS tunneling."',
    '- "The spike at T+30s is caused by a SYN flood from source Z."',
    '- "The HTTP 500 errors correlate with database connection exhaustion."',
    '',
    '### Phase 3: Identify Evidence Needed',
    'For your hypothesis, list:',
    '1. What evidence would **confirm** it?',
    '2. What evidence would **refute** it?',
    '3. Which specific tools and filters will gather that evidence?',
    '',
    '### Phase 4: Execute and Evaluate',
    'Run the tools you identified. For each result, explicitly state whether it supports or contradicts your hypothesis. Use tools such as:',
    `- ${tool.call('wireshark_search_packets')} — find specific patterns`,
    `- ${tool.call('wireshark_follow_stream')} — inspect conversation content`,
    `- ${tool.call('wireshark_extract_fields')} — pull targeted protocol fields`,
    `- ${tool.call('wireshark_get_packet_details')} — deep-dive individual packets`,
    `- ${tool.call('wireshark_stats_conversations')} — quantify communication pairs`,
    '',
    '### Phase 5: Update and Iterate',
    '- If evidence **supports** the hypothesis: strengthen it with additional confirming data.',
    '- If evidence **contradicts** the hypothesis: revise or discard it and form a new one.',
    '- Repeat Phases 2–5 until you reach high confidence.',
    '',
    '## Output',
    'Present your final analysis as:',
    '- **Final Hypothesis** (confirmed/revised)',
    '- **Evidence Chain** (tool → result → interpretation for each step)',
    '- **Confidence Level** (High/Medium/Low with justification)',
    '- **Alternative Explanations Considered** (and why they were ruled out)',
  ].join('\n')
}

/**
 * Playbook body for `/wireshark-alert` — from the server's `investigate_alert` prompt.
 *
 * @param {string} pcap Target capture.
 * @param {ToolWriter} tool Namespace renderer.
 * @param {string} ioc Indicator of compromise.
 * @param {string} iocType Optional indicator type.
 * @returns {string}
 */
function investigateAlert(pcap, tool, ioc, iocType) {
  const typeHint = iocType === '' ? ' (type not specified — infer from format)' : ` (type: **${iocType}**)`
  return [
    'You are a threat analyst investigating a specific indicator of compromise (IOC) within captured traffic.',
    '',
    `**Target file**: \`${pcap}\``,
    `**IOC**: \`${ioc}\`${typeHint}`,
    '',
    '## Phase 1: Locate the IOC',
    'Search for the indicator in the capture using the most appropriate method:',
    `- For IP addresses: ${tool.call('wireshark_search_packets', { pcap_file: pcap, match_pattern: `ip.addr == ${ioc}`, scope: 'filter' })}`,
    `- For domains: ${tool.call('wireshark_extract_dns_queries', { pcap_file: pcap })} and ${tool.call('wireshark_search_packets', { pcap_file: pcap, match_pattern: ioc, scope: 'bytes' })}`,
    `- For ports: ${tool.call('wireshark_search_packets', { pcap_file: pcap, match_pattern: `tcp.port == ${ioc} || udp.port == ${ioc}`, scope: 'filter' })}`,
    `- For hashes/strings: ${tool.call('wireshark_search_packets', { pcap_file: pcap, match_pattern: ioc, scope: 'bytes' })}`,
    '',
    'Confirm the IOC is present and note the first frame number where it appears.',
    '',
    '## Phase 2: Identify Communicating Hosts',
    'Determine every host that interacted with the IOC:',
    `- Call ${tool.call('wireshark_stats_conversations', { pcap_file: pcap, type: 'ip' })} and filter it to the IOC.`,
    `- Call ${tool.call('wireshark_extract_fields', { pcap_file: pcap, fields: 'ip.src,ip.dst,frame.time', display_filter: '<ioc_filter>' })} to list all source/destination pairs.`,
    '- Record each unique internal host that communicated with the IOC.',
    '',
    '## Phase 3: Build Timeline',
    'Construct a chronological timeline of all interactions:',
    `- Call ${tool.call('wireshark_extract_fields', { pcap_file: pcap, fields: 'frame.number,frame.time,ip.src,ip.dst,tcp.dstport,frame.len', display_filter: '<ioc_filter>' })}.`,
    '- Identify: first contact, peak activity, last contact, total duration.',
    '- Note any patterns (beaconing intervals, burst transfers, protocol changes).',
    '',
    '## Phase 4: Expand — Related Indicators',
    'Look for additional IOCs connected to the original:',
    `- Call ${tool.call('wireshark_extract_dns_queries', { pcap_file: pcap })} — did the IOC resolve from a suspicious domain?`,
    `- Call ${tool.call('wireshark_analyze_protocol', { pcap_file: pcap, protocol: 'tls_handshakes' })} — any unusual certificates or SNI values?`,
    `- Call ${tool.call('wireshark_follow_stream', { pcap_file: pcap, stream_index: '<N>' })} on key conversations for payload inspection.`,
    '- Check if compromised hosts communicated with other suspicious destinations.',
    '',
    '## Phase 5: Generate Evidence Chain',
    'Produce a structured report:',
    '- **IOC Confirmed**: Yes/No — with frame numbers and timestamps',
    '- **Affected Hosts**: List of internal IPs/hostnames that interacted with the IOC',
    '- **Timeline**: First seen → Last seen, with key events annotated',
    '- **Related IOCs Discovered**: Additional indicators found during expansion',
    '- **Lateral Movement**: Evidence of the IOC spreading to other internal hosts',
    '- **Data Exfiltration**: Volume and direction of data transfer',
    '- **Recommended Actions**: Block rules, hosts to isolate, further investigation steps',
  ].join('\n')
}

/* -------------------------------------------------------------------------- */
/* Command input grammar                                                      */
/* -------------------------------------------------------------------------- */

/**
 * Strip one layer of matching single or double quotes and surrounding spaces.
 *
 * @param {string} text Raw command input.
 * @returns {string} Trimmed, unquoted text.
 */
function unquote(text) {
  const trimmed = text.trim()
  if (trimmed.length >= 2) {
    const first = trimmed[0]
    const last = trimmed[trimmed.length - 1]
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) return trimmed.slice(1, -1).trim()
  }
  return trimmed
}

/**
 * Split raw input on the first `|` and at most `limit` times.
 *
 * @param {string} text Raw command input.
 * @param {number} limit Maximum number of fields.
 * @returns {string[]} Unquoted fields.
 */
function splitFields(text, limit) {
  /** @type {string[]} */
  const fields = []
  let rest = text
  while (fields.length < limit - 1) {
    const index = rest.indexOf('|')
    if (index < 0) break
    fields.push(unquote(rest.slice(0, index)))
    rest = rest.slice(index + 1)
  }
  fields.push(unquote(rest))
  return fields
}

/**
 * Validate the capture path part of a command invocation.
 *
 * @param {string} pcapText Path text as typed.
 * @param {WiresharkDshConfig} config Normalized config.
 * @returns {{ ok: true, pcap: string } | { ok: false, text: string }}
 */
function admitCapture(pcapText, config) {
  const text = pcapText.trim()
  if (text === '') {
    return {
      ok: false,
      text: `A capture file is required. Give the path to a pcap/pcapng file inside ${config.allowedRoots.map((root) => `"${root}"`).join(' or ') || '(no root configured)'}.`,
    }
  }
  const absolute = path.isAbsolute(text) ? text : path.resolve(config.relativeTo, text)
  const canonical = canonicalPath(absolute)
  /** @type {boolean} */
  let inside = false
  for (const root of config.allowedRoots) {
    if (isWithin(canonical, canonicalPath(root))) inside = true
  }
  if (!inside) {
    return {
      ok: false,
      text: `Refused: ${text} is outside the allowed roots ${config.allowedRoots.map((root) => `"${root}"`).join(', ') || '(none configured)'}.`,
    }
  }
  /** @type {import('node:fs').Stats | undefined} */
  let stats
  try {
    stats = fs.statSync(canonical)
  } catch {
    return { ok: false, text: `Not found: ${text} (resolved to ${canonical}).` }
  }
  if (!stats.isFile()) return { ok: false, text: `Not a file: ${text} (resolved to ${canonical}).` }
  return { ok: true, pcap: canonical }
}

/* -------------------------------------------------------------------------- */
/* Doctor                                                                      */
/* -------------------------------------------------------------------------- */

/**
 * Read-only health report: which services answered, the effective policy, the
 * hidden tools and why, and whether the live surface still matches the recorded
 * 41/13 split.
 *
 * @param {any} ctx Plugin context.
 * @param {WiresharkDshConfig} config Normalized config.
 * @param {ReturnType<typeof createSurfaceTrimmer> | undefined} trimmer Active trimmer, when registered.
 * @returns {string}
 */
function buildDoctorReport(ctx, config, trimmer) {
  /** @type {string[]} */
  const lines = ['# wireshark-dsh doctor', '']

  lines.push('## Services')
  lines.push(`- commands: ${typeof ctx.commands?.register === 'function' ? 'available' : 'missing'}`)
  lines.push(`- tools.guard: ${typeof ctx.tools?.guard === 'function' ? 'available' : 'missing'}`)
  lines.push(`- tools.restrict: ${typeof ctx.tools?.restrict === 'function' ? 'available' : 'missing'}`)
  lines.push(`- plugin config: writeGuardEnabled=${String(config.writeGuardEnabled)}, hideBrokenTools=${String(config.hideBrokenTools)}`)

  lines.push('')
  lines.push('## Policy')
  lines.push(`- serverName: ${config.serverName} (public names are mcp__${config.serverName}__<tool>)`)
  lines.push(`- allowedRoots: ${config.allowedRoots.length === 0 ? '(none — every write is refused)' : ''}`)
  for (const root of config.allowedRoots) {
    const canonical = canonicalPath(root)
    lines.push(`  - ${root}${canonical === path.resolve(root) ? '' : ` → ${canonical}`}`)
  }
  const indexCanonical = canonicalPath(config.indexDir)
  const indexInside = config.allowedRoots.some((root) => isWithin(indexCanonical, canonicalPath(root)))
  lines.push(`- indexDir: ${config.indexDir}${indexInside ? '' : ' (outside every allowed root — the server cannot write it)'}`)
  lines.push(`- relativeTo: ${config.relativeTo}`)
  lines.push(`- guarded write tools: ${WRITE_TOOLS.length}; read-only tools recorded as unguarded: ${READ_ONLY_TOOLS.length}`)

  lines.push('')
  lines.push('## Hidden tools')
  if (!config.hideBrokenTools) {
    lines.push('- none: hideBrokenTools is false, so no restriction is registered and every tool the server advertises stays visible.')
  } else if (config.hiddenTools.length === 0) {
    lines.push('- none: hiddenTools is empty, so no restriction is registered.')
  } else {
    const described = trimmer?.describe()
    const present = described?.expected.length ?? 0
    const missing = described?.missing ?? [...config.hiddenTools]

    // Status first, in one or two lines, so the answer is readable at a glance
    // regardless of how many agents are live.
    if (present === 0) {
      lines.push(`- configured, not applied: none of the ${config.hiddenTools.length} configured names is registered in this profile.`)
    } else if (described !== undefined && described.agents > 0 && described.effective === described.agents) {
      lines.push(`- active in ${described.agents} agent scope(s); effective: ${present}/${config.hiddenTools.length} hidden`)
    } else if (described !== undefined && described.agents > 0) {
      lines.push(`- active in ${described.effective} of ${described.agents} agent scope(s); effective: ${present}/${config.hiddenTools.length} hidden`)
    } else {
      lines.push(`- ready, not applied yet: ${present}/${config.hiddenTools.length} names are registered but no agent scope carries the filter.`)
    }

    // Then the reasons, one line each: this part is the useful detail.
    lines.push(`- configured (${config.hiddenTools.length} raw names):`)
    for (const raw of config.hiddenTools) {
      const reason = HIDDEN_TOOL_REASONS[raw]
      const absent = missing.includes(raw) ? ' [configured, not present in this profile]' : ''
      lines.push(`  - ${raw}${absent}: ${reason ?? 'no recorded reason (added through config.hiddenTools)'}`)
    }

    // Only an inconsistency earns a per-agent line, capped so it cannot balloon.
    if (described !== undefined && described.mismatches.length > 0) {
      lines.push(`- agent scopes without the expected filter (${described.mismatches.length} of ${described.agents}):`)
      for (const row of described.mismatches.slice(0, 3)) lines.push(`  - ${row.agent}: ${row.detail}`)
      if (described.mismatches.length > 3) lines.push(`  - … and ${described.mismatches.length - 3} more`)
    }
  }
  lines.push('- restore one: remove its raw name from hiddenTools. Restore all: set hideBrokenTools=false.')

  lines.push('')
  lines.push('## Live tool surface')
  /** @type {string[]} */
  let registeredRaw = []
  /** @type {string | undefined} */
  let error
  try {
    const definitions = typeof ctx.tools?.definitions === 'function' ? ctx.tools.definitions() : []
    const prefix = `mcp__${config.serverName}__`
    for (const definition of definitions) {
      const toolName = definition?.name
      if (typeof toolName === 'string' && toolName.startsWith(prefix)) registeredRaw.push(toolName.slice(prefix.length))
    }
  } catch (cause) {
    error = cause instanceof Error ? cause.message : String(cause)
  }
  if (error !== undefined) {
    lines.push(`- could not read the tool registry: ${error}`)
    return lines.join('\n')
  }
  if (registeredRaw.length === 0) {
    lines.push(`- no mcp__${config.serverName}__* tool is registered: the MCP row is not connected, not enabled, or names another serverName.`)
    return lines.join('\n')
  }

  const registered = new Set(registeredRaw)
  const known = new Set([...WRITE_TOOLS, ...READ_ONLY_TOOLS])
  const unclassified = registeredRaw.filter((toolId) => !known.has(toolId))
  const absent = [...known].filter((toolId) => !registered.has(toolId))
  const registeredWrites = WRITE_TOOLS.filter((toolId) => registered.has(toolId)).length
  const registeredReads = READ_ONLY_TOOLS.filter((toolId) => registered.has(toolId)).length

  // Layer 1: what the server registered. Unaffected by any restriction, because
  // `definitions()` with no scope reads the global view; it is not the visible
  // surface once this bundle masks tools.
  lines.push(`- registered by the server: ${registeredRaw.length} mcp__${config.serverName}__ tools (${registeredReads} read-only + ${registeredWrites} write)`)
  if (unclassified.length > 0) {
    lines.push(`- registered but not in the recorded classification (${unclassified.length}): ${unclassified.join(', ')}`)
    lines.push('  A tool the server now writes with but this bundle does not guard is the dangerous direction; update WRITE_TOOLS.')
  }
  if (absent.length > 0) {
    lines.push(`- recorded but this profile does not register (${absent.length}): ${absent.join(', ')}`)
  }

  // Layer 2: the classification check. It is about the recorded 41/13 table only
  // and says nothing about what stays visible after the trim. A profile that
  // advertises fewer tools is not a mismatch — only a registered tool the table
  // does not know is, because that is the one nobody guards.
  if (unclassified.length === 0) {
    const coverage = absent.length === 0
      ? `all ${known.size} recorded tools are registered`
      : `${registeredRaw.length} of the ${known.size} recorded tools are registered; ${absent.length} omitted by this profile`
    lines.push(`- classification check: no unclassified tool; ${coverage} — the recorded ${READ_ONLY_TOOLS.length} read-only + ${WRITE_TOOLS.length} write split still applies (registration list only, independent of the trim)`)
  } else {
    lines.push(`- classification check: MISMATCH — ${unclassified.length} registered tool(s) are not in the recorded table; see above`)
  }

  // Layer 3: the effective surface, derived from the same deny list `## Hidden
  // tools` reports so the two sections cannot disagree.
  const described = trimmer?.describe()
  const hiddenNames = described?.expected ?? []
  const hiddenCount = hiddenNames.length
  const hiddenWrites = hiddenNames.filter((name) => WRITE_TOOLS.includes(rawToolName(name, config.serverName) ?? '')).length
  const hiddenReads = hiddenCount - hiddenWrites
  const effective = registeredRaw.length - hiddenCount
  const effectiveWrites = registeredWrites - hiddenWrites
  const effectiveReads = registeredReads - hiddenReads

  if (!config.hideBrokenTools) {
    lines.push('- hidden by this bundle: none (hideBrokenTools=false)')
  } else if (hiddenCount === 0) {
    lines.push('- hidden by this bundle: none (no configured name is registered in this profile)')
  } else {
    lines.push(`- hidden by this bundle: ${hiddenCount} (${hiddenWrites} write, ${hiddenReads} read-only)`)
  }

  if (described !== undefined && described.agents > 0 && hiddenCount > 0) {
    const scopeNote = described.effective === described.agents
      ? `all ${described.agents} agent scope(s)`
      : `${described.effective} of ${described.agents} agent scope(s) carry it; the rest see all ${registeredRaw.length} — see ## Hidden tools`
    lines.push(`- effective for an agent scope: ${effective} of ${registeredRaw.length} (${effectiveReads} read-only + ${effectiveWrites} write), ${scopeNote}`)
  } else if (hiddenCount === 0) {
    lines.push(`- effective for an agent scope: ${effective} of ${registeredRaw.length} (${effectiveReads} read-only + ${effectiveWrites} write), nothing is hidden`)
  } else {
    lines.push(`- effective for an agent scope: ${effective} of ${registeredRaw.length} (${effectiveReads} read-only + ${effectiveWrites} write) once an agent scope takes the filter`)
  }

  // The identity that has to hold is registered − hidden = effective. Every way it
  // can fail is named: a diagnostic that quietly disagrees with itself is worse
  // than none.
  /** @type {string[]} */
  const contradictions = []
  if (effective !== registeredRaw.length - hiddenCount) {
    contradictions.push(`arithmetic: ${registeredRaw.length} − ${hiddenCount} ≠ ${effective}`)
  }
  if (effectiveWrites < 0 || effectiveReads < 0) {
    contradictions.push(`the hidden split (${hiddenWrites} write / ${hiddenReads} read-only) exceeds what was registered (${registeredWrites} / ${registeredReads})`)
  }
  if (described !== undefined && hiddenCount + described.missing.length !== config.hiddenTools.length) {
    contradictions.push(`${hiddenCount} hidden + ${described.missing.length} absent ≠ ${config.hiddenTools.length} configured`)
  }
  if (described !== undefined && described.agents > 0 && described.effective < described.agents && hiddenCount > 0) {
    contradictions.push(`${described.agents - described.effective} agent scope(s) do not carry the filter, so their effective surface is ${registeredRaw.length}, not ${effective}`)
  }
  if (unclassified.some((toolId) => config.hiddenTools.includes(toolId))) {
    contradictions.push('a configured hidden name is not in the recorded classification, so its read-only/write split is unknown')
  }
  if (contradictions.length === 0) {
    lines.push(`- consistency: ${registeredRaw.length} registered − ${hiddenCount} hidden = ${effective} effective — holds`)
  } else {
    for (const problem of contradictions) lines.push(`- INCONSISTENT: ${problem}`)
  }

  lines.push('')
  lines.push('## Source of the classification')
  lines.push('- `wireshark_mcp/tool_annotations.py` (WRITE_TOOLS allowlist) and a live `tools/list` dump saved as `out/tool-classes.md` in this workspace.')
  lines.push('- Hidden-tool reasons: `eval/tool-matrix.md`, sections 3, 4 and 8.4.')
  lines.push('- A hidden tool\'s read-only/write split comes from the recorded classification, not from a live annotation read: dsh-mcp-client drops `readOnlyHint`.')
  return lines.join('\n')
}

/* -------------------------------------------------------------------------- */
/* Plugin                                                                      */
/* -------------------------------------------------------------------------- */

/**
 * @typedef {object} CommandSpec
 * @property {string} name Slash command name without the slash.
 * @property {string} description Discovery text.
 * @property {string} hint Input hint.
 * @property {number} fields Maximum `|`-separated fields the grammar accepts.
 * @property {(pcap: string, tool: ToolWriter, extra: string[]) => string} build Playbook builder.
 * @property {string} grammar Usage line shown on a malformed invocation.
 */

/** @type {ReadonlyArray<CommandSpec>} */
const COMMAND_SPECS = Object.freeze([
  {
    name: 'wireshark-audit',
    description: 'Security audit playbook for one capture (server prompt security_audit)',
    hint: '<pcap path>',
    fields: 1,
    build: (pcap, tool) => securityAudit(pcap, tool),
    grammar: '<pcap path>',
  },
  {
    name: 'wireshark-perf',
    description: 'Performance analysis playbook for one capture (server prompt performance_analysis)',
    hint: '<pcap path>',
    fields: 1,
    build: (pcap, tool) => performanceAnalysis(pcap, tool),
    grammar: '<pcap path>',
  },
  {
    name: 'wireshark-incident',
    description: 'Incident response playbook for one capture (server prompt incident_response)',
    hint: '<pcap path>',
    fields: 1,
    build: (pcap, tool) => incidentResponse(pcap, tool),
    grammar: '<pcap path>',
  },
  {
    name: 'wireshark-overview',
    description: 'Quick traffic overview playbook for one capture (server prompt traffic_overview)',
    hint: '<pcap path>',
    fields: 1,
    build: (pcap, tool) => trafficOverview(pcap, tool),
    grammar: '<pcap path>',
  },
  {
    name: 'wireshark-hypothesis',
    description: 'Hypothesis-driven analysis playbook, optional starting hypothesis (server prompt analyze_with_hypothesis)',
    hint: '<pcap path> [| <hypothesis>]',
    fields: 2,
    build: (pcap, tool, extra) => analyzeWithHypothesis(pcap, tool, extra[0] ?? ''),
    grammar: '<pcap path> [| <hypothesis>]',
  },
  {
    name: 'wireshark-alert',
    description: 'Single-IOC investigation playbook (server prompt investigate_alert)',
    hint: '<pcap path> | <ioc> [| <ioc type>]',
    fields: 3,
    build: (pcap, tool, extra) => investigateAlert(pcap, tool, extra[0] ?? '', extra[1] ?? ''),
    grammar: '<pcap path> | <ioc> [| <ioc type>]',
  },
])

/**
 * Plugin entry point.
 *
 * @param {any} ctx Cordis plugin context (Host side).
 * @param {unknown} rawConfig Row config.
 * @returns {void}
 */
export function apply(ctx, rawConfig) {
  const logger = ctx?.logger
  const warn = typeof logger?.warn === 'function'
    ? (...args) => logger.warn(...args)
    : (...args) => console.warn(...args)

  const config = normalizeConfig(rawConfig, { warn })
  const toolWriter = createToolWriter(config.serverName)

  /* ---------------------------- annotation guard ---------------------------- */

  if (!config.writeGuardEnabled) {
    warn('wireshark-dsh: write guard disabled by config; the 13 file-writing tools are unguarded')
  } else if (typeof ctx?.tools?.guard !== 'function') {
    warn('wireshark-dsh: ctx.tools.guard is unavailable; the 13 file-writing tools are unguarded')
  } else {
    try {
      ctx.effect(() => ctx.tools.guard(createWriteGuard(config)), 'wireshark-dsh: write guard')
    } catch (cause) {
      warn('wireshark-dsh: could not register the write guard: %o', cause)
    }
  }

  /* --------------------------- tool-surface trim --------------------------- */

  /** @type {ReturnType<typeof createSurfaceTrimmer> | undefined} */
  let trimmer
  if (!config.hideBrokenTools) {
    warn('wireshark-dsh: hideBrokenTools=false; every tool the server advertises stays visible')
  } else if (config.hiddenTools.length === 0) {
    warn('wireshark-dsh: hiddenTools is empty; no tool-surface restriction is registered')
  } else if (typeof ctx?.tools?.get !== 'function' || typeof ctx?.tools?.restrict !== 'function') {
    warn('wireshark-dsh: ctx.tools.get/restrict is unavailable; the tool-surface trim is not registered')
  } else {
    try {
      trimmer = createSurfaceTrimmer(ctx, config, { warn })
      const active = trimmer
      // Recompute on every registration/unregistration: MCP tools arrive after
      // this plugin activates, and a server profile switch can withdraw names.
      ctx.effect(() => ctx.on('tools/change', () => {
        try {
          active.syncAll()
        } catch (cause) {
          warn('wireshark-dsh: tool-surface trim failed after tools/change: %o', cause)
        }
      }), 'wireshark-dsh: tool-surface reapply')
      ctx.effect(() => ctx.on('agent/created', ({ agent }) => {
        try {
          active.sync(agent)
        } catch (cause) {
          warn('wireshark-dsh: tool-surface trim failed for a new agent: %o', cause)
        }
      }), 'wireshark-dsh: tool-surface new agent')
      // The agent scope owns its restriction, so disposal is the framework's job;
      // forgetting the bookkeeping keeps the WeakMap honest without double-lifting.
      ctx.effect(() => ctx.on('agent/disposed', ({ agent }) => {
        active.forget(agent)
      }), 'wireshark-dsh: tool-surface agent disposal')
      active.syncAll()
    } catch (cause) {
      warn('wireshark-dsh: could not register the tool-surface trim: %o', cause)
      trimmer = undefined
    }
  }

  /* --------------------------- prompt commands ----------------------------- */

  if (typeof ctx?.commands?.register !== 'function') {
    warn('wireshark-dsh: ctx.commands is unavailable; /wireshark-* commands are not registered')
    return
  }

  for (const spec of COMMAND_SPECS) {
    try {
      ctx.effect(
        () => ctx.commands.register({
          name: spec.name,
          description: spec.description,
          input: { hint: spec.hint },
          handler: ({ rawInput }) => runPlaybookCommand(spec, rawInput, config, toolWriter),
        }),
        `wireshark-dsh: /${spec.name}`,
      )
    } catch (cause) {
      warn('wireshark-dsh: could not register /%s: %o', spec.name, cause)
    }
  }

  try {
    ctx.effect(
      () => ctx.commands.register({
        name: 'wireshark-doctor',
        description: 'Report wireshark-mcp connection, write roots, index directory, and the 41/13 tool split',
        handler: () => {
          try {
            return { kind: 'success', text: buildDoctorReport(ctx, config, trimmer) }
          } catch (cause) {
            return { kind: 'error', text: `wireshark-dsh: doctor failed: ${cause instanceof Error ? cause.message : String(cause)}` }
          }
        },
      }),
      'wireshark-dsh: /wireshark-doctor',
    )
  } catch (cause) {
    warn('wireshark-dsh: could not register /wireshark-doctor: %o', cause)
  }
}

/**
 * Run one playbook command. Never throws: every failure becomes `kind: 'error'`
 * text so the dispatching composer keeps the user's draft.
 *
 * @param {CommandSpec} spec Command being run.
 * @param {string} rawInput Text after the command name.
 * @param {WiresharkDshConfig} config Normalized config.
 * @param {ToolWriter} toolWriter Namespace renderer.
 * @returns {{ kind: 'success', text: string } | { kind: 'error', text: string }}
 */
function runPlaybookCommand(spec, rawInput, config, toolWriter) {
  try {
    const text = typeof rawInput === 'string' ? rawInput : ''
    if (text.trim() === '') {
      return { kind: 'error', text: `Usage: /${spec.name} ${spec.grammar}` }
    }
    const fields = splitFields(text, spec.fields)
    const pcapText = fields.shift() ?? ''
    const admitted = admitCapture(pcapText, config)
    if (admitted.ok !== true) return { kind: 'error', text: admitted.text }
    if (spec.fields > 1 && spec.name === 'wireshark-alert' && (fields[0] ?? '') === '') {
      return { kind: 'error', text: `Usage: /${spec.name} ${spec.grammar} — the IOC after the first "|" is required.` }
    }
    return { kind: 'success', text: spec.build(admitted.pcap, toolWriter, fields) }
  } catch (cause) {
    return { kind: 'error', text: `/${spec.name} failed: ${cause instanceof Error ? cause.message : String(cause)}` }
  }
}

/**
 * Exposed for the offline self-check harness only; not part of the plugin's
 * Cordis surface (`apply`, `inject`, `name` are). Importing it from a host test
 * is harmless: it only builds the same closure `apply` registers.
 */
export const __test__ = Object.freeze({
  WRITE_TOOLS,
  READ_ONLY_TOOLS,
  WRITE_TOOL_PATH_PARAMS,
  DEFAULT_HIDDEN_TOOLS,
  HIDDEN_TOOL_REASONS,
  createWriteGuard,
  createSurfaceTrimmer,
  resolveHiddenTools,
  normalizeConfig,
  canonicalPath,
  isWithin,
  COMMAND_SPECS,
  runPlaybookCommand,
  createToolWriter,
})
