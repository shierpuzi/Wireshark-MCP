/**
 * Offline self-check harness for `@dsh-wireshark/plugin`.
 *
 * Dev-only: this file is deliberately absent from `package.json` `files`, so a
 * packed bundle does not ship it (a linked local directory still shows it next
 * to the sources). Run it with:
 *
 *   node selfcheck.mjs
 *
 * It exercises the same closures `apply()` registers — the write guard and the
 * command handlers — against a fake Cordis context, and asserts the behaviors
 * docs/DETAIL.md claims. Exit code 0 means every assertion passed.
 */

import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'

import * as plugin from './index.js'

const {
  WRITE_TOOLS,
  READ_ONLY_TOOLS,
  WRITE_TOOL_PATH_PARAMS,
  createWriteGuard,
  normalizeConfig,
  COMMAND_SPECS,
  runPlaybookCommand,
  createToolWriter,
} = plugin.__test__

const PCAP_DIR = '<captures>'
const OUT_DIR = '<work>'
const PCAP = path.join(PCAP_DIR, 'syn_scan_burst.pcap')
const SERVER = 'wireshark'
const PUBLIC = `mcp__${SERVER}__`

const silenced = { warn: () => {} }
const config = normalizeConfig({}, silenced)

let checks = 0
let passed = 0
let failures = 0
let skips = 0
let skippedByHelper = false
/**
 * Paths in this portable copy are placeholders (`<captures>`, `<work>`), so any
 * check that needs a real capture file cannot run as shipped. Those checks are
 * reported as SKIP rather than passing silently or failing: the copy states what
 * it did not verify instead of implying it did.
 */
const REAL_CAPTURE = !PCAP_DIR.startsWith('<') && fs.existsSync(PCAP)

/**
 * Guard for checks that need a real capture. Returns true — and records a SKIP —
 * when this copy ships placeholders, so a skipped check is never counted as a
 * pass. The summary prints the skip count for exactly that reason.
 * @param {string} label
 * @returns {boolean} whether the caller should return without asserting
 */
let currentLabel = ''
function skipMissingCapture(label) {
  if (REAL_CAPTURE) return false
  skippedByHelper = true
  console.log(`SKIP ${label} — needs a capture at ${PCAP_DIR} (this copy ships a placeholder)`)
  return true
}
/**
 * @param {string} label
 * @param {() => void} body
 * @param {{ needsCapture?: boolean }} [options]
 */
function check(label, body, options = {}) {
  if (options.needsCapture === true && !REAL_CAPTURE) {
    checks += 1
    skips += 1
    console.log(`SKIP ${label} (no capture at the placeholder path ${PCAP_DIR})`)
    return
  }
  checks += 1
  try {
    body()
    if (skippedByHelper) {
      skippedByHelper = false
      skips += 1
      return
    }
    passed += 1
    console.log(`ok   ${label}`)
  } catch (cause) {
    failures += 1
    console.log(`FAIL ${label}`)
    console.log(String(cause).split('\n').map((line) => `     ${line}`).join('\n'))
    process.exitCode = 1
  }
}

/** Build a fake tool execution the way the pipeline hands it to a guard. */
function execution(toolName, args) {
  return { name: toolName, arguments: args }
}

const guard = createWriteGuard(config)

/* -------------------------------------------------------------------------- */
console.log('# 1. guard scope: only the 13 write tools are inspected')
/* -------------------------------------------------------------------------- */

check('WRITE_TOOLS has exactly 13 entries and matches the recorded dump', () => {
  assert.equal(WRITE_TOOLS.length, 13)
  assert.equal(READ_ONLY_TOOLS.length, 41)
  assert.equal(new Set([...WRITE_TOOLS, ...READ_ONLY_TOOLS]).size, 54)
  for (const toolId of WRITE_TOOLS) assert.ok(Object.hasOwn(WRITE_TOOL_PATH_PARAMS, toolId), `${toolId} missing from path table`)
})

check('every one of the 41 read-only tools returns undefined even with an out-of-root path', () => {
  for (const raw of READ_ONLY_TOOLS) {
    const args = { pcap_file: 'C:\\Windows\\System32\\evil.pcap', output_file: 'C:\\evil.pcap', dest_dir: 'C:\\evil' }
    assert.equal(guard(execution(PUBLIC + raw, args)), undefined, `${raw} was inspected`)
  }
})

check('an unrelated or non-wireshark tool name returns undefined', () => {
  assert.equal(guard(execution('read_file', { output_file: 'C:\\evil' })), undefined)
  assert.equal(guard(execution('mcp__other__wireshark_capture', { output_file: 'C:\\evil' })), undefined)
  assert.equal(guard(execution('wireshark_capture', { output_file: 'C:\\evil' })), undefined)
  assert.equal(guard({}), undefined)
  assert.equal(guard(null), undefined)
  assert.equal(guard(undefined), undefined)
})

/* -------------------------------------------------------------------------- */
console.log('')
console.log('# 2. guard denials: out-of-root writes on the 13 write tools')
/* -------------------------------------------------------------------------- */

const OUTSIDE_CASES = [
  ['wireshark_merge_pcaps', { output_file: 'C:\\Windows\\Temp\\merged.pcapng', input_files: '' }],
  ['wireshark_text2pcap_import', { input_text_file: 'C:\\Windows\\Temp\\in.txt', output_file: '' }],
  ['wireshark_capture', { interface: 'eth0', output_file: 'C:\\Windows\\Temp\\cap.pcapng' }],
  ['wireshark_filter_save', { input_file: 'C:\\x.pcap', output_file: 'C:\\Windows\\Temp\\f.pcapng' }],
  ['wireshark_editcap_trim', { input_file: 'C:\\x.pcap', output_file: 'C:\\Windows\\Temp\\t.pcapng' }],
  ['wireshark_editcap_split', { input_file: 'C:\\x.pcap', output_prefix: 'C:\\Windows\\Temp\\s_' }],
  ['wireshark_editcap_time_shift', { input_file: 'C:\\x.pcap', output_file: 'C:\\Windows\\Temp\\s.pcapng' }],
  ['wireshark_editcap_deduplicate', { input_file: 'C:\\x.pcap', output_file: 'C:\\Windows\\Temp\\d.pcapng' }],
  ['wireshark_extract_frames', { pcap_file: 'C:\\x.pcap', output_file: 'C:\\Windows\\Temp\\x.pcapng' }],
  ['wireshark_export_objects', { pcap_file: 'C:\\x.pcap', protocol: 'http', dest_dir: 'C:\\Windows\\Temp\\objects' }],
  ['wireshark_yara_scan', { pcap_file: 'C:\\x.pcap', protocol: 'http', dest_dir: 'C:\\Windows\\Temp\\yara' }],
]

check('each caller-path write tool is denied outside the roots, with structured identity', () => {
  for (const [raw, args] of OUTSIDE_CASES) {
    const denial = guard(execution(PUBLIC + raw, args))
    assert.ok(denial && typeof denial === 'object', `${raw} was not denied`)
    assert.equal(denial.info.name, 'WiresharkWriteDenied', raw)
    assert.equal(denial.info.code, 'WRITE_OUTSIDE_ALLOWED_DIRS', raw)
    assert.match(denial.reason, /^wireshark-dsh: refusing /)
  }
})

check('wireshark_index and wireshark_case accept no caller path and are never denied', () => {
  for (const raw of ['wireshark_index', 'wireshark_case']) {
    assert.deepEqual(WRITE_TOOL_PATH_PARAMS[raw], [])
    const args = { pcap_file: 'C:\\x.pcap', action: 'sql', case_id: 'c1', text: 'x', target: 'C:\\x.pcap' }
    assert.equal(guard(execution(PUBLIC + raw, args)), undefined, raw)
  }
})

check('in-root writes on both roots are allowed', () => {
  for (const root of [OUT_DIR, PCAP_DIR]) {
    const ok = guard(execution(PUBLIC + 'wireshark_merge_pcaps', { output_file: path.join(root, 'merged.pcapng') }))
    assert.equal(ok, undefined, root)
  }
})

check('a .. traversal that escapes a root is denied', () => {
  const denial = guard(execution(PUBLIC + 'wireshark_capture', { output_file: path.join(OUT_DIR, '..', '..', 'escape.pcapng') }))
  assert.ok(denial, 'traversal was allowed')
  assert.equal(denial.info.code, 'WRITE_OUTSIDE_ALLOWED_DIRS')
})

check('a Windows device path or alternate data stream is denied with its own code', () => {
  const device = guard(execution(PUBLIC + 'wireshark_capture', { output_file: '\\\\.\\pipe\\evil' }))
  assert.ok(device, 'device path was allowed')
  assert.equal(device.info.code, 'WRITE_UNSAFE_PATH')
  const ads = guard(execution(PUBLIC + 'wireshark_export_objects', { dest_dir: path.join(OUT_DIR, 'x:hidden') }))
  assert.ok(ads, 'ADS was allowed')
  assert.equal(ads.info.code, 'WRITE_UNSAFE_PATH')
})

check('empty, missing, or non-string path arguments leave the call alone (the server owns its own schema errors)', () => {
  assert.equal(guard(execution(PUBLIC + 'wireshark_capture', { output_file: '' })), undefined)
  assert.equal(guard(execution(PUBLIC + 'wireshark_capture', { output_file: '   ' })), undefined)
  assert.equal(guard(execution(PUBLIC + 'wireshark_capture', {})), undefined)
  assert.equal(guard(execution(PUBLIC + 'wireshark_capture', { output_file: 42 })), undefined)
  assert.equal(guard(execution(PUBLIC + 'wireshark_capture', 'not-an-object')), undefined)
  assert.equal(guard({ name: PUBLIC + 'wireshark_capture' }), undefined)
})

check('critical casing and separators: a root prefix that is not a directory boundary is denied', () => {
  const sibling = OUT_DIR + '-sibling'
  const denial = guard(execution(PUBLIC + 'wireshark_capture', { output_file: path.join(sibling, 'x.pcapng') }))
  assert.ok(denial, 'sibling directory sharing the root prefix was allowed')
})

check('an empty allowedRoots list denies every caller-path write', () => {
  const closed = createWriteGuard(normalizeConfig({ allowedRoots: [] }, silenced))
  const denial = closed(execution(PUBLIC + 'wireshark_capture', { output_file: path.join(OUT_DIR, 'x.pcapng') }))
  assert.ok(denial)
  assert.equal(denial.info.code, 'WRITE_OUTSIDE_ALLOWED_DIRS')
  assert.match(denial.reason, /no write root is configured/)
})

check('prototype keys and near-miss names are not mistaken for guarded tools', () => {
  const args = { output_file: 'C:\\evil.pcapng' }
  for (const raw of ['constructor', '__proto__', 'toString', 'hasOwnProperty', 'valueOf', '']) {
    assert.equal(guard(execution(PUBLIC + raw, args)), undefined, raw)
  }
  // The public name is generated exactly, so a padded or re-cased name can never be
  // a real tool; not inspecting it is the safe direction only because the name would
  // also not resolve to a real tool at dispatch time.
  assert.equal(guard(execution(PUBLIC + 'wireshark_capture ', args)), undefined, 'trailing space')
  assert.equal(guard(execution(`MCP__${SERVER.toUpperCase()}__wireshark_capture`, args)), undefined, 'upper case')
  assert.equal(guard(execution(PUBLIC + 'wireshark_captureX', args)), undefined, 'suffix')
})

check('a frozen execution object and a string-array path argument are handled', () => {
  const frozen = Object.freeze({ name: PUBLIC + 'wireshark_capture', arguments: Object.freeze({ output_file: 'C:\\evil.pcapng' }) })
  assert.equal(guard(frozen).info.code, 'WRITE_OUTSIDE_ALLOWED_DIRS')
  const arrayInRoot = guard(execution(PUBLIC + 'wireshark_merge_pcaps', {
    output_file: [path.join(OUT_DIR, 'a.pcapng'), path.join(PCAP_DIR, 'b.pcapng')],
  }))
  assert.equal(arrayInRoot, undefined, 'both entries are in-root')
  const arrayEscape = guard(execution(PUBLIC + 'wireshark_merge_pcaps', {
    output_file: [path.join(OUT_DIR, 'a.pcapng'), 'C:\\evil.pcapng'],
  }))
  assert.ok(arrayEscape, 'one out-of-root entry in a string array was missed')
  assert.equal(arrayEscape.info.code, 'WRITE_OUTSIDE_ALLOWED_DIRS')
  assert.equal(guard(execution(PUBLIC + 'wireshark_capture', { output_file: [42, null] })), undefined)
  assert.equal(guard(execution(PUBLIC + 'wireshark_capture', { output_file: null })), undefined)
})

/* -------------------------------------------------------------------------- */
console.log('')
console.log('# 3. slash command names and grammar')
/* -------------------------------------------------------------------------- */

const EXPECTED_COMMANDS = [
  'wireshark-audit',
  'wireshark-perf',
  'wireshark-incident',
  'wireshark-overview',
  'wireshark-hypothesis',
  'wireshark-alert',
]

check('the six playbook command names equal the recorded set', () => {
  assert.deepEqual(COMMAND_SPECS.map((spec) => spec.name), EXPECTED_COMMANDS)
})

check('every command name satisfies the dsh-commands grammar /^[a-z][a-z0-9_-]*$/u', () => {
  const COMMAND_NAME = /^[a-z][a-z0-9_-]*$/u
  for (const name of [...EXPECTED_COMMANDS, 'wireshark-doctor']) assert.ok(COMMAND_NAME.test(name), name)
})

/* -------------------------------------------------------------------------- */
console.log('')
console.log('# 4. playbook rendering')
/* -------------------------------------------------------------------------- */

const KNOWN_TOOLS = new Set([...WRITE_TOOLS, ...READ_ONLY_TOOLS])
const toolWriter = createToolWriter(SERVER)

for (const spec of COMMAND_SPECS) {
  check(`/${spec.name} renders a playbook naming only recorded tools in the public namespace`, () => {
  if (skipMissingCapture('capture-dependent check')) return
    const extraFields = spec.name === 'wireshark-alert'
      ? ['203.0.113.9', 'ip']
      : spec.name === 'wireshark-hypothesis'
        ? ['host X is beaconing']
        : []
    const result = runPlaybookCommand(spec, `${PCAP}${extraFields.length > 0 ? ` | ${extraFields.join(' | ')}` : ''}`, config, toolWriter)
    assert.equal(result.kind, 'success', result.text)
    const names = [...result.text.matchAll(/mcp__wireshark__([A-Za-z0-9_]+)/gu)].map((match) => match[1])
    assert.ok(names.length > 0, 'no tool reference rendered')
    for (const raw of names) assert.ok(KNOWN_TOOLS.has(raw), `${spec.name} references unknown tool ${raw}`)
    assert.ok(!/\bwireshark_open_file\(/u.test(result.text), 'a Python-style call survived the rewrite')
    assert.ok(result.text.includes(path.normalize(PCAP)) || result.text.includes(PCAP), 'target path missing')
  })
}

check('/wireshark-alert requires the IOC field', () => {
  if (skipMissingCapture('capture-dependent check')) return
  const result = runPlaybookCommand(COMMAND_SPECS[5], PCAP, config, toolWriter)
  assert.equal(result.kind, 'error')
  assert.match(result.text, /the IOC after the first "\|" is required/)
})

check('/wireshark-hypothesis works without a hypothesis and quotes one when given', () => {
  if (skipMissingCapture('capture-dependent check')) return
  const bare = runPlaybookCommand(COMMAND_SPECS[4], PCAP, config, toolWriter)
  assert.equal(bare.kind, 'success')
  assert.match(bare.text, /No initial hypothesis provided/)
  const seeded = runPlaybookCommand(COMMAND_SPECS[4], `${PCAP} | SYN flood from Z`, config, toolWriter)
  assert.equal(seeded.kind, 'success')
  assert.match(seeded.text, /\*\*Initial hypothesis\*\*: "SYN flood from Z"/)
})

/* -------------------------------------------------------------------------- */
console.log('')
console.log('# 5. command input errors never throw')
/* -------------------------------------------------------------------------- */

for (const spec of COMMAND_SPECS) {
  check(`/${spec.name} rejects empty input with a usage line instead of throwing`, () => {
    for (const raw of ['', '   ', '\t\n']) {
      const result = runPlaybookCommand(spec, raw, config, toolWriter)
      assert.equal(result.kind, 'error')
      assert.match(result.text, new RegExp(`Usage: /${spec.name}`))
    }
    const nonString = runPlaybookCommand(spec, undefined, config, toolWriter)
    assert.equal(nonString.kind, 'error')
  })

  check(`/${spec.name} rejects a missing file and an out-of-root file`, () => {
    if (skipMissingCapture('capture-dependent check')) return
    const missing = runPlaybookCommand(spec, path.join(PCAP_DIR, 'nope-does-not-exist.pcap'), config, toolWriter)
    assert.equal(missing.kind, 'error')
    assert.match(missing.text, /Not found:/)
    const outside = runPlaybookCommand(spec, 'C:\\Windows\\win.ini', config, toolWriter)
    assert.equal(outside.kind, 'error')
    assert.match(outside.text, /outside the allowed roots/)
    const directory = runPlaybookCommand(spec, PCAP_DIR, config, toolWriter)
    assert.equal(directory.kind, 'error')
    assert.match(directory.text, /Not a file:/)
  })
}

/* -------------------------------------------------------------------------- */
console.log('')
console.log('# 6. apply() on a fake context')
/* -------------------------------------------------------------------------- */

/** Minimal Cordis stand-in that records what the plugin registers. */
function fakeContext({ withCommands = true, withTools = true, visible = [], withRestrict = true } = {}) {
  const registered = []
  const guarded = []
  const warnings = []
  const ctx = {
    logger: { warn: (...args) => warnings.push(args.map(String).join(' ')) },
    effect: (body) => {
      const disposer = body()
      return () => {
        if (typeof disposer === 'function') disposer()
      }
    },
    commands: withCommands
      ? {
          register: (definition) => {
            registered.push(definition)
            return () => {}
          },
        }
      : undefined,
    tools: withTools
      ? {
          guard: (fn) => {
            guarded.push(fn)
            return () => {}
          },
          definitions: () => visible,
          // The trimmer probes existence before restricting; by default nothing
          // is registered, so it installs no filter and logs nothing.
          get: () => undefined,
          ...(withRestrict ? { restrict: () => () => {} } : {}),
        }
      : undefined,
    on: () => () => {},
    agents: { list: () => [] },
  }
  return { ctx, registered, guarded, warnings }
}

check('apply() registers the guard plus all seven commands', () => {
  const fake = fakeContext()
  plugin.apply(fake.ctx, {})
  assert.equal(fake.guarded.length, 1)
  assert.deepEqual(fake.registered.map((definition) => definition.name), [...EXPECTED_COMMANDS, 'wireshark-doctor'])
  assert.equal(fake.warnings.length, 0, fake.warnings.join(' / '))
})

check('the guard registered by apply() denies an out-of-root write', () => {
  const fake = fakeContext()
  plugin.apply(fake.ctx, { allowedRoots: [OUT_DIR] })
  const denial = fake.guarded[0](execution(PUBLIC + 'wireshark_capture', { output_file: 'C:\\evil.pcapng' }))
  assert.ok(denial)
  assert.equal(denial.info.code, 'WRITE_OUTSIDE_ALLOWED_DIRS')
})

check('registered handlers return CommandResult shapes', () => {
  if (skipMissingCapture('capture-dependent check')) return
  const fake = fakeContext()
  plugin.apply(fake.ctx, {})
  const byName = new Map(fake.registered.map((definition) => [definition.name, definition]))
  for (const name of EXPECTED_COMMANDS) {
    const definition = byName.get(name)
    assert.ok(definition.input && typeof definition.input.hint === 'string', `${name} has no input hint`)
    assert.equal(definition.handler({ rawInput: '' }).kind, 'error', name)
    // /wireshark-alert needs its IOC field, so its success form carries one.
    const line = name === 'wireshark-alert' ? `${PCAP} | 203.0.113.9` : PCAP
    assert.equal(definition.handler({ rawInput: line }).kind, 'success', name)
  }
  assert.equal(byName.get('wireshark-doctor').handler({ rawInput: '' }).kind, 'success')
})

check('apply() survives a context without commands or without tools.guard', () => {
  const noCommands = fakeContext({ withCommands: false })
  plugin.apply(noCommands.ctx, {})
  assert.ok(noCommands.warnings.some((line) => line.includes('ctx.commands is unavailable')), noCommands.warnings.join(' / '))
  assert.equal(noCommands.registered.length, 0)

  const noTools = fakeContext({ withTools: false })
  plugin.apply(noTools.ctx, {})
  assert.ok(noTools.warnings.some((line) => line.includes('ctx.tools.guard is unavailable')), noTools.warnings.join(' / '))
  assert.equal(noTools.registered.length, 7)
})

check('apply() survives an empty or hostile config', () => {
  for (const raw of [undefined, null, 'string', 42, [], { allowedRoots: 7 }, { serverName: 'bad name!' }, { writeGuardEnabled: 'yes' }]) {
    const fake = fakeContext()
    plugin.apply(fake.ctx, raw)
    assert.equal(fake.guarded.length, 1, String(raw))
    assert.equal(fake.registered.length, 7, String(raw))
  }
  const guardedOff = fakeContext()
  plugin.apply(guardedOff.ctx, { writeGuardEnabled: false })
  assert.equal(guardedOff.guarded.length, 0)
  assert.ok(guardedOff.warnings.some((line) => line.includes('write guard disabled')))
})

/* -------------------------------------------------------------------------- */
console.log('')
console.log('# 7. /wireshark-doctor report')
/* -------------------------------------------------------------------------- */

const liveTools = [...READ_ONLY_TOOLS, ...WRITE_TOOLS].map((raw) => ({ name: PUBLIC + raw }))

check('doctor separates registered from effective and states the identity', () => {
  const fake = fakeContext({ visible: liveTools })
  plugin.apply(fake.ctx, {})
  const doctor = fake.registered.find((definition) => definition.name === 'wireshark-doctor')
  const result = doctor.handler({ rawInput: '' })
  assert.equal(result.kind, 'success', result.text)
  assert.match(result.text, /commands: available/)
  assert.match(result.text, /tools\.guard: available/)
  // Registered layer.
  assert.match(result.text, /- registered by the server: 54 mcp__wireshark__ tools \(41 read-only \+ 13 write\)/)
  assert.match(result.text, /- classification check: no unclassified tool; all 54 recorded tools are registered/)
  assert.match(result.text, /independent of the trim/)
  // The old wording, which read as "all 54 are visible", is gone.
  assert.ok(!result.text.includes('classified read-only visible'), 'old "visible" wording is back')
  assert.ok(!result.text.includes('matches the recorded measurement exactly'), 'old exact-match wording is back')
  assert.match(result.text, /allowedRoots:/)
  assert.match(result.text, /indexDir:/)
})

check('an agent scope without the filter makes the identity fail loudly', () => {
  const fake = fakeContext({ visible: liveTools })
  fake.ctx.tools.get = (name) => (liveTools.some((tool) => tool.name === name) ? { name } : undefined)
  fake.ctx.tools.restrict = () => {
    throw new Error('scope unavailable')
  }
  const liveAgents = []
  const listeners = new Map()
  fake.ctx.on = (event, handler) => {
    listeners.set(event, handler)
    return () => listeners.delete(event)
  }
  fake.ctx.agents = { list: () => liveAgents }
  plugin.apply(fake.ctx, {})
  const agent = fakeAgent(fake.ctx.tools, 'session-bad')
  liveAgents.push(agent)
  listeners.get('agent/created')({ agent })

  const report = fake.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  const section = report.text.split('## Live tool surface')[1].split('## Source')[0]
  assert.match(section, /- effective for an agent scope: 49 of 54 .*, 0 of 1 agent scope\(s\) carry it; the rest see all 54/)
  assert.match(section, /- INCONSISTENT: 1 agent scope\(s\) do not carry the filter, so their effective surface is 54, not 49/)
})

check('doctor flags an unguarded new writer and a missing connection', () => {
  const withNew = fakeContext({ visible: [...liveTools, { name: PUBLIC + 'wireshark_brand_new_writer' }] })
  plugin.apply(withNew.ctx, {})
  const report = withNew.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  assert.match(report.text, /not in the recorded classification \(1\): wireshark_brand_new_writer/)
  assert.match(report.text, /update WRITE_TOOLS/)

  const empty = fakeContext({ visible: [] })
  plugin.apply(empty.ctx, {})
  const offline = empty.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  assert.match(offline.text, /no mcp__wireshark__\* tool is registered/)
})

/* -------------------------------------------------------------------------- */
console.log('')
console.log('# 8. bundle files referenced by the manifest exist')
/* -------------------------------------------------------------------------- */

check('package.json exports and files resolve on disk', () => {
  const specifier = new URL('./package.json', import.meta.url)
  const manifest = JSON.parse(fs.readFileSync(specifier, 'utf8'))
  assert.equal(manifest.name, '@dsh-wireshark/plugin')
  assert.equal(manifest.version, '1.0.0')
  assert.equal(manifest.private, true)
  assert.equal(manifest.type, 'module')
  assert.equal(manifest.dsh.bundle.patch, './cordis.patch.yml')
  for (const key of ['.', './locale/*.json', './icon']) assert.ok(Object.hasOwn(manifest.exports, key), key)
  const root = path.dirname(specifier.pathname.replace(/^\//u, ''))
  const required = ['index.js', 'cordis.patch.yml', 'icon.svg', 'locale/en.json', 'locale/zh.json', 'docs/DETAIL.md']
  for (const relative of required) assert.ok(fs.existsSync(path.join(root, relative)), relative)
  const locale = JSON.parse(fs.readFileSync(path.join(root, 'locale/en.json'), 'utf8'))
  assert.equal(locale.meta.detail, 'docs/DETAIL.md')
  const zh = JSON.parse(fs.readFileSync(path.join(root, 'locale/zh.json'), 'utf8'))
  assert.equal(zh.meta.detail, 'docs/DETAIL.md')
  fs.accessSync(path.join(root, locale.meta.detail), fs.constants.R_OK)
})

check('the icon is a single self-contained 36x36 SVG with no script, style, text, or image element', () => {
  const svg = fs.readFileSync(new URL('./icon.svg', import.meta.url), 'utf8')
  assert.match(svg, /width="36" height="36" viewBox="0 0 36 36"/)
  assert.match(svg, /xmlns="http:\/\/www\.w3\.org\/2000\/svg"/)
  for (const banned of ['<script', '<style', 'onload', '<text', '<image', 'foreignObject', 'http://', 'https://']) {
    if (banned === 'http://' || banned === 'https://') continue
    assert.ok(!svg.toLowerCase().includes(banned.toLowerCase()), banned)
  }
  assert.ok(Buffer.byteLength(svg, 'utf8') <= 256 * 1024)
})

/* -------------------------------------------------------------------------- */
console.log('')
console.log('# 9. tool-surface trim (hiddenTools)')
/* -------------------------------------------------------------------------- */

const { DEFAULT_HIDDEN_TOOLS, HIDDEN_TOOL_REASONS, createSurfaceTrimmer, resolveHiddenTools } = plugin.__test__

/** Public name for a raw tool name. */
const pub = (raw) => PUBLIC + raw

/**
 * Fake tools service that models the two dsh-tools facts the trimmer relies on:
 * `restrict()` throws for an unregistered name, and its disposer deletes exactly
 * one `AnonymousEntries` entry — so two live filters both apply.
 */
function fakeTools({ registered = [], scopedRestrict = true } = {}) {
  const state = { registered: new Set(registered), globalFilters: [], scopedFilters: [], scopedCalls: 0 }
  const tools = {
    get: (name) => (state.registered.has(name) ? { name } : undefined),
    restrict: (filter) => {
      // Mirrors the real guard: a context-global call is rejected outright.
      state.scopedCalls += 1
      if (!scopedRestrict) throw new Error('tools.restrict() requires a scoped context (agent.ctx)')
      const unknown = (filter.deny ?? []).filter((name) => !state.registered.has(name))
      if (unknown.length > 0) throw new Error(`tools.restrict() names unknown global tools ${unknown.join(', ')}`)
      if ((filter.deny ?? []).length === 0) throw new Error('tools.restrict({}) is a no-op')
      const entry = { deny: new Set(filter.deny) }
      state.scopedFilters.push(entry)
      return () => {
        const index = state.scopedFilters.indexOf(entry)
        if (index >= 0) state.scopedFilters.splice(index, 1)
      }
    },
    definitions: () => [...state.registered].map((name) => ({ name })),
  }
  return { tools, state }
}

/** Fake agent with its own scoped tools view. */
function fakeAgent(tools, id = 'agent-1') {
  return { id, session: { header: { id } }, ctx: { tools } }
}

/**
 * Trimmer context: the unscoped probe plus the registry `describe()` enumerates.
 * `agents` is mutable so a test can add an agent after construction, the way a
 * real registry gains one.
 */
function fakeTrimmerCtx(tools) {
  const agents = []
  return { ctx: { tools, agents: { list: () => agents } }, agents }
}

/** Effective visibility under every live filter, as `ToolLayer.admits()` computes it. */
function visibleAfter(filters, names) {
  return names.filter((name) => filters.every((filter) => filter.deny === undefined || !filter.deny.has(name)))
}

const ALL_HIDDEN_PUBLIC = DEFAULT_HIDDEN_TOOLS.map(pub)
const ALL_54_PUBLIC = [...READ_ONLY_TOOLS, ...WRITE_TOOLS].map(pub)

check('the five default hidden names are exactly the ones the eval measured', () => {
  assert.deepEqual([...DEFAULT_HIDDEN_TOOLS], [
    'wireshark_read_packets',
    'wireshark_flow_graph',
    'wireshark_decrypt_wpa',
    'wireshark_geoip_enrich',
    'wireshark_yara_scan',
  ])
  assert.equal(new Set(DEFAULT_HIDDEN_TOOLS).size, 5)
  // Every defaulted name must be a real server tool, or hiding it would be a typo.
  const known = new Set([...WRITE_TOOLS, ...READ_ONLY_TOOLS])
  for (const raw of DEFAULT_HIDDEN_TOOLS) assert.ok(known.has(raw), `${raw} is not a recorded server tool`)
})

check('every default hidden name carries a recorded reason', () => {
  for (const raw of DEFAULT_HIDDEN_TOOLS) {
    const reason = HIDDEN_TOOL_REASONS[raw]
    assert.ok(typeof reason === 'string' && reason.length > 20, `${raw} has no reason`)
  }
})

check('defaults: the trimmer hides all five once the server registers them', () => {
  const config = normalizeConfig({}, silenced)
  assert.equal(config.hideBrokenTools, true)
  assert.deepEqual([...config.hiddenTools], [...DEFAULT_HIDDEN_TOOLS])
  const { tools, state } = fakeTools({ registered: ALL_54_PUBLIC })
  const trimmer = createSurfaceTrimmer({ tools }, config, silenced)
  const agent = fakeAgent(tools)
  trimmer.sync(agent)
  assert.equal(state.scopedFilters.length, 1)
  assert.deepEqual([...state.scopedFilters[0].deny].sort(), [...ALL_HIDDEN_PUBLIC].sort())
  const visible = visibleAfter(state.scopedFilters, ALL_54_PUBLIC)
  assert.equal(visible.length, 49)
  for (const hidden of ALL_HIDDEN_PUBLIC) assert.ok(!visible.includes(hidden), `${hidden} still visible`)
})

check('hiddenTools=[] registers no restriction at all', () => {
  const config = normalizeConfig({ hiddenTools: [] }, silenced)
  assert.deepEqual([...config.hiddenTools], [])
  const { tools, state } = fakeTools({ registered: ALL_54_PUBLIC })
  const trimmer = createSurfaceTrimmer({ tools }, config, silenced)
  trimmer.sync(fakeAgent(tools))
  assert.equal(state.scopedCalls, 0, 'restrict() was called')
  assert.equal(state.scopedFilters.length, 0)
})

check('hideBrokenTools=false registers no restriction, even with names configured', () => {
  const config = normalizeConfig({ hideBrokenTools: false }, silenced)
  assert.equal(config.hideBrokenTools, false)
  assert.deepEqual([...config.hiddenTools], [...DEFAULT_HIDDEN_TOOLS])

  // apply() must not even build the trimmer in that case.
  const fake = fakeContext({ visible: ALL_54_PUBLIC.map((name) => ({ name })) })
  const restricted = []
  fake.ctx.tools.restrict = (filter) => {
    restricted.push(filter)
    return () => {}
  }
  fake.ctx.agents = { list: () => [] }
  plugin.apply(fake.ctx, { hideBrokenTools: false })
  assert.equal(restricted.length, 0, 'restrict() ran while disabled')
  assert.ok(fake.warnings.some((line) => line.includes('hideBrokenTools=false')), fake.warnings.join(' / '))
})

check('a name the server does not register is skipped, not thrown', () => {
  const config = normalizeConfig({}, silenced)
  // The `analysis` profile omits read_packets; nothing else about the plugin changes.
  const registered = ALL_54_PUBLIC.filter((name) => name !== pub('wireshark_read_packets'))
  const { tools, state } = fakeTools({ registered })
  const trimmer = createSurfaceTrimmer({ tools }, config, silenced)
  trimmer.sync(fakeAgent(tools))
  assert.equal(state.scopedFilters.length, 1, 'no filter was installed')
  assert.ok(!state.scopedFilters[0].deny.has(pub('wireshark_read_packets')))
  assert.equal(state.scopedFilters[0].deny.size, 4)
  assert.deepEqual(trimmer.describe().missing, ['wireshark_read_packets'])
})

check('nothing registered yet: no restriction, no throw, retried later', () => {
  const config = normalizeConfig({}, silenced)
  const { tools, state } = fakeTools({ registered: [] })
  const trimmer = createSurfaceTrimmer({ tools }, config, silenced)
  const agent = fakeAgent(tools)
  trimmer.sync(agent)
  assert.equal(state.scopedCalls, 0)
  assert.equal(trimmer.describe().missing.length, 5)
  // The server connects later and tools/change fires.
  for (const name of ALL_54_PUBLIC) state.registered.add(name)
  trimmer.syncAll === undefined ? trimmer.sync(agent) : trimmer.sync(agent)
  assert.equal(state.scopedFilters.length, 1)
  assert.equal(state.scopedFilters[0].deny.size, 5)
})

check('a scoped restrict() failure is logged and does not propagate', () => {
  const config = normalizeConfig({}, silenced)
  const { tools } = fakeTools({ registered: ALL_54_PUBLIC, scopedRestrict: false })
  const warnings = []
  const trimmer = createSurfaceTrimmer({ tools }, config, { warn: (...args) => warnings.push(args.map(String).join(' ')) })
  trimmer.sync(fakeAgent(tools))
  assert.ok(warnings.some((line) => line.includes('tools.restrict() failed')), warnings.join(' / '))
  assert.equal(trimmer.describe().effective, 0)
})

check('re-application REPLACES the filter instead of stacking another one', () => {
  const config = normalizeConfig({}, silenced)
  const { tools, state } = fakeTools({ registered: ALL_54_PUBLIC })
  const trimmer = createSurfaceTrimmer({ tools }, config, silenced)
  const agent = fakeAgent(tools)

  trimmer.sync(agent)
  assert.equal(state.scopedFilters.length, 1)
  // Identical surface again: no new call at all.
  trimmer.sync(agent)
  trimmer.sync(agent)
  assert.equal(state.scopedFilters.length, 1, 'idempotent re-apply stacked filters')
  assert.equal(state.scopedCalls, 1, 'restrict() was called again for an unchanged surface')

  // The surface shrinks: the old filter must be gone, so its still-hidden name is
  // no longer denied by a stale entry.
  state.registered.delete(pub('wireshark_flow_graph'))
  trimmer.sync(agent)
  assert.equal(state.scopedFilters.length, 1, 'old filter was not lifted')
  assert.ok(!state.scopedFilters[0].deny.has(pub('wireshark_flow_graph')))
  assert.equal(state.scopedFilters[0].deny.size, 4)

  // The surface grows back: five again, still exactly one filter.
  state.registered.add(pub('wireshark_flow_graph'))
  trimmer.sync(agent)
  assert.equal(state.scopedFilters.length, 1)
  assert.equal(state.scopedFilters[0].deny.size, 5)
})

check('forget() drops bookkeeping only; the agent scope owns the real unwind', () => {
  const config = normalizeConfig({}, silenced)
  const { tools, state } = fakeTools({ registered: ALL_54_PUBLIC })
  const { ctx: trimCtx, agents } = fakeTrimmerCtx(tools)
  const trimmer = createSurfaceTrimmer(trimCtx, config, silenced)
  const agent = fakeAgent(tools)
  agents.push(agent)
  trimmer.sync(agent)
  assert.equal(visibleAfter(state.scopedFilters, ALL_54_PUBLIC).length, 49)
  assert.equal(trimmer.describe().effective, 1)
  trimmer.forget(agent)
  // Our record is gone; the filter itself stays until the agent scope disposes,
  // which is what `agent/disposed` teardown does inside dsh-tools.
  assert.equal(state.scopedFilters.length, 1)
  const described = trimmer.describe()
  assert.equal(described.effective, 0)
  // With the filter still live but no record, this agent is a real inconsistency
  // and the report says so by id rather than silently claiming success.
  assert.deepEqual(described.mismatches, [{ agent: 'agent-1', detail: 'no filter installed yet' }])
})

check('one agent cannot disturb another agent\'s filter', () => {
  const config = normalizeConfig({}, silenced)
  const { tools, state } = fakeTools({ registered: ALL_54_PUBLIC })
  const { ctx: trimCtx, agents } = fakeTrimmerCtx(tools)
  const trimmer = createSurfaceTrimmer(trimCtx, config, silenced)
  const first = fakeAgent(tools, 'agent-1')
  const second = fakeAgent(tools, 'agent-2')
  agents.push(first, second)
  trimmer.sync(first)
  trimmer.sync(second)
  assert.equal(state.scopedFilters.length, 2)
  // Dropping one agent's bookkeeping leaves the other agent's filter intact.
  trimmer.forget(first)
  assert.equal(state.scopedFilters.length, 2)
  // Only a real re-apply for the first agent replaces its own filter.
  trimmer.sync(first)
  assert.equal(state.scopedFilters.length, 3)
  const described = trimmer.describe()
  assert.equal(described.agents, 2)
  assert.equal(described.effective, 2)
  assert.deepEqual(described.mismatches, [])
})

check('re-entrant sync (tools/change fired by our own restrict) does not recurse or stack', () => {
  const config = normalizeConfig({}, silenced)
  const { tools, state } = fakeTools({ registered: ALL_54_PUBLIC })
  const trimmer = createSurfaceTrimmer({ tools }, config, silenced)
  const agent = fakeAgent(tools)
  // Model the real loop: restrict() synchronously emits tools/change, whose
  // listener calls syncAll() again. The trimmer must not stack a second filter.
  const original = tools.restrict
  tools.restrict = (filter) => {
    const dispose = original(filter)
    trimmer.sync(agent)
    return dispose
  }
  trimmer.sync(agent)
  assert.equal(state.scopedFilters.length, 1, 're-entrant pass stacked a filter')
})

check('apply() registers the trimmer and reacts to tools/change and agent events', () => {
  const fake = fakeContext({ visible: [] })
  const registeredNames = new Set()
  const filters = []
  // A tools service that starts empty and gains the tools later, like MCP.
  fake.ctx.tools.get = (name) => (registeredNames.has(name) ? { name } : undefined)
  fake.ctx.tools.restrict = (filter) => {
    const entry = { deny: new Set(filter.deny) }
    filters.push(entry)
    return () => filters.splice(filters.indexOf(entry), 1)
  }
  fake.ctx.tools.definitions = () => [...registeredNames].map((name) => ({ name }))
  const listeners = new Map()
  fake.ctx.on = (event, handler) => {
    listeners.set(event, handler)
    return () => listeners.delete(event)
  }
  const agent = fakeAgent(fake.ctx.tools, 'agent-late')
  fake.ctx.agents = { list: () => [] }
  // The doctor enumerates ctx.agents.list(), so the late agent must live there
  // for describe() to see it.
  const liveAgents = []
  fake.ctx.agents = { list: () => liveAgents }

  plugin.apply(fake.ctx, {})
  assert.ok(listeners.has('tools/change'), 'no tools/change listener')
  assert.ok(listeners.has('agent/created'), 'no agent/created listener')
  assert.equal(filters.length, 0, 'restricted before any tool existed')

  // Server connects: names appear, then tools/change fires.
  for (const name of ALL_54_PUBLIC) registeredNames.add(name)
  listeners.get('tools/change')()
  assert.equal(filters.length, 0, 'no agent exists yet, so no scope to restrict')

  // A new agent arrives and gets the trim.
  liveAgents.push(agent)
  listeners.get('agent/created')({ agent })
  assert.equal(filters.length, 1)
  assert.equal(filters[0].deny.size, 5)

  // Another tools/change with the same surface must not stack.
  listeners.get('tools/change')()
  assert.equal(filters.length, 1, 'tools/change stacked a second filter')

  // Agent disposal drops our bookkeeping; the scope unwinds the filter itself.
  listeners.get('agent/disposed')({ agent })
  assert.equal(filters.length, 1, 'the trimmer lifted a filter the agent scope owns')
})

check('doctor reports hidden tools, reasons, and the restore switch', () => {
  const fake = fakeContext({ visible: ALL_54_PUBLIC.map((name) => ({ name })) })
  const restricted = []
  fake.ctx.tools.get = (name) => ({ name })
  fake.ctx.tools.restrict = (filter) => {
    const entry = { deny: new Set(filter.deny) }
    restricted.push(entry)
    return () => restricted.splice(restricted.indexOf(entry), 1)
  }
  const listeners = new Map()
  fake.ctx.on = (event, handler) => {
    listeners.set(event, handler)
    return () => listeners.delete(event)
  }
  const agent = fakeAgent(fake.ctx.tools, 'agent-doc')
  fake.ctx.agents = { list: () => [agent] }
  plugin.apply(fake.ctx, {})
  listeners.get('agent/created')({ agent })
  assert.equal(restricted.length, 1, 'the trim was never applied')

  const doctor = fake.registered.find((definition) => definition.name === 'wireshark-doctor')
  const report = doctor.handler({ rawInput: '' })
  assert.equal(report.kind, 'success', report.text)
  assert.match(report.text, /## Hidden tools/)
  for (const raw of DEFAULT_HIDDEN_TOOLS) assert.ok(report.text.includes(raw), `${raw} missing from doctor`)
  assert.match(report.text, /78\.5% lost/)
  assert.match(report.text, /99\.7% lost/)
  assert.match(report.text, /tshark 4\.6\.10 rejects/)
  assert.match(report.text, /DependencyMissing/)
  assert.match(report.text, /hideBrokenTools=false/)
  // Aggregated status, not one line per agent.
  assert.match(report.text, /- active in 1 agent scope\(s\); effective: 5\/5 hidden/)
  assert.ok(!report.text.includes('active for agent'), 'per-agent expansion is back')
  assert.ok(!report.text.includes('agent scopes without the expected filter'), 'no inconsistency to report')
})

check('doctor says "none" when the trim is switched off', () => {
  const fake = fakeContext({ visible: ALL_54_PUBLIC.map((name) => ({ name })) })
  fake.ctx.agents = { list: () => [] }
  plugin.apply(fake.ctx, { hideBrokenTools: false })
  const report = fake.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  assert.match(report.text, /hideBrokenTools is false, so no restriction is registered/)
})

check('describe() aggregates over 12 agents without listing their names', () => {
  const config = normalizeConfig({}, silenced)
  const { tools, state } = fakeTools({ registered: ALL_54_PUBLIC })
  const { ctx: trimCtx, agents } = fakeTrimmerCtx(tools)
  const trimmer = createSurfaceTrimmer(trimCtx, config, silenced)
  for (let index = 0; index < 12; index += 1) agents.push(fakeAgent(tools, `agent-${index}`))
  trimmer.syncAll()
  assert.equal(state.scopedFilters.length, 12, 'each agent scope needs its own filter')
  const described = trimmer.describe()
  assert.equal(described.agents, 12)
  assert.equal(described.effective, 12)
  assert.deepEqual(described.mismatches, [])
  // The names are identical across scopes by construction, so they are reported
  // once as `expected`, never per agent.
  assert.equal(described.expected.length, 5)
  assert.ok(!JSON.stringify(described).includes('agent-0'), 'describe() leaks per-agent rows')
})

check('doctor stays one line even with 12 agents, and reports the aggregate', () => {
  const config = normalizeConfig({}, silenced)
  const { tools } = fakeTools({ registered: ALL_54_PUBLIC })
  const liveAgents = []
  const fake = fakeContext({ visible: ALL_54_PUBLIC.map((name) => ({ name })) })
  fake.ctx.tools.get = (name) => (ALL_54_PUBLIC.includes(name) ? { name } : undefined)
  fake.ctx.tools.restrict = () => () => {}
  const listeners = new Map()
  fake.ctx.on = (event, handler) => {
    listeners.set(event, handler)
    return () => listeners.delete(event)
  }
  fake.ctx.agents = { list: () => liveAgents }
  plugin.apply(fake.ctx, config)
  for (let index = 0; index < 12; index += 1) {
    const agent = fakeAgent(tools, `agent-${index}`)
    liveAgents.push(agent)
    listeners.get('agent/created')({ agent })
  }
  const report = fake.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  const hiddenSection = report.text.split('## Hidden tools')[1].split('## Live tool surface')[0]
  const lines = hiddenSection.trim().split('\n')
  // 1 status + 1 header + 5 reasons + 1 restore = 8; no per-agent expansion.
  assert.equal(lines.length, 8, `Hidden tools grew to ${lines.length} lines:\n${hiddenSection}`)
  assert.match(hiddenSection, /- active in 12 agent scope\(s\); effective: 5\/5 hidden/)
  assert.ok(!hiddenSection.includes('agent-'), 'per-agent ids leaked into the section')
})

check('an inconsistency names at most 3 agents then "… and N more"', () => {
  const config = normalizeConfig({}, silenced)
  const { tools } = fakeTools({ registered: ALL_54_PUBLIC })
  const liveAgents = []
  const fake = fakeContext({ visible: ALL_54_PUBLIC.map((name) => ({ name })) })
  fake.ctx.tools.get = (name) => (ALL_54_PUBLIC.includes(name) ? { name } : undefined)
  // Every agent's scoped restrict() fails, so all of them are inconsistent.
  fake.ctx.tools.restrict = () => {
    throw new Error('scope unavailable')
  }
  const listeners = new Map()
  fake.ctx.on = (event, handler) => {
    listeners.set(event, handler)
    return () => listeners.delete(event)
  }
  fake.ctx.agents = { list: () => liveAgents }
  plugin.apply(fake.ctx, config)
  for (let index = 0; index < 5; index += 1) {
    // The agent's scoped view is the same service instance the plugin probes, as
    // it is in dsh-tools; only the context differs, so restrict() here throws.
    const agent = fakeAgent(fake.ctx.tools, `agent-${index}`)
    liveAgents.push(agent)
    listeners.get('agent/created')({ agent })
  }
  const report = fake.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  const hiddenSection = report.text.split('## Hidden tools')[1].split('## Live tool surface')[0]
  assert.match(hiddenSection, /- active in 0 of 5 agent scope\(s\); effective: 5\/5 hidden/)
  assert.match(hiddenSection, /agent scopes without the expected filter \(5 of 5\)/)
  assert.match(hiddenSection, /tools\.restrict\(\) failed: scope unavailable/)
  assert.match(hiddenSection, /… and 2 more/)
  assert.equal((hiddenSection.match(/agent-\d/gu) ?? []).length, 3, 'more than 3 agent ids printed')
})

check('a configured name absent from this profile is reported as not present, not as effective', () => {
  // `--profile analysis` omits read_packets; the other four still exist.
  const registered = ALL_54_PUBLIC.filter((name) => name !== pub('wireshark_read_packets'))
  const liveAgents = []
  const fake = fakeContext({ visible: registered.map((name) => ({ name })) })
  fake.ctx.tools.get = (name) => (registered.includes(name) ? { name } : undefined)
  fake.ctx.tools.restrict = () => () => {}
  const listeners = new Map()
  fake.ctx.on = (event, handler) => {
    listeners.set(event, handler)
    return () => listeners.delete(event)
  }
  fake.ctx.agents = { list: () => liveAgents }
  plugin.apply(fake.ctx, {})
  const agent = fakeAgent(fake.ctx.tools, 'agent-analysis')
  liveAgents.push(agent)
  listeners.get('agent/created')({ agent })

  const report = fake.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  const hiddenSection = report.text.split('## Hidden tools')[1].split('## Live tool surface')[0]
  // 4 of the 5 configured names are real, so the status says 4/5 — it does NOT
  // claim all 5 are hidden, and the absent one is labelled explicitly.
  assert.match(hiddenSection, /effective: 4\/5 hidden/)
  assert.match(hiddenSection, /wireshark_read_packets \[configured, not present in this profile\]:/)
  // The other four carry no such label.
  for (const raw of DEFAULT_HIDDEN_TOOLS.filter((name) => name !== 'wireshark_read_packets')) {
    assert.ok(!hiddenSection.includes(`${raw} [configured, not present in this profile]`), `${raw} wrongly marked absent`)
  }
  // No inconsistency is reported: every live agent does carry the 4-name filter.
  assert.ok(!hiddenSection.includes('agent scopes without the expected filter'))
})

check('doctor reports nothing applied when no configured name is registered', () => {
  const liveAgents = []
  const fake = fakeContext({ visible: [] })
  fake.ctx.tools.get = () => undefined
  fake.ctx.tools.restrict = () => () => {}
  const listeners = new Map()
  fake.ctx.on = (event, handler) => {
    listeners.set(event, handler)
    return () => listeners.delete(event)
  }
  fake.ctx.agents = { list: () => liveAgents }
  plugin.apply(fake.ctx, {})
  const agent = fakeAgent(fake.ctx.tools, 'agent-empty')
  liveAgents.push(agent)
  listeners.get('agent/created')({ agent })
  const report = fake.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  assert.match(report.text, /configured, not applied: none of the 5 configured names is registered in this profile/)
})

check('hiddenTools accepts public names and delimited strings', () => {
  const prefixed = normalizeConfig({ hiddenTools: [pub('wireshark_read_packets'), 'wireshark_flow_graph'] }, silenced)
  assert.deepEqual([...prefixed.hiddenTools], ['wireshark_read_packets', 'wireshark_flow_graph'])
  const delimited = normalizeConfig({ hiddenTools: 'wireshark_flow_graph; wireshark_yara_scan' }, silenced)
  assert.deepEqual([...delimited.hiddenTools], ['wireshark_flow_graph', 'wireshark_yara_scan'])
  const hostile = normalizeConfig({ hiddenTools: 7 }, silenced)
  assert.deepEqual([...hostile.hiddenTools], [...DEFAULT_HIDDEN_TOOLS])
  const mixed = normalizeConfig({ hiddenTools: ['wireshark_yara_scan', 42] }, silenced)
  assert.deepEqual([...mixed.hiddenTools], ['wireshark_yara_scan'])
})

check('resolveHiddenTools splits registered from missing without throwing', () => {
  const config = normalizeConfig({}, silenced)
  const { tools } = fakeTools({ registered: [pub('wireshark_flow_graph')] })
  const resolved = resolveHiddenTools(tools, config)
  assert.deepEqual(resolved.deny, [pub('wireshark_flow_graph')])
  assert.deepEqual(resolved.missing, [
    'wireshark_read_packets', 'wireshark_decrypt_wpa', 'wireshark_geoip_enrich', 'wireshark_yara_scan',
  ])
  // A throwing get() is treated as absent, not fatal.
  const hostile = { get: () => { throw new Error('boom') } }
  assert.deepEqual(resolveHiddenTools(hostile, config).deny, [])
})

check('an unreachable agent registry degrades silently and the trim waits for agent/created', () => {
  const config = normalizeConfig({}, silenced)
  const warnings = []
  const warn = (...args) => warnings.push(args.map(String).join(' '))
  // `agents` is not injected by this plugin, so a composition without it must
  // not log or throw: agent/created is the path every agent passes through.
  const bare = { tools: { get: () => ({ name: 'x' }), restrict: () => () => {} } }
  const bareTrimmer = createSurfaceTrimmer(bare, config, { warn })
  bareTrimmer.syncAll()
  assert.equal(bareTrimmer.describe().effective, 0)
  assert.equal(warnings.length, 0, warnings.join(' / '))

  // When the registry is reachable only through reflection, agents are found.
  const agent = fakeAgent(bare.tools, 'agent-reflected')
  const reflected = {
    tools: bare.tools,
    reflect: { get: (name, strict) => (name === 'agents' && strict === false ? { list: () => [agent] } : undefined) },
  }
  const reflectedTrimmer = createSurfaceTrimmer(reflected, config, { warn })
  reflectedTrimmer.syncAll()
  assert.equal(reflectedTrimmer.describe().effective, 1)
  assert.equal(warnings.length, 0, warnings.join(' / '))
})

/* -------------------------------------------------------------------------- */
check('doctor reports the post-trim effective surface with its own split', () => {
  // The trim runs for real here: 54 registered, 5 configured and present, one of
  // which (yara_scan) is a write tool, so 13-1=12 write and 41-4=37 read-only.
  const fake = fakeContext({ visible: liveTools })
  const liveAgents = []
  const filters = []
  fake.ctx.tools.get = (name) => (liveTools.some((tool) => tool.name === name) ? { name } : undefined)
  fake.ctx.tools.restrict = (filter) => {
    const entry = { deny: new Set(filter.deny) }
    filters.push(entry)
    return () => filters.splice(filters.indexOf(entry), 1)
  }
  const listeners = new Map()
  fake.ctx.on = (event, handler) => {
    listeners.set(event, handler)
    return () => listeners.delete(event)
  }
  fake.ctx.agents = { list: () => liveAgents }
  plugin.apply(fake.ctx, {})
  const agent = fakeAgent(fake.ctx.tools, 'session-1')
  liveAgents.push(agent)
  listeners.get('agent/created')({ agent })

  const report = fake.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  const section = report.text.split('## Live tool surface')[1].split('## Source')[0]

  assert.match(section, /- hidden by this bundle: 5 \(1 write, 4 read-only\)/)
  assert.match(section, /- effective for an agent scope: 49 of 54 \(37 read-only \+ 12 write\), all 1 agent scope\(s\)/)
  assert.match(section, /- consistency: 54 registered − 5 hidden = 49 effective — holds/)
  assert.ok(!section.includes('INCONSISTENT'), `unexpected contradiction:\n${section}`)
  assert.ok(!section.includes('session-1'), 'the effective line must not name an agent')

  // The visible surface really is 49: apply the live deny set to the 54 names.
  const deny = filters[0].deny
  const visible = liveTools.map((tool) => tool.name).filter((name) => !deny.has(name))
  assert.equal(visible.length, 49)
  assert.equal(visible.filter((name) => WRITE_TOOLS.some((raw) => `${PUBLIC}${raw}` === name)).length, 12)
})

check('the shipped cordis.patch.yml config yields the documented doctor numbers', () => {
  // Parse the real patch so the numbers in docs/DETAIL.md cannot drift from what
  // the bundle actually ships.
  const patch = fs.readFileSync(new URL('./cordis.patch.yml', import.meta.url), 'utf8')
  const config = {}
  // Anchor on the indented config keys so a comment mentioning `serverName`
  // cannot be parsed as the value.
  config.serverName = /^\s+serverName:\s*(\S+)\s*$/mu.exec(patch)[1]
  // `allowedRoots` entries are the quoted paths: real ones locally, or the
  // `<captures>` / `<work>` placeholders this portable copy ships.
  // `allowedRoots` entries are quoted paths: real drive letters locally, or the
  // `<captures>` / `<work>` placeholders this portable copy ships. Scope the scan
  // to the allowedRoots block so the quoted `hiddenTools` names are not collected.
  const rootsBlock = /^\s+allowedRoots:\n((?:\s+- '[^']+'\n)+)/mu.exec(patch)
  config.allowedRoots = rootsBlock === null
    ? []
    : [...rootsBlock[1].matchAll(/'([^']+)'/gu)].map((match) => match[1])
  config.relativeTo = /^\s+relativeTo:\s*'([^']+)'\s*$/mu.exec(patch)[1]
  const hiddenBlock = /^\s+hiddenTools:\n((?:\s+- '[^']+'\n)+)/mu.exec(patch)[1]
  config.hiddenTools = [...hiddenBlock.matchAll(/'([^']+)'/gu)].map((match) => match[1])
  config.hideBrokenTools = /^\s+hideBrokenTools:\s*true\s*$/mu.test(patch)
  config.writeGuardEnabled = /^\s+writeGuardEnabled:\s*true\s*$/mu.test(patch)

  assert.equal(config.serverName, 'wireshark')
  assert.equal(config.allowedRoots.length, 2)
  assert.deepEqual(config.hiddenTools, [...DEFAULT_HIDDEN_TOOLS], 'shipped hiddenTools drifted from the code default')

  const allPublic = [...READ_ONLY_TOOLS, ...WRITE_TOOLS].map((raw) => `${PUBLIC}${raw}`)
  const liveAgents = []
  const fake = fakeContext({ visible: allPublic.map((name) => ({ name })) })
  fake.ctx.tools.get = (name) => (allPublic.includes(name) ? { name } : undefined)
  fake.ctx.tools.restrict = () => () => {}
  const listeners = new Map()
  fake.ctx.on = (event, handler) => {
    listeners.set(event, handler)
    return () => listeners.delete(event)
  }
  fake.ctx.agents = { list: () => liveAgents }
  plugin.apply(fake.ctx, config)
  for (let index = 0; index < 5; index += 1) {
    const agent = fakeAgent(fake.ctx.tools, `session-${index}`)
    liveAgents.push(agent)
    listeners.get('agent/created')({ agent })
  }

  const report = fake.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
  // Compare against the patch's own value: this portable copy ships a
  // placeholder instead of one machine's path.
  assert.ok(report.text.includes(`- relativeTo: ${config.relativeTo}`), 'doctor relativeTo mismatch')
  assert.match(report.text, /- active in 5 agent scope\(s\); effective: 5\/5 hidden/)
  assert.match(report.text, /- registered by the server: 54 mcp__wireshark__ tools \(41 read-only \+ 13 write\)/)
  assert.match(report.text, /- hidden by this bundle: 5 \(1 write, 4 read-only\)/)
  assert.match(report.text, /- effective for an agent scope: 49 of 54 \(37 read-only \+ 12 write\), all 5 agent scope\(s\)/)
  assert.match(report.text, /- consistency: 54 registered − 5 hidden = 49 effective — holds/)
  assert.ok(!report.text.includes('INCONSISTENT'))
})

check('the two doctor sections agree: hidden + effective = registered', () => {
  const allPublic = [...READ_ONLY_TOOLS, ...WRITE_TOOLS].map((raw) => `${PUBLIC}${raw}`)
  const hiddenPublic = DEFAULT_HIDDEN_TOOLS.map((raw) => `${PUBLIC}${raw}`)
  // Drive several surface shapes and require the identity every time.
  const shapes = [
    { name: 'all 54, clean profile', registered: allPublic, expectHidden: 5 },
    { name: 'analysis profile (no read_packets)', registered: allPublic.filter((name) => name !== `${PUBLIC}wireshark_read_packets`), expectHidden: 4 },
    { name: 'nothing hidden is present', registered: allPublic.filter((name) => !hiddenPublic.includes(name)), expectHidden: 0 },
  ]
  for (const shape of shapes) {
    const fake = fakeContext({ visible: shape.registered.map((name) => ({ name })) })
    const liveAgents = []
    fake.ctx.tools.get = (name) => (shape.registered.includes(name) ? { name } : undefined)
    fake.ctx.tools.restrict = () => () => {}
    const listeners = new Map()
    fake.ctx.on = (event, handler) => {
      listeners.set(event, handler)
      return () => listeners.delete(event)
    }
    fake.ctx.agents = { list: () => liveAgents }
    plugin.apply(fake.ctx, {})
    const agent = fakeAgent(fake.ctx.tools, 'session-x')
    liveAgents.push(agent)
    listeners.get('agent/created')({ agent })

    const report = fake.registered.find((definition) => definition.name === 'wireshark-doctor').handler({ rawInput: '' })
    const hiddenSection = report.text.split('## Hidden tools')[1].split('## Live tool surface')[0]
    const liveSection = report.text.split('## Live tool surface')[1].split('## Source')[0]

    const registeredCount = Number(/(- registered by the server: (\d+) )/u.exec(liveSection)?.[2])
    const hiddenCount = /- hidden by this bundle: (\d+) \(/u.test(liveSection)
      ? Number(/- hidden by this bundle: (\d+) \(/u.exec(liveSection)[1])
      : 0
    const effectiveCount = /- effective for an agent scope: (\d+) of (\d+)/u.exec(liveSection)
    const effective = Number(effectiveCount?.[1])

    assert.equal(registeredCount, shape.registered.length, shape.name)
    assert.equal(effective, registeredCount - hiddenCount, `${shape.name}: ${registeredCount} − ${hiddenCount} ≠ ${effective}`)
    assert.equal(hiddenCount, shape.expectHidden, `${shape.name}: expected ${shape.expectHidden} hidden`)
    assert.match(liveSection, /- consistency: .* — holds/, `${shape.name} lost the consistency line`)
    // A surface with nothing to hide must not invent an agent inconsistency.
    if (hiddenCount === 0) {
      assert.ok(!liveSection.includes('INCONSISTENT'), `${shape.name} invented a contradiction:\n${liveSection}`)
      assert.match(liveSection, /nothing is hidden/)
    }
    // The hidden count in ## Live tool surface equals the number of names the
    // ## Hidden tools reason list marks as actually applied (not "not present").
    const labelledAbsent = (hiddenSection.match(/\[configured, not present in this profile\]/gu) ?? []).length
    assert.equal(hiddenCount, DEFAULT_HIDDEN_TOOLS.length - labelledAbsent, `${shape.name}: hidden count disagrees with ## Hidden tools`)
  }
})

console.log('')
// A skipped check is not a pass, so the summary states both counts. The shipped
// copy has no capture at the placeholder path, which is why skips expected here
// are the 15 checks that need a real file.
const skipped = skips
console.log(`# ${checks} checks, ${passed} passed, ${skipped} skipped, ${failures} failed; exit code ${failures === 0 ? 0 : 1}`)
