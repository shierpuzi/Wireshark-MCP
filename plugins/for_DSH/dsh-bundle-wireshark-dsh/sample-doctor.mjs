/**
 * Render one `/wireshark-doctor` report against the config `cordis.patch.yml`
 * ships, for pasting into documentation and the delivery report.
 *
 * Dev-only (not in `package.json` `files`): it drives the real `apply()` with a
 * stand-in context, so the numbers are produced by the shipped code rather than
 * typed by hand.
 *
 *   node sample-doctor.mjs
 */

import { readFileSync } from 'node:fs'

import * as plugin from './index.js'

const {
  READ_ONLY_TOOLS,
  WRITE_TOOLS,
  DEFAULT_HIDDEN_TOOLS,
} = plugin.__test__

const PUBLIC = 'mcp__wireshark__'

// Same anchors selfcheck.mjs uses, so a comment cannot be parsed as a value.
const patch = readFileSync(new URL('./cordis.patch.yml', import.meta.url), 'utf8')
const config = {
  serverName: /^\s+serverName:\s*(\S+)\s*$/mu.exec(patch)[1],
  allowedRoots: [...patch.matchAll(/^\s+- '(D:[^']+)'\s*$/gmu)].map((match) => match[1]),
  indexDir: /^\s+indexDir:\s*'([^']+)'\s*$/mu.exec(patch)[1],
  relativeTo: /^\s+relativeTo:\s*'([^']+)'\s*$/mu.exec(patch)[1],
  hiddenTools: [.../^\s+hiddenTools:\n((?:\s+- '[^']+'\n)+)/mu.exec(patch)[1].matchAll(/'([^']+)'/gu)].map((match) => match[1]),
  hideBrokenTools: /^\s+hideBrokenTools:\s*true\s*$/mu.test(patch),
  writeGuardEnabled: /^\s+writeGuardEnabled:\s*true\s*$/mu.test(patch),
}
if (config.hiddenTools.join(',') !== DEFAULT_HIDDEN_TOOLS.join(',')) {
  throw new Error('cordis.patch.yml hiddenTools drifted from the code default')
}

const liveAgents = []
const registered = [...READ_ONLY_TOOLS, ...WRITE_TOOLS].map((raw) => PUBLIC + raw)
const registeredSet = new Set(registered)
const handlers = {}

const ctx = {
  logger: { warn: (...args) => console.error('[warn]', ...args.map(String)) },
  effect: (body) => {
    const disposer = body()
    return () => {
      if (typeof disposer === 'function') disposer()
    }
  },
  commands: { register: (definition) => { (handlers.registered ??= []).push(definition); return () => {} } },
  tools: {
    guard: () => () => {},
    restrict: () => () => {},
    get: (name) => (registeredSet.has(name) ? { name } : undefined),
    definitions: () => registered.map((name) => ({ name })),
  },
  on: (event, handler) => {
    handlers[event] = handler
    return () => {}
  },
  agents: { list: () => liveAgents },
}

plugin.apply(ctx, config)

// Five live agent scopes, the shape the operator reported.
for (let index = 0; index < 5; index += 1) {
  const id = `session-${index}`
  const agent = { session: { header: { id } }, ctx: { tools: ctx.tools } }
  liveAgents.push(agent)
  handlers['agent/created']({ agent })
}

const doctor = handlers.registered.find((definition) => definition.name === 'wireshark-doctor')
const result = doctor.handler({ rawInput: '' })
if (result.kind !== 'success') throw new Error(result.text)
process.stdout.write(result.text + '\n')
