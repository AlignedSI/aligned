#!/usr/bin/env node
// Installs the Aligned skill so you can type /aligned in Claude Code.
//   npx -y github:AlignedSI/aligned              install for you (all projects):  ~/.claude/skills/aligned
//   npx -y github:AlignedSI/aligned --project    install for this project only:   ./.claude/skills/aligned
//   npx -y github:AlignedSI/aligned --uninstall  remove it again
// It copies one folder (skills/aligned) and does nothing else: no network, no other files touched.
// A skill installed this way is called exactly /aligned (plugin installs are namespaced as /aligned:aligned).

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
export const SOURCE = path.resolve(here, '..', 'skills', 'aligned')

export function targetDir({ project = false, home = os.homedir(), cwd = process.cwd() } = {}) {
  return path.join(project ? cwd : home, '.claude', 'skills', 'aligned')
}

function isAlignedSkill(dir) {
  try { return /^name:\s*aligned\s*$/m.test(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf8').split('\n---')[0]) } catch { return false }
}

function copyDir(from, to) {
  fs.mkdirSync(to, { recursive: true })
  for (const e of fs.readdirSync(from, { withFileTypes: true })) {
    const a = path.join(from, e.name); const b = path.join(to, e.name)
    if (e.isSymbolicLink()) continue
    if (e.isDirectory()) copyDir(a, b); else fs.copyFileSync(a, b)
  }
}

export function install(opts = {}) {
  const target = opts.target || targetDir(opts)
  if (!isAlignedSkill(SOURCE)) throw new Error('The skill files are missing next to this installer: ' + SOURCE)
  if (fs.existsSync(target) && !isAlignedSkill(target)) throw new Error(`${target} already exists and is not the Aligned skill. Move it away first; nothing was changed.`)
  const updating = fs.existsSync(target)
  if (updating) fs.rmSync(target, { recursive: true, force: true })
  copyDir(SOURCE, target)
  return { target, updating }
}

export function uninstall(opts = {}) {
  const target = opts.target || targetDir(opts)
  if (!fs.existsSync(target)) return { target, removed: false }
  if (!isAlignedSkill(target)) throw new Error(`${target} is not the Aligned skill, so it was not removed.`)
  fs.rmSync(target, { recursive: true, force: true })
  return { target, removed: true }
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  const args = process.argv.slice(2)
  if (args.includes('--help') || args.includes('-h')) {
    console.log('Usage: npx -y github:AlignedSI/aligned [--project] [--uninstall]\n  (default)    install for all your projects (~/.claude/skills/aligned)\n  --project    install for the current project only (./.claude/skills/aligned)\n  --uninstall  remove the skill')
    process.exit(0)
  }
  try {
    const project = args.includes('--project')
    if (args.includes('--uninstall')) {
      const r = uninstall({ project })
      console.log(r.removed ? `Removed ${r.target}` : `Nothing to remove at ${r.target}`)
    } else {
      const r = install({ project })
      const lines = [
        '',
        `  Aligned ${r.updating ? 'updated' : 'installed'}  ->  ${r.target}`,
        '',
        '  In Claude Code, type:',
        '',
        '      /aligned            full security audit of this project',
        '      /aligned quick      fast offline pass',
        '      /aligned https://your-site.com   free passive live scan',
        '',
        '  (If Claude Code was already open, restart it once so it sees the new skill.)',
        '  Nothing is sent anywhere unless you run the live scan.',
        '',
      ]
      console.log(lines.join('\n'))
    }
  } catch (e) {
    console.error('Aligned: ' + (e instanceof Error ? e.message : String(e)))
    process.exit(1)
  }
}
