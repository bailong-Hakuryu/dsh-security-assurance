#!/usr/bin/env node
// Rewrites relative TypeScript source specifiers (`.ts` / `.tsx`) inside emitted
// declaration files (`lib/types/**/*.d.ts`) to `.js` so external TypeScript
// consumers resolve declarations cleanly under `NodeNext` / `Node16` / `Bundler`.
import { readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'

const typesRoot = resolve(process.cwd(), 'lib', 'types')
const SPECIFIER = /(from\s+['"]|import\s*\(\s*['"]|export\s+\*\s+from\s+['"])(\.\.?\/[^'"]+?)\.tsx?(['"])/gu

async function walk(directory) {
  const entries = await readdir(directory, { withFileTypes: true })
  for (const entry of entries) {
    const fullPath = join(directory, entry.name)
    if (entry.isDirectory()) {
      await walk(fullPath)
      continue
    }
    if (!entry.isFile() || !entry.name.endsWith('.d.ts')) continue
    const before = await readFile(fullPath, 'utf8')
    const after = before.replace(SPECIFIER, '$1$2.js$3')
    if (after !== before) {
      await writeFile(fullPath, after, 'utf8')
    }
  }
}

await walk(typesRoot)
await rm(resolve(process.cwd(), 'lib', 'chunks'), { recursive: true, force: true })
