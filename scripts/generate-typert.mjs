import { cp, mkdir, mkdtemp, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { FaceModelEmitter, WorkspaceAnalyzer } from '@deepseek-ai/dsh-typert-generator'
import { withCodecCompatibility } from './support/typert-codec-compat.mjs'

const packageRoot = process.cwd()
const scratchParent = join(packageRoot, '.scratch')
await mkdir(scratchParent, { recursive: true })
const workspaceRoot = await mkdtemp(join(scratchParent, 'typert-workspace-'))
const syntheticPackageRoot = join(workspaceRoot, 'packages', 'security-assurance')
const syntheticProtocolRoot = join(workspaceRoot, 'packages', 'typert-protocol')
const protocolRoot = await realpath(dirname(fileURLToPath(import.meta.resolve(
  '@deepseek-ai/dsh-typert-protocol/package.json',
))))

async function resolveOptionalBrandRoot(resolvedProtocolRoot) {
  const candidates = []
  try {
    const protocolRequire = createRequire(join(resolvedProtocolRoot, 'package.json'))
    candidates.push(dirname(protocolRequire.resolve('@deepseek-ai/dsh-brand/package.json')))
  } catch {
    // Harness 0.1.2-0.2.0 does not ship @deepseek-ai/dsh-brand.
  }
  candidates.push(join(resolvedProtocolRoot, '..', '..', 'util', 'brand'))
  for (const candidate of candidates) {
    const exists = await stat(join(candidate, 'src', 'index.ts')).then(() => true, () => false)
    if (exists) return realpath(candidate)
  }
  return undefined
}

try {
  const brandRoot = await resolveOptionalBrandRoot(protocolRoot)
  const sharedPaths = {
    '@deepseek-ai/dsh-typert-protocol': ['packages/typert-protocol/src/index.ts'],
    ...(brandRoot === undefined ? {} : { '@deepseek-ai/dsh-brand': ['packages/dsh-brand/src/index.ts'] }),
  }
  const hostReferences = []

  await mkdir(syntheticPackageRoot, { recursive: true })
  await cp(join(packageRoot, 'src'), join(syntheticPackageRoot, 'src'), { recursive: true })
  await cp(join(packageRoot, 'package.json'), join(syntheticPackageRoot, 'package.json'))
  await mkdir(syntheticProtocolRoot, { recursive: true })
  await cp(join(protocolRoot, 'src'), join(syntheticProtocolRoot, 'src'), { recursive: true })
  await cp(join(protocolRoot, 'package.json'), join(syntheticProtocolRoot, 'package.json'))

  if (brandRoot !== undefined) {
    const syntheticBrandRoot = join(workspaceRoot, 'packages', 'dsh-brand')
    await mkdir(syntheticBrandRoot, { recursive: true })
    await cp(join(brandRoot, 'src'), join(syntheticBrandRoot, 'src'), { recursive: true })
    await cp(join(brandRoot, 'package.json'), join(syntheticBrandRoot, 'package.json'))
    await writeFile(
      join(syntheticBrandRoot, 'tsconfig.json'),
      `${JSON.stringify({
        compilerOptions: {
          target: 'es2024',
          module: 'esnext',
          moduleResolution: 'bundler',
          composite: true,
          declaration: true,
          strict: true,
          skipLibCheck: true,
          allowImportingTsExtensions: true,
          rewriteRelativeImportExtensions: true,
          types: ['node'],
          rootDir: 'src',
          outDir: 'lib/types',
        },
        include: ['src'],
      }, null, 2)}\n`,
      'utf8',
    )
    hostReferences.push({ path: './packages/dsh-brand' })
  }

  hostReferences.push(
    { path: './packages/typert-protocol' },
    { path: './packages/security-assurance' },
  )

  const packageTsconfig = JSON.parse(await readFile(join(packageRoot, 'tsconfig.json'), 'utf8'))
  packageTsconfig.compilerOptions = {
    ...packageTsconfig.compilerOptions,
    composite: true,
    baseUrl: '../..',
    paths: { ...sharedPaths },
  }
  packageTsconfig.exclude = ['src/web-client']
  await writeFile(
    join(syntheticPackageRoot, 'tsconfig.json'),
    `${JSON.stringify(packageTsconfig, null, 2)}\n`,
    'utf8',
  )
  await writeFile(
    join(syntheticProtocolRoot, 'tsconfig.json'),
    `${JSON.stringify({
      compilerOptions: {
        target: 'es2024',
        module: 'esnext',
        moduleResolution: 'bundler',
        composite: true,
        declaration: true,
        strict: true,
        skipLibCheck: true,
        allowImportingTsExtensions: true,
        rewriteRelativeImportExtensions: true,
        types: ['node'],
        baseUrl: '../..',
        paths: { ...sharedPaths },
        rootDir: 'src',
        outDir: 'lib/types',
      },
      include: ['src'],
    }, null, 2)}\n`,
    'utf8',
  )
  await writeFile(
    join(workspaceRoot, 'tsconfig.host.json'),
    `${JSON.stringify({
      compilerOptions: {
        target: 'es2024',
        module: 'esnext',
        moduleResolution: 'bundler',
        strict: true,
        skipLibCheck: true,
        allowImportingTsExtensions: true,
        rewriteRelativeImportExtensions: true,
        types: ['node'],
        baseUrl: '.',
        paths: { ...sharedPaths },
      },
      files: [],
      references: hostReferences,
    }, null, 2)}\n`,
    'utf8',
  )

  // Analyze only dsh-security-assurance while keeping @deepseek-ai/dsh-typert-protocol
  // registered so @Remote / bindTypertRemote resolve across Harness 0.1.2-0.2.2+
  // without pulling external Harness packages' TypertLookupMap merges into this face.
  const workspace = new WorkspaceAnalyzer({
    root: workspaceRoot,
    packages: ['dsh-security-assurance'],
    faces: ['host'],
  }).analyze()
  const hostFace = workspace.faces.find(face => face.face === 'host')
  const host = hostFace === undefined
    ? undefined
    : new FaceModelEmitter(hostFace).emit('dsh-security-assurance')
  if (host === undefined || host.remote === undefined) {
    throw new Error('Typert generation did not produce the Security Assurance Host and Remote artifacts')
  }
  await mkdir(join(packageRoot, 'lib'), { recursive: true })
  await Promise.all([
    writeFile(join(packageRoot, 'lib', 'typert.host.js'), withCodecCompatibility(host.js, 'TYPERT.invocations'), 'utf8'),
    writeFile(join(packageRoot, 'lib', 'typert.host.d.ts'), host.dts, 'utf8'),
    writeFile(join(packageRoot, 'lib', 'typert.remote-client.js'), withCodecCompatibility(host.remote.js, 'TYPERT_REMOTE.descriptors'), 'utf8'),
    writeFile(join(packageRoot, 'lib', 'typert.remote-client.d.ts'), host.remote.dts, 'utf8'),
    writeFile(join(packageRoot, 'lib', 'typert.remote-client.d.ts.map'), host.remote.dtsMap, 'utf8'),
  ])
} finally {
  await rm(workspaceRoot, { recursive: true, force: true })
}
