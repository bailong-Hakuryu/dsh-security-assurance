import { execFile } from 'node:child_process'
import { mkdtemp, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { Context, Service } from '@deepseek-ai/cordis'
import TypertGatewayService from '@deepseek-ai/dsh-api-gateway'
import LocalSubprocessRuntime from '@deepseek-ai/dsh-subprocess-local'
import TypertRegistry, { type TypertContribution } from '@deepseek-ai/dsh-typert-registry'
import { TYPERT } from 'dsh-security-assurance/typert'
import { afterEach, describe, expect, it } from 'vitest'
import type { RuntimeHealthSnapshot, SecurityResult } from '../src/contracts.ts'
import { binaryDigest, canonicalJson, structuredDigest } from '../src/internal/canonical.ts'
import { analyzeGitHubActionsWorkflows } from '../src/internal/github-actions-supply-chain-analyzer.ts'
import { analyzeNpmAuditReport } from '../src/internal/npm-audit-analyzer.ts'
import { analyzeNpmPublishSurface } from '../src/internal/npm-publish-surface-analyzer.ts'
import { analyzePnpmLockfileIntegrity } from '../src/internal/pnpm-lockfile-integrity-analyzer.ts'
import {
  redactProtectedSourceSliceSecrets,
} from '../src/internal/source-slice-protection.ts'
import { removeTemporaryRoots } from './support/remove-temporary-root.ts'

const run = promisify(execFile)
const temporaryRoots: string[] = []
const fingerprintKey = new Uint8Array(32).fill(29)

afterEach(async () => {
  await removeTemporaryRoots(temporaryRoots)
})

function subjectDigestFixture() {
  return structuredDigest('application/vnd.dsh.security.subject-manifest+json', {
    regression: 'security-audit-and-bundle',
  })
}

function textSlice(path: string, text: string) {
  return {
    path,
    digest: binaryDigest('application/octet-stream', Buffer.from(text, 'utf8')),
    text,
  }
}

class MinimalLoaderService extends Service {
  constructor(ctx: Context) {
    super(ctx, 'loader')
  }

  * entries() {
    yield {
      options: {
        id: 'dsh-security-assurance',
        name: 'dsh-security-assurance',
      },
    }
    yield {
      options: {
        id: 'dsh-security-assurance-invariant',
        name: 'dsh-security-assurance/invariant',
      },
    }
  }
}

describe('Built lib/*.js bundle integrity, standalone boot, and fail-closed verification', () => {
  it('shares module-private authority across built lib/index.js and lib/invariant.js with zero globalThis leakage', async () => {
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-sa-built-bundle-home-'))
    const repoRoot = await mkdtemp(join(tmpdir(), 'dsh-sa-built-bundle-repo-'))
    temporaryRoots.push(dshHome, repoRoot)

    await run('git', ['init', '-b', 'main'], { cwd: repoRoot })
    await run('git', ['config', 'user.email', 'bundle@example.invalid'], { cwd: repoRoot })
    await run('git', ['config', 'user.name', 'Bundle Test'], { cwd: repoRoot })
    await writeFile(join(repoRoot, 'package.json'), JSON.stringify({ name: 'bundle-fixture', version: '1.0.0' }), 'utf8')
    await run('git', ['add', '.'], { cwd: repoRoot })
    await run('git', ['commit', '-m', 'init'], { cwd: repoRoot })

    const importBuilt = async <T>(name: string): Promise<T> => (
      import(pathToFileURL(resolve(import.meta.dirname, '..', 'lib', name)).href) as Promise<T>
    )
    const builtIndex = await importBuilt<typeof import('../src/index.ts')>('index.js')
    const builtInvariant = await importBuilt<typeof import('../src/invariant.ts')>('invariant.js')
    const builtHostRepo = await importBuilt<typeof import('../src/host-repository-provider.ts')>('host-repository-provider.js')
    const builtCpProvider = await importBuilt<typeof import('../src/control-plane-provider.ts')>('control-plane-provider.js')
    const builtWorkbenchRemote = await importBuilt<typeof import('../src/workbench-remote.ts')>('workbench-remote.js')

    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }

    // Boot SA completely standalone (NO engineeringControlPlane, NO @deepseek-ai/dsh-invariants).
    const ctx = new Context()
    try {
      await ctx.plugin(MinimalLoaderService)
      await ctx.plugin(LocalSubprocessRuntime)
      await ctx.plugin(TypertRegistry)
      ctx.typert.register(TYPERT as TypertContribution)
      await ctx.plugin(TypertGatewayService)
      await ctx.plugin(builtIndex.default, {
        dshHome,
        requireHarnessVerification: true,
      })

      expect(builtIndex.default.Config).toBeDefined()
      expect(builtHostRepo.default.Config).toBeDefined()

      const healthAuthority = {
        resolveAuthorityContext: () => ({
          principalId: 'bundle-verifier',
          permissions: ['health:read', 'repository:read'] as const,
        }),
      }
      await ctx.plugin(builtWorkbenchRemote.default, healthAuthority)
      const readHealth = async (): Promise<SecurityResult<RuntimeHealthSnapshot>> => (
        ctx.typertGateway.invoke({
          namespace: 'securityAssuranceWorkbench',
          method: 'getHealth',
          args: {
            securityAssuranceWorkbenchContextId: 'bundle-verifier-context-id-1234',
            request: { schemaVersion: 1 },
          },
        }) as Promise<SecurityResult<RuntimeHealthSnapshot>>
      )

      // Before invariant runs with requireHarnessVerification=true, mutations are fail-closed!
      const beforeHealth = await readHealth()
      expect(beforeHealth.ok).toBe(true)
      if (beforeHealth.ok) {
        expect(beforeHealth.value.compatibility.harnessVerification).toBe('PENDING_INVARIANT')
        expect(beforeHealth.value.state).toBe('READ_ONLY_SAFE')
        expect(beforeHealth.value.admission.mutations).toBe(false)
      }

      // Host bootstrap registration still succeeds while PENDING_INVARIANT.
      const hostRepoFiber = await ctx.plugin(builtHostRepo.default, {
        repositories: [{
          schemaVersion: 1,
          bindingId: 'current-workspace',
          root: repoRoot,
          displayName: 'Bundle Fixture Repo',
          bindings: {
            policyId: 'security/node-package-lifecycle',
            assessmentProfileId: 'security/standard',
            evidenceProtectionId: 'evidence/local-protected',
            dataEgressPolicyId: 'egress/deny-by-default',
            platform,
            deliveryDestinationIds: [],
          },
        }],
      })
      const cpProviderFiber = await ctx.plugin(builtCpProvider.default)
      // Mount built invariant WITHOUT any `invariants` service!
      const invariantFiber = await ctx.plugin(builtInvariant)

      try {
        const binding = await ctx.securityAssuranceHostRepositories.resolve('current-workspace')
        expect(binding?.state).toBe('ENABLED')
        expect(binding?.repositoryRevision).toBe(1)

        // Verify zero SA symbols/registries leaked onto globalThis.
        const leakedSymbols = Object.getOwnPropertySymbols(globalThis)
          .map(symbol => symbol.description ?? '')
          .filter(description => description.includes('dsh-security-assurance'))
        expect(leakedSymbols).toEqual([])

        // Verify built lib/invariant.js shared chunk updated built lib/index.js to PASS!
        const afterHealth = await readHealth()
        expect(afterHealth.ok).toBe(true)
        if (afterHealth.ok) {
          expect(afterHealth.value.compatibility.harnessVerification).toBe('PASS')
          expect(afterHealth.value.state).toBe('READY')
          expect(afterHealth.value.admission.mutations).toBe(true)
        }
      } finally {
        await invariantFiber.dispose()
        await cpProviderFiber.dispose()
        await hostRepoFiber.dispose()
      }

      // Restart host-repository-provider with a switched policyId on the SAME canonicalRoot:
      // declarative CAS reconciliation must succeed without crashing startup!
      const switchedFiber = await ctx.plugin(builtHostRepo.default, {
        repositories: [{
          schemaVersion: 1,
          bindingId: 'current-workspace',
          root: repoRoot,
          displayName: 'Bundle Fixture Repo',
          bindings: {
            policyId: 'security/github-actions-supply-chain',
            assessmentProfileId: 'security/standard',
            evidenceProtectionId: 'evidence/local-protected',
            dataEgressPolicyId: 'egress/deny-by-default',
            platform,
            deliveryDestinationIds: [],
          },
        }],
      })
      const secondInvariantFiber = await ctx.plugin(builtInvariant)
      try {
        const updated = await ctx.securityAssuranceHostRepositories.resolve('current-workspace')
        expect(updated?.state).toBe('ENABLED')
        expect(updated?.repositoryRevision).toBe(2)
      } finally {
        await secondInvariantFiber.dispose()
        await switchedFiber.dispose()
      }
    } finally {
      await ctx.fiber.dispose()
    }
  })
})

describe('Source-slice secret redaction overlap merge and expanded patterns (SA-C3)', () => {
  it('merges overlapping assignment + multiline PEM private key spans without leaking key material', () => {
    const pemBody = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'
    const text = [
      `const secret = \`-----BEGIN PRIVATE KEY-----`,
      pemBody,
      `-----END PRIVATE KEY-----\``,
      `export const OPENAI_API_KEY = "sk-proj-secretvalue1234567890"`,
      `const clientSecret = 'super-secret-camel-value'`,
      `-----BEGIN PGP PRIVATE KEY BLOCK-----`,
      `lQOYBGPgpSecretPgpBodyMaterial==`,
      `-----END PGP PRIVATE KEY BLOCK-----`,
    ].join('\n')

    const redaction = redactProtectedSourceSliceSecrets({
      material: {
        requestDigest: structuredDigest('application/vnd.dsh.security.source-slice-request+json', { id: 'r1' }),
        subjectDigest: subjectDigestFixture(),
        path: 'src/secrets.ts',
        digest: binaryDigest('application/octet-stream', Buffer.from(text, 'utf8')),
        text,
      },
      fingerprintKey,
      fingerprintKeyId: 'host/regression-key-1',
    })

    expect(redaction.decision).toBe('REDACTED_MATCHES_REVIEW_REQUIRED')
    expect(redaction.redactedText).not.toContain(pemBody)
    expect(redaction.redactedText).not.toContain('sk-proj-secretvalue1234567890')
    expect(redaction.redactedText).not.toContain('super-secret-camel-value')
    expect(redaction.redactedText).not.toContain('lQOYBGPgpSecretPgpBodyMaterial==')
    expect(redaction.redactions.some(item => item.kind === 'PRIVATE_KEY')).toBe(true)
  })
})

describe('Analyzer fail-closed security regressions (SA-H3)', () => {
  it('npm-audit rejects empty {} and error payloads, rejects duplicate keys, and accepts real npm v7+ cwe/cvss advisories', () => {
    const subjectDigest = subjectDigestFixture()
    const emptyRes = analyzeNpmAuditReport({
      subjectDigest,
      slices: [textSlice('npm-audit.json', '{}')],
    })
    expect(emptyRes.completionDisposition).toBe('INCOMPLETE')
    expect(emptyRes.diagnostics).toContain('NPM_AUDIT_REPORT_INVALID_SHAPE')

    const errorRes = analyzeNpmAuditReport({
      subjectDigest,
      slices: [textSlice('npm-audit.json', JSON.stringify({ error: { code: 'ENOAUDIT' } }))],
    })
    expect(errorRes.completionDisposition).toBe('INCOMPLETE')
    expect(errorRes.diagnostics).toContain('NPM_AUDIT_REPORT_INVALID_SHAPE')

    const duplicateKeyRes = analyzeNpmAuditReport({
      subjectDigest,
      slices: [textSlice('npm-audit.json', '{"auditReportVersion":2,"vulnerabilities":{},"vulnerabilities":{}}')],
    })
    expect(duplicateKeyRes.completionDisposition).toBe('INCOMPLETE')
    expect(duplicateKeyRes.diagnostics).toContain('NPM_AUDIT_REPORT_INVALID_JSON')

    const realNpmV7 = analyzeNpmAuditReport({
      subjectDigest,
      slices: [textSlice('npm-audit.json', JSON.stringify({
        auditReportVersion: 2,
        vulnerabilities: {
          lodash: {
            name: 'lodash',
            severity: 'high',
            isDirect: true,
            via: [{
              source: 1096460,
              name: 'lodash',
              dependency: 'lodash',
              title: 'Prototype Pollution',
              url: 'https://github.com/advisories/GHSA-xxxx',
              severity: 'high',
              cwe: ['CWE-1321'],
              cvss: { score: 7.4, vectorString: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N' },
              range: '<4.17.21',
            }],
          },
        },
      }))],
    })
    expect(realNpmV7.completionDisposition).toBe('COMPLETE')
    expect(realNpmV7.candidateFindings).toHaveLength(1)
  })

  it('github-actions flags unpinned container/services, dynamic expressions, malformed docker refs, and composite actions', () => {
    const subjectDigest = subjectDigestFixture()
    const workflow = `name: Audit
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    container: node:24
    services:
      db:
        image: postgres:16
    steps:
      - uses: \${{ inputs.action }}
      - uses: docker:///@sha256:${'a'.repeat(64)}
      - uses: ./.github/actions/local
`
    const compositeAction = `name: Local
runs:
  using: composite
  steps:
    - uses: actions/checkout@v4
`
    const result = analyzeGitHubActionsWorkflows({
      subjectDigest,
      slices: [
        textSlice('.github/workflows/audit.yml', workflow),
        textSlice('.github/actions/local/action.yml', compositeAction),
      ],
    })
    expect(result.completionDisposition).toBe('COMPLETE')
    const locators = result.candidateFindings.map(item => `${item.sourceAnchor.path}:${item.sourceAnchor.locator.value}`)
    expect(locators).toContain('.github/workflows/audit.yml:/jobs/build/container')
    expect(locators).toContain('.github/workflows/audit.yml:/jobs/build/services/db/image')
    expect(locators).toContain('.github/workflows/audit.yml:/jobs/build/steps/0/uses')
    expect(locators).toContain('.github/workflows/audit.yml:/jobs/build/steps/1/uses')
    expect(locators).toContain('.github/actions/local/action.yml:/runs/steps/0/uses')
  })

  it('pnpm-lockfile rejects link:/file: locked versions, missing packages section, and fails closed on overrides/workspaces', () => {
    const subjectDigest = subjectDigestFixture()
    const pkg = JSON.stringify({
      name: 'lock-fixture',
      version: '1.0.0',
      packageManager: 'pnpm@11.7.0',
      dependencies: { evil: '^1.0.0' },
    })
    const linkLock = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      evil:
        specifier: ^1.0.0
        version: link:../evil
`
    const linkResult = analyzePnpmLockfileIntegrity({
      subjectDigest,
      slices: [textSlice('package.json', pkg), textSlice('pnpm-lock.yaml', linkLock)],
    })
    expect(linkResult.candidateFindings.some(item => item.sourceAnchor.locator.value === '/packages')).toBe(true)

    const workspaceLock = `lockfileVersion: '9.0'
importers:
  .:
    dependencies: {}
  packages/sub:
    dependencies: {}
`
    const wsResult = analyzePnpmLockfileIntegrity({
      subjectDigest,
      slices: [
        textSlice('package.json', JSON.stringify({ name: 'ws', version: '1.0.0', packageManager: 'pnpm@11.7.0' })),
        textSlice('pnpm-lock.yaml', workspaceLock),
      ],
    })
    expect(wsResult.completionDisposition).toBe('INCOMPLETE')
  })

  it('npm-publish-surface rejects **/*, enforces ! negations, allows package.json implicitly, and handles lib/**', () => {
    const subjectDigest = subjectDigestFixture()
    const broadRes = analyzeNpmPublishSurface({
      subjectDigest,
      slices: [textSlice('package.json', JSON.stringify({
        name: 'broad-pkg',
        version: '1.0.0',
        publishConfig: { access: 'public' },
        files: ['**/*'],
        main: './lib/index.js',
      }))],
    })
    expect(broadRes.candidateFindings.some(item => item.sourceAnchor.locator.value === '/files')).toBe(true)

    const negatedRes = analyzeNpmPublishSurface({
      subjectDigest,
      slices: [textSlice('package.json', JSON.stringify({
        name: 'negated-pkg',
        version: '1.0.0',
        publishConfig: { access: 'public' },
        files: ['lib/**', '!lib/secret.js'],
        exports: {
          '.': './lib/index.js',
          './secret': './lib/secret.js',
          './package.json': './package.json',
        },
      }))],
    })
    expect(negatedRes.completionDisposition).toBe('COMPLETE')
    expect(negatedRes.candidateFindings.map(item => item.sourceAnchor.locator.value)).toEqual([
      '/exports/.~1secret',
    ])
  })

  it('all CI workflows in both ECP and SA pass our own security/github-actions-supply-chain policy cleanly', async () => {
    const subjectDigest = subjectDigestFixture()
    const saRoot = resolve(import.meta.dirname, '..')
    const ecpRoot = resolve(saRoot, '..', 'DSH Engineering Control Plane')
    const workflowFiles = [
      { path: '.github/workflows/ci.yml', file: join(saRoot, '.github', 'workflows', 'ci.yml') },
      { path: '.github/workflows/harness-compat.yml', file: join(saRoot, '.github', 'workflows', 'harness-compat.yml') },
      { path: '.github/workflows/release-evidence.yml', file: join(saRoot, '.github', 'workflows', 'release-evidence.yml') },
      { path: '.github/workflows/ecp-ci.yml', file: join(ecpRoot, '.github', 'workflows', 'ci.yml') },
    ]
    const slices = await Promise.all(workflowFiles.map(async item => (
      textSlice(item.path, await readFile(item.file, 'utf8'))
    )))
    const contribution = analyzeGitHubActionsWorkflows({ subjectDigest, slices })
    expect(contribution.completionDisposition).toBe('COMPLETE')
    expect(contribution.diagnostics).toEqual([])
    expect(contribution.candidateFindings).toEqual([])
    expect(canonicalJson(contribution.coverageClaims)).toContain('COMPLETE')
  })
})
