import { SecurityAssuranceTestComposition } from './support/security-assurance-test-composition.ts'
import { removeTemporaryRoots } from './support/remove-temporary-root.ts'
import { execFile, spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { promisify } from 'node:util'
import { Context } from '@deepseek-ai/cordis'
import { afterEach, describe, expect, it } from 'vitest'
import { referenceHostInvocation } from './support/reference-host.ts'
import { reapSubjectStaging } from '../src/internal/subject-freeze.ts'
import {
  computeAssuranceProducedChangeFingerprintV1,
  computeAssuranceWorkspaceFingerprintV1,
} from 'dsh-engineering-control-plane/assurance-provider'
import {
  computeControlPlaneProducedChangeFingerprintV1,
  computeControlPlaneWorkspaceFingerprintV1,
} from '../src/internal/control-plane-workspace-identity.ts'

const run = promisify(execFile)
const temporaryRoots: string[] = []

afterEach(async () => {
  await removeTemporaryRoots(temporaryRoots)
})

async function repositoryFixture(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'dsh-security-subject-repository-'))
  temporaryRoots.push(root)
  await run('git', ['init', '-b', 'main'], { cwd: root })
  await run('git', ['config', 'user.email', 'fixture@example.invalid'], { cwd: root })
  await run('git', ['config', 'user.name', 'Fixture'], { cwd: root })
  await mkdir(join(root, 'src'))
  await writeFile(join(root, 'README.md'), '# subject fixture\n', 'utf8')
  await writeFile(join(root, 'src', 'tracked.ts'), 'export const tracked = 1\n', 'utf8')
  await run('git', ['add', '.'], { cwd: root })
  await run('git', ['commit', '-m', 'subject baseline'], { cwd: root })
  return root
}

async function workspaceChangeIdentity(root: string) {
  const branch = (await run('git', ['symbolic-ref', '--quiet', '--short', 'HEAD'], { cwd: root })).stdout.trim()
  const baseCommit = (await run('git', ['rev-parse', 'HEAD'], { cwd: root })).stdout.trim()
  const status = (await run(
    'git',
    ['status', '--porcelain=v2', '-z', '--untracked-files=all'],
    { cwd: root },
  )).stdout
  const trackedDiff = (await run(
    'git',
    ['diff', '--binary', '--no-ext-diff', 'HEAD', '--'],
    { cwd: root },
  )).stdout
  const untrackedOutput = (await run(
    'git',
    ['ls-files', '--others', '--exclude-standard', '-z'],
    { cwd: root },
  )).stdout
  const untrackedFiles = await Promise.all(untrackedOutput.split('\0').filter(Boolean).map(async path => ({
    path,
    digest: `sha256:${createHash('sha256').update(await readFile(join(root, ...path.split('/')))).digest('hex')}`,
  })))
  const workspaceInput = { branch, head: baseCommit, status }
  const producedChangeInput = { baseCommit, trackedDiff, untrackedFiles }
  expect(computeControlPlaneWorkspaceFingerprintV1(workspaceInput))
    .toBe(computeAssuranceWorkspaceFingerprintV1(workspaceInput))
  expect(computeControlPlaneProducedChangeFingerprintV1(producedChangeInput))
    .toBe(computeAssuranceProducedChangeFingerprintV1(producedChangeInput))
  return {
    branch,
    baseCommit,
    workspaceFingerprint: computeAssuranceWorkspaceFingerprintV1(workspaceInput),
    producedChangeFingerprint: computeAssuranceProducedChangeFingerprintV1(producedChangeInput),
  }
}

describe('SecurityAssuranceService immutable Subject Freeze', () => {
  // Composes a real Control Plane Mission; see the Harness 0.2.0-rc.2 note
  // in control-plane-provider.spec.ts.
  it('freezes the exact Control Plane produced change and rejects same-status byte drift', async () => {
    const repository = await repositoryFixture()
    const trackedPath = join(repository, 'src', 'tracked.ts')
    await writeFile(trackedPath, 'export const tracked = 2\n', 'utf8')
    await writeFile(join(repository, 'report.json'), '{"state":"first"}\n', 'utf8')
    const original = await workspaceChangeIdentity(repository)
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-workspace-change-home-'))
    temporaryRoots.push(dshHome)
    const ctx = new Context()
    const fiber = await ctx.plugin(SecurityAssuranceTestComposition, { dshHome })
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }

    try {
      const invocation = referenceHostInvocation(ctx.securityAssurance)
      const registered = await ctx.securityAssurance.registerRepository(invocation, {
        schemaVersion: 1,
        contractVersion: 1,
        idempotencyKey: 'workspace-change-register-1',
        root: repository,
        displayName: 'Control Plane produced change fixture',
        bindings: {
          policyId: 'security/default',
          assessmentProfileId: 'security/standard',
          evidenceProtectionId: 'evidence/local-protected',
          dataEgressPolicyId: 'egress/deny-by-default',
          platform,
          deliveryDestinationIds: [],
        },
      })
      if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)
      const selection = {
        repositoryId: registered.value.repositoryId,
        subject: {
          kind: 'workspace_change' as const,
          branch: original.branch,
          baseCommit: original.baseCommit,
          workspaceFingerprint: original.workspaceFingerprint,
          producedChangeFingerprint: original.producedChangeFingerprint,
        },
        assessmentMode: 'CHANGE' as const,
        assessmentProfileId: 'security/standard',
        target: {
          kind: 'change' as const,
          baseCommit: original.baseCommit,
          workspaceFingerprint: original.workspaceFingerprint,
          producedChangeFingerprint: original.producedChangeFingerprint,
          impactCone: 'POLICY_DEFAULT' as const,
        },
        requestedStrongerControlIds: [],
      }
      const started = await ctx.securityAssurance.startAssessment(invocation, {
        schemaVersion: 1,
        contractVersion: 1,
        idempotencyKey: 'workspace-change-start-1',
        ...selection,
      })
      if (!started.ok) throw new Error(`start failed: ${JSON.stringify(started.error)}`)
      expect(started).toMatchObject({
        ok: true,
        value: { subject: { kind: 'workspace_change' } },
      })
      const subjectRoot = join(
        dshHome,
        'security-assurance',
        'subjects',
        started.value.subject.digest.value,
      )
      const manifest = JSON.parse(await readFile(join(subjectRoot, 'manifest.json'), 'utf8')) as unknown
      expect(manifest).toMatchObject({
        subject: {
          kind: 'workspace_change',
          branch: original.branch,
          baseCommit: original.baseCommit,
          workspaceFingerprint: original.workspaceFingerprint,
          producedChangeFingerprint: original.producedChangeFingerprint,
        },
      })
      expect(await readFile(join(subjectRoot, 'content', 'src', 'tracked.ts'), 'utf8'))
        .toBe('export const tracked = 2\n')

      await writeFile(trackedPath, 'export const tracked = 3\n', 'utf8')
      const drifted = await workspaceChangeIdentity(repository)
      expect(drifted.workspaceFingerprint).toBe(original.workspaceFingerprint)
      expect(drifted.producedChangeFingerprint).not.toBe(original.producedChangeFingerprint)
      await expect(ctx.securityAssurance.startAssessment(invocation, {
        schemaVersion: 1,
        contractVersion: 1,
        idempotencyKey: 'workspace-change-start-stale',
        ...selection,
      })).resolves.toMatchObject({ ok: false, error: { code: 'INVALID_REQUEST' } })
    } finally {
      await fiber.dispose()
    }
  }, 45_000)

  it('retries a transient Windows directory lock while reaping abandoned Subject staging', async () => {
    if (process.platform !== 'win32') return
    const securityRoot = await mkdtemp(join(tmpdir(), 'dsh-security-subject-reap-'))
    temporaryRoots.push(securityRoot)
    const stagingRoot = join(securityRoot, 'staging', `subject-${randomUUID()}`)
    await mkdir(stagingRoot, { recursive: true })
    await writeFile(join(stagingRoot, 'pending.txt'), 'non-authoritative staging\n', 'utf8')
    const holder = spawn(process.execPath, [
      '-e',
      'process.stdout.write("ready\\n"); setTimeout(() => {}, 150)',
    ], {
      cwd: stagingRoot,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    if (holder.stdout === null) throw new Error('directory-lock fixture stdout is unavailable')
    await once(holder.stdout, 'data')

    try {
      await reapSubjectStaging(securityRoot)
      await expect(readFile(join(stagingRoot, 'pending.txt'), 'utf8')).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      if (holder.exitCode === null) holder.kill()
      if (holder.exitCode === null) await once(holder, 'exit')
    }
  })

  it('publishes a content-addressed detached-HEAD Workspace Snapshot before creating the Assessment', async () => {
    const repository = await repositoryFixture()
    const workspaceFile = join(repository, 'src', 'workspace.ts')
    await writeFile(workspaceFile, 'export const frozen = 1\n', 'utf8')
    await rm(join(repository, 'src', 'tracked.ts'))
    await run('git', ['switch', '--detach'], { cwd: repository })
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-subject-home-'))
    temporaryRoots.push(dshHome)
    const ctx = new Context()
    const fiber = await ctx.plugin(SecurityAssuranceTestComposition, { dshHome })
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }

    try {
      const invocation = referenceHostInvocation(ctx.securityAssurance)
      const registered = await ctx.securityAssurance.registerRepository(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        idempotencyKey: 'subject-repository-register-1',
        root: repository,
        displayName: 'Subject fixture',
        bindings: {
          policyId: 'security/default',
          assessmentProfileId: 'security/standard',
          evidenceProtectionId: 'evidence/local-protected',
          dataEgressPolicyId: 'egress/deny-by-default',
          platform,
          deliveryDestinationIds: [],
        },
      })
      if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)

      const request = {
        schemaVersion: 1 as const,
        contractVersion: 1 as const,
        idempotencyKey: 'assessment-workspace-start-1',
        repositoryId: registered.value.repositoryId,
        subject: { kind: 'workspace_snapshot' as const },
        assessmentMode: 'REPOSITORY' as const,
        assessmentProfileId: 'security/standard',
        target: { kind: 'repository' as const },
        requestedStrongerControlIds: [],
      }
      const started = await ctx.securityAssurance.startAssessment(invocation, request)
      if (!started.ok) throw new Error(`start failed: ${JSON.stringify(started.error)}`)
      expect(started).toMatchObject({
        ok: true,
        value: {
          schemaVersion: 1,
          operation: 'start_assessment',
          assessmentId: expect.stringMatching(/^asm-[0-9a-f-]{36}$/u),
          assessmentRevision: 1,
          state: 'CREATED',
          repositoryId: registered.value.repositoryId,
          repositoryRevision: 1,
          idempotencyKey: request.idempotencyKey,
          subject: {
            kind: 'workspace_snapshot',
            digest: {
              schemaVersion: 1,
              algorithm: 'sha256',
              mediaType: 'application/vnd.dsh.security.subject-manifest+json',
              canonicalization: 'dsh-canonical-json-v1',
              value: expect.stringMatching(/^[0-9a-f]{64}$/u),
            },
          },
        },
      })
      await expect(ctx.securityAssurance.startAssessment(invocation, request)).resolves.toEqual(started)
      await expect(ctx.securityAssurance.startAssessment(invocation, {
        ...request,
        subject: { kind: 'git_revision', commit: '0000000000000000000000000000000000000000' },
      })).resolves.toMatchObject({ ok: false, error: { code: 'IDEMPOTENCY_CONFLICT' } })

      const retried = await ctx.securityAssurance.startAssessment(invocation, {
        ...request,
        idempotencyKey: 'assessment-workspace-start-2',
      })
      expect(retried).toMatchObject({
        ok: true,
        value: {
          assessmentId: expect.stringMatching(/^asm-[0-9a-f-]{36}$/u),
          subject: { digest: started.value.subject.digest },
        },
      })
      if (!retried.ok) throw new Error(`retry start failed: ${retried.error.code}`)
      expect(retried.value.assessmentId).not.toBe(started.value.assessmentId)

      const subjectRoot = join(
        dshHome,
        'security-assurance',
        'subjects',
        started.value.subject.digest.value,
      )
      const manifest = JSON.parse(await readFile(join(subjectRoot, 'manifest.json'), 'utf8')) as unknown
      expect(manifest).toMatchObject({
        schemaVersion: 1,
        subject: { kind: 'workspace_snapshot' },
        entries: expect.arrayContaining([
          expect.objectContaining({ path: 'src/workspace.ts', kind: 'file' }),
        ]),
        exclusions: expect.arrayContaining([
          { kind: 'workspace_deleted', path: 'src/tracked.ts' },
        ]),
        rootDigest: started.value.subject.digest,
      })
      expect(await readFile(join(subjectRoot, 'content', 'src', 'workspace.ts'), 'utf8'))
        .toBe('export const frozen = 1\n')

      await writeFile(workspaceFile, 'export const frozen = 2\n', 'utf8')
      expect(await readFile(join(subjectRoot, 'content', 'src', 'workspace.ts'), 'utf8'))
        .toBe('export const frozen = 1\n')
      expect(JSON.stringify(started.value)).not.toContain(repository)
    } finally {
      await fiber.dispose()
    }
  })

  it('accepts exact Git revision and Change identities and creates no Assessment when freeze fails', async () => {
    const repository = await repositoryFixture()
    const base = (await run('git', ['rev-parse', 'HEAD'], { cwd: repository })).stdout.trim()
    await writeFile(join(repository, 'src', 'tracked.ts'), 'export const tracked = 2\n', 'utf8')
    await run('git', ['add', '.'], { cwd: repository })
    await run('git', ['commit', '-m', 'subject head'], { cwd: repository })
    const head = (await run('git', ['rev-parse', 'HEAD'], { cwd: repository })).stdout.trim()
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-subject-home-'))
    temporaryRoots.push(dshHome)
    const ctx = new Context()
    const fiber = await ctx.plugin(SecurityAssuranceTestComposition, { dshHome })
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }

    try {
      const invocation = referenceHostInvocation(ctx.securityAssurance)
      const registered = await ctx.securityAssurance.registerRepository(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        idempotencyKey: 'subject-repository-register-2',
        root: repository,
        displayName: 'Exact identity fixture',
        bindings: {
          policyId: 'security/default',
          assessmentProfileId: 'security/standard',
          evidenceProtectionId: 'evidence/local-protected',
          dataEgressPolicyId: 'egress/deny-by-default',
          platform,
          deliveryDestinationIds: [],
        },
      })
      if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)

      const revision = await ctx.securityAssurance.startAssessment(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        idempotencyKey: 'assessment-revision-start-1',
        repositoryId: registered.value.repositoryId,
        subject: { kind: 'git_revision', commit: head },
        assessmentMode: 'REPOSITORY',
        assessmentProfileId: 'security/standard',
        target: { kind: 'repository' },
        requestedStrongerControlIds: [],
      })
      expect(revision).toMatchObject({ ok: true, value: { subject: { kind: 'git_revision' } } })

      const change = await ctx.securityAssurance.startAssessment(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        idempotencyKey: 'assessment-change-start-1',
        repositoryId: registered.value.repositoryId,
        subject: { kind: 'change', baseCommit: base, headCommit: head },
        assessmentMode: 'CHANGE',
        assessmentProfileId: 'security/standard',
        target: { kind: 'change', baseCommit: base, headCommit: head, impactCone: 'POLICY_DEFAULT' },
        requestedStrongerControlIds: [],
      })
      expect(change).toMatchObject({ ok: true, value: { subject: { kind: 'change' } } })

      const failed = await ctx.securityAssurance.startAssessment(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        idempotencyKey: 'assessment-invalid-revision-1',
        repositoryId: registered.value.repositoryId,
        subject: { kind: 'git_revision', commit: '0000000000000000000000000000000000000000' },
        assessmentMode: 'REPOSITORY',
        assessmentProfileId: 'security/standard',
        target: { kind: 'repository' },
        requestedStrongerControlIds: [],
      })
      expect(failed).toMatchObject({ ok: false, error: { code: 'INVALID_REQUEST' } })
      expect(JSON.stringify(failed)).not.toContain('assessmentId')

      const db = new DatabaseSync(
        join(dshHome, 'security-assurance', 'security-assurance.sqlite'),
        { readOnly: true },
      )
      try {
        const row = db.prepare('SELECT count(*) AS count FROM assessments').get() as { count: number }
        expect(row.count).toBe(2)
      } finally {
        db.close()
      }
    } finally {
      await fiber.dispose()
    }
  }, 15_000)

  it('inventories Git symlinks and submodules without expanding either object', async () => {
    const repository = await repositoryFixture()
    const outside = await mkdtemp(join(tmpdir(), 'dsh-security-subject-outside-'))
    temporaryRoots.push(outside)
    await writeFile(join(outside, 'secret.txt'), 'must-not-enter-subject\n', 'utf8')
    const linkSpec = join(repository, 'link-spec.txt')
    await writeFile(linkSpec, '../../outside/secret.txt', 'utf8')
    const linkBlob = (await run('git', ['hash-object', '-w', 'link-spec.txt'], { cwd: repository })).stdout.trim()
    await rm(linkSpec)
    const head = (await run('git', ['rev-parse', 'HEAD'], { cwd: repository })).stdout.trim()
    await run('git', ['update-index', '--add', '--cacheinfo', '120000', linkBlob, 'escape-link'], { cwd: repository })
    await run('git', ['update-index', '--add', '--cacheinfo', '160000', head, 'vendor/child'], { cwd: repository })
    await run('git', ['commit', '-m', 'special objects'], { cwd: repository })
    const specialCommit = (await run('git', ['rev-parse', 'HEAD'], { cwd: repository })).stdout.trim()
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-subject-home-'))
    temporaryRoots.push(dshHome)
    const ctx = new Context()
    const fiber = await ctx.plugin(SecurityAssuranceTestComposition, { dshHome })
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }

    try {
      const invocation = referenceHostInvocation(ctx.securityAssurance)
      const registered = await ctx.securityAssurance.registerRepository(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        idempotencyKey: 'subject-repository-register-special-1',
        root: repository,
        displayName: 'Special object fixture',
        bindings: {
          policyId: 'security/default',
          assessmentProfileId: 'security/standard',
          evidenceProtectionId: 'evidence/local-protected',
          dataEgressPolicyId: 'egress/deny-by-default',
          platform,
          deliveryDestinationIds: [],
        },
      })
      if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)
      const started = await ctx.securityAssurance.startAssessment(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        idempotencyKey: 'assessment-special-start-1',
        repositoryId: registered.value.repositoryId,
        subject: { kind: 'git_revision', commit: specialCommit },
        assessmentMode: 'REPOSITORY',
        assessmentProfileId: 'security/standard',
        target: { kind: 'repository' },
        requestedStrongerControlIds: [],
      })
      if (!started.ok) throw new Error(`start failed: ${started.error.code}`)
      const subjectRoot = join(dshHome, 'security-assurance', 'subjects', started.value.subject.digest.value)
      const manifestText = await readFile(join(subjectRoot, 'manifest.json'), 'utf8')
      const manifest = JSON.parse(manifestText) as { entries: unknown[] }
      expect(manifest.entries).toEqual(expect.arrayContaining([
        expect.objectContaining({
          path: 'escape-link',
          kind: 'symbolic_link',
          targetScope: 'outside_subject_root',
        }),
        expect.objectContaining({
          path: 'vendor/child',
          kind: 'submodule',
          revision: head,
        }),
      ]))
      await expect(readFile(join(subjectRoot, 'content', 'escape-link'), 'utf8')).rejects.toMatchObject({
        code: 'ENOENT',
      })
      expect(manifestText).not.toContain('must-not-enter-subject')
    } finally {
      await fiber.dispose()
    }
  }, 15_000)

  it('rejects a Workspace Snapshot whose tracked file traverses an ancestor link', async () => {
    const repository = await repositoryFixture()
    const outside = await mkdtemp(join(tmpdir(), 'dsh-security-subject-victim-'))
    temporaryRoots.push(outside)
    await writeFile(
      join(outside, 'package.json'),
      '{"name":"victim-secret","marker":"host-file-exfiltrated"}\n',
      'utf8',
    )
    const placeholder = join(repository, 'index-placeholder.txt')
    await writeFile(placeholder, '{"name":"tracked-placeholder"}\n', 'utf8')
    const blob = (await run('git', ['hash-object', '-w', 'index-placeholder.txt'], { cwd: repository })).stdout.trim()
    await rm(placeholder)
    await run('git', ['update-index', '--add', '--cacheinfo', '100644', blob, 'data/package.json'], {
      cwd: repository,
    })
    await symlink(outside, join(repository, 'data'), process.platform === 'win32' ? 'junction' : 'dir')

    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-subject-home-'))
    temporaryRoots.push(dshHome)
    const ctx = new Context()
    const fiber = await ctx.plugin(SecurityAssuranceTestComposition, { dshHome })
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }

    try {
      const invocation = referenceHostInvocation(ctx.securityAssurance)
      const registered = await ctx.securityAssurance.registerRepository(invocation, {
        schemaVersion: 1,
        contractVersion: 1,
        idempotencyKey: 'subject-ancestor-link-register-1',
        root: repository,
        displayName: 'Ancestor link fixture',
        bindings: {
          policyId: 'security/default',
          assessmentProfileId: 'security/standard',
          evidenceProtectionId: 'evidence/local-protected',
          dataEgressPolicyId: 'egress/deny-by-default',
          platform,
          deliveryDestinationIds: [],
        },
      })
      if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)

      const started = await ctx.securityAssurance.startAssessment(invocation, {
        schemaVersion: 1,
        contractVersion: 1,
        idempotencyKey: 'assessment-ancestor-link-start-1',
        repositoryId: registered.value.repositoryId,
        subject: { kind: 'workspace_snapshot' },
        assessmentMode: 'REPOSITORY',
        assessmentProfileId: 'security/standard',
        target: { kind: 'repository' },
        requestedStrongerControlIds: [],
      })

      expect(started).toMatchObject({ ok: false, error: { code: 'INVALID_REQUEST' } })
      expect(JSON.stringify(started)).not.toContain('host-file-exfiltrated')
    } finally {
      await fiber.dispose()
    }
  })
})
