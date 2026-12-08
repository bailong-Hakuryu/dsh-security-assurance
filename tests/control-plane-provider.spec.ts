import { execFile } from 'node:child_process'
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { Context, Service } from '@deepseek-ai/cordis'
import type { Agent } from '@deepseek-ai/dsh-agent'
import { createUserMessage } from '@deepseek-ai/dsh-llm'
import { SESSION_FORMAT_VERSION, Session, SessionId, type SessionHeader } from '@deepseek-ai/dsh-session'
import type { SubagentResult } from '@deepseek-ai/dsh-subagent'
import LocalSubprocessRuntime from '@deepseek-ai/dsh-subprocess-local'
import EngineeringControlPlane from 'dsh-engineering-control-plane'
import { afterEach, describe, expect, it } from 'vitest'
import { removeTemporaryRoots } from './support/remove-temporary-root.ts'
import SecurityAssuranceService from '../src/index.ts'
import type { AnalyzerDescriptorV1 } from '../src/analyzer.ts'
import SecurityAssuranceControlPlaneProvider, {
  SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR,
} from '../src/control-plane-provider.ts'
import SecurityAssuranceHostRepositoryProvider from '../src/host-repository-provider.ts'
import {
  assertConformanceReportV1,
  createAssuranceProviderConformanceFixtureV1,
  createReferenceAssuranceProviderFactoryV1,
  runAssuranceProviderContractSuiteV1,
} from '../src/conformance.ts'
import { installControlPlaneCancellationCrashCheckpoint } from '../src/internal/control-plane-cancellation-crash-checkpoint.ts'
import { referenceHostInvocation } from './support/reference-host.ts'
import { FixtureInbox } from './support/inbox-splices.ts'

// Harness 0.2.0-rc.2 launches every subprocess through a private runner
// process. A real dual-plugin Mission runs dozens of Git commands, so it takes
// about three times as long as on 0.1.2-alpha.1, and longer still on Windows
// under the parallel suite. The assertions are unchanged.
const MISSION_SETTLE_MS = 45_000
const COMPOSITION_TEST_MS = 90_000

const run = promisify(execFile)
const temporaryRoots: string[] = []

afterEach(async () => {
  await removeTemporaryRoots(temporaryRoots)
})

async function nodeRepositoryFixture(packageJson: unknown, extraPackages = 0): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'dsh-security-control-plane-repo-'))
  temporaryRoots.push(root)
  await run('git', ['init', '-b', 'main'], { cwd: root })
  await run('git', ['config', 'user.email', 'fixture@example.invalid'], { cwd: root })
  await run('git', ['config', 'user.name', 'Fixture'], { cwd: root })
  await writeFile(join(root, 'package.json'), JSON.stringify(packageJson, null, 2) + '\n', 'utf8')
  await writeFile(join(root, 'index.js'), 'export const answer = 42\n', 'utf8')
  await Promise.all(Array.from({ length: extraPackages }, async (_value, index) => {
    const directory = join(root, 'fixtures', `package-${index}`)
    await mkdir(directory, { recursive: true })
    await writeFile(join(directory, 'package.json'), JSON.stringify({
      name: `recovery-fixture-${index}`,
      version: '1.0.0',
    }), 'utf8')
  }))
  await run('git', ['add', '.'], { cwd: root })
  await run('git', ['commit', '-m', 'safe node fixture'], { cwd: root })
  return root
}

interface ScriptedSubagentProvider {
  readonly name: string
  start(request: { readonly label?: string }): Promise<{
    readonly id: string
    readonly localAgent?: undefined
    readonly result: Promise<SubagentResult>
    dispose(): Promise<void>
  }>
}

/**
 * Version-agnostic `ctx.subagents` fixture compatible with both Harness 0.1.x/0.2.0
 * and Harness 0.2.1+/0.2.2+ (where real SubagentRuntime requires workingDirectory,
 * sessionProjections, and a live agents registry).
 */
class ScriptedSubagentRuntime extends Service {
  private readonly providers = new Map<string, ScriptedSubagentProvider>()

  constructor(ctx: Context) {
    super(ctx, 'subagents')
  }

  registerProvider(provider: ScriptedSubagentProvider): () => void {
    this.providers.set(provider.name, provider)
    return () => {
      if (this.providers.get(provider.name) === provider) {
        this.providers.delete(provider.name)
      }
    }
  }

  async start(providerName: string, request: { readonly label?: string }) {
    const provider = this.providers.get(providerName)
    if (provider === undefined) {
      throw new Error(`Scripted subagent provider '${providerName}' is not registered`)
    }
    return provider.start(request)
  }
}

function registerScriptedEngineeringProvider(
  ctx: Context,
  applyDeveloperChange?: () => Promise<void>,
  options: {
    readonly askDesignDecision?: boolean
    readonly onDeveloperStart?: () => void
  } = {},
): () => void {
  const outputs = {
    planner: {
      schemaVersion: 1,
      outcome: 'planned',
      summary: 'Run the bounded dual-plugin fixture.',
      steps: [{ id: 'step-1', objective: 'Assess the fixture', acceptanceSignals: ['gate closes'] }],
      risks: ['security'],
      verificationFocus: ['functional', 'negative', 'regression', 'security'],
    },
    developer: {
      schemaVersion: 1,
      outcome: 'implemented',
      summary: 'No repository mutation is required.',
      changedAreas: [],
      notes: [],
    },
    tester: {
      schemaVersion: 1,
      outcome: 'assessed',
      summary: 'Host verification completed.',
      findings: [],
    },
    reviewer: {
      schemaVersion: 1,
      outcome: 'reviewed',
      summary: 'No blocking engineering finding remains.',
      findings: [],
    },
  } as const
  // Control Plane Design Protocol passes (CP ADR 0096) close without a user decision.
  const designOutputs = {
    design: {
      schemaVersion: 1,
      outcome: 'design_ready',
      summary: 'The fixture leaves no user choice open.',
      decisions: [],
      plannerChoices: [],
      observations: [],
    },
    'design-completeness': {
      schemaVersion: 1,
      outcome: 'complete',
      summary: 'The fixture design is complete.',
      decisions: [],
      findings: [],
    },
  } as const
  let sequence = 0
  let developerChangeApplied = false
  const provider: ScriptedSubagentProvider = {
    name: 'spawn',
    async start(request) {
      const [role, assignment] = request.label?.split(' · ') ?? []
      if (role !== 'planner' && role !== 'developer' && role !== 'tester' && role !== 'reviewer') {
        throw new Error('Scripted Provider received an unknown Role')
      }
      const structured = assignment === 'design' && options.askDesignDecision
        ? {
            ...designOutputs.design,
            outcome: 'needs_decision',
            decisions: [{
              subjectKey: 'scope.answer-change',
              category: 'scope',
              question: 'Change the fixture answer to 43?',
              options: [{ optionId: 'A', label: 'Change it' }, { optionId: 'B', label: 'Keep it' }],
              recommendedOptionId: 'A',
              recommendationRationale: 'The declared result needs this bounded change.',
            }],
          }
        : assignment === 'design' || assignment === 'design-completeness'
          ? designOutputs[assignment]
          : outputs[role]
      if (role === 'developer') options.onDeveloperStart?.()
      if (role === 'developer' && applyDeveloperChange !== undefined && !developerChangeApplied) {
        await applyDeveloperChange()
        developerChangeApplied = true
      }
      return {
        id: `security-control-plane-scripted-${++sequence}`,
        localAgent: undefined,
        result: Promise.resolve({ output: [], structured, stopReason: 'completed' }),
        dispose: () => Promise.resolve(),
      }
    },
  }
  return (ctx.get('subagents') as unknown as ScriptedSubagentRuntime).registerProvider(provider)
}

type ControlPlaneSnapshot = Awaited<ReturnType<EngineeringControlPlane['status']>>

function decisionSessionAgent(repository: string) {
  const id = SessionId(`security-control-plane-decision-${Math.random()}`)
  const session = Session.create(id, [], {
    version: SESSION_FORMAT_VERSION,
    id,
    createdAt: Date.now(),
    isSeeded: false,
    cwd: repository,
  } as SessionHeader)
  const inbox = new FixtureInbox(session)
  const agent = { id, session, inbox } as unknown as Agent
  let turn = 0
  return {
    agent,
    session,
    inbox,
    openTurn(message?: ReturnType<typeof createUserMessage>) {
      if (turn > 0) session.append('turn/end', { turn, reason: { kind: 'completed' } })
      if (message !== undefined) inbox.append('next-turn', message)
      session.append('turn/start', { turn: ++turn })
      return turn
    },
    claimTurn() {
      const messages = inbox.claim('next-turn', turn)
      for (const message of messages) session.append('user/message', message, { surfaceOp: 'append' })
      return messages
    },
  }
}

async function freshDecisionMessage(snapshot: ControlPlaneSnapshot, text: string) {
  const latestFact = Math.max(
    Date.parse(snapshot.updatedAt),
    ...(snapshot.designLedger?.decisions.map(decision => Date.parse(decision.askedAt)) ?? []),
  )
  while (Date.now() <= latestFact) await new Promise(resolve => setTimeout(resolve, 1))
  return createUserMessage({ content: [{ type: 'text', text }], source: { kind: 'user' } })
}

function registerCancellationFixtureAnalyzer(
  ctx: Context,
  onStarted: (assessmentId: string) => void,
  behavior: 'BLOCK_UNTIL_ABORTED' | 'COMPLETE' = 'BLOCK_UNTIL_ABORTED',
): () => void {
  const descriptor: AnalyzerDescriptorV1 = {
    schemaVersion: 1,
    analyzerId: 'fixture/blocking-cancellation',
    analyzerVersion: '1.0.0',
    descriptorSchemaVersion: 1,
    buildDigest: {
      schemaVersion: 1,
      algorithm: 'sha256',
      mediaType: 'application/vnd.fixture.blocking-cancellation-analyzer+json',
      byteLength: 1,
      canonicalization: 'dsh-canonical-json-v1',
      value: '9'.repeat(64),
    },
    executionClass: 'PURE',
    supportedAssessmentModes: ['CHANGE'],
    supportedPolicyIds: ['security/node-package-lifecycle'],
    coverageObligationIds: ['application-security-analysis'],
    evidenceSchemaIds: ['fixture/blocking-cancellation-evidence'],
    egress: 'NONE',
  }
  return ctx.securityAssurance.registerAnalyzer(descriptor, normalizedDescriptor => ({
    descriptor: normalizedDescriptor,
    analyze(input, options) {
      onStarted(input.assessmentId)
      if (behavior === 'COMPLETE') {
        return Promise.resolve({
          schemaVersion: 1 as const,
          analyzerIdentity: {
            analyzerId: normalizedDescriptor.analyzerId,
            analyzerVersion: normalizedDescriptor.analyzerVersion,
            descriptorSchemaVersion: normalizedDescriptor.descriptorSchemaVersion,
            buildDigest: normalizedDescriptor.buildDigest,
          },
          subjectDigest: input.subject.digest,
          completionDisposition: 'COMPLETE' as const,
          coverageClaims: [{
            obligationId: 'application-security-analysis',
            completion: 'COMPLETE' as const,
            evidenceArtifactId: 'blocking-cancellation-evidence',
          }],
          candidateFindings: [],
          evidence: [{
            artifactId: 'blocking-cancellation-evidence',
            schemaId: 'fixture/blocking-cancellation-evidence',
            mediaType: 'application/json',
            value: { schemaVersion: 1, result: 'recovered-clean' },
          }],
          diagnostics: [],
          resourceUse: { filesRead: 0, bytesRead: 0 },
        })
      }
      return new Promise<never>((_resolve, reject) => {
        const signal = options?.signal
        if (signal === undefined) return
        const rejectAbort = () => reject(signal.reason ?? new Error('Analyzer invocation aborted'))
        if (signal.aborted) rejectAbort()
        else signal.addEventListener('abort', rejectAbort, { once: true })
      })
    },
    async dispose() {},
  }))
}

async function waitForTerminalMission(ctx: Context, agent: Agent, missionId: string) {
  const deadline = Date.now() + MISSION_SETTLE_MS
  let last = await ctx.engineeringControlPlane.status(agent, missionId, new AbortController().signal)
  while (!['APPROVED', 'REWORK_REQUIRED', 'BLOCKED', 'CANCELLED'].includes(last.status)) {
    if (Date.now() >= deadline) throw new Error(`Mission did not settle (last status: ${last.status})`)
    await new Promise(resolve => setTimeout(resolve, 20))
    last = await ctx.engineeringControlPlane.status(agent, missionId, new AbortController().signal)
  }
  return last
}

async function waitForProviderInvocation(
  ctx: Context,
  agent: Agent,
  missionId: string,
  states: readonly string[],
) {
  const deadline = Date.now() + MISSION_SETTLE_MS
  let last = await ctx.engineeringControlPlane.status(agent, missionId, new AbortController().signal)
  while (!states.includes(last.assuranceProviderInvocations?.[0]?.state ?? 'missing')) {
    if (Date.now() >= deadline) {
      throw new Error(
        `Provider invocation did not reach ${states.join('/')} (last: ${last.assuranceProviderInvocations?.[0]?.state ?? 'missing'})`,
      )
    }
    await new Promise(resolve => setTimeout(resolve, 10))
    last = await ctx.engineeringControlPlane.status(agent, missionId, new AbortController().signal)
  }
  return last
}

async function cancelMissionAtLatestRevision(
  ctx: Context,
  agent: Agent,
  missionId: string,
  reason: string,
) {
  for (let attempt = 0; attempt < 6; attempt += 1) {
    const current = await ctx.engineeringControlPlane.status(
      agent,
      missionId,
      new AbortController().signal,
    )
    try {
      return await ctx.engineeringControlPlane.cancel(agent, {
        missionId,
        expectedRevision: current.revision,
        reason,
      }, new AbortController().signal)
    } catch (error) {
      if ((error as { code?: unknown }).code === 'revision_conflict') continue
      throw error
    }
  }
  throw new Error('Mission revision did not stabilize for cancellation')
}

async function waitForApprovedMission(ctx: Context, agent: Agent, missionId: string) {
  const deadline = Date.now() + MISSION_SETTLE_MS
  let last = await ctx.engineeringControlPlane.status(agent, missionId, new AbortController().signal)
  while (last.status !== 'APPROVED') {
    if (last.status === 'REWORK_REQUIRED' || last.status === 'CANCELLED') return last
    if (Date.now() >= deadline) {
      throw new Error(`Mission did not approve: ${JSON.stringify({
        status: last.status,
        blocked: last.blocked,
        invocations: last.assuranceProviderInvocations,
        results: last.assuranceResults,
        gate: last.gate,
      })}`)
    }
    await new Promise(resolve => setTimeout(resolve, 20))
    last = await ctx.engineeringControlPlane.status(agent, missionId, new AbortController().signal)
  }
  return last
}

function controlPlaneConfig(repository: string, dshHome: string, repositoryId: string) {
  const notApplicable = { mode: 'not_applicable' as const, reason: 'Not required by this fixture.' }
  return {
    dshHome,
    subagentProvider: 'spawn' as const,
    maxSubagentDepth: 1,
    rolePolicies: {
      planner: { allowTools: [], denyTools: [] },
      developer: { allowTools: [], denyTools: [] },
      tester: { allowTools: [], denyTools: [] },
      reviewer: { allowTools: [], denyTools: [] },
    },
    repositories: [{
      root: repository,
      verificationProfile: 'dual-plugin-fixture',
      assuranceProviders: [{
        providerId: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId,
        providerVersion: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerVersion,
        activation: 'required' as const,
        configuration: { repositoryId },
      }],
    }],
    verificationProfiles: [{
      name: 'dual-plugin-fixture',
      categories: {
        functional: notApplicable,
        negative: notApplicable,
        regression: notApplicable,
        security: notApplicable,
      },
    }],
  }
}

describe('Security Assurance Control Plane Provider', () => {
  it.each([
    { scenario: 'SATISFIED' as const, outcome: 'satisfied' as const, status: 'APPROVED' as const },
    { scenario: 'FAILED' as const, outcome: 'failed' as const, status: 'REWORK_REQUIRED' as const },
    { scenario: 'INDETERMINATE' as const, outcome: 'indeterminate' as const, status: 'BLOCKED' as const },
    { scenario: 'EXTERNAL_FAILURE' as const, outcome: 'indeterminate' as const, status: 'BLOCKED' as const },
  ])('runs the $scenario Reference Provider through a real public Control Plane composition', async ({
    scenario,
    outcome,
    status,
  }) => {
    const repository = await nodeRepositoryFixture({
      name: 'reference-provider-conformance-fixture',
      version: '1.0.0',
      type: 'module',
    })
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-reference-provider-conformance-home-'))
    temporaryRoots.push(dshHome)
    const fixture = createAssuranceProviderConformanceFixtureV1()
    const factory = await createReferenceAssuranceProviderFactoryV1(scenario)
    const ctx = new Context()
    const subprocessFiber = await ctx.plugin(LocalSubprocessRuntime)
    const subagentFiber = await ctx.plugin(ScriptedSubagentRuntime)
    const disposeScriptedProvider = registerScriptedEngineeringProvider(ctx)
    const notApplicable = { mode: 'not_applicable' as const, reason: 'Not required by this fixture.' }
    const controlPlaneFiber = await ctx.plugin(EngineeringControlPlane, {
      dshHome,
      subagentProvider: 'spawn',
      maxSubagentDepth: 1,
      rolePolicies: {
        planner: { allowTools: [], denyTools: [] },
        developer: { allowTools: [], denyTools: [] },
        tester: { allowTools: [], denyTools: [] },
        reviewer: { allowTools: [], denyTools: [] },
      },
      repositories: [{
        root: repository,
        verificationProfile: 'reference-provider-conformance',
        assuranceProviders: [{
          providerId: fixture.descriptor.providerId,
          providerVersion: fixture.descriptor.providerVersion,
          activation: 'required',
        }],
      }],
      verificationProfiles: [{
        name: 'reference-provider-conformance',
        categories: {
          functional: notApplicable,
          negative: notApplicable,
          regression: notApplicable,
          security: notApplicable,
        },
      }],
    })
    await ctx.engineeringControlPlane.whenReady()
    const disposeProvider = ctx.engineeringControlPlane.registerAssuranceProvider(
      fixture.descriptor,
      factory,
    )

    try {
      const agent = {
        id: 'agent-reference-provider-conformance',
        session: { header: { cwd: repository } },
      } as unknown as Agent
      const receipt = await ctx.engineeringControlPlane.start(agent, {
        idempotencyKey: `reference-provider-conformance:${scenario.toLowerCase()}:start:1`,
        objective: 'Prove the public Reference Assurance Provider contract',
      }, new AbortController().signal)
      const snapshot = await waitForTerminalMission(ctx, agent, receipt.missionId)

      expect(snapshot).toMatchObject({
        status,
        assuranceProviderInvocations: [scenario === 'EXTERNAL_FAILURE'
          ? {
              descriptor: fixture.descriptor,
              state: 'external_failed',
              failure: {
                schemaVersion: 1,
                reason: 'failed',
                code: 'reference_provider_failure',
              },
            }
          : {
              descriptor: fixture.descriptor,
              state: 'settled',
              outcome: { kind: 'sealed_submission', claimedOutcome: outcome },
            }],
        assuranceResults: [{
          requirementId: `external-provider:${fixture.descriptor.providerId}@${fixture.descriptor.providerVersion}`,
          outcome,
        }],
      })
    } finally {
      disposeProvider()
      await controlPlaneFiber.dispose()
      disposeScriptedProvider()
      await subagentFiber.dispose()
      await subprocessFiber.dispose()
    }
  }, COMPOSITION_TEST_MS)

  it.each([
    {
      caseName: 'satisfied Security Verdict',
      packageJson: { name: 'safe-control-plane-fixture', version: '1.0.0', type: 'module' },
      assuranceOutcome: 'satisfied' as const,
      missionStatus: 'APPROVED' as const,
      gate: { kind: 'approved' as const, reasons: [] },
    },
    {
      caseName: 'satisfied Security Verdict through a stable Host binding',
      packageJson: { name: 'safe-control-plane-binding-fixture', version: '1.0.0', type: 'module' },
      assuranceOutcome: 'satisfied' as const,
      missionStatus: 'APPROVED' as const,
      useHostBinding: true,
      gate: { kind: 'approved' as const, reasons: [] },
    },
    {
      caseName: 'failed Security Verdict',
      packageJson: {
        name: 'unsafe-control-plane-fixture',
        version: '1.0.0',
        scripts: { postinstall: 'node setup.js' },
      },
      assuranceOutcome: 'failed' as const,
      missionStatus: 'REWORK_REQUIRED' as const,
      gate: {
        kind: 'rework_required' as const,
        reasons: [{
          code: 'assurance_failed',
          source: `external-provider:${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId}@${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerVersion}`,
        }],
      },
    },
    {
      caseName: 'indeterminate Security Verdict',
      packageJson: {
        name: 'indeterminate-control-plane-fixture',
        version: '1.0.0',
        scripts: { postinstall: 42 },
      },
      assuranceOutcome: 'indeterminate' as const,
      missionStatus: 'BLOCKED' as const,
      gate: {
        kind: 'blocked' as const,
        reasons: [{
          code: 'assurance_indeterminate',
          source: `external-provider:${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId}@${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerVersion}`,
        }],
      },
    },
    {
      caseName: 'missing repository binding',
      packageJson: { name: 'unbound-control-plane-fixture', version: '1.0.0', type: 'module' },
      assuranceOutcome: 'indeterminate' as const,
      missionStatus: 'BLOCKED' as const,
      configurationMissing: true,
      gate: {
        kind: 'blocked' as const,
        reasons: [{
          code: 'assurance_indeterminate',
          source: `external-provider:${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId}@${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerVersion}`,
        }],
      },
    },
  ])('maps a $caseName through the Control Plane-owned Gate', async ({
    packageJson,
    assuranceOutcome,
    missionStatus,
    gate,
    configurationMissing,
    useHostBinding,
  }) => {
    const repository = await nodeRepositoryFixture(packageJson)
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-control-plane-home-'))
    temporaryRoots.push(dshHome)
    const ctx = new Context()
    const subprocessFiber = await ctx.plugin(LocalSubprocessRuntime)
    const subagentFiber = await ctx.plugin(ScriptedSubagentRuntime)
    const disposeScriptedProvider = registerScriptedEngineeringProvider(ctx, async () => {
      await writeFile(join(repository, 'index.js'), 'export const answer = 43\n', 'utf8')
    })
    const securityFiber = await ctx.plugin(SecurityAssuranceService, { dshHome })
    await ctx.securityAssurance.whenReady()
    const invocation = referenceHostInvocation(ctx.securityAssurance)
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }
    const repositoryBindings = {
      policyId: 'security/node-package-lifecycle',
      assessmentProfileId: 'security/standard',
      evidenceProtectionId: 'evidence/local-protected',
      dataEgressPolicyId: 'egress/deny-by-default',
      platform,
      deliveryDestinationIds: [],
    }
    const hostRepositoryFiber = useHostBinding
      ? await ctx.plugin(SecurityAssuranceHostRepositoryProvider, {
          repositories: [{
            schemaVersion: 1,
            bindingId: 'current-workspace',
            idempotencyKey: 'control-plane-provider-register-1',
            root: repository,
            displayName: 'Control Plane Provider fixture',
            bindings: repositoryBindings,
          }],
        })
      : undefined
    let repositoryId: string | undefined
    if (useHostBinding) {
      repositoryId = (await ctx.securityAssuranceHostRepositories.resolve('current-workspace'))?.repositoryId
    } else {
      const registered = await ctx.securityAssurance.registerRepository(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        idempotencyKey: 'control-plane-provider-register-1',
        root: repository,
        displayName: 'Control Plane Provider fixture',
        bindings: repositoryBindings,
      })
      if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)
      repositoryId = registered.value.repositoryId
    }
    if (repositoryId === undefined) throw new Error('Repository registration did not return an identity')
    if (useHostBinding) {
      expect(await ctx.securityAssuranceHostRepositories.resolve('current-workspace')).toMatchObject({
        bindingId: 'current-workspace',
        repositoryId,
        state: 'ENABLED',
      })
    }
    const notApplicable = { mode: 'not_applicable' as const, reason: 'Not required by this fixture.' }
    const controlPlaneFiber = await ctx.plugin(EngineeringControlPlane, {
      dshHome,
      subagentProvider: 'spawn',
      maxSubagentDepth: 1,
      rolePolicies: {
        planner: { allowTools: [], denyTools: [] },
        developer: { allowTools: [], denyTools: [] },
        tester: { allowTools: [], denyTools: [] },
        reviewer: { allowTools: [], denyTools: [] },
      },
      repositories: [{
        root: repository,
        verificationProfile: 'dual-plugin-fixture',
        assuranceProviders: [{
          providerId: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId,
          providerVersion: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerVersion,
          activation: 'required',
          ...configurationMissing
            ? {}
            : {
                configuration: useHostBinding
                  ? { repositoryBindingId: 'current-workspace' }
                  : { repositoryId },
              },
        }],
      }],
      verificationProfiles: [{
        name: 'dual-plugin-fixture',
        categories: {
          functional: notApplicable,
          negative: notApplicable,
          regression: notApplicable,
          security: notApplicable,
        },
      }],
    })
    await ctx.engineeringControlPlane.whenReady()
    const adapterFiber = await ctx.plugin(SecurityAssuranceControlPlaneProvider)

    try {
      const agent = {
        id: 'agent-security-control-plane-provider-fixture',
        session: { header: { cwd: repository } },
      } as unknown as Agent
      const receipt = await ctx.engineeringControlPlane.start(agent, {
        idempotencyKey: 'security-control-plane-provider:start:1',
        objective: 'Close the Mission Gate with the real Security Assurance Provider',
      }, new AbortController().signal)
      const snapshot = await waitForTerminalMission(ctx, agent, receipt.missionId)

      const conformance = await runAssuranceProviderContractSuiteV1({
        schemaVersion: 1,
        descriptor: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR,
      }, async () => {
        const invocation = snapshot.assuranceProviderInvocations?.[0]
        if (invocation === undefined) throw new Error('Control Plane did not retain the Provider invocation')
        if (invocation.state === 'settled') {
          return {
            schemaVersion: 1,
            descriptor: invocation.descriptor,
            invocationState: 'settled',
            outcomeKind: 'sealed_submission',
            claimedOutcome: invocation.outcome.claimedOutcome,
          }
        }
        if (invocation.state === 'external_failed') {
          return {
            schemaVersion: 1,
            descriptor: invocation.descriptor,
            invocationState: 'external_failed',
            outcomeKind: 'external_failure',
            claimedOutcome: null,
          }
        }
        throw new Error(`Provider invocation did not settle: ${invocation.state}`)
      })
      expect(() => assertConformanceReportV1(conformance)).not.toThrow()

      expect(snapshot).toMatchObject({
        status: missionStatus,
        assuranceAssessments: [{
          assessor: { kind: 'machine_provider', provider: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR },
          outcome: assuranceOutcome,
          reasonCodes: [configurationMissing ? 'external_assessment_failed' : 'eligible_submission'],
        }],
        assuranceResults: [{
          requirementId: `external-provider:${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId}@${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerVersion}`,
          outcome: assuranceOutcome,
        }],
        gate,
      })
      expect(snapshot.assuranceProviderInvocations).toEqual([
        configurationMissing
          ? expect.objectContaining({
              descriptor: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR,
              state: 'external_failed',
              failure: {
                schemaVersion: 1,
                reason: 'failed',
                code: 'invalid_provider_configuration',
              },
            })
          : expect.objectContaining({
              descriptor: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR,
              state: 'settled',
              outcome: expect.objectContaining({
                kind: 'sealed_submission',
                claimedOutcome: assuranceOutcome,
              }),
            }),
      ])
      const assessments = await ctx.securityAssurance.listAssessments(invocation, {
        schemaVersion: 1,
        limit: 10,
      })
      if (!assessments.ok) throw new Error(`Assessment list failed: ${assessments.error.code}`)
      if (configurationMissing) {
        expect(assessments.value.assessments).toEqual([])
      } else {
        expect(assessments.value.assessments).toEqual([
          expect.objectContaining({ subjectKind: 'workspace_change' }),
        ])
        const assessmentId = assessments.value.assessments[0]?.assessmentId
        if (assessmentId === undefined) throw new Error('Control Plane Security Assessment is missing')
        await expect(ctx.securityAssurance.getAssessment(invocation, {
          schemaVersion: 1,
          assessmentId,
        })).resolves.toMatchObject({
          ok: true,
          value: {
            state: 'SEALED',
            subject: { kind: 'workspace_change' },
            contract: {
              assessmentMode: 'CHANGE',
              target: {
                kind: 'change',
                baseCommit: snapshot.repository.head,
                workspaceFingerprint: snapshot.assuranceSubjects?.[0]?.subject.workspaceFingerprint,
                producedChangeFingerprint:
                  snapshot.assuranceSubjects?.[0]?.subject.producedChangeFingerprint,
                impactCone: 'POLICY_DEFAULT',
              },
            },
          },
        })
      }
    } finally {
      await adapterFiber.dispose()
      await controlPlaneFiber.dispose()
      await hostRepositoryFiber?.dispose()
      await securityFiber.dispose()
      disposeScriptedProvider()
      await subagentFiber.dispose()
      await subprocessFiber.dispose()
    }
  }, COMPOSITION_TEST_MS)

  it.each([
    { caseName: 'an unchanged workspace', mutateWhileWaiting: false },
    { caseName: 'workspace drift requiring explicit resume', mutateWhileWaiting: true },
  ])('keeps both plugins closed until claimed user decisions in $caseName', async ({ mutateWhileWaiting }) => {
    const repository = await nodeRepositoryFixture({
      name: 'dual-plugin-design-decision-fixture',
      version: '1.0.0',
      type: 'module',
    })
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-control-plane-decision-home-'))
    temporaryRoots.push(dshHome)
    const ctx = new Context()
    const subprocessFiber = await ctx.plugin(LocalSubprocessRuntime)
    const subagentFiber = await ctx.plugin(ScriptedSubagentRuntime)
    let developerStarts = 0
    const disposeScriptedProvider = registerScriptedEngineeringProvider(ctx, async () => {
      await writeFile(join(repository, 'index.js'), 'export const answer = 43\n', 'utf8')
    }, { askDesignDecision: true, onDeveloperStart: () => { developerStarts += 1 } })
    const securityFiber = await ctx.plugin(SecurityAssuranceService, { dshHome })
    await ctx.securityAssurance.whenReady()
    const invocation = referenceHostInvocation(ctx.securityAssurance)
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }
    const hostRepositoryFiber = await ctx.plugin(SecurityAssuranceHostRepositoryProvider, {
      repositories: [{
        schemaVersion: 1,
        bindingId: 'current-workspace',
        idempotencyKey: 'dual-plugin-design:register',
        root: repository,
        displayName: 'Dual-plugin decision fixture',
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
    const notApplicable = { mode: 'not_applicable' as const, reason: 'Not required by the decision fixture.' }
    const controlPlaneFiber = await ctx.plugin(EngineeringControlPlane, {
      dshHome,
      subagentProvider: 'spawn',
      maxSubagentDepth: 1,
      rolePolicies: {
        planner: { allowTools: [], denyTools: [] },
        developer: { allowTools: [], denyTools: [] },
        tester: { allowTools: [], denyTools: [] },
        reviewer: { allowTools: [], denyTools: [] },
      },
      repositories: [{
        root: repository,
        verificationProfile: 'dual-plugin-decision-fixture',
        assuranceProviders: [{
          providerId: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId,
          providerVersion: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerVersion,
          activation: 'required',
          configuration: { repositoryBindingId: 'current-workspace' },
        }],
      }],
      verificationProfiles: [{
        name: 'dual-plugin-decision-fixture',
        categories: {
          functional: notApplicable,
          negative: notApplicable,
          regression: notApplicable,
          security: notApplicable,
        },
      }],
    })
    await ctx.engineeringControlPlane.whenReady()
    const adapterFiber = await ctx.plugin(SecurityAssuranceControlPlaneProvider)
    const { agent, session, openTurn, claimTurn } = decisionSessionAgent(repository)
    const signal = new AbortController().signal
    const service = ctx.engineeringControlPlane
    const assertWaiting = async (snapshot: ControlPlaneSnapshot) => {
      expect(snapshot.status).toBe('BLOCKED')
      expect(snapshot.writeLease.holderId).toBeUndefined()
      expect(snapshot.assuranceProviderInvocations).toEqual([
        expect.objectContaining({
          descriptor: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR,
          state: 'prepared',
        }),
      ])
      expect(snapshot.assuranceSubjects ?? []).toEqual([])
      expect(developerStarts).toBe(0)
      const assessments = await ctx.securityAssurance.listAssessments(invocation, { schemaVersion: 1, limit: 10 })
      expect(assessments).toMatchObject({ ok: true, value: { assessments: [] } })
    }
    try {
      const started = await service.start(agent, {
        idempotencyKey: 'dual-plugin-design:start',
        objective: 'Change the fixture answer only after the user decides, then obtain Security Assurance',
      }, signal)
      const waiting = await waitForTerminalMission(ctx, agent, started.missionId)
      expect(waiting.blocked?.reason.code).toBe('design_decision_required')
      expect(waiting.designLedger?.decisions).toEqual([
        expect.objectContaining({ decisionId: 'D1', kind: 'user_decision' }),
      ])
      await assertWaiting(waiting)
      const decide = () => service.decide(agent, {
        missionId: started.missionId,
        expectedRevision: waiting.revision,
        resolutions: [{ decisionId: 'D1', optionId: 'A' }],
      }, signal)

      openTurn()
      await expect(decide()).rejects.toMatchObject({ code: 'decision_authority_denied' })
      // A model-written surface message cannot impersonate a claimed human input.
      session.append('user/message', await freshDecisionMessage(waiting, 'D1=A'), { surfaceOp: 'append' })
      await expect(decide()).rejects.toMatchObject({ code: 'decision_authority_denied' })
      openTurn(createUserMessage({
        content: [{ type: 'text', text: 'D1=A' }],
        source: { kind: 'dsh-security-assurance' },
      }))
      claimTurn()
      await expect(decide()).rejects.toMatchObject({ code: 'decision_authority_denied' })
      expect((await service.status(agent, started.missionId, signal)).revision).toBe(waiting.revision)
      await assertWaiting(await service.status(agent, started.missionId, signal))
      await expect(service.resume(agent, {
        missionId: started.missionId,
        expectedRevision: waiting.revision,
      }, signal)).rejects.toMatchObject({ code: 'illegal_transition' })

      if (mutateWhileWaiting) {
        await writeFile(join(repository, 'index.js'), 'export const answer = 44\n', 'utf8')
      }
      const userMessage = await freshDecisionMessage(waiting, 'D1=A')
      const decisionTurn = openTurn(userMessage)
      // Merely queuing the true user's message does not authorize a decision.
      await expect(decide()).rejects.toMatchObject({ code: 'decision_authority_denied' })
      expect(claimTurn()).toEqual([userMessage])
      const decided = await decide()
      if (mutateWhileWaiting) {
        expect(decided.status).toBe('BLOCKED')
        const changed = await service.status(agent, started.missionId, signal)
        expect(changed.blocked?.reason.code).toBe('workspace_changed')
        expect(changed.writeLease.fencingToken).toBe(waiting.writeLease.fencingToken)
        expect(changed.designLedger?.resolutions).toEqual([
          expect.objectContaining({ decisionId: 'D1', authority: expect.objectContaining({ messageId: userMessage.id }) }),
        ])
        await assertWaiting(changed)
        await service.resume(agent, {
          missionId: started.missionId,
          expectedRevision: changed.revision,
          supplementalContext: 'Acknowledge the fixture workspace changed during the design wait.',
        }, signal)
      } else {
        expect(decided.status).toBe('ANALYZING')
      }
      const closure = await waitForTerminalMission(ctx, agent, started.missionId)
      expect(closure.blocked?.reason.code).toBe('design_decision_required')
      expect(closure.writeLease.fencingToken).toBe(waiting.writeLease.fencingToken + 1)
      expect(closure.designLedger?.decisions.at(-1)).toMatchObject({ decisionId: 'D2', kind: 'design_closure' })
      await assertWaiting(closure)
      await expect(service.decide(agent, {
        missionId: started.missionId,
        expectedRevision: closure.revision,
        resolutions: [{ decisionId: 'D2', optionId: 'A' }],
      }, signal)).rejects.toMatchObject({ code: 'decision_authority_denied' })
      const closureMessage = await freshDecisionMessage(closure, 'D2=A')
      const closureTurn = openTurn(closureMessage)
      claimTurn()
      await service.decide(agent, {
        missionId: started.missionId,
        expectedRevision: closure.revision,
        resolutions: [{ decisionId: 'D2', optionId: 'A' }],
      }, signal)
      const approved = await waitForApprovedMission(ctx, agent, started.missionId)
      expect(approved.status).toBe('APPROVED')
      expect(developerStarts).toBe(1)
      expect(approved.writeLease.fencingToken).toBe(closure.writeLease.fencingToken + 1)
      expect(approved.designLedger?.resolutions.map(resolution => ({
        decisionId: resolution.decisionId,
        sessionId: resolution.authority.sessionId,
        messageId: resolution.authority.messageId,
        turn: resolution.authority.turn,
      }))).toEqual([
        { decisionId: 'D1', sessionId: String(session.id), messageId: userMessage.id, turn: decisionTurn },
        { decisionId: 'D2', sessionId: String(session.id), messageId: closureMessage.id, turn: closureTurn },
      ])
      expect(approved.evidence.records.map(record => record.kind)).toContain('design-closure')
      expect(approved.assuranceSubjects).toHaveLength(1)
      const subject = approved.assuranceSubjects?.[0]?.subject
      expect(subject).toMatchObject({
        kind: 'git_worktree',
        branch: approved.repository.branch,
        head: approved.repository.head,
      })
      expect(approved.assuranceProviderInvocations).toEqual([
        expect.objectContaining({ descriptor: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR, state: 'settled' }),
      ])
      const assessments = await ctx.securityAssurance.listAssessments(invocation, { schemaVersion: 1, limit: 10 })
      if (!assessments.ok) throw new Error(`Assessment list failed: ${assessments.error.code}`)
      expect(assessments.value.assessments).toHaveLength(1)
      const assessmentId = assessments.value.assessments[0]?.assessmentId
      if (assessmentId === undefined) throw new Error('The decided Mission produced no Security Assessment')
      await expect(ctx.securityAssurance.getAssessment(invocation, {
        schemaVersion: 1,
        assessmentId,
      })).resolves.toMatchObject({
        ok: true,
        value: {
          state: 'SEALED',
          subject: { kind: 'workspace_change' },

          contract: {
            assessmentMode: 'CHANGE',
            target: {
              kind: 'change',
              baseCommit: approved.repository.head,
              workspaceFingerprint: subject?.workspaceFingerprint,
              producedChangeFingerprint: subject?.producedChangeFingerprint,
              impactCone: 'POLICY_DEFAULT',
            },
          },
        },
      })
    } finally {
      await adapterFiber.dispose()
      await controlPlaneFiber.dispose()
      await hostRepositoryFiber.dispose()
      await securityFiber.dispose()
      disposeScriptedProvider()
      await subagentFiber.dispose()
      await subprocessFiber.dispose()
    }
  }, COMPOSITION_TEST_MS)

  it('blocks when the configured Security Repository is not the Control Plane Mission Repository', async () => {
    const missionRepository = await nodeRepositoryFixture({
      name: 'control-plane-binding-mission-fixture',
      version: '1.0.0',
      type: 'module',
    })
    const securityRepository = await nodeRepositoryFixture({
      name: 'control-plane-binding-wrong-security-fixture',
      version: '1.0.0',
      type: 'module',
    })
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-control-plane-binding-home-'))
    temporaryRoots.push(dshHome)
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }
    const ctx = new Context()
    const subprocessFiber = await ctx.plugin(LocalSubprocessRuntime)
    const subagentFiber = await ctx.plugin(ScriptedSubagentRuntime)
    const disposeScriptedProvider = registerScriptedEngineeringProvider(ctx)
    const securityFiber = await ctx.plugin(SecurityAssuranceService, { dshHome })
    await ctx.securityAssurance.whenReady()
    const invocation = referenceHostInvocation(ctx.securityAssurance)
    const registered = await ctx.securityAssurance.registerRepository(invocation, {
      schemaVersion: 1,
      contractVersion: 1 as const,
      idempotencyKey: 'control-plane-repository-binding-register-1',
      root: securityRepository,
      displayName: 'Wrong Security Repository binding fixture',
      bindings: {
        policyId: 'security/node-package-lifecycle',
        assessmentProfileId: 'security/standard',
        evidenceProtectionId: 'evidence/local-protected',
        dataEgressPolicyId: 'egress/deny-by-default',
        platform,
        deliveryDestinationIds: [],
      },
    })
    if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)
    const controlPlaneFiber = await ctx.plugin(
      EngineeringControlPlane,
      controlPlaneConfig(missionRepository, dshHome, registered.value.repositoryId),
    )
    await ctx.engineeringControlPlane.whenReady()
    const adapterFiber = await ctx.plugin(SecurityAssuranceControlPlaneProvider)

    try {
      const agent = {
        id: 'agent-security-control-plane-repository-binding-fixture',
        session: { header: { cwd: missionRepository } },
      } as unknown as Agent
      const receipt = await ctx.engineeringControlPlane.start(agent, {
        idempotencyKey: 'security-control-plane-provider:repository-binding:1',
        objective: 'Reject Security Evidence produced for a different registered Repository',
      }, new AbortController().signal)
      const snapshot = await waitForTerminalMission(ctx, agent, receipt.missionId)

      expect(snapshot).toMatchObject({
        status: 'BLOCKED',
        assuranceProviderInvocations: [{
          state: 'external_failed',
          failure: {
            schemaVersion: 1,
            reason: 'failed',
            code: 'repository_binding_mismatch',
          },
        }],
        assuranceAssessments: [{
          outcome: 'indeterminate',
          reasonCodes: ['external_assessment_failed'],
        }],
        gate: {
          kind: 'blocked',
          reasons: [{
            code: 'assurance_indeterminate',
            source: `external-provider:${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId}@${SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerVersion}`,
          }],
        },
      })
    } finally {
      await adapterFiber.dispose()
      await controlPlaneFiber.dispose()
      await securityFiber.dispose()
      disposeScriptedProvider()
      await subagentFiber.dispose()
      await subprocessFiber.dispose()
    }
  }, COMPOSITION_TEST_MS)

  it('starts a new Security Assessment only after explicit Assurance Retry', async () => {
    const repository = await nodeRepositoryFixture({
      name: 'security-assurance-retry-control-plane-fixture',
      version: '1.0.0',
      type: 'module',
    }, 150)
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-control-plane-assurance-retry-home-'))
    temporaryRoots.push(dshHome)
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }
    const ctx = new Context()
    const subprocessFiber = await ctx.plugin(LocalSubprocessRuntime)
    const subagentFiber = await ctx.plugin(ScriptedSubagentRuntime)
    const disposeScriptedProvider = registerScriptedEngineeringProvider(ctx)
    const securityFiber = await ctx.plugin(SecurityAssuranceService, { dshHome })
    await ctx.securityAssurance.whenReady()
    const invocation = referenceHostInvocation(ctx.securityAssurance)
    const registered = await ctx.securityAssurance.registerRepository(invocation, {
      schemaVersion: 1,
      contractVersion: 1 as const,
      idempotencyKey: 'control-plane-assurance-retry-register-1',
      root: repository,
      displayName: 'Control Plane Assurance Retry fixture',
      bindings: {
        policyId: 'security/node-package-lifecycle',
        assessmentProfileId: 'security/standard',
        evidenceProtectionId: 'evidence/local-protected',
        dataEgressPolicyId: 'egress/deny-by-default',
        platform,
        deliveryDestinationIds: [],
      },
    })
    if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)
    const controlPlaneFiber = await ctx.plugin(
      EngineeringControlPlane,
      controlPlaneConfig(repository, dshHome, registered.value.repositoryId),
    )
    await ctx.engineeringControlPlane.whenReady()
    const adapterFiber = await ctx.plugin(SecurityAssuranceControlPlaneProvider)
    const assessmentIds: string[] = []
    let resolveFirstAssessment!: (assessmentId: string) => void
    const firstAssessmentStarted = new Promise<string>(resolve => { resolveFirstAssessment = resolve })
    let releaseFirstAssessment!: () => void
    const firstAssessmentHold = new Promise<void>(resolve => { releaseFirstAssessment = resolve })
    const disposeCheckpoint = installControlPlaneCancellationCrashCheckpoint(
      ctx.securityAssurance,
      async event => {
        if (event.name !== 'after_assessment_started') return
        assessmentIds.push(event.assessmentId)
        if (assessmentIds.length !== 1) return
        resolveFirstAssessment(event.assessmentId)
        await firstAssessmentHold
      },
    )

    try {
      const agent = {
        id: 'agent-security-control-plane-assurance-retry-fixture',
        session: { header: { cwd: repository } },
      } as unknown as Agent
      const receipt = await ctx.engineeringControlPlane.start(agent, {
        idempotencyKey: 'security-control-plane-provider:assurance-retry:1',
        objective: 'Retry one canceled Security Assessment without rewriting its history',
      }, new AbortController().signal)
      await waitForProviderInvocation(ctx, agent, receipt.missionId, ['begun'])
      const firstAssessmentId = await Promise.race([
        firstAssessmentStarted,
        new Promise<never>((_resolve, reject) => {
          setTimeout(() => reject(new Error('First Security Assessment did not start')), 15_000)
        }),
      ])
      let firstAssessment = await ctx.securityAssurance.getAssessment(invocation, {
        schemaVersion: 1,
        assessmentId: firstAssessmentId as never,
      })
      const runningDeadline = Date.now() + 5_000
      while (firstAssessment.ok && firstAssessment.value.state === 'CREATED' && Date.now() < runningDeadline) {
        await new Promise(resolve => setTimeout(resolve, 10))
        firstAssessment = await ctx.securityAssurance.getAssessment(invocation, {
          schemaVersion: 1,
          assessmentId: firstAssessmentId as never,
        })
      }
      if (!firstAssessment.ok || firstAssessment.value.state !== 'RUNNING') {
        throw new Error(`First Security Assessment was not cancellable: ${JSON.stringify(firstAssessment)}`)
      }
      const canceled = await ctx.securityAssurance.cancelAssessment(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        assessmentId: firstAssessment.value.assessmentId,
        expectedAssessmentRevision: firstAssessment.value.assessmentRevision,
        idempotencyKey: 'control-plane-assurance-retry-cancel-1',
        reason: {
          code: 'OPERATOR_REQUEST',
          summary: 'Create a deterministic External Assessment Failure for Assurance Retry conformance.',
        },
      })
      expect(canceled).toMatchObject({ ok: true, value: { acceptedState: 'RUNNING' } })
      releaseFirstAssessment()

      const blocked = await waitForTerminalMission(ctx, agent, receipt.missionId)
      expect(blocked).toMatchObject({
        status: 'BLOCKED',
        assuranceProviderInvocations: [{
          state: 'external_failed',
          failure: { reason: 'canceled', code: 'assessment_canceled' },
        }],
        assuranceResults: [{
          outcome: 'indeterminate',
          reasonCodes: ['external_assessment_canceled'],
        }],
      })
      const failedInvocationId = blocked.assuranceProviderInvocations?.[0]?.invocationId
      if (failedInvocationId === undefined) throw new Error('Failed Control Plane Invocation is missing')

      await ctx.engineeringControlPlane.resume(agent, {
        missionId: blocked.missionId,
        expectedRevision: blocked.revision,
        supplementalContext: 'Start a fresh Security Assessment; do not reuse the canceled Assessment.',
      }, new AbortController().signal)
      const approved = await waitForApprovedMission(ctx, agent, blocked.missionId)
      expect(approved.status).toBe('APPROVED')
      expect(assessmentIds).toHaveLength(2)
      expect(assessmentIds[1]).not.toBe(assessmentIds[0])
      expect(approved.assuranceProviderInvocations).toEqual([
        expect.objectContaining({
          invocationId: failedInvocationId,
          state: 'external_failed',
        }),
        expect.objectContaining({
          replacementForInvocationId: failedInvocationId,
          state: 'settled',
          outcome: expect.objectContaining({ claimedOutcome: 'satisfied' }),
        }),
      ])
      await expect(ctx.securityAssurance.getAssessment(invocation, {
        schemaVersion: 1,
        assessmentId: assessmentIds[0] as never,
      })).resolves.toMatchObject({ ok: true, value: { state: 'CANCELED', verdict: null, seal: null } })
      await expect(ctx.securityAssurance.getAssessment(invocation, {
        schemaVersion: 1,
        assessmentId: assessmentIds[1] as never,
      })).resolves.toMatchObject({ ok: true, value: { state: 'SEALED', verdict: 'SATISFIED' } })
    } finally {
      releaseFirstAssessment()
      disposeCheckpoint()
      await adapterFiber.dispose()
      await controlPlaneFiber.dispose()
      await securityFiber.dispose()
      disposeScriptedProvider()
      await subagentFiber.dispose()
      await subprocessFiber.dispose()
    }
  }, COMPOSITION_TEST_MS)

  it('reconciles one begun invocation across both plugin restarts only after explicit Mission resume', async () => {
    const repository = await nodeRepositoryFixture({
      name: 'safe-recovery-control-plane-fixture',
      version: '1.0.0',
      type: 'module',
    }, 250)
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-control-plane-recovery-home-'))
    temporaryRoots.push(dshHome)
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }
    const agent = {
      id: 'agent-security-control-plane-recovery-fixture',
      session: { header: { cwd: repository } },
    } as unknown as Agent
    const missionRequest = {
      idempotencyKey: 'security-control-plane-provider:recovery:1',
      objective: 'Recover the exact Security Assessment after both plugin hosts restart',
    }

    const firstContext = new Context()
    const firstSubprocessFiber = await firstContext.plugin(LocalSubprocessRuntime)
    const firstSubagentFiber = await firstContext.plugin(ScriptedSubagentRuntime)
    const disposeFirstScriptedProvider = registerScriptedEngineeringProvider(firstContext)
    const firstSecurityFiber = await firstContext.plugin(SecurityAssuranceService, { dshHome })
    await firstContext.securityAssurance.whenReady()
    const firstInvocation = referenceHostInvocation(firstContext.securityAssurance)
    const registered = await firstContext.securityAssurance.registerRepository(firstInvocation, {
      schemaVersion: 1,
      contractVersion: 1 as const,
      idempotencyKey: 'control-plane-recovery-register-1',
      root: repository,
      displayName: 'Control Plane recovery fixture',
      bindings: {
        policyId: 'security/node-package-lifecycle',
        assessmentProfileId: 'security/standard',
        evidenceProtectionId: 'evidence/local-protected',
        dataEgressPolicyId: 'egress/deny-by-default',
        platform,
        deliveryDestinationIds: [],
      },
    })
    if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)
    const firstControlPlaneFiber = await firstContext.plugin(
      EngineeringControlPlane,
      controlPlaneConfig(repository, dshHome, registered.value.repositoryId),
    )
    await firstContext.engineeringControlPlane.whenReady()
    const firstAdapterFiber = await firstContext.plugin(SecurityAssuranceControlPlaneProvider)
    let resolveAnalyzerStarted!: (assessmentId: string) => void
    const analyzerStarted = new Promise<string>(resolve => { resolveAnalyzerStarted = resolve })
    const disposeBlockingAnalyzer = registerCancellationFixtureAnalyzer(
      firstContext,
      resolveAnalyzerStarted,
    )

    let missionId: string
    try {
      const receipt = await firstContext.engineeringControlPlane.start(
        agent,
        missionRequest,
        new AbortController().signal,
      )
      missionId = receipt.missionId
      const begun = await waitForProviderInvocation(firstContext, agent, missionId, ['begun'])
      expect(begun.assuranceProviderInvocations).toEqual([expect.objectContaining({
        descriptor: SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR,
        state: 'begun',
      })])
      const firstAssessmentId = await Promise.race([
        analyzerStarted,
        new Promise<never>((_resolve, reject) => {
          setTimeout(() => reject(new Error('Blocking Security Analyzer was not invoked')), 15_000)
        }),
      ])
      await expect(firstContext.securityAssurance.getAssessment(firstInvocation, {
        schemaVersion: 1,
        assessmentId: firstAssessmentId as never,
      })).resolves.toMatchObject({ ok: true, value: { state: 'RUNNING' } })
    } finally {
      await firstAdapterFiber.dispose()
      await firstControlPlaneFiber.dispose()
      disposeBlockingAnalyzer()
      await firstSecurityFiber.dispose()
      disposeFirstScriptedProvider()
      await firstSubagentFiber.dispose()
      await firstSubprocessFiber.dispose()
    }

    const restartedContext = new Context()
    const restartedSubprocessFiber = await restartedContext.plugin(LocalSubprocessRuntime)
    const restartedSubagentFiber = await restartedContext.plugin(ScriptedSubagentRuntime)
    const disposeRestartedScriptedProvider = registerScriptedEngineeringProvider(restartedContext)
    const restartedSecurityFiber = await restartedContext.plugin(SecurityAssuranceService, { dshHome })
    await restartedContext.securityAssurance.whenReady()
    const restartedControlPlaneFiber = await restartedContext.plugin(
      EngineeringControlPlane,
      controlPlaneConfig(repository, dshHome, registered.value.repositoryId),
    )
    await restartedContext.engineeringControlPlane.whenReady()
    const restartedAdapterFiber = await restartedContext.plugin(SecurityAssuranceControlPlaneProvider)
    // Recovery must recompose the frozen Analyzer descriptor exactly; only the
    // new process-local factory behavior changes so the interrupted work can finish.
    const disposeRestartedAnalyzer = registerCancellationFixtureAnalyzer(
      restartedContext,
      () => {},
      'COMPLETE',
    )

    try {
      const recovered = await restartedContext.engineeringControlPlane.status(
        agent,
        missionId!,
        new AbortController().signal,
      )
      expect(recovered).toMatchObject({
        status: 'BLOCKED',
        blocked: { reason: { code: 'host_restarted' } },
        assuranceProviderInvocations: [{ state: 'begun' }],
      })

      await restartedContext.engineeringControlPlane.resume(agent, {
        missionId: missionId!,
        expectedRevision: recovered.revision,
        supplementalContext: 'Explicitly reconcile the exact Security Assessment and Provider invocation.',
      }, new AbortController().signal)
      const approved = await waitForApprovedMission(restartedContext, agent, missionId!)

      expect(approved).toMatchObject({
        status: 'APPROVED',
        assuranceProviderInvocations: [{
          state: 'settled',
          outcome: { kind: 'sealed_submission', claimedOutcome: 'satisfied' },
        }],
        assuranceAssessments: [{ outcome: 'satisfied', reasonCodes: ['eligible_submission'] }],
        assuranceResults: [{ outcome: 'satisfied' }],
        gate: { kind: 'approved', reasons: [] },
      })
    } finally {
      await restartedAdapterFiber.dispose()
      await restartedControlPlaneFiber.dispose()
      disposeRestartedAnalyzer()
      await restartedSecurityFiber.dispose()
      disposeRestartedScriptedProvider()
      await restartedSubagentFiber.dispose()
      await restartedSubprocessFiber.dispose()
    }
  }, COMPOSITION_TEST_MS)

  it('propagates explicit Mission cancellation to the active Security Assessment', async () => {
    const repository = await nodeRepositoryFixture({
      name: 'cancel-active-control-plane-fixture',
      version: '1.0.0',
      type: 'module',
    })
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-control-plane-cancel-home-'))
    temporaryRoots.push(dshHome)
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }
    const ctx = new Context()
    const subprocessFiber = await ctx.plugin(LocalSubprocessRuntime)
    const subagentFiber = await ctx.plugin(ScriptedSubagentRuntime)
    const disposeScriptedProvider = registerScriptedEngineeringProvider(ctx)
    const securityFiber = await ctx.plugin(SecurityAssuranceService, { dshHome })
    await ctx.securityAssurance.whenReady()
    let resolveAnalyzerStarted!: (assessmentId: string) => void
    const analyzerStarted = new Promise<string>(resolve => { resolveAnalyzerStarted = resolve })
    const disposeBlockingAnalyzer = registerCancellationFixtureAnalyzer(ctx, resolveAnalyzerStarted)
    const invocation = referenceHostInvocation(ctx.securityAssurance)
    const registered = await ctx.securityAssurance.registerRepository(invocation, {
      schemaVersion: 1,
      contractVersion: 1 as const,
      idempotencyKey: 'control-plane-cancel-register-1',
      root: repository,
      displayName: 'Control Plane cancellation fixture',
      bindings: {
        policyId: 'security/node-package-lifecycle',
        assessmentProfileId: 'security/standard',
        evidenceProtectionId: 'evidence/local-protected',
        dataEgressPolicyId: 'egress/deny-by-default',
        platform,
        deliveryDestinationIds: [],
      },
    })
    if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)
    const controlPlaneFiber = await ctx.plugin(
      EngineeringControlPlane,
      controlPlaneConfig(repository, dshHome, registered.value.repositoryId),
    )
    await ctx.engineeringControlPlane.whenReady()
    const adapterFiber = await ctx.plugin(SecurityAssuranceControlPlaneProvider)

    try {
      const agent = {
        id: 'agent-security-control-plane-cancel-fixture',
        session: { header: { cwd: repository } },
      } as unknown as Agent
      const receipt = await ctx.engineeringControlPlane.start(agent, {
        idempotencyKey: 'security-control-plane-provider:cancel:1',
        objective: 'Cancel the active external Security Assessment with the Mission',
      }, new AbortController().signal)
      await waitForProviderInvocation(ctx, agent, receipt.missionId, ['begun'])
      const activeAssessmentId = await Promise.race([
        analyzerStarted,
        new Promise<never>((_resolve, reject) => {
          setTimeout(() => reject(new Error('Blocking Security Analyzer was not invoked')), 15_000)
        }),
      ])
      await expect(ctx.securityAssurance.getAssessment(invocation, {
        schemaVersion: 1,
        assessmentId: activeAssessmentId as never,
      })).resolves.toMatchObject({ ok: true, value: { state: 'RUNNING' } })
      const active = await ctx.engineeringControlPlane.status(
        agent,
        receipt.missionId,
        new AbortController().signal,
      )
      expect(active.assuranceProviderInvocations?.[0]?.state).toBe('begun')

      const rebound = await ctx.securityAssurance.updateRepository(invocation, {
        schemaVersion: 1,
        contractVersion: 1 as const,
        idempotencyKey: 'control-plane-cancel-rebind-1',
        repositoryId: registered.value.repositoryId,
        expectedRepositoryRevision: 1,
        bindings: {
          policyId: 'security/node-package-lifecycle',
          assessmentProfileId: 'security/strict-after-start',
          evidenceProtectionId: 'evidence/local-protected',
          dataEgressPolicyId: 'egress/deny-by-default',
          platform,
          deliveryDestinationIds: [],
        },
      })
      expect(rebound).toMatchObject({
        ok: true,
        value: { repositoryRevision: 2 },
      })

      try {
        await cancelMissionAtLatestRevision(
          ctx,
          agent,
          active.missionId,
          'The owning user explicitly canceled the Mission.',
        )
      } catch (error) {
        const failed = await ctx.engineeringControlPlane.status(
          agent,
          active.missionId,
          new AbortController().signal,
        )
        throw new Error(`Mission cancellation failed from ${JSON.stringify(failed.blocked)}: ${String(error)}`)
      }
      const canceledMission = await ctx.engineeringControlPlane.status(
        agent,
        active.missionId,
        new AbortController().signal,
      )
      expect(canceledMission.status).toBe('CANCELLED')
      const terminated = canceledMission.assuranceProviderInvocations?.[0]
      expect(terminated).toMatchObject({
        state: 'terminated',
        outcome: {
          kind: 'external_assessment_canceled',
          externalAssessmentId: activeAssessmentId,
        },
      })
      if (terminated?.state !== 'terminated' || !('externalAssessmentId' in terminated.outcome)) {
        throw new Error('Control Plane did not retain the canceled external Assessment identity')
      }
      await expect(ctx.securityAssurance.getAssessment(invocation, {
        schemaVersion: 1,
        assessmentId: terminated.outcome.externalAssessmentId as never,
      })).resolves.toMatchObject({
        ok: true,
        value: {
          assessmentId: terminated.outcome.externalAssessmentId,
          state: 'CANCELED',
          verdict: null,
          seal: null,
        },
      })
    } finally {
      await adapterFiber.dispose()
      await controlPlaneFiber.dispose()
      disposeBlockingAnalyzer()
      await securityFiber.dispose()
      disposeScriptedProvider()
      await subagentFiber.dispose()
      await subprocessFiber.dispose()
    }
  }, COMPOSITION_TEST_MS)

  it('reconciles the same canceled Security Assessment after interruption before Provider termination', async () => {
    const repository = await nodeRepositoryFixture({
      name: 'cancel-recovery-control-plane-fixture',
      version: '1.0.0',
      type: 'module',
    }, 150)
    const dshHome = await mkdtemp(join(tmpdir(), 'dsh-security-control-plane-cancel-recovery-home-'))
    temporaryRoots.push(dshHome)
    const platform = process.platform
    if (platform !== 'win32' && platform !== 'linux' && platform !== 'darwin') {
      throw new Error(`unsupported test platform: ${platform}`)
    }
    const agent = {
      id: 'agent-security-control-plane-cancel-recovery-fixture',
      session: { header: { cwd: repository } },
    } as unknown as Agent

    const firstContext = new Context()
    const firstSubprocessFiber = await firstContext.plugin(LocalSubprocessRuntime)
    const firstSubagentFiber = await firstContext.plugin(ScriptedSubagentRuntime)
    const disposeFirstScriptedProvider = registerScriptedEngineeringProvider(firstContext)
    const firstSecurityFiber = await firstContext.plugin(SecurityAssuranceService, { dshHome })
    await firstContext.securityAssurance.whenReady()
    const firstInvocation = referenceHostInvocation(firstContext.securityAssurance)
    const registered = await firstContext.securityAssurance.registerRepository(firstInvocation, {
      schemaVersion: 1,
      contractVersion: 1 as const,
      idempotencyKey: 'control-plane-cancel-recovery-register-1',
      root: repository,
      displayName: 'Control Plane cancellation recovery fixture',
      bindings: {
        policyId: 'security/node-package-lifecycle',
        assessmentProfileId: 'security/standard',
        evidenceProtectionId: 'evidence/local-protected',
        dataEgressPolicyId: 'egress/deny-by-default',
        platform,
        deliveryDestinationIds: [],
      },
    })
    if (!registered.ok) throw new Error(`registration failed: ${registered.error.code}`)
    const firstControlPlaneFiber = await firstContext.plugin(
      EngineeringControlPlane,
      controlPlaneConfig(repository, dshHome, registered.value.repositoryId),
    )
    await firstContext.engineeringControlPlane.whenReady()
    const firstAdapterFiber = await firstContext.plugin(SecurityAssuranceControlPlaneProvider)
    let resolveAssessmentStarted!: (assessmentId: string) => void
    const assessmentStarted = new Promise<string>(resolve => { resolveAssessmentStarted = resolve })
    let resolveAnalyzerStarted!: (assessmentId: string) => void
    const analyzerStarted = new Promise<string>(resolve => { resolveAnalyzerStarted = resolve })
    const disposeBlockingAnalyzer = registerCancellationFixtureAnalyzer(
      firstContext,
      resolveAnalyzerStarted,
    )
    let interruptedAssessmentId: string | undefined
    const disposeCheckpoint = installControlPlaneCancellationCrashCheckpoint(
      firstContext.securityAssurance,
      event => {
        if (event.name === 'after_assessment_started') {
          resolveAssessmentStarted(event.assessmentId)
          return
        }
        interruptedAssessmentId = event.assessmentId
        throw new Error('Simulated host interruption after Security cancellation committed')
      },
    )

    let missionId: string
    try {
      const receipt = await firstContext.engineeringControlPlane.start(agent, {
        idempotencyKey: 'security-control-plane-provider:cancel-recovery:1',
        objective: 'Recover the same canceled Security Assessment after host interruption',
      }, new AbortController().signal)
      missionId = receipt.missionId
      await waitForProviderInvocation(firstContext, agent, missionId, ['begun'])
      const startedAssessmentId = await Promise.race([
        assessmentStarted,
        new Promise<never>((_resolve, reject) => {
          setTimeout(() => reject(new Error('Security Assessment did not reach the start checkpoint')), 15_000)
        }),
      ])
      const runningAssessmentId = await Promise.race([
        analyzerStarted,
        new Promise<never>((_resolve, reject) => {
          setTimeout(() => reject(new Error('Blocking Security Analyzer was not invoked')), 15_000)
        }),
      ])
      expect(runningAssessmentId).toBe(startedAssessmentId)
      await expect(firstContext.securityAssurance.getAssessment(firstInvocation, {
        schemaVersion: 1,
        assessmentId: startedAssessmentId as never,
      })).resolves.toMatchObject({ ok: true, value: { state: 'RUNNING' } })

      await expect(cancelMissionAtLatestRevision(
        firstContext,
        agent,
        missionId,
        'Interrupt this host after the external cancellation commit.',
      )).rejects.toThrow(
        'Simulated host interruption after Security cancellation committed',
      )
      const quarantined = await firstContext.engineeringControlPlane.status(
        agent,
        missionId,
        new AbortController().signal,
      )
      expect(quarantined).toMatchObject({
        status: 'BLOCKED',
        blocked: { reason: { code: 'evidence_incomplete' } },
        assuranceProviderInvocations: [{ state: 'begun' }],
      })
      expect(interruptedAssessmentId).toEqual(expect.any(String))
      expect(interruptedAssessmentId).toBe(startedAssessmentId)
      await expect(firstContext.securityAssurance.getAssessment(firstInvocation, {
        schemaVersion: 1,
        assessmentId: interruptedAssessmentId as never,
      })).resolves.toMatchObject({
        ok: true,
        value: { state: 'CANCELED', verdict: null, seal: null },
      })
    } finally {
      disposeCheckpoint()
      await firstAdapterFiber.dispose()
      await firstControlPlaneFiber.dispose()
      disposeBlockingAnalyzer()
      await firstSecurityFiber.dispose()
      disposeFirstScriptedProvider()
      await firstSubagentFiber.dispose()
      await firstSubprocessFiber.dispose()
    }

    const restartedContext = new Context()
    const restartedSubprocessFiber = await restartedContext.plugin(LocalSubprocessRuntime)
    const restartedSubagentFiber = await restartedContext.plugin(ScriptedSubagentRuntime)
    const disposeRestartedScriptedProvider = registerScriptedEngineeringProvider(restartedContext)
    const restartedSecurityFiber = await restartedContext.plugin(SecurityAssuranceService, { dshHome })
    await restartedContext.securityAssurance.whenReady()
    const restartedInvocation = referenceHostInvocation(restartedContext.securityAssurance)
    const restartedControlPlaneFiber = await restartedContext.plugin(
      EngineeringControlPlane,
      controlPlaneConfig(repository, dshHome, registered.value.repositoryId),
    )
    await restartedContext.engineeringControlPlane.whenReady()
    const restartedAdapterFiber = await restartedContext.plugin(SecurityAssuranceControlPlaneProvider)

    try {
      const recovered = await restartedContext.engineeringControlPlane.status(
        agent,
        missionId!,
        new AbortController().signal,
      )
      expect(recovered.assuranceProviderInvocations?.[0]?.state).toBe('begun')
      await cancelMissionAtLatestRevision(
        restartedContext,
        agent,
        missionId!,
        'Reconcile the same already canceled Security Assessment.',
      )
      const canceledMission = await restartedContext.engineeringControlPlane.status(
        agent,
        missionId!,
        new AbortController().signal,
      )

      expect(canceledMission).toMatchObject({
        status: 'CANCELLED',
        assuranceProviderInvocations: [{
          state: 'terminated',
          outcome: {
            kind: 'external_assessment_terminal',
            externalAssessmentId: interruptedAssessmentId,
            terminalState: 'canceled',
          },
        }],
      })
      await expect(restartedContext.securityAssurance.getAssessment(restartedInvocation, {
        schemaVersion: 1,
        assessmentId: interruptedAssessmentId as never,
      })).resolves.toMatchObject({
        ok: true,
        value: {
          assessmentId: interruptedAssessmentId,
          state: 'CANCELED',
          verdict: null,
          seal: null,
        },
      })
    } finally {
      await restartedAdapterFiber.dispose()
      await restartedControlPlaneFiber.dispose()
      await restartedSecurityFiber.dispose()
      disposeRestartedScriptedProvider()
      await restartedSubagentFiber.dispose()
      await restartedSubprocessFiber.dispose()
    }
  }, COMPOSITION_TEST_MS)
})
