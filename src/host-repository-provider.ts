import { createHash } from 'node:crypto'
import { realpath, stat } from 'node:fs/promises'
import { Context, Service } from '@deepseek-ai/cordis'
import Schema from '@deepseek-ai/schemastery'
import z from 'zod'
import type {
  RepositoryBindingsV1,
  RepositoryId,
  RepositorySnapshotV1,
  RepositoryState,
} from './contracts.ts'
import { repositoryBindingsV1Schema } from './contracts.ts'
import {
  createTrustedCallerChannel,
  recordHostRepositoryBootstrap,
  resolveHostRepositoryByCanonicalRoot,
  resolveTrustedInvocation,
} from './internal/authority.ts'
import { deepFreeze } from './internal/freeze.ts'
import type { SecurityAssuranceService } from './index.ts'

const bindingIdSchema = z.string().regex(/^[a-z0-9][a-z0-9._/-]{0,127}$/i)

/** One Host-owned Repository registration applied during Cordis composition. */
export interface HostRepositoryRegistrationV1 {
  readonly schemaVersion: 1
  readonly bindingId: string
  readonly idempotencyKey?: string | undefined
  readonly root: string
  readonly displayName: string
  readonly bindings: RepositoryBindingsV1
}

const hostRepositoryRegistrationV1Schema: z.ZodType<HostRepositoryRegistrationV1> = z.strictObject({
  schemaVersion: z.literal(1),
  bindingId: bindingIdSchema,
  idempotencyKey: z.string().min(1).max(128).regex(/^[a-zA-Z0-9._:-]+$/).optional(),
  root: z.string().min(1).max(4096),
  displayName: z.string().trim().min(1).max(128),
  bindings: repositoryBindingsV1Schema,
})

/** Host composition configuration for Repository registration. */
export interface Config {
  readonly repositories: readonly HostRepositoryRegistrationV1[]
}

/** Harness/Cordis Schemastery configuration schema for Loader validation. */
export const Config: Schema<Config> = Schema.object({
  repositories: Schema.array(Schema.object({
    schemaVersion: Schema.const(1).required(),
    bindingId: Schema.string().required(),
    idempotencyKey: Schema.string(),
    root: Schema.string().required(),
    displayName: Schema.string().required(),
    bindings: Schema.object({
      policyId: Schema.string().required(),
      assessmentProfileId: Schema.string().required(),
      evidenceProtectionId: Schema.string().required(),
      dataEgressPolicyId: Schema.string().required(),
      platform: Schema.union(['win32', 'linux', 'darwin'] as const).required(),
      deliveryDestinationIds: Schema.array(Schema.string()).required(),
    }).required(),
  })).required(),
}) as unknown as Schema<Config>

const configSchema: z.ZodType<Config> = z.strictObject({
  repositories: z.array(hostRepositoryRegistrationV1Schema).min(1).max(64),
})

/** Path-free result that another trusted Host plugin may bind into its own configuration. */
export interface HostRepositoryBindingV1 {
  readonly schemaVersion: 1
  readonly bindingId: string
  readonly repositoryId: RepositoryId
  readonly repositoryRevision: number
  readonly state: RepositoryState
}

declare module '@deepseek-ai/cordis' {
  interface Context {
    securityAssuranceHostRepositories: SecurityAssuranceHostRepositoryProvider
  }
}

function sameBindings(left: RepositoryBindingsV1, right: RepositoryBindingsV1): boolean {
  return left.policyId === right.policyId
    && left.assessmentProfileId === right.assessmentProfileId
    && left.evidenceProtectionId === right.evidenceProtectionId
    && left.dataEgressPolicyId === right.dataEgressPolicyId
    && left.platform === right.platform
    && left.deliveryDestinationIds.length === right.deliveryDestinationIds.length
    && left.deliveryDestinationIds.every((id, index) => id === right.deliveryDestinationIds[index])
}

/**
 * Trusted Host Adapter that registers configured roots through the root Security Service.
 * It exposes only path-free registration bindings and never returns a Security Invocation.
 */
export class SecurityAssuranceHostRepositoryProvider extends Service {
  static inject = ['securityAssurance']
  static readonly Config = Config

  private readonly ready: Promise<void>
  private readonly resolved = new Map<string, HostRepositoryBindingV1>()
  private disposed = false

  constructor(ctx: Context, config: Config) {
    super(ctx, 'securityAssuranceHostRepositories')
    this.ready = this.initialize(ctx.securityAssurance, config)
    void this.ready.catch(() => {})
    const clearBootstrap = recordHostRepositoryBootstrap(ctx.securityAssurance, this.ready)
    ctx.effect(async () => {
      await this.ready
      return () => {
        this.disposed = true
        this.resolved.clear()
        clearBootstrap()
      }
    }, 'Security Assurance Host Repository Provider teardown')
  }

  /** Settle every configured Host registration before dependent entries become usable. */
  async whenReady(): Promise<void> {
    await this.ready
  }

  /** Resolve one configured binding after every Host registration has settled. */
  async resolve(bindingId: string): Promise<HostRepositoryBindingV1 | undefined> {
    if (!bindingIdSchema.safeParse(bindingId).success) {
      throw new TypeError('Host Repository binding identity is invalid')
    }
    await this.ready
    if (this.disposed) throw new Error('Security Assurance Host Repository Provider is disposing')
    return this.resolved.get(bindingId)
  }

  /** List every configured binding after registration has settled; path-free like resolve. */
  async bindings(): Promise<readonly HostRepositoryBindingV1[]> {
    await this.ready
    if (this.disposed) throw new Error('Security Assurance Host Repository Provider is disposing')
    return [...this.resolved.values()]
  }

  private async initialize(service: SecurityAssuranceService, config: Config): Promise<void> {
    const parsed = configSchema.safeParse(config)
    if (!parsed.success) throw new TypeError('Host Repository Provider configuration is invalid')
    const bindingIds = new Set<string>()
    for (const registration of parsed.data.repositories) {
      if (bindingIds.has(registration.bindingId)) {
        throw new TypeError(`Host Repository binding '${registration.bindingId}' is duplicated`)
      }
      bindingIds.add(registration.bindingId)
    }

    const invocation = resolveTrustedInvocation(service, createTrustedCallerChannel({
      kind: 'host-operator',
      principalId: 'security-assurance-host-repository-provider',
      permissions: ['repository:admin', 'repository:read'],
      isHostBootstrap: true,
    }))
    for (const registration of parsed.data.repositories) {
      const canonicalRoot = await realpath(registration.root)
      if (!(await stat(canonicalRoot)).isDirectory()) {
        throw new TypeError(`Host Repository binding '${registration.bindingId}' root is not a directory`)
      }
      const idempotencyKey = registration.idempotencyKey
        ?? `host-repository-provider:root:${createHash('sha256').update(canonicalRoot).digest('hex')}`
      const result = await service.registerRepository(invocation, {
        schemaVersion: 1,
        contractVersion: 1,
        idempotencyKey,
        root: canonicalRoot,
        displayName: registration.displayName,
        bindings: registration.bindings,
      })
      if (result.ok) {
        this.resolved.set(registration.bindingId, deepFreeze({
          schemaVersion: 1,
          bindingId: registration.bindingId,
          repositoryId: result.value.repositoryId,
          repositoryRevision: result.value.repositoryRevision,
          state: result.value.acceptedState,
        }))
        continue
      }
      if (result.error.code !== 'CONFLICT' && result.error.code !== 'IDEMPOTENCY_CONFLICT') {
        throw new Error(`Host Repository registration failed with ${result.error.code}`)
      }
      const existing: RepositorySnapshotV1 | undefined = await resolveHostRepositoryByCanonicalRoot(
        service,
        invocation,
        canonicalRoot,
      )
      if (existing === undefined) {
        throw new Error(`Host Repository registration failed with ${result.error.code}`)
      }
      if (existing.state !== 'ENABLED') {
        throw new Error(`Host Repository '${registration.bindingId}' is disabled and cannot be reconciled automatically`)
      }
      if (
        existing.displayName === registration.displayName
        && sameBindings(existing.bindings, registration.bindings)
      ) {
        this.resolved.set(registration.bindingId, deepFreeze({
          schemaVersion: 1,
          bindingId: registration.bindingId,
          repositoryId: existing.repositoryId,
          repositoryRevision: existing.repositoryRevision,
          state: existing.state,
        }))
        continue
      }
      const reconcileDigest = createHash('sha256')
        .update(JSON.stringify({
          repositoryId: existing.repositoryId,
          expectedRepositoryRevision: existing.repositoryRevision,
          displayName: registration.displayName,
          bindings: registration.bindings,
        }))
        .digest('hex')
      const updated = await service.updateRepository(invocation, {
        schemaVersion: 1,
        contractVersion: 1,
        idempotencyKey: `host-repository-provider:reconcile:${reconcileDigest}`,
        repositoryId: existing.repositoryId,
        expectedRepositoryRevision: existing.repositoryRevision,
        displayName: registration.displayName,
        bindings: registration.bindings,
      })
      if (!updated.ok) {
        throw new Error(`Host Repository reconciliation failed with ${updated.error.code}`)
      }
      this.resolved.set(registration.bindingId, deepFreeze({
        schemaVersion: 1,
        bindingId: registration.bindingId,
        repositoryId: updated.value.repositoryId,
        repositoryRevision: updated.value.repositoryRevision,
        state: updated.value.acceptedState,
      }))
    }
  }
}

export const name = 'security-assurance-host-repository-provider'
export const inject = ['securityAssurance']

/** Mount the Service and fence Loader activation on durable Repository registration. */
export async function apply(ctx: Context, config: Config): Promise<void> {
  const provider = new SecurityAssuranceHostRepositoryProvider(ctx, config)
  await provider.whenReady()
}

export default { name, inject, Config, apply }
