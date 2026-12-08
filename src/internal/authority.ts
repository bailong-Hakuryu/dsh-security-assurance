import type { RepositorySnapshotV1, SecurityInvocation } from '../contracts.ts'

export type SecurityPermission =
  | 'health:read'
  | 'repository:read'
  | 'repository:admin'
  | 'assessment:start'
  | 'assessment:read'
  | 'assessment:resume'
  | 'assessment:cancel'
  | 'evidence:disclose:validation-review'
  | 'assurance-submission:read'
  | 'export:request'
  | 'export:read'
  | 'export:download'
  | 'risk:decide'
  | 'risk:break-glass'
export type SecurityCallerChannelKind = 'harness-session' | 'host-operator' | 'control-plane'

/** Module-private method key shared only across package-owned chunks; never discoverable via Symbol.for. */
export const RESOLVE_TRUSTED_INVOCATION = Symbol(
  'dsh-security-assurance/internal/resolve-trusted-invocation/v1',
)

/** Module-private lookup used only by the Host Repository Provider to reconcile configured roots. */
export const RESOLVE_HOST_REPOSITORY_BY_ROOT = Symbol(
  'dsh-security-assurance/internal/resolve-host-repository-by-root/v1',
)

/**
 * Identity already authenticated by a package-owned trusted channel adapter.
 * The branded value and Resolver are deliberately absent from package exports.
 */
export interface TrustedCallerChannel {
  readonly kind: SecurityCallerChannelKind
  readonly principalId: string
  readonly permissions: readonly SecurityPermission[]
  readonly isHostBootstrap?: boolean | undefined
}

type TrustedCallerChannelInput = {
  readonly kind: SecurityCallerChannelKind
  readonly principalId: string
  readonly permissions: readonly SecurityPermission[]
  readonly isHostBootstrap?: boolean | undefined
}

// Module-private registry shared across the multi-entry package chunk without
// exposing any mutable WeakSet on globalThis.
const trustedChannels = new WeakSet<object>()
const hostRepositoryBootstrapPromises = new WeakMap<object, Promise<void>>()

/** Record the active Host Repository bootstrap settlement promise for invariant observation. */
export function recordHostRepositoryBootstrap(service: object, ready: Promise<void>): () => void {
  void ready.catch(() => {})
  hostRepositoryBootstrapPromises.set(service, ready)
  return () => {
    if (hostRepositoryBootstrapPromises.get(service) === ready) {
      hostRepositoryBootstrapPromises.delete(service)
    }
  }
}

/** Observe the recorded Host Repository bootstrap settlement promise, even if its Fiber rolled back. */
export function getHostRepositoryBootstrap(service: unknown): Promise<void> | undefined {
  if ((typeof service !== 'object' && typeof service !== 'function') || service === null) {
    return undefined
  }
  return hostRepositoryBootstrapPromises.get(service)
}

/** Create a channel capability for package-owned Host/session adapters. */
export function createTrustedCallerChannel(input: TrustedCallerChannelInput): TrustedCallerChannel {
  const channel = Object.freeze({
    kind: input.kind,
    principalId: input.principalId,
    permissions: Object.freeze([...input.permissions]),
    ...input.isHostBootstrap === true ? { isHostBootstrap: true } : {},
  })
  trustedChannels.add(channel)
  return channel
}

export interface ResolvedSecurityAuthority {
  readonly kind: SecurityCallerChannelKind
  readonly principalId: string
  readonly permissions: ReadonlySet<SecurityPermission>
  readonly isHostBootstrap?: boolean | undefined
}

/** Runtime identity registry for opaque, non-copyable Security Invocations. */
export class SecurityAuthorityResolver {
  readonly #issued = new WeakMap<object, ResolvedSecurityAuthority>()

  resolve(channel: TrustedCallerChannel): SecurityInvocation {
    if (
      (typeof channel !== 'object' && typeof channel !== 'function')
      || channel === null
      || !trustedChannels.has(channel)
    ) {
      throw new TypeError('trusted caller channel was not issued by a package-owned adapter')
    }
    if (!/^[a-z0-9][a-z0-9._:-]{0,127}$/i.test(channel.principalId)) {
      throw new TypeError('trusted caller channel has an invalid principal identity')
    }
    const known = new Set<SecurityPermission>([
      'health:read',
      'repository:read',
      'repository:admin',
      'assessment:start',
      'assessment:read',
      'assessment:resume',
      'assessment:cancel',
      'evidence:disclose:validation-review',
      'assurance-submission:read',
      'export:request',
      'export:read',
      'export:download',
      'risk:decide',
      'risk:break-glass',
    ])
    if (
      channel.permissions.length === 0
      || new Set(channel.permissions).size !== channel.permissions.length
      || channel.permissions.some(permission => !known.has(permission))
    ) {
      throw new TypeError('trusted caller channel has invalid permissions')
    }

    const token = Object.freeze(Object.create(null)) as object
    this.#issued.set(token, Object.freeze({
      kind: channel.kind,
      principalId: channel.principalId,
      permissions: new Set(channel.permissions),
      isHostBootstrap: channel.kind === 'host-operator' && channel.isHostBootstrap === true,
    }))
    return token as SecurityInvocation
  }

  authorizes(invocation: unknown, permission: SecurityPermission): boolean {
    if ((typeof invocation !== 'object' && typeof invocation !== 'function') || invocation === null) return false
    return this.#issued.get(invocation)?.permissions.has(permission) ?? false
  }

  authority(invocation: unknown): ResolvedSecurityAuthority | undefined {
    if ((typeof invocation !== 'object' && typeof invocation !== 'function') || invocation === null) return undefined
    return this.#issued.get(invocation)
  }
}

type TrustedInvocationIssuer = (channel: TrustedCallerChannel) => SecurityInvocation
type HostRepositoryRootLookup = (
  invocation: SecurityInvocation,
  canonicalRoot: string,
) => Promise<RepositorySnapshotV1 | undefined>

/** Resolve a capability through the same internal path used by product adapters. */
export function resolveTrustedInvocation(
  owner: object,
  channel: TrustedCallerChannel,
): SecurityInvocation {
  const issue = Reflect.get(owner, RESOLVE_TRUSTED_INVOCATION) as unknown
  if (typeof issue !== 'function') throw new TypeError('security authority resolver is not installed')
  return (issue as TrustedInvocationIssuer)(channel)
}

/** Resolve an existing Host-registered Repository snapshot by canonical root during bootstrap reconciliation. */
export function resolveHostRepositoryByCanonicalRoot(
  owner: object,
  invocation: SecurityInvocation,
  canonicalRoot: string,
): Promise<RepositorySnapshotV1 | undefined> {
  const lookup = Reflect.get(owner, RESOLVE_HOST_REPOSITORY_BY_ROOT) as unknown
  if (typeof lookup !== 'function') {
    throw new TypeError('host repository root lookup is not installed')
  }
  return (lookup as HostRepositoryRootLookup)(invocation, canonicalRoot)
}
