import type { RuntimeHealthCheck } from '../contracts.ts'

/** Runtime state exposed by the public Health snapshot. */
export type HarnessVerificationResult = 'PASS' | 'FAIL' | 'PENDING_INVARIANT'

/** One immutable composition check contributed by the invariant companion. */
export type HarnessVerificationCheck = RuntimeHealthCheck

/** One active, Fiber-owned invariant contribution. */
export interface HarnessVerificationContribution {
  readonly result: Exclude<HarnessVerificationResult, 'PENDING_INVARIANT'>
  readonly checks: readonly HarnessVerificationCheck[]
}

export type HarnessVerificationOwner = object

const verificationOwners = new WeakSet<object>()

/** Create the opaque owner held by the package's invariant companion. */
export function createHarnessVerificationOwner(): HarnessVerificationOwner {
  const owner = Object.freeze(Object.create(null) as object)
  verificationOwners.add(owner)
  return owner
}

export function isHarnessVerificationOwner(value: unknown): value is HarnessVerificationOwner {
  return (typeof value === 'object' && value !== null) || typeof value === 'function'
    ? verificationOwners.has(value)
    : false
}

export type HarnessVerificationReceiver = (
  authority: object,
  owner: HarnessVerificationOwner,
  contribution: HarnessVerificationContribution | undefined,
) => boolean

/**
 * Package-private verification protocol shared across the multi-entry chunk.
 * Non-global symbols and a module-private authority object prevent untrusted
 * plugins from discovering, forging, or revoking Harness verification state.
 */
export const RECEIVE_HARNESS_VERIFICATION = Symbol(
  'dsh-security-assurance:receive-harness-verification:v2',
)

export const HARNESS_VERIFICATION_AUTHORITY: object = Object.freeze(
  Object.create(null) as object,
)
