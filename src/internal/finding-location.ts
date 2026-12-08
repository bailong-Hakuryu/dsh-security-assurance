/**
 * The only repository-derived text a model tool may carry (ADR 0325): a
 * repository-relative path and JSON pointer whose every segment matches a
 * narrow allowlist. Anything else is omitted rather than escaped, so no
 * repository-controlled sentence, markup, or control character reaches the
 * model; the anchor's file digest and the file's content never do.
 */
import type {
  FindingListPageV1,
  FindingSourceAnchorViewV1,
  SecurityInvocation,
} from '../contracts.ts'

/** Where a Finding is, as a model tool may state it. */
export interface ModelFindingLocationV1 {
  readonly path: string
  readonly pointer: string
}

/** Package-private batch location resolver avoiding N+1 sealed bundle re-verification. */
export const RESOLVE_FINDING_LOCATIONS = Symbol(
  'dsh-security-assurance/internal/resolve-finding-locations/v1',
)

const SEGMENT = /^[A-Za-z0-9._-]{1,64}$/u
const MAX_SEGMENTS = 8

function plainSegments(segments: readonly string[]): boolean {
  return segments.length <= MAX_SEGMENTS
    && segments.every(segment => SEGMENT.test(segment) && segment !== '.' && segment !== '..')
}

/** Project one Source Anchor to an allowlisted location, or to nothing. */
export function modelFindingLocation(
  anchor: FindingSourceAnchorViewV1 | undefined,
): ModelFindingLocationV1 | undefined {
  if (anchor === undefined || anchor.locator.kind !== 'JSON_POINTER') return undefined
  const path = anchor.path
  const pointer = anchor.locator.value
  if (typeof path !== 'string' || typeof pointer !== 'string') return undefined
  if (!plainSegments(path.split('/'))) return undefined
  if (pointer !== '' && (!pointer.startsWith('/') || !plainSegments(pointer.slice(1).split('/')))) return undefined
  return { path, pointer }
}

type FindingLocationBatchResolver = (
  invocation: SecurityInvocation,
  page: FindingListPageV1,
  signal?: AbortSignal,
) => Promise<ReadonlyMap<string, ModelFindingLocationV1>>

/** Resolve allowlisted locations for a Finding page with a single verified bundle read. */
export function resolveFindingLocations(
  service: object,
  invocation: SecurityInvocation,
  page: FindingListPageV1,
  signal?: AbortSignal,
): Promise<ReadonlyMap<string, ModelFindingLocationV1>> | undefined {
  const resolver = Reflect.get(service, RESOLVE_FINDING_LOCATIONS) as unknown
  if (typeof resolver !== 'function') return undefined
  return (resolver as FindingLocationBatchResolver)(invocation, page, signal)
}
