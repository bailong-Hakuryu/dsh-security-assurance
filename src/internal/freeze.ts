const MAX_FREEZE_DEPTH = 64

/** Recursively freeze one JSON-safe public value before it crosses the Service seam. */
export function deepFreeze<T>(value: T, seen = new WeakSet<object>(), depth = 0): T {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null || Object.isFrozen(value)) {
    return value
  }
  if (depth > MAX_FREEZE_DEPTH) {
    throw new RangeError('deepFreeze exceeds maximum nesting depth')
  }
  if (seen.has(value)) return value
  seen.add(value)
  for (const key of Reflect.ownKeys(value)) {
    deepFreeze((value as Record<PropertyKey, unknown>)[key], seen, depth + 1)
  }
  return Object.freeze(value)
}
