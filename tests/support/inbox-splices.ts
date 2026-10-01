import type {} from '@deepseek-ai/dsh-agent'
import type { MessageId, UserMessage } from '@deepseek-ai/dsh-llm'
import type { Session, SessionEvent } from '@deepseek-ai/dsh-session'

type InboxTarget = 'next-turn' | 'next-step'

/**
 * Read the Session log on every admitted Harness: `0.1.2-alpha.4` replaced
 * the `events` getter with `snapshotEvents()`.
 */
export function sessionEvents(session: Session): readonly SessionEvent[] {
  const shape = session as unknown as {
    readonly events?: readonly SessionEvent[]
    readonly snapshotEvents?: () => readonly SessionEvent[]
  }
  return typeof shape.snapshotEvents === 'function' ? shape.snapshotEvents() : shape.events ?? []
}

/**
 * Records pending input as the Harness Inbox does: normalized
 * `agent/inbox/spliced` events, the public log contract Decision Authority
 * replays (Control Plane ADR 0097). Harness `0.1.5-rc.3` turned the concrete `Inbox` class
 * into a driver-owned interface, so tests write the same events directly and
 * stay valid on every admitted Harness.
 */
export class FixtureInbox {
  private readonly lists: Record<InboxTarget, UserMessage[]> = { 'next-turn': [], 'next-step': [] }

  constructor(private readonly session: Session) {
    for (const event of sessionEvents(session)) {
      if (event.type !== 'agent/inbox/spliced') continue
      this.lists[event.data.target].splice(event.data.start, event.data.removedCount ?? 0, ...event.data.inserted)
    }
  }

  /** Queue one message at the end of a pending list. */
  append(target: InboxTarget, message: UserMessage): void {
    this.splice(target, this.lists[target].length, 0, [message], false)
  }

  /** Claim every next-step message, then one queued turn when requested, as pure deletions. */
  claim(target: InboxTarget, _turn: number): UserMessage[] {
    const claimed = this.splice('next-step', 0, this.lists['next-step'].length, [], false)
    if (target === 'next-turn') claimed.push(...this.splice('next-turn', 0, 1, [], false))
    return claimed
  }

  /** Replace one pending message in place; the removed version is canceled. */
  replace(messageId: MessageId, message: UserMessage): boolean {
    const location = this.locate(messageId)
    if (location === undefined) return false
    this.splice(location.target, location.index, 1, [message], true)
    return true
  }

  /** Cancel one pending message. */
  remove(messageId: MessageId): boolean {
    const location = this.locate(messageId)
    if (location === undefined) return false
    this.splice(location.target, location.index, 1, [], true)
    return true
  }

  private locate(messageId: MessageId): { readonly target: InboxTarget; readonly index: number } | undefined {
    for (const target of ['next-turn', 'next-step'] as const) {
      const index = this.lists[target].findIndex(message => message.id === messageId)
      if (index >= 0) return { target, index }
    }
    return undefined
  }

  private splice(
    target: InboxTarget,
    start: number,
    deleteCount: number,
    inserted: UserMessage[],
    cancel: boolean,
  ): UserMessage[] {
    const list = this.lists[target]
    const removedCount = Math.min(deleteCount, list.length - start)
    if (removedCount === 0 && inserted.length === 0) return []
    const event = this.session.append('agent/inbox/spliced', {
      target,
      start,
      ...removedCount === 0 ? {} : { removedCount },
      inserted,
      ...cancel && removedCount > 0 ? { outcome: 'canceled' as const } : {},
    })
    return list.splice(start, removedCount, ...event.data.inserted)
  }
}
