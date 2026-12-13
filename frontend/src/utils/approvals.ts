import type { TaskEvent } from "../types/api";

export interface PendingApproval {
  requestHash: string;
  payload: Record<string, unknown>;
}

/**
 * Apply one task SSE event to the ordered list of pending approvals.
 *
 * Walking events in order ensures a re-requested ``request_hash`` becomes
 * pending again after an earlier ``approval_closed`` for the same command.
 */
export function applyApprovalEvent(
  current: PendingApproval[],
  event: TaskEvent,
): PendingApproval[] {
  if (
    event.event === "task_completed" ||
    event.event === "task_failed" ||
    event.event === "task_stopped"
  ) {
    return [];
  }
  const requestHash = String(event.payload.request_hash ?? "");
  if (!requestHash) {
    return current;
  }
  if (event.event === "approval_closed") {
    return current.filter((item) => item.requestHash !== requestHash);
  }
  if (event.event === "approval_required") {
    const nextEntry: PendingApproval = {
      requestHash,
      payload: event.payload,
    };
    const index = current.findIndex((item) => item.requestHash === requestHash);
    if (index === -1) {
      return [...current, nextEntry];
    }
    const updated = [...current];
    updated[index] = nextEntry;
    return updated;
  }
  return current;
}

export function extractPendingApprovals(events: TaskEvent[]): PendingApproval[] {
  return events.reduce<PendingApproval[]>(applyApprovalEvent, []);
}

export function findLatestPendingApproval(events: TaskEvent[]): PendingApproval | null {
  const pending = extractPendingApprovals(events);
  return pending.length > 0 ? pending[pending.length - 1] : null;
}
