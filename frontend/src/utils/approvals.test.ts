import { describe, expect, it } from "vitest";
import type { TaskEvent } from "../types/api";
import {
  applyApprovalEvent,
  extractPendingApprovals,
  findLatestPendingApproval,
} from "./approvals";

function makeEvent(
  event: string,
  payload: Record<string, unknown> = {},
  taskId = "task_1",
): TaskEvent {
  return {
    event,
    task_id: taskId,
    timestamp: "2026-12-13T00:00:00Z",
    payload,
  };
}

describe("approvals event helpers", () => {
  it("tracks, updates, closes, and re-opens approval requests in order", () => {
    const events: TaskEvent[] = [
      makeEvent("approval_required", { request_hash: "h1", command: "ls" }),
      makeEvent("approval_required", { request_hash: "h2", command: "id" }),
      makeEvent("approval_closed", { request_hash: "h1" }),
      // Re-requesting the same request_hash after close must become pending again.
      makeEvent("approval_required", { request_hash: "h1", command: "ls -la" }),
    ];

    const pending = extractPendingApprovals(events);
    expect(pending).toHaveLength(2);
    expect(pending.map((item) => item.requestHash)).toEqual(["h2", "h1"]);
    expect(findLatestPendingApproval(events)?.payload.command).toBe("ls -la");
  });

  it("updates an existing pending entry in place without duplicating", () => {
    const first = applyApprovalEvent([], makeEvent("approval_required", { request_hash: "h1", cmd: "a" }));
    const updated = applyApprovalEvent(
      first,
      makeEvent("approval_required", { request_hash: "h1", cmd: "b" }),
    );
    expect(updated).toHaveLength(1);
    expect(updated[0].payload.cmd).toBe("b");
  });

  it("ignores approval events without request_hash and clears on terminal events", () => {
    const initial = [makeEvent("approval_required", { request_hash: "h1" })];
    const afterMissing = applyApprovalEvent(initial.map((e) => ({
      requestHash: String(e.payload.request_hash),
      payload: e.payload,
    })), makeEvent("approval_required", {}));
    expect(afterMissing).toHaveLength(1);

    for (const terminal of ["task_completed", "task_failed", "task_stopped"] as const) {
      expect(applyApprovalEvent(afterMissing, makeEvent(terminal))).toEqual([]);
    }
    expect(findLatestPendingApproval([makeEvent("status", { msg: "ok" })])).toBeNull();
  });
});
