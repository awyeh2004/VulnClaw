import { describe, expect, it } from "vitest";
import {
  countConstraintViolations,
  formatConstraintSummary,
  formatPhaseLabel,
  formatResumeStrategy,
  formatSeverityLabel,
  formatTaskCommand,
  formatTaskStatus,
  formatTaskTitle,
} from "./taskLabels";

describe("taskLabels formatters", () => {
  it("formats commands, titles, and task statuses with safe fallbacks", () => {
    expect(formatTaskCommand("recon")).toBe("Quick Recon");
    expect(formatTaskCommand(null)).toBe("Scan");
    expect(formatTaskCommand("unknown_cmd")).toBe("Custom Scan");
    expect(formatTaskTitle("scan", "https://example.com")).toBe("Deep Scan - https://example.com");
    expect(formatTaskStatus("running")).toBe("Running");
    expect(formatTaskStatus(undefined)).toBe("Idle");
    expect(formatTaskStatus("weird_state")).toBe("weird_state");
  });

  it("matches exact, partial, and fallback phases/severities/resume strategies", () => {
    expect(formatPhaseLabel("recon")).toBe("Recon");
    expect(formatPhaseLabel("Deep_Scan_Phase")).toBe("Scan");
    expect(formatPhaseLabel("custom_stage")).toBe("custom_stage");

    expect(formatSeverityLabel("high")).toBe("High");
    expect(formatSeverityLabel("CRITICAL-1")).toBe("Critical");
    expect(formatSeverityLabel(null)).toBe("Info");

    expect(formatResumeStrategy("continue_recon")).toBe("Add more recon");
    expect(formatResumeStrategy("verify_findings")).toBe("Review verified findings first");
    expect(formatResumeStrategy("custom_plan")).toBe("custom_plan");
  });

  it("summarizes scope constraints and counts violations cleanly", () => {
    expect(
      formatConstraintSummary({
        allowed_hosts: ["app.example.com"],
        only_port: 8443,
        blocked_paths: ["/logout"],
        allow_actions: ["recon", "scan"],
      }),
    ).toBe("host app.example.com, port 8443, block path /logout, allow Recon, Scan");

    expect(countConstraintViolations([{}, {}], ["v1"], 5)).toBe(2);
    expect(countConstraintViolations([], ["v1"], 5)).toBe(1);
    expect(countConstraintViolations(undefined, undefined, 3)).toBe(3);
  });
});
