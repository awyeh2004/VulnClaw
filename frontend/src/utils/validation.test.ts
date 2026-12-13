import { describe, expect, it } from "vitest";
import { parseOptionalPort } from "./validation";

describe("parseOptionalPort", () => {
  it("returns undefined for empty or whitespace strings", () => {
    expect(parseOptionalPort("")).toBeUndefined();
    expect(parseOptionalPort("   ")).toBeUndefined();
  });

  it("parses valid ports within 1..65535", () => {
    expect(parseOptionalPort("1")).toBe(1);
    expect(parseOptionalPort(" 443 ")).toBe(443);
    expect(parseOptionalPort("65535")).toBe(65535);
  });

  it("rejects out-of-range and non-numeric port values", () => {
    for (const bad of ["0", "65536", "-1", "80.5", "http", "443abc"]) {
      expect(() => parseOptionalPort(bad)).toThrow("Port must be a number between 1 and 65535.");
    }
  });
});
