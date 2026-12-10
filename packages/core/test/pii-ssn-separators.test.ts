import { describe, expect, it } from "vitest";
import { scrubTrajectoryValue } from "../src/trajectory/writer.ts";

describe("trajectory PII scrubbing across SSN separator variants", () => {
  it("redacts SSNs separated by spaces, NBSP, narrow NBSP, dots, or dashes in stored trajectories", () => {
    for (const ssn of ["123 45 6789", "123\u00A045\u00A06789", "123\u202F45\u202F6789", "123.45.6789", "123 - 45 - 6789", "123-45-6789", "123-45\u20116789"]) {
      const stored = scrubTrajectoryValue({ request: { messages: [{ role: "user", content: `my social is ${ssn} ok` }] } });
      const text = JSON.stringify(stored.value);
      expect(text).toContain("[REDACTED_SSN]");
      expect(text).not.toContain("6789");
    }
  });

  it("preserves mixed-punctuation currency/year phrases, zips, times, and ISO dates", () => {
    for (const safe of [
      "rent was 950.00 2026 onwards",
      "I live in 10001 and have 3 cats.",
      "Room 204 at 10 30 works, table for 12.",
      "Meet on 2026-12-10 at 14:30.",
    ]) {
      const stored = scrubTrajectoryValue({ request: { messages: [{ role: "user", content: safe }] } });
      expect(JSON.stringify(stored.value)).toContain(safe);
      expect(JSON.stringify(stored.value)).not.toContain("[REDACTED_SSN]");
    }
  });
});
