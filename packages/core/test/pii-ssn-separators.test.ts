import { describe, expect, it } from "vitest";
import { maskPii } from "../src/pii.ts";
import { scrubTrajectoryValue } from "../src/trajectory/writer.ts";

describe("PII masking before a model call or a stored trajectory", () => {
  it("masks a Social Security Number written with spaces, dots or spaced dashes", () => {
    for (const ssn of ["123 45 6789", "123.45.6789", "123 - 45 - 6789", "123-45-6789", "123-45 6789"]) {
      expect(maskPii(`my social is ${ssn} ok`)).toBe("my social is [REDACTED_SSN] ok");
      const stored = scrubTrajectoryValue({ request: { messages: [{ role: "user", content: `ssn ${ssn}` }] } });
      expect(JSON.stringify(stored.value)).not.toContain("6789");
    }
  });

  it("keeps a 5-digit zip, a time and a short count", () => {
    expect(maskPii("I live in 10001 and have 3 cats.")).toBe("I live in 10001 and have 3 cats.");
    expect(maskPii("Room 204 at 10 30 works, table for 12.")).toBe("Room 204 at 10 30 works, table for 12.");
    expect(maskPii("Meet on 2026-12-10 at 14:30.")).toBe("Meet on 2026-12-10 at 14:30.");
  });
});
