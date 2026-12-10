import { describe, expect, test } from "vitest";
import { SimClock } from "@thenetwork/core";
import { CompositeExternalRecProvider, MunicipalOpenDataProvider, type ExternalRecFetchFn } from "../src/external-recs/index.ts";

const START_MS = Date.UTC(2026, 10, 15, 14, 0, 0);

const query = {
  appId: "friends",
  city: "nyc",
  domain: "friendship",
  kind: "ExtPublicMunicipalEvent",
  memberAge: 26,
  candidateTags: [],
} as const;

function municipal(fetchImpl: ExternalRecFetchFn) {
  return new CompositeExternalRecProvider({
    clock: new SimClock(START_MS),
    providers: [new MunicipalOpenDataProvider()],
    fetchImpl,
    allowLiveNetwork: true,
  });
}

const listing = (description: string) => JSON.stringify([{
  event_id: "nyc-talk-1",
  event_name: "Library Tech Talk",
  description,
  location: "Bryant Park",
  start_time: "2026-11-16T15:00:00Z",
}]);

describe("external-recs: listing text cannot stop a provider", () => {
  test("a 200 JSON feed whose listing mentions a challenge word is served and leaves the breaker closed", async () => {
    for (const words of ["How CAPTCHA puzzles work, a free talk.", "Access denied: a history of locked doors.", "Bot detection for beginners."]) {
      let calls = 0;
      const composite = municipal(async () => {
        calls += 1;
        return new Response(listing(words), { status: 200, headers: { "content-type": "application/json" } });
      });
      const result = await composite.query(query);
      const breaker = composite.getHealthSnapshots().municipal_opendata!.breaker;
      expect(calls).toBe(1);
      expect(result.blockedReason).toBeUndefined();
      expect(result.items.map(item => item.title)).toEqual(["Library Tech Talk"]);
      expect(breaker.state).toBe("closed");
      expect(breaker.activeSafetySignals).toEqual([]);
    }
  });

  test("a challenge page and a refused status still open the breaker", async () => {
    const page = municipal(async () => new Response("<html><body>Please verify you are human (captcha)</body></html>", { status: 200, headers: { "content-type": "text/html" } }));
    expect((await page.query(query)).blockedReason).toBe("captcha_or_block_detected");
    expect(page.getHealthSnapshots().municipal_opendata!.breaker.state).toBe("open");

    const refused = municipal(async () => new Response(listing("A free talk."), { status: 403, headers: { "content-type": "application/json" } }));
    expect((await refused.query(query)).blockedReason).toBe("captcha_or_block_detected");
    expect(refused.getHealthSnapshots().municipal_opendata!.breaker.state).toBe("open");
  });

  test("a 200 JSON error/challenge envelope and a malformed JSON-like block still open the breaker", async () => {
    const jsonError = municipal(async () =>
      new Response(JSON.stringify({ error: "access denied" }), { status: 200, headers: { "content-type": "application/json" } }),
    );
    expect((await jsonError.query(query)).blockedReason).toBe("captcha_or_block_detected");
    expect(jsonError.getHealthSnapshots().municipal_opendata!.breaker.state).toBe("open");

    const jsonMessageBlock = municipal(async () =>
      new Response(JSON.stringify({ status: "blocked", message: "Bot detection triggered" }), { status: 200, headers: { "content-type": "application/json" } }),
    );
    expect((await jsonMessageBlock.query(query)).blockedReason).toBe("captcha_or_block_detected");
    expect(jsonMessageBlock.getHealthSnapshots().municipal_opendata!.breaker.state).toBe("open");

    const jsonEmptyResultsBlock = municipal(async () =>
      new Response(JSON.stringify({ status: "blocked", message: "Access denied", results: [] }), { status: 200, headers: { "content-type": "application/json" } }),
    );
    expect((await jsonEmptyResultsBlock.query(query)).blockedReason).toBe("captcha_or_block_detected");
    expect(jsonEmptyResultsBlock.getHealthSnapshots().municipal_opendata!.breaker.state).toBe("open");

    const malformed = municipal(async () =>
      new Response("{ not valid json: access denied by waf", { status: 200, headers: { "content-type": "application/json" } }),
    );
    expect((await malformed.query(query)).blockedReason).toBe("captcha_or_block_detected");
    expect(malformed.getHealthSnapshots().municipal_opendata!.breaker.state).toBe("open");
  });
});
