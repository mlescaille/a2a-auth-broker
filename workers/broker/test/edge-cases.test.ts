import { describe, expect, it, vi } from "vitest";

vi.mock("cloudflare:workers", () => ({
  DurableObject: class {},
}));

import brokerWorker from "../src/index.js";
import { discoverEnrolledAgent } from "../src/discovery.js";
import type { BrokerEnv } from "../src/types.js";

function makeMinimalEnv(overrides: Partial<BrokerEnv> = {}): BrokerEnv {
  const noopPrepare = () => ({
    bind: () => ({
      run: async () => ({ success: true }),
      all: async () => ({ results: [] }),
      first: async () => null,
    }),
    all: async () => ({ results: [] }),
    first: async () => ({ cnt: 1 }),
    run: async () => ({ success: true }),
  });

  return {
    BROKER_ORIGIN: "https://a2a-broker.test",
    ORCHESTRATOR_ORIGIN: "https://orchestrator.test",
    RESEARCHER_ORIGIN: "https://researcher.test",
    EXECUTOR_ORIGIN: "https://executor.test",
    CHECKPOINT_ORIGIN: "https://checkpoint.test",
    DB: { prepare: noopPrepare, batch: async () => [] } as unknown as BrokerEnv["DB"],
    BROKER_COORDINATOR: {
      getByName: () => ({
        introspectToken: async () => ({ active: false, revoked: false }),
      }),
    } as unknown as BrokerEnv["BROKER_COORDINATOR"],
    ...overrides,
  };
}

describe("Broker HTTP input validation & edge cases", () => {
  it("returns 400 invalid_request on malformed JSON instead of 500", async () => {
    const env = makeMinimalEnv();
    const res = await brokerWorker.fetch(
      new Request("https://a2a-broker.test/api/lab/attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{bad-json",
      }),
      env
    );
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("invalid_request");
  });

  it("returns 400 invalid_request on non-object JSON payload", async () => {
    const env = makeMinimalEnv();
    const res = await brokerWorker.fetch(
      new Request("https://a2a-broker.test/api/lab/attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "[\"not-an-object\"]",
      }),
      env
    );
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("invalid_request");
  });

  it("rejects unknown attack scenario with 400 invalid_request", async () => {
    const env = makeMinimalEnv();
    const res = await brokerWorker.fetch(
      new Request("https://a2a-broker.test/api/lab/attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario: "nonexistent_attack" }),
      }),
      env
    );
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("invalid_request");
  });

  it("returns 400 on /oauth/token with empty body or wrong grant_type", async () => {
    const env = makeMinimalEnv();
    const res = await brokerWorker.fetch(
      new Request("https://a2a-broker.test/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "",
      }),
      env
    );
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("invalid_request");
  });

  it("returns 404 for unknown routes when ASSETS is unset", async () => {
    const env = makeMinimalEnv();
    const res = await brokerWorker.fetch(
      new Request("https://a2a-broker.test/api/does-not-exist"),
      env
    );
    expect(res.status).toBe(404);
  });

  it("sets standard security headers on JSON API and static ASSETS responses", async () => {
    const env = makeMinimalEnv({
      ASSETS: {
        fetch: async () =>
          new Response("<!doctype html><html><body>ok</body></html>", {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          }),
      } as unknown as Fetcher,
    });

    const apiRes = await brokerWorker.fetch(
      new Request("https://a2a-broker.test/.well-known/openid-configuration"),
      env
    );
    expect(apiRes.status).toBe(200);
    expect(apiRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(apiRes.headers.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin");
    expect(apiRes.headers.get("X-Frame-Options")).toBe("DENY");
    expect(apiRes.headers.get("Permissions-Policy")).toContain("camera=()");

    const htmlRes = await brokerWorker.fetch(
      new Request("https://a2a-broker.test/"),
      env
    );
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(htmlRes.headers.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin");
    expect(htmlRes.headers.get("X-Frame-Options")).toBe("DENY");
  });

  it("enforces per-IP rate limiting (429 + Retry-After) on public demo mutation routes", async () => {
    const seenBuckets: string[] = [];
    const env = makeMinimalEnv({
      BROKER_COORDINATOR: {
        getByName: () => ({
          introspectToken: async () => ({ active: false, revoked: false }),
          checkRateLimit: async (bucketKey: string) => {
            seenBuckets.push(bucketKey);
            return {
              allowed: false,
              remaining: 0,
              reset_at: Math.floor(Date.now() / 1000) + 42,
              retry_after: 42,
            };
          },
        }),
      } as unknown as BrokerEnv["BROKER_COORDINATOR"],
    });

    for (const [path, expectedScope] of [
      ["/api/lab/attack", "lab_attack"],
      ["/api/demo/run-chain", "demo_chain"],
      ["/oauth/revoke", "oauth_revoke"],
    ] as const) {
      const res = await brokerWorker.fetch(
        new Request(`https://a2a-broker.test${path}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "CF-Connecting-IP": "203.0.113.10",
          },
          body: JSON.stringify({}),
        }),
        env
      );
      expect(res.status).toBe(429);
      expect(res.headers.get("Retry-After")).toBe("42");
      expect(res.headers.get("X-RateLimit-Remaining")).toBe("0");
      expect(await res.json()).toMatchObject({ error: "rate_limited", retry_after: 42 });
      expect(seenBuckets).toContain(`${expectedScope}:203.0.113.10`);
    }
  });
});

describe("Agent discovery resilience", () => {
  it("falls back to cached pinned JWKS when live peer returns malformed JSON", async () => {
    const pinnedJwks = {
      keys: [
        {
          kty: "OKP",
          crv: "Ed25519",
          alg: "EdDSA",
          kid: "pinned-1",
          x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        },
      ],
    };

    const brokenSvc = {
      fetch: async () => new Response("<html>502 Bad Gateway</html>", { status: 200 }),
    } as unknown as Fetcher;

    const env = makeMinimalEnv({
      ORCHESTRATOR_SVC: brokenSvc,
    });

    const info = await discoverEnrolledAgent(
      env,
      {
        id: "agent:orch",
        name: "Orchestrator",
        role: "orchestrator",
        origin: "https://orchestrator.test",
        trustDomain: "acme.internal",
        revocationMode: "status_list",
        active: true,
        cachedJwksJson: JSON.stringify(pinnedJwks),
        cachedCardJson: null,
        discoveredAt: "2020-01-01T00:00:00.000Z",
      },
      true
    );

    expect(info.fromCache).toBe(true);
    expect(info.jwks.keys[0]?.kid).toBe("pinned-1");
  });
});
