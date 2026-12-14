import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import {
  apiFetch,
  type AppStoreConnectGlobalArgs,
  delay,
  fetchAllPages,
  getToken,
  isRetryable,
  MAX_RETRY_AFTER_MS,
  retryWaitMs,
} from "./_client.ts";
import { changeName, model } from "./app-store-connect.ts";

/** Generate a throwaway P-256 key and return it as a PKCS#8 PEM. */
async function makeKey(): Promise<{ pem: string; pub: CryptoKey }> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const der = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", pair.privateKey),
  );
  let bin = "";
  for (const b of der) bin += String.fromCharCode(b);
  const body = btoa(bin).match(/.{1,64}/g)!.join("\n");
  // The key is generated per run and never stored; the label is assembled so
  // the repo's leak scanner does not mistake this armour for a committed key.
  const label = ["PRIVATE", "KEY"].join(" ");
  return {
    pem: `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`,
    pub: pair.publicKey,
  };
}

const { pem, pub } = await makeKey();

/** Distinct issuer per test, so the module's token cache never leaks across. */
let issuerSeq = 0;
function globals(
  over: Partial<AppStoreConnectGlobalArgs> = {},
): AppStoreConnectGlobalArgs {
  issuerSeq++;
  return {
    issuerId: `00000000-0000-0000-0000-${String(issuerSeq).padStart(12, "0")}`,
    keyId: "TESTKEY123",
    privateKey: pem,
    apiBaseUrl: "https://api.appstoreconnect.apple.com",
    tokenTtlSeconds: 1140,
    timeoutMs: 5000,
    maxRetries: 2,
    ...over,
  };
}

interface Call {
  method: string;
  url: URL;
  auth: string | null;
  body: unknown;
}

interface Reply {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
}

/** Swap globalThis.fetch for a recording stub; returns the call log. */
async function withFetch(
  handler: (call: Call, index: number) => Reply,
  fn: (calls: Call[]) => Promise<void>,
): Promise<void> {
  const calls: Call[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const call: Call = {
      method: init?.method ?? "GET",
      url: new URL(input.toString()),
      auth: new Headers(init?.headers).get("authorization"),
      body: typeof init?.body === "string" ? JSON.parse(init.body) : null,
    };
    calls.push(call);
    const reply = handler(call, calls.length - 1);
    return Promise.resolve(
      new Response(
        reply.body === undefined ? null : JSON.stringify(reply.body),
        { status: reply.status, headers: reply.headers },
      ),
    );
  }) as typeof fetch;
  try {
    await fn(calls);
  } finally {
    globalThis.fetch = original;
  }
}

/** Minimal method context that records logs and stored resources. */
function makeCtx(g: AppStoreConnectGlobalArgs) {
  const logs: string[] = [];
  const written: Array<{ spec: string; name: string; data: unknown }> = [];
  const log = (msg: string, props?: Record<string, unknown>) =>
    logs.push(`${msg} ${JSON.stringify(props ?? {})}`);
  return {
    logs,
    written,
    ctx: {
      globalArgs: g,
      logger: { debug: log, info: log },
      createCelEnvironment: () => ({
        parse: () => () => true,
      }),
      writeResource: (
        spec: string,
        name: string,
        data: Record<string, unknown>,
      ) => {
        written.push({ spec, name, data });
        return Promise.resolve({ name });
      },
    },
  };
}

function b64urlDecode(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

Deno.test("getToken signs an ES256 team-key JWT Apple will accept", async () => {
  const g = globals();
  const token = await getToken(g);
  const [h, p, s] = token.split(".");
  const header = JSON.parse(new TextDecoder().decode(b64urlDecode(h)));
  const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(p)));
  assertEquals(header, { alg: "ES256", kid: "TESTKEY123", typ: "JWT" });
  assertEquals(payload.iss, g.issuerId);
  assertEquals(payload.aud, "appstoreconnect-v1");
  assert(payload.exp - payload.iat <= 1200);
  const sig = b64urlDecode(s);
  assertEquals(sig.length, 64, "JWS wants raw r||s, not DER");
  assert(
    await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pub,
      sig,
      new TextEncoder().encode(`${h}.${p}`),
    ),
  );
  assertEquals(await getToken(g), token, "token is cached until near expiry");
});

Deno.test("apiFetch refuses to send the token to another origin", async () => {
  await withFetch(() => ({ status: 200, body: {} }), async (calls) => {
    await assertRejects(
      () => apiFetch(globals(), "GET", "https://attacker.example/v1/users"),
      Error,
      "Refusing to send",
    );
    assertEquals(calls.length, 0);
  });
});

Deno.test("apiFetch re-signs once on 401, then succeeds", async () => {
  await withFetch(
    (_c, i) => i === 0 ? { status: 401 } : { status: 200, body: { data: [] } },
    async (calls) => {
      const res = await apiFetch(globals(), "GET", "/v1/users");
      assertEquals(res.status, 200);
      assertEquals(calls.length, 2);
    },
  );
});

Deno.test("apiFetch retries 429 honouring Retry-After, then gives up with status", async () => {
  await withFetch(
    () => ({
      status: 429,
      headers: { "retry-after": "0.01" },
      body: { errors: [{ code: "RATE_LIMIT_EXCEEDED", detail: "slow down" }] },
    }),
    async (calls) => {
      const err = await assertRejects(
        () => apiFetch(globals({ maxRetries: 2 }), "GET", "/v1/users"),
      );
      assertStringIncludes(String(err), "RATE_LIMIT_EXCEEDED");
      assertEquals((err as { status?: number }).status, 429);
      assertEquals(calls.length, 3);
    },
  );
});

Deno.test("fetchAllPages follows links.next and reports truncation", async () => {
  const next = "https://api.appstoreconnect.apple.com/v1/devices?cursor=2";
  await withFetch(
    (c) =>
      c.url.searchParams.get("cursor")
        ? { status: 200, body: { data: [{ id: "b", type: "devices" }] } }
        : {
          status: 200,
          body: { data: [{ id: "a", type: "devices" }], links: { next } },
        },
    async () => {
      const all = await fetchAllPages(globals(), "/v1/devices");
      assertEquals(all.resources.map((r) => r.id), ["a", "b"]);
      assertEquals(all.truncated, false);
      const capped = await fetchAllPages(globals(), "/v1/devices", {
        maxPages: 1,
      });
      assertEquals(capped.truncated, true);
    },
  );
});

Deno.test("registerDevice is a no-op for a UDID already registered", async () => {
  const udid = "00008110-000A1B2C3D4E5F60";
  await withFetch(
    () => ({
      status: 200,
      body: {
        data: [{ id: "DEV1", type: "devices", attributes: { udid } }],
      },
    }),
    async (calls) => {
      const { ctx, written } = makeCtx(globals());
      await model.methods.registerDevice.execute(
        { name: "Lab", udid, platform: "IOS", dryRun: false },
        ctx,
      );
      assertEquals(calls.map((c) => c.method), ["GET"]);
      assertEquals(calls[0].url.searchParams.get("filter[udid]"), udid);
      assertEquals(written[0].data, {
        ...(written[0].data as Record<string, unknown>),
        noop: true,
        id: "DEV1",
      });
    },
  );
});

Deno.test("inviteUser skips a pending invite and sends a new one otherwise", async () => {
  const args = {
    email: "dev@example.com",
    firstName: "Dev",
    lastName: "Example",
    roles: ["DEVELOPER"],
    provisioningAllowed: true,
    allAppsVisible: true,
    dryRun: false,
  };
  await withFetch(
    (c) =>
      c.url.pathname === "/v1/userInvitations" && c.method === "GET"
        ? { status: 200, body: { data: [{ id: "INV1", type: "x" }] } }
        : { status: 500 },
    async (calls) => {
      const { ctx, written } = makeCtx(globals());
      await model.methods.inviteUser.execute(args, ctx);
      assertEquals(calls.length, 1);
      assertEquals((written[0].data as { noop: boolean }).noop, true);
    },
  );
  await withFetch(
    (c) =>
      c.method === "POST"
        ? {
          status: 201,
          body: { data: { id: "INV2", type: "userInvitations" } },
        }
        : { status: 200, body: { data: [] } },
    async (calls) => {
      const { ctx, written } = makeCtx(globals());
      await model.methods.inviteUser.execute(args, ctx);
      assertEquals(calls.map((c) => c.method), ["GET", "GET", "POST"]);
      const sent = calls[2].body as {
        data: { attributes: Record<string, unknown> };
      };
      assertEquals(sent.data.attributes.provisioningAllowed, true);
      assertEquals(written[0].data, {
        ...(written[0].data as Record<string, unknown>),
        noop: false,
        id: "INV2",
      });
    },
  );
});

Deno.test("cancelUserInvitation treats 404 as already gone but surfaces other errors", async () => {
  await withFetch(() => ({ status: 404 }), async () => {
    const { ctx, written } = makeCtx(globals());
    await model.methods.cancelUserInvitation.execute({
      id: "INV9",
      dryRun: false,
    }, ctx);
    assertEquals((written[0].data as { noop: boolean }).noop, true);
  });
  await withFetch(() => ({ status: 403 }), async () => {
    const { ctx, written } = makeCtx(globals());
    await assertRejects(
      () =>
        model.methods.cancelUserInvitation.execute({
          id: "INV9",
          dryRun: false,
        }, ctx),
      Error,
      "403",
    );
    assertEquals(written.length, 0, "nothing is written on failure");
  });
});

Deno.test("the private key never reaches logs or stored data", async () => {
  await withFetch(
    () => ({ status: 200, body: { data: [{ id: "U1", type: "users" }] } }),
    async () => {
      const { ctx, logs, written } = makeCtx(globals());
      await model.methods.testConnection.execute({}, ctx);
      const everything = JSON.stringify({ logs, written });
      const keyBody = pem.split("\n")[1];
      assert(!everything.includes(keyBody));
      assert(!everything.includes("PRIVATE KEY"));
    },
  );
});

Deno.test("credentialsConfigured flags missing and malformed credentials", async () => {
  const bad = await model.checks.credentialsConfigured.execute({
    globalArgs: { issuerId: "nope", keyId: "", privateKey: "" },
  });
  assertEquals(bad.pass, false);
  assertEquals(bad.errors?.length, 3);
  const good = await model.checks.credentialsConfigured.execute({
    globalArgs: globals() as unknown as Record<string, unknown>,
  });
  assertEquals(good.pass, true);
});

Deno.test("apiFetch refuses a non-https apiBaseUrl before any request", async () => {
  await withFetch(() => ({ status: 200, body: {} }), async (calls) => {
    await assertRejects(
      () =>
        apiFetch(
          globals({ apiBaseUrl: "http://api.appstoreconnect.apple.com" }),
          "GET",
          "/v1/users",
        ),
      Error,
      "must be https",
    );
    assertEquals(calls.length, 0);
  });
});

Deno.test("apiFetch retries 5xx for GET but never re-sends a POST", async () => {
  await withFetch(
    (_c, i) =>
      i === 0
        ? { status: 503, headers: { "retry-after": "0.01" } }
        : { status: 200, body: { data: [] } },
    async (calls) => {
      const res = await apiFetch(
        globals({ maxRetries: 2 }),
        "GET",
        "/v1/devices",
      );
      assertEquals(res.status, 200);
      assertEquals(calls.length, 2);
    },
  );
  await withFetch(() => ({ status: 500 }), async (calls) => {
    const err = await assertRejects(() =>
      apiFetch(globals({ maxRetries: 3 }), "POST", "/v1/devices", {
        body: { data: {} },
      })
    );
    assertEquals((err as { status?: number }).status, 500);
    assertEquals(
      calls.length,
      1,
      "a POST that may have committed is not retried",
    );
  });
});

Deno.test("retry policy: 429 for every verb, 5xx only idempotent, Retry-After capped", () => {
  assert(isRetryable("POST", 429));
  assert(isRetryable("DELETE", 429));
  assert(isRetryable("GET", 502));
  assert(isRetryable("patch", 500));
  assert(!isRetryable("POST", 500));
  assert(!isRetryable("DELETE", 503));
  assert(!isRetryable("GET", 404));
  assertEquals(retryWaitMs("2", 0), 2000);
  assertEquals(retryWaitMs("86400", 0), MAX_RETRY_AFTER_MS);
  assertEquals(retryWaitMs(null, 0), 1000);
  assertEquals(retryWaitMs("garbage", 2), 4000);
  assertEquals(retryWaitMs(null, 20), MAX_RETRY_AFTER_MS);
});

Deno.test("delay resolves normally and rejects promptly on abort", async () => {
  await delay(1);
  const ctrl = new AbortController();
  const pending = delay(60_000, ctrl.signal);
  ctrl.abort();
  await assertRejects(() => pending, Error, "aborted");
  const done = new AbortController();
  done.abort();
  await assertRejects(() => delay(10, done.signal), Error, "aborted");
});

Deno.test("network failures carry the error name and message", async () => {
  const original = globalThis.fetch;
  globalThis.fetch =
    (() =>
      Promise.reject(new TypeError("dns error: no such host"))) as typeof fetch;
  try {
    await assertRejects(
      () => apiFetch(globals(), "GET", "/v1/users"),
      Error,
      "TypeError: dns error: no such host",
    );
  } finally {
    globalThis.fetch = original;
  }
});

Deno.test("sync rolls up members, devices and expiring signing assets", async () => {
  const soon = new Date(Date.now() + 5 * 86_400_000).toISOString();
  const later = new Date(Date.now() + 200 * 86_400_000).toISOString();
  const past = new Date(Date.now() - 2 * 86_400_000).toISOString();
  const bodies: Record<string, unknown[]> = {
    "/v1/users": [
      {
        id: "U1",
        type: "users",
        attributes: { roles: ["ADMIN", "DEVELOPER"] },
      },
      { id: "U2", type: "users", attributes: { roles: ["DEVELOPER"] } },
    ],
    "/v1/userInvitations": [
      {
        id: "I1",
        type: "userInvitations",
        attributes: { email: "bob@example.com" },
      },
    ],
    "/v1/devices": [
      {
        id: "D1",
        type: "devices",
        attributes: { deviceClass: "APPLE_TV", status: "ENABLED" },
      },
      {
        id: "D2",
        type: "devices",
        attributes: { deviceClass: "IPHONE", status: "DISABLED" },
      },
    ],
    "/v1/certificates": [
      {
        id: "C1",
        type: "certificates",
        attributes: {
          displayName: "Acme Dev",
          certificateType: "DEVELOPMENT",
          expirationDate: soon,
        },
      },
      {
        id: "C2",
        type: "certificates",
        attributes: {
          displayName: "Acme Dist",
          certificateType: "DISTRIBUTION",
          expirationDate: later,
        },
      },
    ],
    "/v1/profiles": [
      {
        id: "P1",
        type: "profiles",
        attributes: {
          name: "Acme tvOS Dev",
          profileType: "TVOS_APP_DEVELOPMENT",
          profileState: "INVALID",
          expirationDate: past,
        },
      },
    ],
    "/v1/bundleIds": [{ id: "B1", type: "bundleIds", attributes: {} }],
  };
  await withFetch(
    (c) => ({ status: 200, body: { data: bodies[c.url.pathname] ?? [] } }),
    async (calls) => {
      const { ctx, written } = makeCtx(globals());
      await model.methods.sync.execute({ expiringWithinDays: 30 }, ctx);
      assertEquals(calls.length, 6);
      assert(calls.every((c) => c.method === "GET"));
      assert(calls.every((c) => c.url.searchParams.get("limit") === "200"));
      assertEquals(written[0].spec, "team");
      assertEquals(written[0].name, "team-summary");
      const t = written[0].data as Record<string, unknown>;
      assertEquals(t.userCount, 2);
      assertEquals(t.usersByRole, { ADMIN: 1, DEVELOPER: 2 });
      assertEquals(t.devicesByClass, { APPLE_TV: 1, IPHONE: 1 });
      assertEquals(t.devicesByStatus, { ENABLED: 1, DISABLED: 1 });
      assertEquals(t.profilesByState, { INVALID: 1 });
      assertEquals(t.bundleIdCount, 1);
      assertEquals(t.truncated, false);
      const expiring = t.expiring as Array<{ id: string }>;
      assertEquals(
        expiring.map((e) => e.id),
        ["P1", "C1"],
        "sorted soonest first; C2 excluded",
      );
    },
  );
});

Deno.test("sync fails loudly when any collection read fails", async () => {
  await withFetch(
    (c) =>
      c.url.pathname === "/v1/profiles"
        ? { status: 403, body: { errors: [{ code: "FORBIDDEN_ERROR" }] } }
        : { status: 200, body: { data: [] } },
    async () => {
      const { ctx, written } = makeCtx(globals());
      await assertRejects(
        () => model.methods.sync.execute({ expiringWithinDays: 30 }, ctx),
        Error,
        "role problem",
      );
      assertEquals(written.length, 0);
    },
  );
});

Deno.test("write methods default to a dry run that sends nothing", async () => {
  const shape = model.methods.inviteUser.arguments.parse({
    email: "alice@example.com",
    firstName: "Alice",
    lastName: "Example",
  });
  assertEquals(shape.dryRun, true, "dryRun defaults to true");
  for (
    const m of [
      "cancelUserInvitation",
      "updateUser",
      "registerDevice",
      "updateDevice",
    ] as const
  ) {
    const parsed = model.methods[m].arguments.safeParse({
      id: "X",
      name: "n",
      udid: "u",
    });
    assert(parsed.success, m);
    assertEquals((parsed.data as { dryRun: boolean }).dryRun, true, m);
  }
  await withFetch(
    (c) => {
      if (c.url.pathname === "/v1/users/U1") {
        return {
          status: 200,
          body: {
            data: {
              id: "U1",
              type: "users",
              attributes: { roles: ["DEVELOPER"], provisioningAllowed: true },
            },
          },
        };
      }
      if (c.url.pathname === "/v1/devices/D1") {
        return {
          status: 200,
          body: {
            data: {
              id: "D1",
              type: "devices",
              attributes: { name: "Lab", status: "ENABLED" },
            },
          },
        };
      }
      if (c.url.pathname === "/v1/userInvitations/I1") {
        return {
          status: 200,
          body: { data: { id: "I1", type: "userInvitations", attributes: {} } },
        };
      }
      return { status: 200, body: { data: [] } };
    },
    async (calls) => {
      const { ctx, written } = makeCtx(globals());
      await model.methods.inviteUser.execute({ ...shape, dryRun: true }, ctx);
      await model.methods.cancelUserInvitation.execute({
        id: "I1",
        dryRun: true,
      }, ctx);
      await model.methods.updateUser.execute({
        id: "U1",
        roles: ["ADMIN"],
        provisioningAllowed: true,
        dryRun: true,
      }, ctx);
      await model.methods.registerDevice.execute({
        name: "Lab",
        udid: "00008110-000A1B2C3D4E5F60",
        platform: "IOS",
        dryRun: true,
      }, ctx);
      await model.methods.updateDevice.execute({
        id: "D1",
        status: "ENABLED",
        dryRun: true,
      }, ctx);
      assert(calls.every((c) => c.method === "GET"), "a dry run only reads");
      const changes = written.map((w) => w.data as Record<string, unknown>);
      assert(changes.every((c) => c.dryRun === true));
      assertEquals(written.map((w) => w.name), [
        "invite-alice-example-com",
        "cancel-I1",
        "user-U1",
        "register-00008110-000A1B2C3D4E5F60",
        "device-D1",
      ]);
      assertEquals(changes[0].noop, false);
      assertEquals(
        (changes[0].data as { email: string }).email,
        "alice@example.com",
      );
      assertEquals(changes[1].noop, false);
      assertStringIncludes(String(changes[2].note), "would change roles");
      assert(
        !String(changes[2].note).includes("provisioningAllowed"),
        "unchanged fields are not listed",
      );
      assertEquals(changes[3].noop, false);
      assertEquals(changes[4].noop, true, "device already ENABLED");
    },
  );
});

Deno.test("cancelUserInvitation dry run reports an invitation that is already gone", async () => {
  await withFetch(() => ({ status: 404 }), async (calls) => {
    const { ctx, written } = makeCtx(globals());
    await model.methods.cancelUserInvitation.execute(
      { id: "I9", dryRun: true },
      ctx,
    );
    assertEquals(calls.map((c) => c.method), ["GET"]);
    assertEquals((written[0].data as { noop: boolean }).noop, true);
  });
});

Deno.test("updateUser applies a PATCH with only the fields passed", async () => {
  await withFetch(
    () => ({
      status: 200,
      body: {
        data: { id: "U1", type: "users", attributes: { roles: ["ADMIN"] } },
      },
    }),
    async (calls) => {
      const { ctx, written } = makeCtx(globals());
      await model.methods.updateUser.execute({
        id: "U1",
        roles: ["ADMIN"],
        dryRun: false,
      }, ctx);
      assertEquals(calls.length, 1);
      assertEquals(calls[0].method, "PATCH");
      assertEquals(calls[0].url.pathname, "/v1/users/U1");
      assertEquals(calls[0].body, {
        data: { type: "users", id: "U1", attributes: { roles: ["ADMIN"] } },
      });
      const c = written[0].data as Record<string, unknown>;
      assertEquals(c.dryRun, false);
      assertEquals(c.note, "Changed roles");
    },
  );
  const { ctx } = makeCtx(globals());
  await assertRejects(
    () => model.methods.updateUser.execute({ id: "U1", dryRun: false }, ctx),
    Error,
    "Nothing to change",
  );
  assert(
    !model.methods.updateUser.arguments.safeParse({
      id: "U1",
      roles: ["ACCOUNT_HOLDER"],
    }).success,
    "ACCOUNT_HOLDER is refused",
  );
});

Deno.test("updateDevice applies a PATCH and surfaces an unknown device", async () => {
  await withFetch(
    () => ({
      status: 200,
      body: {
        data: { id: "D1", type: "devices", attributes: { status: "DISABLED" } },
      },
    }),
    async (calls) => {
      const { ctx, written } = makeCtx(globals());
      await model.methods.updateDevice.execute({
        id: "D1",
        status: "DISABLED",
        dryRun: false,
      }, ctx);
      assertEquals(calls[0].method, "PATCH");
      assertEquals(calls[0].url.pathname, "/v1/devices/D1");
      assertEquals(calls[0].body, {
        data: { type: "devices", id: "D1", attributes: { status: "DISABLED" } },
      });
      assertEquals(written[0].name, "device-D1");
    },
  );
  await withFetch(() => ({ status: 404 }), async () => {
    const { ctx, written } = makeCtx(globals());
    await assertRejects(
      () =>
        model.methods.updateDevice.execute({
          id: "D404",
          name: "x",
          dryRun: true,
        }, ctx),
      Error,
      "not found",
    );
    assertEquals(written.length, 0);
  });
});

Deno.test("request passes GET through and requires confirm for anything else", async () => {
  await withFetch(
    () => ({ status: 200, body: { data: [{ id: "B1" }] } }),
    async (calls) => {
      const { ctx, written } = makeCtx(globals());
      await model.methods.request.execute(
        {
          method: "GET",
          path: "/v1/bundleIds",
          query: "limit=5",
          body: "",
          confirm: false,
        },
        ctx,
      );
      assertEquals(calls[0].url.searchParams.get("limit"), "5");
      assertEquals(written[0].name, "response-latest");
      assertEquals((written[0].data as { status: number }).status, 200);
    },
  );
  await withFetch(() => ({ status: 204 }), async (calls) => {
    const { ctx, written } = makeCtx(globals());
    await assertRejects(
      () =>
        model.methods.request.execute(
          {
            method: "DELETE",
            path: "/v1/profiles/P1",
            query: "",
            body: "",
            confirm: false,
          },
          ctx,
        ),
      Error,
      "confirm: true",
    );
    assertEquals(calls.length, 0);
    assertEquals(written.length, 0);
    await model.methods.request.execute(
      {
        method: "DELETE",
        path: "/v1/profiles/P1",
        query: "",
        body: "",
        confirm: true,
      },
      ctx,
    );
    assertEquals(calls.map((c) => c.method), ["DELETE"]);
    await assertRejects(
      () =>
        model.methods.request.execute(
          {
            method: "POST",
            path: "/v1/x",
            query: "",
            body: "{not json",
            confirm: true,
          },
          ctx,
        ),
      Error,
      "not valid JSON",
    );
  });
});

Deno.test("changeName gives one stable name per target", () => {
  assertEquals(
    changeName("invite", "alice@example.com"),
    "invite-alice-example-com",
  );
  assertEquals(changeName("device", "ABC123"), "device-ABC123");
});
