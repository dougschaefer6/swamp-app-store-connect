/**
 * Administer an Apple Developer Program team over the App Store Connect API —
 * team members and invitations, registered devices, signing certificates,
 * provisioning profiles, and bundle identifiers.
 *
 * @module
 */
import { z } from "npm:zod@4.3.6";
import {
  ApiError,
  apiFetch,
  type AppleResource,
  type AppStoreConnectGlobalArgs,
  AppStoreConnectGlobalArgsSchema,
  type ClientLogger,
  daysUntil,
  fetchAllPages,
  flatten,
  importSigningKey,
  tally,
} from "./_client.ts";

/**
 * Team roles the App Store Connect API accepts on invitations and role
 * changes. ACCOUNT_HOLDER is deliberately absent: Apple only transfers it in
 * the web UI and rejects it on both endpoints.
 */
const RoleSchema = z.enum([
  "ADMIN",
  "FINANCE",
  "SALES",
  "MARKETING",
  "APP_MANAGER",
  "DEVELOPER",
  "ACCESS_TO_REPORTS",
  "CUSTOMER_SUPPORT",
  "CREATE_APPS",
  "CLOUD_MANAGED_DEVELOPER_ID",
  "CLOUD_MANAGED_APP_DISTRIBUTION",
  "GENERATE_INDIVIDUAL_KEYS",
]);

/** Arguments shared by every method that reads a paged collection. */
const CollectionArgsSchema = z.object({
  limit: z.number().int().min(1).max(200).default(200).describe(
    "Records per page. App Store Connect caps these collections at 200",
  ),
  maxPages: z.number().int().min(1).max(500).default(50).describe(
    "Page ceiling, so a large team can't run unbounded",
  ),
  selector: z.string().default("").describe(
    'Optional CEL predicate filtered client-side over each flattened record, e.g. certificateType == "DEVELOPMENT"',
  ),
});

type CollectionArgs = z.infer<typeof CollectionArgsSchema>;

/** The dry-run switch every mutating method takes. */
const DryRunSchema = z.boolean().default(true).describe(
  "When true (the default) the lookups run and a planned change is written, but nothing is sent to Apple. Pass false to apply",
);

/** The context fields the methods read. */
interface Context {
  globalArgs: AppStoreConnectGlobalArgs;
  signal?: AbortSignal;
  logger: ClientLogger;
  createCelEnvironment: () => {
    parse: (expr: string) => (vars: Record<string, unknown>) => unknown;
  };
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<{ name: string }>;
}

/** Return the first resource matching a filtered collection query, if any. */
async function findOne(
  path: string,
  query: Record<string, string>,
  ctx: Context,
): Promise<AppleResource | undefined> {
  const { data } = await apiFetch(ctx.globalArgs, "GET", path, {
    query: { ...query, limit: "1" },
    signal: ctx.signal,
    logger: ctx.logger,
  });
  const found = (data as { data?: AppleResource[] })?.data;
  return Array.isArray(found) ? found[0] : undefined;
}

/**
 * The one instance name for a change record about a given target, so a dry run
 * and the apply that follows it land on the same record's version history.
 */
export function changeName(prefix: string, key: string): string {
  return `${prefix}-${
    key.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-+|-+$/g, "")
  }`;
}

/** The fields every change record carries. */
interface ChangeRecord {
  action: string;
  id: string;
  noop: boolean;
  dryRun: boolean;
  note: string;
  data: unknown;
}

/** Write one change record, stamping capturedAt. */
async function writeChange(
  ctx: Context,
  name: string,
  change: ChangeRecord,
): Promise<{ dataHandles: Array<{ name: string }> }> {
  const handle = await ctx.writeResource("change", name, {
    ...change,
    capturedAt: new Date().toISOString(),
  });
  return { dataHandles: [handle] };
}

/**
 * GET one resource by id for a dry-run plan, returning undefined on 404 so the
 * plan can say the target does not exist.
 */
async function readOne(
  path: string,
  ctx: Context,
): Promise<AppleResource | undefined> {
  try {
    const { data } = await apiFetch(ctx.globalArgs, "GET", path, {
      signal: ctx.signal,
      logger: ctx.logger,
    });
    return (data as { data?: AppleResource })?.data;
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return undefined;
    throw err;
  }
}

/** Attributes in `wanted` whose value differs from the current record. */
function diffAttributes(
  current: AppleResource | undefined,
  wanted: Record<string, unknown>,
): string[] {
  const attrs = current?.attributes ?? {};
  return Object.keys(wanted).filter((k) =>
    JSON.stringify(attrs[k]) !== JSON.stringify(wanted[k])
  );
}

/** Add `daysToExpiry` to any record that carries an `expirationDate`. */
function withExpiry(r: Record<string, unknown>): Record<string, unknown> {
  return "expirationDate" in r
    ? { ...r, daysToExpiry: daysUntil(r.expirationDate) }
    : r;
}

/**
 * Read every page of one collection, apply the optional CEL selector, and store
 * the result as a `collection` resource named after `kind`.
 */
async function collect(
  kind: string,
  path: string,
  args: CollectionArgs,
  ctx: Context,
): Promise<{ name: string }> {
  const { resources, pages, truncated } = await fetchAllPages(
    ctx.globalArgs,
    path,
    {
      query: { limit: args.limit },
      maxPages: args.maxPages,
      signal: ctx.signal,
      logger: ctx.logger,
    },
  );
  let records = resources.map(flatten).map(withExpiry);
  const total = records.length;
  if (args.selector) {
    const predicate = ctx.createCelEnvironment().parse(args.selector);
    records = records.filter((r) => predicate(r) === true);
  }
  ctx.logger.info("Read {kept}/{total} {kind} across {pages} page(s)", {
    kept: records.length,
    total,
    kind,
    pages,
  });
  return await ctx.writeResource("collection", `collection-${kind}`, {
    kind,
    count: records.length,
    matchedFrom: total,
    selector: args.selector,
    pages,
    truncated,
    items: records,
    capturedAt: new Date().toISOString(),
  });
}

/** Model definition for an Apple Developer Program team. */
export const model = {
  type: "@dougschaefer/app-store-connect",
  version: "2026.12.14.1",
  upgrades: [
    {
      toVersion: "2026.12.14.1",
      description: "Safety hardening. " +
        "inviteUser, cancelUserInvitation, updateUser, registerDevice and updateDevice gain dryRun, default true: the lookups run and a planned change record is written, but nothing is sent until dryRun is false. " +
        "request requires confirm: true for any verb other than GET. ACCOUNT_HOLDER is no longer accepted in roles (Apple rejects it). " +
        "The change record gains dryRun, and change instance names are now keyed by target: invite-<email>, cancel-<id>, user-<id>, register-<udid>, device-<id>. apiBaseUrl must be https. " +
        "5xx responses are retried only for GET, HEAD, PUT and PATCH (429 still for every verb), and Retry-After is capped at 60 seconds. " +
        "tokenTtlSeconds defaults to 1140; a stored value up to 1200 stays valid. Also documentation, license metadata and test fixtures.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  globalArguments: AppStoreConnectGlobalArgsSchema,

  resources: {
    team: {
      description:
        "Team rollup — members and pending invitations, devices by class and status, and the certificates and profiles that are expired or expiring soon",
      schema: z.object({
        userCount: z.number(),
        usersByRole: z.record(z.string(), z.number()),
        pendingInvitations: z.array(z.unknown()),
        deviceCount: z.number(),
        devicesByClass: z.record(z.string(), z.number()),
        devicesByStatus: z.record(z.string(), z.number()),
        certificateCount: z.number(),
        profileCount: z.number(),
        profilesByState: z.record(z.string(), z.number()),
        bundleIdCount: z.number(),
        expiringWithinDays: z.number(),
        expiring: z.array(z.unknown()),
        truncated: z.boolean(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 20,
    },
    collection: {
      description:
        "A list of one kind of team object (users, userInvitations, devices, certificates, profiles, bundleIds). Records with an expirationDate carry daysToExpiry",
      schema: z.object({
        kind: z.string(),
        count: z.number(),
        matchedFrom: z.number(),
        selector: z.string(),
        pages: z.number(),
        truncated: z.boolean(),
        items: z.array(z.unknown()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 20,
    },
    change: {
      description:
        "The result or plan of a write — an invitation sent or cancelled, a user's roles changed, or a device registered or updated. dryRun is true when this is a plan and nothing was sent; noop is true when nothing was needed because the target was already in the requested state",
      schema: z.object({
        action: z.string(),
        id: z.string(),
        noop: z.boolean(),
        dryRun: z.boolean().default(false),
        note: z.string(),
        data: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "365d",
      garbageCollection: 100,
    },
    response: {
      description: "Raw response from the generic authenticated passthrough",
      schema: z.object({
        method: z.string(),
        path: z.string(),
        status: z.number(),
        data: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
  },

  checks: {
    credentialsConfigured: {
      description:
        "Confirm the Issuer ID, Key ID, and private key are all set and the key parses as EC P-256",
      labels: ["policy"],
      appliesTo: [
        "inviteUser",
        "cancelUserInvitation",
        "updateUser",
        "registerDevice",
        "updateDevice",
        "request",
      ],
      execute: async (
        context: { globalArgs: Record<string, unknown> },
      ): Promise<{ pass: boolean; errors?: string[] }> => {
        // Read the raw values rather than the parsed schema, so a missing
        // field is reported as missing instead of silently taking a default.
        const g = context.globalArgs as Partial<AppStoreConnectGlobalArgs>;
        const errors: string[] = [];
        if (!g.issuerId) {
          errors.push(
            "issuerId is empty — copy it from Users and Access > Integrations > App Store Connect API",
          );
        } else if (!/^[0-9a-f-]{36}$/i.test(g.issuerId)) {
          errors.push(`issuerId "${g.issuerId}" is not a UUID`);
        }
        if (!g.keyId) errors.push("keyId is empty");
        if (!g.privateKey) {
          errors.push(
            "privateKey is empty — wire it to vault, e.g. ${{ vault.get(app-store-connect, asc-private-key) }}",
          );
        } else {
          try {
            await importSigningKey(g.privateKey);
          } catch (err) {
            errors.push(err instanceof Error ? err.message : String(err));
          }
        }
        return errors.length > 0 ? { pass: false, errors } : { pass: true };
      },
    },
  },

  methods: {
    testConnection: {
      description:
        "Sign a token and read one team member, proving the key, the Issuer ID, and the key's role all work",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        ctx: Context,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { status, data } = await apiFetch(
          ctx.globalArgs,
          "GET",
          "/v1/users",
          { query: { limit: 1 }, signal: ctx.signal, logger: ctx.logger },
        );
        const first = (data as { data?: AppleResource[] })?.data?.[0];
        ctx.logger.info("Connected to App Store Connect with key {keyId}", {
          keyId: ctx.globalArgs.keyId,
        });
        const handle = await ctx.writeResource("response", "response-latest", {
          method: "GET",
          path: "/v1/users",
          status,
          data: { reachable: true, sampleUserId: first?.id ?? null },
          capturedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    sync: {
      description:
        "Roll up the whole team in one call: members by role, pending invitations, devices by class and status, and every certificate or profile that has expired or expires within `expiringWithinDays`. The quickest way to catch a signing asset before it lapses — an expired development profile makes a tvOS or iOS app silently refuse to launch.",
      arguments: z.object({
        expiringWithinDays: z.number().int().min(0).max(365).default(30)
          .describe(
            "Flag certificates and profiles expiring within this many days",
          ),
      }),
      execute: async (
        args: { expiringWithinDays: number },
        ctx: Context,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const g = ctx.globalArgs;
        const opts = {
          query: { limit: 200 },
          maxPages: 50,
          signal: ctx.signal,
          logger: ctx.logger,
        };
        const [users, invites, devices, certs, profiles, bundleIds] =
          await Promise.all([
            fetchAllPages(g, "/v1/users", opts),
            fetchAllPages(g, "/v1/userInvitations", opts),
            fetchAllPages(g, "/v1/devices", opts),
            fetchAllPages(g, "/v1/certificates", opts),
            fetchAllPages(g, "/v1/profiles", opts),
            fetchAllPages(g, "/v1/bundleIds", opts),
          ]);

        const userRecords = users.resources.map(flatten);
        const usersByRole: Record<string, number> = {};
        for (const u of userRecords) {
          for (const role of (u.roles as string[] | undefined) ?? []) {
            usersByRole[role] = (usersByRole[role] ?? 0) + 1;
          }
        }
        const deviceRecords = devices.resources.map(flatten);
        const certRecords = certs.resources.map(flatten).map(withExpiry);
        const profileRecords = profiles.resources.map(flatten).map(withExpiry);
        const expiring = [
          ...certRecords.map((c) => ({
            kind: "certificate",
            id: c.id,
            name: c.displayName ?? c.name,
            subtype: c.certificateType,
            expirationDate: c.expirationDate,
            daysToExpiry: c.daysToExpiry,
          })),
          ...profileRecords.map((p) => ({
            kind: "profile",
            id: p.id,
            name: p.name,
            subtype: p.profileType,
            state: p.profileState,
            expirationDate: p.expirationDate,
            daysToExpiry: p.daysToExpiry,
          })),
        ].filter((r) =>
          typeof r.daysToExpiry === "number" &&
          r.daysToExpiry <= args.expiringWithinDays
        ).sort((a, b) =>
          (a.daysToExpiry as number) - (b.daysToExpiry as number)
        );

        ctx.logger.info(
          "Team has {users} member(s), {invites} pending invitation(s), {devices} device(s); {expiring} signing asset(s) expired or expiring within {days} days",
          {
            users: userRecords.length,
            invites: invites.resources.length,
            devices: deviceRecords.length,
            expiring: expiring.length,
            days: args.expiringWithinDays,
          },
        );

        const handle = await ctx.writeResource("team", "team-summary", {
          userCount: userRecords.length,
          usersByRole,
          pendingInvitations: invites.resources.map(flatten),
          deviceCount: deviceRecords.length,
          devicesByClass: tally(deviceRecords, "deviceClass"),
          devicesByStatus: tally(deviceRecords, "status"),
          certificateCount: certRecords.length,
          profileCount: profileRecords.length,
          profilesByState: tally(profileRecords, "profileState"),
          bundleIdCount: bundleIds.resources.length,
          expiringWithinDays: args.expiringWithinDays,
          expiring,
          truncated: [users, invites, devices, certs, profiles, bundleIds]
            .some((p) => p.truncated),
          capturedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    listUsers: {
      description:
        "List team members with their roles, whether they can see all apps, and provisioningAllowed (the 'Access to Certificates, Identifiers & Profiles' permission)",
      arguments: CollectionArgsSchema,
      execute: async (args: CollectionArgs, ctx: Context) => ({
        dataHandles: [await collect("users", "/v1/users", args, ctx)],
      }),
    },

    listUserInvitations: {
      description: "List invitations that have been sent but not yet accepted",
      arguments: CollectionArgsSchema,
      execute: async (args: CollectionArgs, ctx: Context) => ({
        dataHandles: [
          await collect("userInvitations", "/v1/userInvitations", args, ctx),
        ],
      }),
    },

    inviteUser: {
      description:
        "Invite someone to the team by email with the given roles. provisioningAllowed grants 'Access to Certificates, Identifiers & Profiles', which a DEVELOPER needs before Xcode can create their signing certificate. Apple emails the invitation; the person accepts with an existing Apple ID or creates one. Idempotent: when the email already has a pending invitation or is already a team member, nothing is sent and the existing record is returned with noop set. dryRun defaults to true: the lookups run and the planned invitation is recorded, but no email goes out until dryRun is false.",
      arguments: z.object({
        email: z.string().email(),
        firstName: z.string().min(1),
        lastName: z.string().min(1),
        roles: z.array(RoleSchema).min(1).default(["DEVELOPER"]),
        provisioningAllowed: z.boolean().default(true),
        allAppsVisible: z.boolean().default(true),
        dryRun: DryRunSchema,
      }),
      execute: async (
        args: {
          email: string;
          firstName: string;
          lastName: string;
          roles: string[];
          provisioningAllowed: boolean;
          allAppsVisible: boolean;
          dryRun: boolean;
        },
        ctx: Context,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        ctx.logger.info("Inviting {email} as {roles} (dryRun {dryRun})", {
          email: args.email,
          roles: args.roles.join(", "),
          dryRun: args.dryRun,
        });
        const name = changeName("invite", args.email);
        const pending = await findOne(
          "/v1/userInvitations",
          { "filter[email]": args.email },
          ctx,
        );
        const member = pending ? undefined : await findOne(
          "/v1/users",
          { "filter[username]": args.email },
          ctx,
        );
        const existing = pending ?? member;
        if (existing) {
          const note = pending
            ? "An invitation is already pending for this email"
            : "This email is already a team member";
          ctx.logger.info("{note}; nothing sent", { note });
          return await writeChange(ctx, name, {
            action: "inviteUser",
            id: existing.id,
            noop: true,
            dryRun: args.dryRun,
            note,
            data: flatten(existing),
          });
        }
        const attributes = {
          email: args.email,
          firstName: args.firstName,
          lastName: args.lastName,
          roles: args.roles,
          provisioningAllowed: args.provisioningAllowed,
          allAppsVisible: args.allAppsVisible,
        };
        if (args.dryRun) {
          ctx.logger.info(
            "Dry run: would invite {email} as {roles}; nothing sent",
            { email: args.email, roles: args.roles.join(", ") },
          );
          return await writeChange(ctx, name, {
            action: "inviteUser",
            id: "",
            noop: false,
            dryRun: true,
            note: "Dry run: invitation planned, nothing sent",
            data: attributes,
          });
        }
        const { data } = await apiFetch(
          ctx.globalArgs,
          "POST",
          "/v1/userInvitations",
          {
            body: { data: { type: "userInvitations", attributes } },
            signal: ctx.signal,
            logger: ctx.logger,
          },
        );
        const record = (data as { data?: AppleResource })?.data;
        ctx.logger.info("Invited {email} as {roles}", {
          email: args.email,
          roles: args.roles.join(", "),
        });
        return await writeChange(ctx, name, {
          action: "inviteUser",
          id: record?.id ?? "",
          noop: false,
          dryRun: false,
          note: "Invitation sent",
          data: record ? flatten(record) : null,
        });
      },
    },

    cancelUserInvitation: {
      description:
        "Cancel a pending invitation by its id (from listUserInvitations), so the emailed link stops working. An invitation that is already gone (accepted, expired, or cancelled) is reported with noop set rather than failing. dryRun defaults to true: the invitation is read and the planned cancellation recorded, but nothing is deleted until dryRun is false.",
      arguments: z.object({ id: z.string().min(1), dryRun: DryRunSchema }),
      execute: async (
        args: { id: string; dryRun: boolean },
        ctx: Context,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        ctx.logger.info("Cancelling invitation {id} (dryRun {dryRun})", {
          id: args.id,
          dryRun: args.dryRun,
        });
        const path = `/v1/userInvitations/${encodeURIComponent(args.id)}`;
        const name = changeName("cancel", args.id);
        if (args.dryRun) {
          const current = await readOne(path, ctx);
          const note = current
            ? "Dry run: cancellation planned, nothing sent"
            : "Invitation was already gone";
          ctx.logger.info("{note}: {id}", { note, id: args.id });
          return await writeChange(ctx, name, {
            action: "cancelUserInvitation",
            id: args.id,
            noop: !current,
            dryRun: true,
            note,
            data: current ? flatten(current) : null,
          });
        }
        let noop = false;
        try {
          await apiFetch(ctx.globalArgs, "DELETE", path, {
            signal: ctx.signal,
            logger: ctx.logger,
          });
        } catch (err) {
          if (!(err instanceof ApiError && err.status === 404)) throw err;
          noop = true;
        }
        const note = noop
          ? "Invitation was already gone"
          : "Invitation cancelled";
        ctx.logger.info("{note}: {id}", { note, id: args.id });
        return await writeChange(ctx, name, {
          action: "cancelUserInvitation",
          id: args.id,
          noop,
          dryRun: false,
          note,
          data: null,
        });
      },
    },

    updateUser: {
      description:
        "Change an existing member's roles, provisioningAllowed, or allAppsVisible. Only the fields you pass change. dryRun defaults to true: the member is read and the planned change recorded with the fields that would differ, but nothing is sent until dryRun is false. Removing a member is deliberately not wrapped; do that in App Store Connect.",
      arguments: z.object({
        id: z.string().min(1).describe("User id from listUsers"),
        roles: z.array(RoleSchema).optional(),
        provisioningAllowed: z.boolean().optional(),
        allAppsVisible: z.boolean().optional(),
        dryRun: DryRunSchema,
      }),
      execute: async (
        args: {
          id: string;
          roles?: string[];
          provisioningAllowed?: boolean;
          allAppsVisible?: boolean;
          dryRun: boolean;
        },
        ctx: Context,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const attributes: Record<string, unknown> = {};
        if (args.roles) attributes.roles = args.roles;
        if (args.provisioningAllowed !== undefined) {
          attributes.provisioningAllowed = args.provisioningAllowed;
        }
        if (args.allAppsVisible !== undefined) {
          attributes.allAppsVisible = args.allAppsVisible;
        }
        if (Object.keys(attributes).length === 0) {
          throw new Error(
            "Nothing to change: pass roles, provisioningAllowed, or allAppsVisible",
          );
        }
        ctx.logger.info("Updating user {id}: {fields} (dryRun {dryRun})", {
          id: args.id,
          fields: Object.keys(attributes).join(", "),
          dryRun: args.dryRun,
        });
        const path = `/v1/users/${encodeURIComponent(args.id)}`;
        const name = changeName("user", args.id);
        if (args.dryRun) {
          const current = await readOne(path, ctx);
          if (!current) throw new ApiError(`User ${args.id} not found`, 404);
          const changed = diffAttributes(current, attributes);
          const note = changed.length === 0
            ? "Already in the requested state"
            : `Dry run: would change ${changed.join(", ")}; nothing sent`;
          ctx.logger.info("{note} for user {id}", { note, id: args.id });
          return await writeChange(ctx, name, {
            action: "updateUser",
            id: args.id,
            noop: changed.length === 0,
            dryRun: true,
            note,
            data: { current: flatten(current), requested: attributes },
          });
        }
        const { data } = await apiFetch(ctx.globalArgs, "PATCH", path, {
          body: { data: { type: "users", id: args.id, attributes } },
          signal: ctx.signal,
          logger: ctx.logger,
        });
        const record = (data as { data?: AppleResource })?.data;
        ctx.logger.info("Updated user {id}", { id: args.id });
        return await writeChange(ctx, name, {
          action: "updateUser",
          id: args.id,
          noop: false,
          dryRun: false,
          note: `Changed ${Object.keys(attributes).join(", ")}`,
          data: record ? flatten(record) : null,
        });
      },
    },

    listDevices: {
      description:
        "List registered development devices with UDID, deviceClass (APPLE_TV, IPHONE, IPAD, MAC...), model, and ENABLED/DISABLED status. Apple allows 100 per device class per membership year.",
      arguments: CollectionArgsSchema,
      execute: async (args: CollectionArgs, ctx: Context) => ({
        dataHandles: [await collect("devices", "/v1/devices", args, ctx)],
      }),
    },

    registerDevice: {
      description:
        "Register a development device by UDID so new development profiles include it. Apple TV and iPhone/iPad use platform IOS; Macs use MAC_OS. Registration counts against the yearly per-class limit even if the device is later disabled. Idempotent: a UDID that is already registered is returned with noop set, without spending a slot. dryRun defaults to true: the UDID lookup runs and the planned registration is recorded, but no slot is spent until dryRun is false.",
      arguments: z.object({
        name: z.string().min(1),
        udid: z.string().min(1).describe(
          "Hardware UDID, e.g. 00008110-000A1B2C3D4E5F60 for an Apple TV 4K (3rd gen)",
        ),
        platform: z.enum(["IOS", "MAC_OS"]).default("IOS"),
        dryRun: DryRunSchema,
      }),
      execute: async (
        args: { name: string; udid: string; platform: string; dryRun: boolean },
        ctx: Context,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        ctx.logger.info("Registering {name} ({udid}) (dryRun {dryRun})", {
          name: args.name,
          udid: args.udid,
          dryRun: args.dryRun,
        });
        const name = changeName("register", args.udid);
        const existing = await findOne(
          "/v1/devices",
          { "filter[udid]": args.udid },
          ctx,
        );
        if (existing) {
          ctx.logger.info(
            "{udid} is already registered as {id}; nothing sent",
            { udid: args.udid, id: existing.id },
          );
          return await writeChange(ctx, name, {
            action: "registerDevice",
            id: existing.id,
            noop: true,
            dryRun: args.dryRun,
            note: "UDID already registered",
            data: flatten(existing),
          });
        }
        const attributes = {
          name: args.name,
          udid: args.udid,
          platform: args.platform,
        };
        if (args.dryRun) {
          ctx.logger.info(
            "Dry run: would register {name} ({udid}); nothing sent",
            { name: args.name, udid: args.udid },
          );
          return await writeChange(ctx, name, {
            action: "registerDevice",
            id: "",
            noop: false,
            dryRun: true,
            note: "Dry run: registration planned, no device slot spent",
            data: attributes,
          });
        }
        const { data } = await apiFetch(ctx.globalArgs, "POST", "/v1/devices", {
          body: { data: { type: "devices", attributes } },
          signal: ctx.signal,
          logger: ctx.logger,
        });
        const record = (data as { data?: AppleResource })?.data;
        ctx.logger.info("Registered {name} ({udid})", {
          name: args.name,
          udid: args.udid,
        });
        return await writeChange(ctx, name, {
          action: "registerDevice",
          id: record?.id ?? "",
          noop: false,
          dryRun: false,
          note: "Device registered",
          data: record ? flatten(record) : null,
        });
      },
    },

    updateDevice: {
      description:
        "Rename a registered device or set its status to ENABLED or DISABLED (by device id from listDevices). A disabled device drops out of new profiles but still counts against the yearly per-class limit; Apple does not allow deleting a registration. dryRun defaults to true: the device is read and the planned change recorded with the fields that would differ, but nothing is sent until dryRun is false.",
      arguments: z.object({
        id: z.string().min(1).describe("Device id from listDevices"),
        name: z.string().min(1).optional(),
        status: z.enum(["ENABLED", "DISABLED"]).optional(),
        dryRun: DryRunSchema,
      }),
      execute: async (
        args: { id: string; name?: string; status?: string; dryRun: boolean },
        ctx: Context,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const attributes: Record<string, unknown> = {};
        if (args.name) attributes.name = args.name;
        if (args.status) attributes.status = args.status;
        if (Object.keys(attributes).length === 0) {
          throw new Error("Nothing to change: pass name or status");
        }
        ctx.logger.info("Updating device {id}: {fields} (dryRun {dryRun})", {
          id: args.id,
          fields: Object.keys(attributes).join(", "),
          dryRun: args.dryRun,
        });
        const path = `/v1/devices/${encodeURIComponent(args.id)}`;
        const name = changeName("device", args.id);
        if (args.dryRun) {
          const current = await readOne(path, ctx);
          if (!current) throw new ApiError(`Device ${args.id} not found`, 404);
          const changed = diffAttributes(current, attributes);
          const note = changed.length === 0
            ? "Already in the requested state"
            : `Dry run: would change ${changed.join(", ")}; nothing sent`;
          ctx.logger.info("{note} for device {id}", { note, id: args.id });
          return await writeChange(ctx, name, {
            action: "updateDevice",
            id: args.id,
            noop: changed.length === 0,
            dryRun: true,
            note,
            data: { current: flatten(current), requested: attributes },
          });
        }
        const { data } = await apiFetch(ctx.globalArgs, "PATCH", path, {
          body: { data: { type: "devices", id: args.id, attributes } },
          signal: ctx.signal,
          logger: ctx.logger,
        });
        const record = (data as { data?: AppleResource })?.data;
        ctx.logger.info("Updated device {id}", { id: args.id });
        return await writeChange(ctx, name, {
          action: "updateDevice",
          id: args.id,
          noop: false,
          dryRun: false,
          note: `Changed ${Object.keys(attributes).join(", ")}`,
          data: record ? flatten(record) : null,
        });
      },
    },

    listCertificates: {
      description:
        "List signing certificates with type, owner display name, serial number, expirationDate, and daysToExpiry",
      arguments: CollectionArgsSchema,
      execute: async (args: CollectionArgs, ctx: Context) => ({
        dataHandles: [
          await collect("certificates", "/v1/certificates", args, ctx),
        ],
      }),
    },

    listProfiles: {
      description:
        "List provisioning profiles with type (e.g. TVOS_APP_DEVELOPMENT), state (ACTIVE/INVALID), UUID, expirationDate, and daysToExpiry. Xcode-managed team profiles (automatic signing) are not returned by the API; this lists only profiles created in the portal or through the API.",
      arguments: CollectionArgsSchema,
      execute: async (args: CollectionArgs, ctx: Context) => ({
        dataHandles: [await collect("profiles", "/v1/profiles", args, ctx)],
      }),
    },

    listBundleIds: {
      description:
        "List registered bundle identifiers with platform and seed id",
      arguments: CollectionArgsSchema,
      execute: async (args: CollectionArgs, ctx: Context) => ({
        dataHandles: [await collect("bundleIds", "/v1/bundleIds", args, ctx)],
      }),
    },

    request: {
      description:
        "Authenticated passthrough to any App Store Connect API path, for endpoints this model does not wrap yet. Handles token signing, retries, and error decoding; you supply the method, path, and optional body. Any verb other than GET is refused unless confirm is true, because a POST, PATCH or DELETE here can revoke a certificate or delete a profile.",
      arguments: z.object({
        method: z.enum(["GET", "POST", "PATCH", "DELETE"]).default("GET"),
        path: z.string().min(1).describe(
          "API-relative path beginning with /v1, e.g. /v1/bundleIds/ABC/bundleIdCapabilities",
        ),
        query: z.string().default("").describe(
          "Optional query string, e.g. limit=200&filter[platform]=IOS",
        ),
        body: z.string().default("").describe(
          "Optional JSON request body as a string",
        ),
        confirm: z.boolean().default(false).describe(
          "Must be true for POST, PATCH or DELETE; GET ignores it",
        ),
      }),
      execute: async (
        args: {
          method: string;
          path: string;
          query: string;
          body: string;
          confirm: boolean;
        },
        ctx: Context,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        ctx.logger.info("{method} {path}", {
          method: args.method,
          path: args.path,
        });
        if (args.method !== "GET" && !args.confirm) {
          throw new Error(
            `${args.method} ${args.path} changes team state; pass confirm: true to send it`,
          );
        }
        const query: Record<string, string> = {};
        for (const [k, v] of new URLSearchParams(args.query)) query[k] = v;
        let body: unknown;
        if (args.body) {
          try {
            body = JSON.parse(args.body);
          } catch {
            throw new Error("body is not valid JSON");
          }
        }
        const { status, data } = await apiFetch(
          ctx.globalArgs,
          args.method,
          args.path,
          { query, body, signal: ctx.signal, logger: ctx.logger },
        );
        ctx.logger.info("{method} {path} returned {status}", {
          method: args.method,
          path: args.path,
          status,
        });
        const handle = await ctx.writeResource("response", "response-latest", {
          method: args.method,
          path: args.path,
          status,
          data,
          capturedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },
  },
};
