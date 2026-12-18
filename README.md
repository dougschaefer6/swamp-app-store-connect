# @dougschaefer/app-store-connect

Administer an Apple Developer Program team over the App Store Connect API: team members and invitations, registered development devices, signing certificates, provisioning profiles, and bundle IDs.

## Credentials

Create a **team key** in App Store Connect under Users and Access > Integrations > App Store Connect API. Give it the Admin role if you want to manage users and invitations. Store the three values in a vault and reference them from the model's global arguments:

```yaml
globalArguments:
  issuerId: ${{ vault.get(app-store-connect, asc-issuer-id) }}
  keyId: ${{ vault.get(app-store-connect, asc-key-id) }}
  privateKey: ${{ vault.get(app-store-connect, asc-private-key) }}
```

`privateKey` is the whole `AuthKey_<keyId>.p8` file, BEGIN and END lines included. Apple lets you download it only once.

## Quick start

I create the instance once, then check the key before anything else:

```bash
swamp model create @dougschaefer/app-store-connect asc \
  --global-arg 'issuerId=${{ vault.get(app-store-connect, asc-issuer-id) }}' \
  --global-arg 'keyId=${{ vault.get(app-store-connect, asc-key-id) }}' \
  --global-arg 'privateKey=${{ vault.get(app-store-connect, asc-private-key) }}'
swamp model method run asc testConnection
swamp model method run asc sync --input expiringWithinDays=45
```

The list methods take a CEL `selector` evaluated over each flattened record, and the writes take their arguments the same way:

```bash
swamp model method run asc listCertificates --input '{"selector": "certificateType == \"DEVELOPMENT\""}'
swamp model method run asc inviteUser --input '{"email": "alice@example.com", "firstName": "Alice", "lastName": "Example", "roles": ["DEVELOPER"]}'
swamp model method run asc registerDevice --input '{"name": "Lab Apple TV", "udid": "00008110-000A1B2C3D4E5F60", "dryRun": false}'
```

Every write defaults to a dry run. The `inviteUser` line above runs the lookups and writes a planned change with `dryRun: true`, but Apple sends no email; I read the plan, then run it again with `"dryRun": false` to apply it, as the `registerDevice` line does.

`sync` writes one `team-summary` record. Another model or workflow step reads what is about to lapse with `${{ data.latest("asc", "team-summary").attributes.expiring }}`, and each list method writes `collection-<kind>` (for example `collection-certificates`) the same way.

## Methods

The methods split into reads (the list methods, `sync` and `testConnection`), dry-run-by-default writes against users and devices, and a guarded passthrough for anything the typed methods do not cover.

| Method | What it does |
| --- | --- |
| `testConnection` | Signs a token and reads one team member |
| `sync` | Team rollup: members by role, pending invitations, devices by class and status, certificates and profiles expired or expiring within `expiringWithinDays` |
| `listUsers`, `listUserInvitations` | Team members and pending invitations |
| `inviteUser` | Invite by email with roles; `provisioningAllowed` grants Certificates, Identifiers & Profiles access |
| `cancelUserInvitation` | Cancel a pending invitation |
| `updateUser` | Change a member's roles or permissions (removing members is left to App Store Connect) |
| `listDevices`, `registerDevice` | Development devices; Apple TV and iPhone/iPad register as platform `IOS` |
| `updateDevice` | Rename a device or set it ENABLED or DISABLED |
| `listCertificates`, `listProfiles`, `listBundleIds` | Signing assets, with `daysToExpiry` where they expire |
| `request` | Authenticated passthrough to any other endpoint on the API host. Any verb other than `GET` needs `confirm: true` |

The writes are safe to re-run. `inviteUser` sends nothing when the email already has a pending invitation or is already a member, `registerDevice` sends nothing for a UDID that is already registered (so a retry never spends one of the yearly device slots), and `cancelUserInvitation` succeeds when the invitation is already gone. Each of those cases is recorded with `noop: true` and a `note`.

## Dry runs and confirmation

`inviteUser`, `cancelUserInvitation`, `updateUser`, `registerDevice` and `updateDevice` take `dryRun`, which defaults to `true`. A dry run performs the same lookups as the real call (the pending-invitation and member checks, the UDID check, or a read of the current user, device or invitation) and writes a `change` record with `dryRun: true` describing what would be sent. `updateUser` and `updateDevice` list only the fields that would actually differ, and set `noop` when none would. Nothing is sent to Apple until I pass `dryRun: false`. A dry run and the apply that follows it write the same record name, so the plan and the result sit in one version history: `invite-<email>`, `cancel-<id>`, `user-<id>`, `register-<udid>` and `device-<id>`.

`request` sends `GET` freely but refuses `POST`, `PATCH` and `DELETE` unless `confirm` is `true`, because the passthrough can revoke a certificate or delete a profile.

`ACCOUNT_HOLDER` is not accepted in `roles`: Apple rejects it on invitations and role changes, and transfers it only in the web UI.

## Retries

A `429` is retried for every verb, honouring `Retry-After`. A `5xx` is retried only for `GET`, `HEAD`, `PUT` and `PATCH`, never for a `POST` or `DELETE` that Apple may already have committed, so a retry can never send a second invitation or spend a second device slot. `Retry-After` waits are capped at 60 seconds. Tokens live 1140 seconds by default, a minute under Apple's 20-minute ceiling, to absorb clock skew.

Xcode-managed team provisioning profiles (automatic signing) are not returned by the API, so `listProfiles` and `sync` see only profiles created in the developer portal or through the API.

The bearer token is only ever sent to the configured `apiBaseUrl` origin, and only over https: a non-https `apiBaseUrl` is refused. An absolute URL on any other host, including one passed to `request`, is refused before a request is made.

## Upgrading to 2026.12.14.1

The writes now default to `dryRun: true`, so a workflow step that relied on a write taking effect must pass `dryRun: false`, and a `request` step that sends anything but `GET` must pass `confirm: true`. Change records gained a `dryRun` field and are now named by target as listed above. Stored global arguments need no change.
