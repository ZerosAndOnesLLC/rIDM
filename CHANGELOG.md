# Changelog

Every release of rIDM, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html); until 1.0.0 a minor
version may break compatibility, and its notes say how, under **Upgrade notes**. That
heading also marks any release whose migrations do not keep the release before it
working, which makes its upgrade stop-the-world (see the docs' *Upgrading*).

A release's section becomes the body of its GitHub release
(`scripts/release/notes.sh`), and the release workflow refuses a tag whose version
has no section here. Changes land under **Unreleased** as they merge; cutting a
release renames that heading to the version and date.

## [Unreleased]

### Changed

- **Every dependency is on its latest stable release.** Rust: redis 1.8.4 (the 1.7.1 hold is lifted), sqlx 0.9.1, rustls 0.23.48, http 1.6, metrics 0.25 with metrics-exporter-prometheus 0.19, the AWS SDK (aws-config 1.13.4, aws-sdk-kms 1.133), hickory-resolver 0.26.4, lettre 0.11.25, rcgen 0.14.12, picky-krb 0.13.2, sha2 0.11.2, uuid 1.29.3, clap 4.6.10 and the rest of `Cargo.lock`. redis 1.8's connection futures are large, so the cache pool's connection checkout is now boxed instead of inlined into every caller's future; that is what overflowed the SAML integration suite's 2 MiB test-thread stack. testcontainers stays at 0.27 until testcontainers-modules takes 0.28. Console and example SPA: Next.js 16.5.1, ESLint 10.16 with eslint-config-next 16.5.1, Playwright 1.65.2, Radix dialog 1.3.4 and select 2.4.4, TanStack Query 5.108.6, lucide-react 1.88, Recharts 3.11.3 and current type packages. TypeScript 7 still ships no compiler API (typescript-eslint 8.74 accepts up to 6.0), so the `@typescript/native` / `typescript` 6.0 split stays.

### Security

- **Dependabot alerts cleared.** cross-spawn 7.1.2 (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f: command and argument injection on Windows) and minimatch 11.0.11 (GHSA-3924-r96c-gp9w) in the console's and example SPA's ESLint toolchain; neither reaches a built page. crypto-glue 0.2.3 moves webauthn-rs's test-only RSA to rsa 0.10.0, so the Marvin exception (RUSTSEC-2023-0071) is gone from `deny.toml` and `.cargo/audit.toml`.
- **serde_json 1.0.157** fixes RUSTSEC-2026-0649 (deserializing `RawValue` from a map skipped JSON validation) and RUSTSEC-2026-0650 (parsing untrusted input could overflow the stack).

- **New signing keys default to RSA-3072, and new SAML certificates last three years.** A tenant's key policy now defaults `rsa_bits` to `B3072` (was `B2048`), the size NIST asks of RSA keys used past 2030; the algorithm stays `RS256`, so relying parties need no change, and `B2048` and `B4096` remain selectable. The SAML IdP's self-signed signing certificates, made with the tenant's key size, are now valid for three years instead of ten: roll a SAML key over before its certificate's `not_after` if an SP checks validity. Existing JWT keys and SAML certificates are untouched, rotation keeps its 90-day cycle, and a tenant whose settings already name `B2048` keeps it until changed. ID token encryption has no default algorithm: a client chooses `RSA-OAEP-256` or `RSA-OAEP` itself, and `RSA-OAEP` stays for existing relying parties.
- **Azure Key Vault picks a quantum-safe key wrap when it can.** With `AZURE_KEY_VAULT_ALGORITHM` unset, rIDM reads the key's type once and wraps master-key generations with `A256KW` for an AES key in a Managed HSM, or `RSA-OAEP-256` for an RSA key (logging that RSA-wrapped generations could be unwrapped from a stored copy by a future quantum computer). `RSA-OAEP` (SHA-1) is no longer used to wrap: a configured `RSA-OAEP` wraps new generations with `RSA-OAEP-256` and still unwraps older ones. See *Key custody* for moving an RSA deployment onto a Managed HSM AES key.

## [0.5.1] - 2026-11-17

0.5.0 was tagged but its release build stopped at the test gate and published nothing, so 0.5.1 is the first 0.5 release: everything in [0.5.0's notes](https://github.com/ZerosAndOnesLLC/rIDM/blob/main/CHANGELOG.md#050---2026-11-17) ships here (every dependency on its latest stable release, majors included), along with `ridm-auth = "0.5"` on crates.io.

### Fixed

- The console's command bar buttons (tenant switcher, search) and the organization member picker are named by their visible text, as WCAG 2.5.3 asks: their labels used to replace it ("Search" over "Search users, clients, pages…").
- The OpenID conformance run uses the Playwright image of the installed Playwright version; a stale pin had stopped its browser driver from starting.

## [0.5.0] - 2026-11-17

### Changed

- **Every dependency is on its latest stable release, majors included.** Rust: jsonwebtoken 12, axum-server 0.9, maxminddb 0.33 and webauthn-rs 0.6 (the passkey tests' oracle, with `webauthn-rs-proto` 0.6 for the wire types) are the major moves, plus tokio 1.54, aws-lc-rs 1.19 and the AWS SDK. axum-server 0.9 wraps a TLS acceptor's service in its own `TlsService`, which the mTLS listener now accounts for. utoipa-swagger-ui 10.0.2 no longer pulls in the vulnerable zip, so the three zip advisories leave the ignore list; webpki-roots 1.0.12 drops the distrusted emSign intermediates (RUSTSEC-2026-0381, 0383). testcontainers stays at 0.27 until testcontainers-modules takes 0.28, and redis stays at 1.7.1: 1.8's larger futures (1.8.2 included) overflow the 2 MiB test-thread stack in the SAML integration suite's debug build. Console and example SPA: ESLint 10, TypeScript 7, Next.js 16.4, React 19.3.1, Radix Dialog 1.3 and Select 2.4. TypeScript 7 ships no compiler API yet, so, as its release notes recommend, `tsc` is TypeScript 7 (`@typescript/native`) while the `typescript` package is the 6.0 compatibility release that typescript-eslint and `next build` read.
- **Breaking for `ridm-auth`:** it re-exports `jsonwebtoken::Algorithm`, which is now jsonwebtoken 12's, so this release is 0.5: `ridm-auth = "0.5"`.
- New advisories that no release fixes yet are ignored with a reason, all in test-only dependencies: rsa's Marvin attack (RUSTSEC-2023-0071, through webauthn-rs 0.6), the unmaintained astral-tokio-tar (RUSTSEC-2026-0440, through testcontainers), and, for cargo-audit only, libsqlite3-sys (RUSTSEC-2026-0459), which sits in `Cargo.lock` as an optional dependency of sqlx but is never built. chrono is now flagged unmaintained (RUSTSEC-2026-0543, informational, no fix); it is ignored with a reason until rIDM moves to jiff or time.
- **Node.js 26 LTS** builds the UI: the `engines` field, CI and the container images (`node:26.13.0-bookworm-slim`) moved from Node 24.

## [0.4.1] - 2026-10-19

### Changed

- **Every Rust dependency is on its latest stable release.** Four RustSec advisories against rustls 0.23.45 (RUSTSEC-2026-0346 to 0349) are closed by 0.23.46; x509-parser 0.18, picky-krb 0.13, OpenTelemetry 0.33 (tracing-opentelemetry 0.34), utoipa 6 (utoipa-axum 0.3, utoipa-swagger-ui 10) and uuid 1.28 are the notable moves. testcontainers stays at 0.27 until testcontainers-modules follows. utoipa 6 no longer writes an empty `description` on a response, so every success response in the OpenAPI document now says `OK`, `Created`, `Accepted` or `No content`, and single-element `oneOf` wrappers around referenced schemas are gone; the document is otherwise the same. The three zip advisories (RUSTSEC-2026-0367 to 0369) are on the ignore list with a reason: zip is a build-time dependency of utoipa-swagger-ui that unpacks the crate's own vendored archive, never attacker-controlled input, and utoipa-swagger-ui 10 does not yet accept zip 9.
- The `ridm-auth` crate is published to [crates.io](https://crates.io/crates/ridm-auth) from this release on: `ridm-auth = "0.4"` replaces the git dependency in the quickstart, the crate's README and its `Cargo.toml` point at the docs and docs.rs, and the packaged crate carries the licence.

## [0.4.0] - 2026-10-14

### Added

- **The consoles restyled** ([docs](https://zerosandonesllc.github.io/rIDM/docs/admin/consoles.html)). The admin console has a dark command bar (tenant pill, search with ⌘K, theme switch), a sidebar with live counts and a needs-attention bell, the page as a sheet with breadcrumbs, and user and client details in a floating panel that deep links open. The overview shows four tiles with sparklines and deltas against the previous window, a needs-attention list (locked users, open invitations, keys expiring within 14 days, dead webhook deliveries) and a recent-activity feed. The account console has a dark header with the tenant mark, a security score with the next step to take, every section as a card and parsed user-agent labels on sessions and trusted devices. Every list is on one data table (windowed where long) with one footer for Load more / Newer / Older, skeletons while loading and empty states, and key, client-secret and certificate actions go through a confirmation dialog with a toast on success. Three typefaces are self-hosted (Bricolage Grotesque, Hanken Grotesk, JetBrains Mono); the fonts and the token sheet are documented in `design/README.md`.
- **Tenant appearance** (`settings.branding`, Settings → Appearance in the console): `skin` (`signal-v2` default, `signal`, `vault`, `registry`: four looks as token sets, chosen per tenant), `contrast_color` next to `primary_color` (six presets or custom; the console shows the readability ratios), `mode` (`system`, `light`, `dark`) and `allow_theme_switch`, plus `headline` and `tagline` for the sign-in page. The API validates the colours as CSS colour literals (hex for the contrast colour) and refuses unknown skins and modes. The administered tenant's appearance is worn by the console; the login page preview on the Appearance page renders the real shell.
- **Sign-in pages**: with the Signal v2 skin and a headline the page splits into a brand panel and the form; otherwise a single card. The footer carries the tenant links, Help, a language select and the theme switch (hidden when the tenant forbids switching; the tenant policy wins over the person's choice).
- **Server-side sort for users and clients**: `?sort=` and `?dir=` on `GET /admin/tenants/{slug}/users` (`created`, `username`, `email`, `status`, `last_login`) and `/clients` (`created`, `name`, `type`), with a sort-aware keyset cursor, so a sorted table pages without offsets. Four migrations add the supporting indexes with `CREATE INDEX CONCURRENTLY`.
- **Bulk actions**: enable, disable or delete a selection of users, and delete a selection of IP rules, with one confirmation and one summary toast.
- **Filters in the URL** on the users, clients and audit pages, so a filtered view can be bookmarked and shared; the audit filters apply as you type.
- `GET /admin/tenants/{slug}/stats` returns `previous` (the window before, for deltas), `counts` (users, groups, clients, webhooks, keys, identity providers), `attention` with `attention_total`, and `recent` (the eight newest audit events with actor and subject). The users list returns each row's `second_step` (`passkey`, `totp`, `otp` or none).
- `npm run screenshots` in `ui/` regenerates the site's screenshots with Playwright.
- **Valkey with a private CA and client-certificate authentication** (#23): `REDIS_TLS_CA_FILE` verifies a `rediss://` server against your own roots (outbound HTTPS keeps the system's), and `REDIS_TLS_CERT_FILE` + `REDIS_TLS_KEY_FILE` present a client certificate, which Valkey's `tls-auth-clients-user CN` maps onto an ACL user with no password. Single-server form only; per region as `REDIS_TLS_*_<NAME>`. The files are re-read whenever they change, so a renewal needs no restart. The Helm chart's `redis.tls` mounts the Secrets. The FIPS build asserts the connection's TLS configuration like every other.

### Fixed

- Card headers wrap instead of overflowing; the keys page fits a phone; a held modifier no longer starts a `g` shortcut sequence, and Escape cancels one; skip links on the auth and account shells; the console sign-in card no longer prefills the tenant with quotes and prefers the tenant named in the address.
- Hints, rails and status colours meet 4.5:1 in every skin, light and dark; the a11y sweep runs every console page in each skin.

### Upgrade notes

- The four migrations only add indexes, so a 0.3.0 server keeps running beside 0.4.0 and a rollback needs no database change. The new `settings.branding` fields have defaults; an exported tenant document from 0.3.0 imports unchanged.

## [0.3.0] - 2026-10-08

### Added

- **An optional FIPS 140-3 build** ([docs](https://zerosandonesllc.github.io/rIDM/docs/deploy/fips.html), #7). The `fips` cargo feature (off by default) and a new image, `ghcr.io/zerosandonesllc/ridm:<version>-fips`, built on Red Hat UBI 9 from `api/Dockerfile.fips` (no RHEL subscription needed). It runs every TLS connection on rustls' FIPS provider and the AWS-LC FIPS module. It refuses to start unless the module passes its self-test and the host is in FIPS mode; `FIPS_ALLOW_NON_FIPS_HOST=true` overrides the host check for development and CI only. Every feature of the standard build is included. The standard build and image are unchanged.
- **`FIPS_TRANSITION`** (FIPS build only): reads the secrets at rest written before the move to AES-256-GCM, logging and counting each read (`ridm_fips_non_approved_total`), so an existing deployment can switch to the FIPS build and re-encrypt with `rotate-master-key`.
- **PBKDF2-HMAC-SHA512 passwords in the FIPS build** (`PBKDF2_ITERATIONS`, default 210,000), with a 128-bit salt. Other formats are re-hashed at sign-in. Outside `FIPS_TRANSITION`, the FIPS build verifies and bulk-imports only PBKDF2 hashes. The standard build keeps argon2id and reads PBKDF2-SHA512 hashes, so a deployment can move between builds either way.
- **Kerberos: the RFC 8009 encryption types** (`aes128-cts-hmac-sha256-128`, `aes256-cts-hmac-sha384-192`), MIT's and RHEL IdM's default, next to RFC 3962's AES types.
- `GET /admin/tenants/{slug}/users?password_algo=…` lists the users whose password hash is in a given format.
- **Helm chart: FIPS and OpenShift deployments** (#21). `image.variant: fips` selects the `-fips` image. `database.tls` and `migrations.database.tls` mount a client certificate (a `kubernetes.io/tls` Secret, one per database role) and a CA, and add `sslmode`, `sslcert`, `sslkey` and `sslrootcert` to an inline URL, so the pods and the migration Job authenticate to Postgres by certificate with no password. `extraVolumes`/`extraVolumeMounts` on the pods and `migrations.extraVolumes`/`migrations.extraVolumeMounts` on the Job. `route.enabled` renders an OpenShift Route in place of the Ingress. `ci/fips-openshift-values.yaml` is the worked example (UIDs left to the restricted SCC), and the chart smoke test now installs against a Postgres that accepts only `hostssl … cert`, with the FIPS image in CI.
- **Secrets at rest in AES-256-GCM**, under a key derived per value with HKDF-SHA-256. Every server reads it. The FIPS build writes it now. The standard build keeps writing XChaCha20-Poly1305 for this release, so a rolling update or a rollback to 0.2.0 never meets a value it can't read, and switches in the next release. `rotate-master-key --status` counts the remaining XChaCha20 rows (`legacy_cipher_rows`).

### Changed

- Hashes, HMAC, random numbers, signing-key generation and TOTP all run on aws-lc-rs, in both builds. The algorithms and stored formats are unchanged: existing keys, TOTP enrolments and tokens keep working. `rsa`, `p256`, `ed25519-dalek` and `totp-rs` are no longer dependencies, and the RUSTSEC-2023-0071 (Marvin) exception is gone with `rsa`.
- Postgres TLS uses aws-lc-rs instead of `ring`.
- Imported PBKDF2 password hashes are verified with aws-lc-rs.
- **Passkeys are verified by rIDM's own WebAuthn relying party** on aws-lc-rs, which replaces webauthn-rs. The options, the checks and the stored format are the same, so existing passkeys keep working and a release that still uses webauthn-rs reads the ones registered now. Challenges come from the module's DRBG. Attestation statements are no longer re-verified (rIDM requests and trusts none), so authenticators that send TPM attestation now register. **rIDM no longer links OpenSSL**, in either build, and the `vendored-openssl` feature is gone.
- Kerberos crypto runs on aws-lc-rs, written in-house and checked against the RFC 3961, 3962 and 8009 vectors and a real MIT KDC. `picky-krb` is no longer a dependency of the server.
- The time spent for an unknown user or a user without a password now matches a real verification under the configured parameters, in either build. It used to verify a fixed, cheaper argon2id hash.
- Temporary passwords are drawn without modulo bias.

### Fixed

- The console overview's two-step adoption card described second factors as still to come; it now says what the number counts.

## [0.2.0] - 2026-09-24

The first published release. 0.1.0 was cut but never tagged or published, so this
release also contains everything its section of
[`CHANGELOG.md`](https://github.com/ZerosAndOnesLLC/rIDM/blob/main/CHANGELOG.md)
lists; the notes below are what came after it.

### Added

- SAML 2.0 identity provider. Every tenant publishes IdP metadata at
  `{issuer}/saml/metadata` (entity ID: the issuer) and answers `AuthnRequest`s
  over HTTP-Redirect and HTTP-POST at `/saml/sso` with a signed, optionally
  encrypted (AES-GCM or AES-CBC, RSA-OAEP) `Response`. A SAML application is
  registered as a service provider — a client of the new type `saml`, with
  `saml_service_providers` holding its entity ID, consumer URLs, logout URL,
  NameID format (pairwise persistent, transient, email or user id), attribute
  names, certificates and signing options — from its metadata or by hand, in
  the console's new SAML page or at `/admin/tenants/{slug}/saml/...`.
  Requests are admitted only from registered SPs, to registered consumer URLs,
  once, within ten minutes, with signatures checked against the SP's
  certificates (`require_signed_requests` to insist). The sign-in itself is
  the OIDC one: second factors (REFEDS MFA and Microsoft `multipleauthn`
  context classes are step-up requests), risk policy, consent and
  organizations apply unchanged. IdP-initiated sign-in (`/saml/init?sp=`) for
  SPs that opt in. Front-channel Single Logout: an SP's `LogoutRequest` ends
  the session and walks the browser through the session's other SAML SPs
  before answering, and RP-initiated logouts walk them too. The SAML signing
  keys are separate from the JWT keys and rotate only by hand (pending,
  published first → active → delete). SPs travel in the tenant document under
  `saml_service_providers`. New events `saml_key.created` and
  `saml_key.status_changed`. The XML signature, canonicalization and
  encryption code is rIDM's own (new dependencies `roxmltree`, `rcgen`,
  `x509-parser`, `flate2`; no C XML library); the parser refuses DTDs,
  signatures are accepted only over the element read, and it is checked
  against xmlsec1 in both directions (CI installs it) and fuzzed
  (`saml_message`). Both SAML roles are tested against Keycloak 26 on every
  build, each side configured from the other's metadata: rIDM as the IdP of a
  Keycloak realm and a Keycloak realm as rIDM's upstream (sign-in, encrypted
  assertions, tampered and replayed messages, Single Logout from either side,
  a key rollover picked up by a metadata refresh).
- Organizations within a tenant: membership (a user may belong to several, one
  of them primary), role grants scoped to an organization, email domains
  verified by DNS TXT record with auto-join, an organization step in the login
  flow, and an `org_id` claim in access and ID tokens taken from the session, so
  one user can act in different organizations in different sessions. New
  `ridm:orgs:read` and `ridm:orgs:write` permissions (user managers hold both),
  a console page, and a read-only list in the account console. A tenant with no
  organizations is unaffected, and no token gains a claim.
- Organization administrators: a role granted *inside* an organization now
  reaches the admin API for that organization alone — its record, members,
  domains, invitations and internal role grants — and never satisfies a
  tenant-wide permission check. A sixth built-in role, `ridm:org-admin`, is
  seeded in every tenant for it. Creating, deleting and listing organizations,
  changing a slug or status, and adding an existing user as a member stay
  tenant-wide; an organization's own administrator adds people through new
  org-scoped invitation routes, and `GET …/{org}/grantable-roles` says which
  roles they may grant there. `GET /admin/me` gained `organization` and
  `organization_permissions`, the console opens such an administrator on their
  own organization, and the MFA-for-administrators policy counts them.
- Risk-based adaptive authentication (`settings.risk`, off by default): four
  signals — new device, new country, impossible travel and failure velocity —
  each with a tenant-set weight, scored against two thresholds. `step_up_at`
  demands a second factor for that sign-in whatever the MFA policy says, and
  not even a trusted device waives it; `block_at` refuses the sign-in, opening
  no session, discarding the flow, denying a waiting device code and returning
  `access_denied` to the client. Either threshold at `0` switches that outcome
  off. Sign-ins are scored when a first factor passes and when a live session
  is reused at `/authorize` or a device approval; an allowed one records the
  country it came from as history. New `risk.step_up` and `risk.blocked` audit
  events (with the score, the signals and the country), a
  `ridm_risk_decisions_total` counter, and an Adaptive auth section in the
  console. Location comes from trusted-proxy headers
  (`GEOIP_COUNTRY_HEADERS`, `GEOIP_LATITUDE_HEADERS`,
  `GEOIP_LONGITUDE_HEADERS`) or a MaxMind DB file the deployment supplies
  (`GEOIP_DB`); with neither, the device and velocity signals still work.
- Admin impersonation (`settings.impersonation`, off by default): an
  administrator holding the new `ridm:users:impersonate` permission (built-in
  `ridm:owner` only) asks `POST /admin/tenants/{slug}/users/{user}/impersonate`
  with a reason for a one-time, 60-second link. Opening it gives that browser an
  SSO session as the user that lasts at most `max_minutes`. Every access and ID token
  minted from the session names the administrator in `act` (`{sub, iss}`) and
  expires with it, and the admin API refuses any token carrying `act`. The
  session owes none of the user's MFA, password-change or risk steps. The
  account API refuses everything that needs a recent sign-in, plus consent
  withdrawal, with the new `urn:ridm:error:impersonation-forbidden`, and no consent
  can be given. Users holding any admin permission can't be impersonated.
  The account console shows a banner with **End impersonation**, which ends
  the session and puts back the browser's own. New `impersonation.requested`,
  `impersonation.started` and `impersonation.ended` events. Every other event
  raised during the session carries the administrator as `impersonator`,
  stored in a new audit column `impersonator_id`. The column is covered by the hash
  chain only when set, so existing rows still verify. The audit API can filter on
  it, and the CSV export has it as a new last column.
- Audit chain verification you can run yourself: `ridm audit verify --file`
  checks a JSON export offline with the chain algorithm (now in `ridm-core`),
  streaming it. `--head` pins the hash the export must end on, and `--after`
  the hash it must follow, so consecutive exports prove one chain. `ridm audit
  verify` asks the server and `ridm audit export` streams a chain to disk. The
  verify endpoint gained `last_hash` and `scheduled`.
- A daily `audit_verify` job checks every chain that grew, from its last
  verified checkpoint. A break is stored, logged, counted
  (`ridm_audit_chain_breaks_total`, `ridm_audit_chains_broken`) and recorded
  once as the new `audit.chain_broken` event in that tenant's chain.
- Feature flags have their own console page (key, description, on/off, and
  per-organization values by slug), and applications can read them: the new
  standard `features` scope adds a `features` claim (the flags on for the
  sign-in's organization) to access and ID tokens, and `GET /t/{slug}/features`
  answers live for any access token of the tenant. `settings.features` values
  are now `{enabled, description, organizations}`; a bare boolean still loads
  and is still accepted.
- Backchannel sign-in (OpenID CIBA Core 1.0): `POST /t/{slug}/bc-authorize`
  takes a `login_hint` (username or email) or an `id_token_hint`, an optional
  `binding_message` and `requested_expiry`, and answers an `auth_req_id`; the
  client collects the tokens with the new `urn:openid:params:grant-type:ciba`
  grant, polling or after rIDM pings its notification endpoint
  (`backchannel_token_delivery_mode` `poll` or `ping`, per client; push is not
  offered). The user is emailed or texted a link to the account console's new
  **Requests** page, where they approve or deny; an approval is remembered as
  consent. At most five requests wait on one user. New
  `backchannel_request` message template, `backchannel.requested` and
  `backchannel.denied` events, `unknown_user_id` and `invalid_binding_message`
  errors, and the CIBA discovery metadata.
- The FAPI 2.0 Security Profile per client (`security_profile: fapi2`):
  registration refuses anything outside the profile, `/authorize` accepts only
  pushed requests, PKCE and DPoP-bound tokens are compulsory, client
  assertions must be PS256/ES256/EdDSA with the issuer as a string `aud`,
  request objects and DPoP proofs PS256/ES256/EdDSA, tokens and JARM responses
  are signed with ES256 or EdDSA even when the tenant defaults to RSA, and
  refresh tokens are not rotated. mTLS is not offered yet, so DPoP is the only
  sender constraint.
- `require_pushed_authorization_requests` per client, for PAR without the rest
  of the profile.
- SAML 2.0 identity providers upstream: an identity provider of the new kind
  `saml` (settings in `saml_identity_providers`) makes rIDM the service provider
  of a SAML IdP. It is set up from the IdP's metadata URL or document
  (`POST /admin/tenants/{slug}/identity-providers/saml-metadata`), and publishes
  its own SP metadata at `{issuer}/broker/{alias}/saml/metadata` (the SP entity
  ID), with signing and encryption certificates from the tenant's SAML keys.
  `AuthnRequest`s are signed and sent by HTTP-Redirect or HTTP-POST; the
  assertion consumer service accepts only responses signed with a registered
  certificate (the assertion itself unless `want_assertions_signed` is off),
  answering rIDM's request, for this SP and consumer URL, within their window,
  once, and decrypts encrypted assertions (`require_encrypted_assertions` to
  insist). The continue step after it is bound to the starting browser by a
  cookie (login CSRF). The NameID is the subject unless a mapper names an
  attribute (a transient NameID needs one); well-known attribute names (`mail`,
  the eduPerson and Microsoft claim URIs, …) feed the default claims. IdP-initiated
  sign-in is a per-provider opt-in landing on a client's `initiate_login_uri` or
  the account console. Single Logout both ways: the IdP's signed `LogoutRequest`
  ends the sessions it brokered and walks their SAML SPs (event
  `logout.upstream`); a sign-out at rIDM sends the IdP a `LogoutRequest` after the
  downstream SPs. The new hourly `saml_metadata_refresh` job re-reads metadata URLs
  daily (`…/{alias}/saml/refresh` does it now); metrics
  `ridm_saml_sp_responses_total`, `ridm_saml_metadata_refresh_total`. Console:
  a SAML choice under Identity providers and its settings page.
- LDAP / Active Directory upstream: an identity provider of the new kind `ldap`
  (settings in `ldap_identity_providers`; the service account's bind password
  encrypted where every provider keeps its secret). Directory users sign in with
  the password form: rIDM binds as their entry (found by `entryUUID` or
  `objectGUID`) and keeps no local password, so a password changed or an account
  disabled in the directory counts at once; an identifier no account has is looked
  up in the tenant's directories and imported through the link policy on a
  successful bind. The new `ldap_sync` job runs each directory's incremental
  sync (`modifyTimestamp` / `whenChanged`) on its interval and a full one daily,
  which also disables users who left the directory (or are disabled in AD) and
  enables them when they return; a full pass that reads nothing disables nobody.
  Directory groups become rIDM groups the directory owns (AD ranged `member`
  values read in full). `edit_mode: writable` writes password changes and resets
  (Password Modify, or `unicodePwd` on AD), email and mapped attributes to the
  directory first; `read_only` refuses them. Connections go over LDAPS or
  StartTLS (plain LDAP for loopback only) with an optional pinned CA, through the
  SSRF-checked resolver (private networks need `OUTBOUND_ALLOW_NETWORKS`).
  Admin API `POST …/identity-providers/{idp}/ldap/test` and `…/ldap/sync`;
  event `directory.synced`; metrics `ridm_ldap_syncs_total`,
  `ridm_ldap_sync_seconds`. Console: an LDAP / Active Directory choice under
  Identity providers with a connection test, sync status and Sync now. New
  dependency `ldap3` 0.12.1 (MIT/Apache-2.0, rustls).
- Kerberos / SPNEGO desktop sign-in: an identity provider of the new kind
  `kerberos` (settings in `kerberos_identity_providers`; the service's keytab
  encrypted where every provider keeps its secret, only its entries shown). The
  login page posts to the flow's new `/kerberos` step, on its own from the
  provider's `trusted_networks` (unless `prompt=login` or `max_age=0`) or from a
  "Continue with …" button; rIDM answers with an HTTP Negotiate challenge, and a
  browser holding a ticket for `HTTP/<host>` signs in without typing. Tickets are
  validated by rIDM itself (no system GSSAPI): the service principal and keytab,
  validity, allowed realms, the authenticator's client and clock, a replay cache
  in Valkey; AES encryption types only; the mutual-authentication answer is sent
  back. A principal finds its account through an LDAP provider
  (`ldap_idp_id`, looked up by `sAMAccountName`/`uid` or the principal
  attribute, and imported as a password sign-in would), or else its link, a
  local username (`match_username`) or a new account (`create_users`). The
  session's `amr` is `kerberos`, and SAML assertions state the Kerberos context
  class. Admin API `POST …/identity-providers/kerberos-keytab` reads a keytab
  without storing it; the tenant document carries the settings with the
  directory named by alias. Metric `ridm_kerberos_negotiations_total`. The
  acceptor is the new `kerberos` cargo feature (new dependency `picky-krb`
  0.12.4, MIT/Apache-2.0, pure Rust, for the RFC 3962 AES encryption), on in
  the released image and binaries; without it a provider can be configured but
  not used. Tested against MIT Kerberos (a KDC and GSSAPI initiator in a
  container, and headless Chromium negotiating in the browser suite).
- Mutual-TLS client authentication and certificate-bound access tokens
  (RFC 8705). Client certificates reach rIDM on a second listener that asks
  for them (`MTLS_BIND`, with `MTLS_CERT`/`MTLS_KEY` or the main TLS
  certificate) or in a header from a TLS-terminating proxy
  (`CLIENT_CERT_HEADER`, believed only from `TRUSTED_PROXIES`; PEM,
  URL-encoded PEM or base64 DER). Two new client authentication methods:
  `tls_client_auth`, a certificate chaining to one of the tenant's trusted
  authorities (new console page Security → Client certificates,
  `/admin/tenants/{slug}/mtls/trust-anchors`, `mtls_trust_anchors` in the
  tenant document, events `mtls_trust_anchor.created`/`.deleted`) and
  carrying the subject DN or SAN registered for the client; and
  `self_signed_tls_client_auth`, a certificate in the client's JWK Set.
  `tls_client_certificate_bound_access_tokens` binds a client's access
  tokens (and a public client's refresh tokens) to its certificate
  (`cnf.x5t#S256`); userinfo and the account and admin APIs check it, and
  token exchange will not loosen it. With `MTLS_PUBLIC_URL`, discovery
  publishes `mtls_endpoint_aliases` so browsers never meet a certificate
  prompt. Dynamic registration takes the RFC 8705 metadata, and a FAPI 2.0
  client may use mutual TLS for authentication and sender constraint in
  place of `private_key_jwt` and DPoP. `ridm-auth` gains
  `Validator::validate_with_certificate`, `Claims::x5t_s256` and
  `certificate_thumbprint`. New fuzz target `client_cert`.
- Key custody: an HSM or a key-management service can hold the master key
  instead of the environment. `KEY_WRAPPER` names the backend — `pkcs11` (any
  PKCS#11 HSM, AES-GCM on the token), `aws-kms`, `vault` (Vault or OpenBao
  Transit, with a token or the Kubernetes auth method), `gcp-kms` or
  `azure-key-vault` (Key Vault or Managed HSM) — and makes `MASTER_KEY`
  optional. Each master-key generation is then a random data key the backend
  wrapped, stored wrapped in the new `master_key_generations` table and
  unwrapped by every node at start-up, so no request calls the backend and a
  backend outage stops only the start of new nodes. Generations from the
  environment and from backends coexist (`KEY_WRAPPER_PREVIOUS` for a backend
  being left), so a deployment moves onto one, off it, or between two online
  with the existing re-encryption. Workload identity everywhere it exists:
  IRSA / EKS Pod Identity, GKE and Azure Workload Identity, workload identity
  federation files, Vault's Kubernetes auth (OpenShift too). New
  `ridm-api rotate-master-key --new-generation`, `ridm master-key
  new-generation`, `POST /admin/master-key/generations` and a **New
  generation** button in the console, whose master-key card now shows the
  backend and every generation; `GET /admin/master-key` gains `generations`
  and `key_wrapper`. New global event `master_key.generation_created`. Each
  backend is a cargo feature (`hsm-pkcs11`, `kms-aws`, `kms-vault`, `kms-gcp`,
  `kms-azure`), off in a plain build and on in the image; the static release
  binaries carry every one but PKCS#11. New dependencies `cryptoki` 0.12.1,
  `aws-config` 1.12.0 and `aws-sdk-kms` 1.121.0 (Apache-2.0), optional. The
  Helm chart gains `keyCustody`, and `masterKey` becomes optional with it.

- Data residency: per-tenant database routing. `DATA_REGIONS` names regional
  databases (`DATABASE_URL_<REGION>`, optional `DATABASE_READ_URL_<REGION>` and
  `REDIS_URL_<REGION>`); a tenant created with `data_region` keeps every
  tenant-scoped row in its region's database and its Valkey keys (sessions,
  flows, cached rows, the claims of opaque access tokens) in the region's Valkey,
  while the home database keeps the registry (`tenants.data_region`). The
  console's *New tenant* dialog offers the regions, `GET /admin/regions` lists
  them, and `/readyz` reports each under `checks.regions` without failing on one.
  `ridm-api move-tenant <slug> --region <name|home>` moves a tenant offline,
  checking row counts and the audit chain, and records `tenant.moved`. Jobs,
  migrations, master-key rotation and the lookups of SCIM tokens and personal
  access tokens run over every database; a node starts while a region is down.

- `POST /admin/download-tickets`: a single-use URL (60 s) for one export
  `GET`, so a browser downloads the exports (tenant configuration, users,
  audit) with its own download manager, streamed to disk, instead of
  holding them in memory. The console downloads every export this way.

### Changed

- `ridm-api migrate` applies migrations to every configured database, the home
  one first. Tenant-scoped rate-limit counters moved under the tenant's key
  prefix (`ridm:t:{tenant}:rl:…`), so counters reset once on upgrade.
- `ridm-api migrate` no longer reads the master key, and the Helm chart's
  migration Job no longer receives it.

- The audit export sink (`AUDIT_SINK_URL`) ships from the database instead
  of an in-memory queue. It keeps a cursor per chain and advances it only
  once the receiver accepts the rows, backing off up to a minute on failure,
  so a receiver outage or a restart no longer loses rows. Delivery is at
  least once, so deduplicate on the row's `id`. A newly configured
  destination starts at the chains' current heads. HTTP batches are one chain
  each, in order, and are signed with `X-RIDM-Signature` when
  `AUDIT_SINK_SECRET` is set. `syslog+tls://` (RFC 5425) and
  `AUDIT_SINK_CA_FILE` are new. `ridm_audit_sink_dropped_total` is gone;
  watch `ridm_audit_sink_lag_rows` instead.
- Admin API lists that returned every row now page like the others
  (`{items, next_cursor}`, `?cursor= &limit=`): a group's and an
  organization's members (in the order they joined, each with `joined_at`,
  and `?search=` on username or email), a role's holders and an
  organization's role grants (each with the user's `username`). A user's
  consents carry the client's name and public `client_id`. Group and
  organization details count members instead of loading them. SCIM
  `/Groups` honours `excludedAttributes=members`.
- Export file names: the users export is `{slug}-users.json` / `.csv` (was
  `users.json`) and the tenant configuration `{slug}.ridm.json` (was
  `tenant-{slug}.json`), the names the console already saved them under.

### Fixed

- Brokered sign-ins through OpenID Connect and OAuth 2.0 providers are now
  bound to the browser that started them: a `SameSite=Lax` cookie set at
  `/broker/{alias}/start` must come back to the callback, so a callback URL
  opened in another browser no longer signs it in to someone else's account
  (login CSRF). Posted callbacks (`form_post`, Apple) are parked and continued
  by a same-site GET at `…/callback?continue=`.
- The SAML IdP's front-channel logout page, shown when OIDC front-channel
  logout URLs have to be framed, dropped the auto-posting form of a
  POST-binding SP's `LogoutResponse`; the form is now embedded and submitted
  after the frames.
- A sign-out started by a downstream SAML SP now reaches the upstream SAML IdP
  that brokered the session before the SP is answered.

- Dynamic registration accepted `require_pushed_authorization_requests` and
  dropped it; it is now stored and enforced.
- The legacy password verifier took its iteration count from the stored hash
  and allowed up to ten million rounds, which is about 25 seconds of CPU for
  PBKDF2-SHA512: an imported or crafted hash turned every sign-in attempt
  against that account into a worker held hostage. The ceiling is now a
  million, above every corpus rIDM imports from, and a hash beyond it is
  refused rather than computed. Found by the `jwt_decode` fuzz target.

## [0.1.0] - 2026-09-19

Cut but never tagged or published; everything here ships in 0.2.0.

### Added

- Multi-tenant OpenID Connect provider: authorization code with PKCE, PAR, JAR,
  JARM, DPoP, device authorization, client credentials, token exchange, refresh
  rotation, introspection, revocation, RP-initiated, front- and back-channel logout,
  dynamic client registration.
- Users, groups, roles, resource servers and permissions; passwords, magic links,
  TOTP, WebAuthn passkeys, recovery codes; social and OIDC brokering; SCIM 2.0;
  bulk import from Keycloak and Auth0 exports.
- Admin and account consoles, embedded in the server binary.
- Webhooks, a tamper-evident audit log with export sinks, rate limits, IP rules
  and CAPTCHA.
- The `ridm` admin CLI and the `ridm-auth` crate for Rust resource servers.
- Container image, Helm chart, production docker-compose stack with nginx, Caddy
  and Traefik configurations, and a documentation site.
- Release workflow: signed multi-arch images with SBOMs, static Linux binaries,
  the Helm chart as an OCI artifact, checksums signed with Sigstore.
- Backup and restore, and upgrade, guides; a start-up check that refuses a master key
  that does not decrypt the database's signing keys, and a warning when the database was
  migrated by a newer release.
- `/.well-known/security.txt` is the operator's: `SECURITY_CONTACT`,
  `SECURITY_POLICY_URL` or a whole `SECURITY_TXT_FILE`, and 404 until one is set.

[Unreleased]: https://github.com/ZerosAndOnesLLC/rIDM/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/ZerosAndOnesLLC/rIDM/releases/tag/v0.5.1
[0.5.0]: https://github.com/ZerosAndOnesLLC/rIDM/releases/tag/v0.5.0
[0.4.1]: https://github.com/ZerosAndOnesLLC/rIDM/releases/tag/v0.4.1
[0.4.0]: https://github.com/ZerosAndOnesLLC/rIDM/releases/tag/v0.4.0
[0.3.0]: https://github.com/ZerosAndOnesLLC/rIDM/releases/tag/v0.3.0
[0.2.0]: https://github.com/ZerosAndOnesLLC/rIDM/releases/tag/v0.2.0
