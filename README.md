# auth-service

Authentication and identity for the IoTMining/IIoTEdge platform: login,
self-registration with OTP verification, refresh-token rotation, RBAC,
brute-force protection, and a super-admin panel. Every other service on
the platform trusts the JWTs this service issues.

See [`CHECKLIST.md`](CHECKLIST.md) for what's production-verified vs. still
open, and [`TODO.md`](TODO.md) for the reasoning behind each open item.

## Features

- **Login** — username/email + password against BCrypt-hashed
  credentials, stateless JWT access tokens plus an HttpOnly/Secure/
  `SameSite=Strict` refresh-token cookie.
- **Self-registration with OTP verification** — a two-phase flow: the
  request is staged in Redis (5 min TTL) and an OTP is sent over
  email/SMS via notification-service; only on successful verification is
  a tenant created (via tenant-management-service) and the user
  persisted. A failed user-save after the tenant call succeeds triggers
  a compensating rollback of the tenant.
- **Refresh-token rotation with reuse detection** — opaque, server-side
  tokens, one live browser session per user. Every token issued from one login
  shares a `familyId`; rotating marks the old token revoked (kept, not
  deleted, until it expires) rather than deleting it outright, and issues
  a new token in the same family. Presenting an already-revoked token -
  the signature of a stolen-and-replayed token - or a mismatched IP
  revokes the *entire* family and forces a full re-login, not just the
  one token.
- **Mobile sessions** — with the header `X-Client: mobile`, the same
  endpoints carry the refresh token in the body instead of the cookie,
  one session per device next to the browser session. See
  [Mobile mode](#mobile-mode).
- **Password reset** — `POST /password-reset/init` always returns the
  same generic response whether or not the identifier matches a real
  account (no enumeration signal), and only emails/texts an OTP for a
  real one; `POST /password-reset/confirm` verifies it (same attempt cap
  as other OTP flows), updates the password, and revokes every existing
  session for that user - a reset is exactly the moment a compromised
  account's other sessions need to die.
- **Login MFA (opt-in, OTP-based)** — `POST /mfa/enable` /
  `POST /mfa/disable` (the latter requires re-entering the current
  password) toggle it per account. When enabled, `/login` withholds the
  access token after a correct password and emails/texts an OTP instead;
  `POST /mfa/verify` completes the login once that OTP is confirmed.
- **Account lockout** — after `account.lockout.max-attempts` (default 5)
  failed logins, the account is locked for `account.lockout.duration-minutes`
  (default 15); a correct password during the lockout window is still
  rejected. Resets on the next successful login.
- **Rate limiting** — a Redis sliding-window limiter (`@RateLimited`) on
  `/login`, `/register`, `/register/verify`, and `/otp/resend`, keyed by
  client IP. Its `429` carries `Retry-After` in whole seconds. Mobile
  refreshes have their own limits: per session, and per connection address
  for tokens that are not known.
- **OTP attempt limiting** — capped at `otp.max.attempts` (default 5)
  wrong guesses per registration attempt before the OTP must be
  re-requested; resend itself is separately capped at
  `otp.resend.max.per.hour` (default 3).
- **RBAC** — `ROLE_SUPER_ADMIN` / `ROLE_ADMIN` / `ROLE_MANAGER` /
  `ROLE_USER`, enforced via Spring Security method security
  (`@PreAuthorize` and JSR-250 `@RolesAllowed`), plus explicit
  tenant-ownership checks where a path carries a `tenantId`.
  Multi-tenancy itself is delegated to tenant-management-service; this
  service only stores the `tenantId` a user belongs to.
- **Super-admin panel** — paginated user listing, revoke-access
  (deactivate + clear login data), and an enriched tenant → company →
  user tree (calls tenant-management-service, then joins in local user
  details).
- **Token cleanup** — a scheduled sweep removes expired login-history
  rows and expired refresh tokens, in bounded batches (`app.cleanup.batch-size`,
  default 500, capped at 20 batches per run so a large backlog can't turn
  one run into one long-running transaction), and safe under multiple
  replicas via [ShedLock](https://github.com/lukas-krecan/ShedLock) — without
  it, every instance would run the same sweep redundantly the moment this
  service scales beyond one. See `TODO.md` for why this isn't (yet) a
  Redis-native-TTL design instead.

## Architecture

```mermaid
sequenceDiagram
    actor PublicUser as Unregistered User
    participant Auth as Auth Service
    participant Redis as Redis (Cache)
    participant TMS as Tenant Service (TMS)
    participant DB as Auth Database

    Note over PublicUser, Auth: Phase 1 - Initiation (nothing saved to DB yet)
    PublicUser->>Auth: POST /register (name, email, org name)
    Auth->>Redis: Save "prospect" data (TTL 5 min)
    Auth-->>PublicUser: OTP sent (email/SMS)

    Note over PublicUser, Auth: Phase 2 - Verification & creation
    PublicUser->>Auth: POST /register/verify (OTP + identifier)
    Auth->>Redis: Fetch prospect data
    Auth->>Auth: Verify OTP (capped at otp.max.attempts)

    Note right of Auth: Tenant first...
    Auth->>TMS: POST /api/v1/tenants
    TMS-->>Auth: tenantId (UUID)

    Note right of Auth: ...user second
    Auth->>DB: INSERT user (tenantId from TMS)

    Auth-->>PublicUser: 201 - account created
```

## API reference

All routes are under `/api/v1/auth`.

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | `/login` | public, rate-limited | Returns `{accessToken}` + sets `refresh_token` cookie, or `{mfaRequired: true, identifier}` if MFA is enabled |
| POST | `/mfa/verify` | public, rate-limited | Completes a login that returned `mfaRequired`; same response shape as `/login` on success |
| POST | `/mfa/enable` | authenticated | Turns on login MFA for the caller's own account |
| POST | `/mfa/disable` | authenticated | Turns it off - requires `currentPassword` in the body |
| POST | `/refresh` | cookie-based | Rotates the refresh token; revokes the whole token family on reuse or IP mismatch |
| POST | `/logout` | cookie-based | Revokes the refresh token |
| GET | `/validate` | Bearer token | Token introspection - returns `X-User-Id`/`X-Tenant-Id` headers |
| POST | `/register` | public, rate-limited | Starts OTP verification, nothing persisted yet |
| POST | `/register/verify` | public, rate-limited | Creates the tenant + user on a correct OTP |
| POST | `/otp/resend` | public, rate-limited | Capped at `otp.resend.max.per.hour` |
| POST | `/password-reset/init` | public, rate-limited | Always the same generic response - no enumeration signal |
| POST | `/password-reset/confirm` | public, rate-limited | Resets the password and revokes every existing session |
| POST | `/users` | `ROLE_ADMIN`/`ROLE_SUPER_ADMIN` | Creates a user in the caller's own tenant |
| POST | `/tenants/{tenantId}/users` | `ROLE_SUPER_ADMIN` | Creates a user in an arbitrary tenant |
| GET | `/tenants/{tenantId}/users-list` | authenticated | Own tenant only, unless `ROLE_SUPER_ADMIN` |
| GET | `/super-admin/getUserDetails` | `ROLE_SUPER_ADMIN` | Paginated user listing |
| POST | `/super-admin/revokeUser` | `ROLE_SUPER_ADMIN` | Deactivates a user and clears their login data |
| GET | `/super-admin/tenant-companies-users-details` | `ROLE_SUPER_ADMIN` | Enriched tenant → company → user tree |

### Mobile mode

`X-Client: mobile` (any letter case) switches `/login`, `/mfa/verify`,
`/refresh` and `/logout` to mobile mode. The second header,
`X-Device-Id`, is a UUID that the app creates once and keeps. The refresh
cookie is neither read nor set, and every answer has
`Cache-Control: no-store`, errors included. Errors are
`{statusCode, message}`:

- over the shared limit of `/login` and `/mfa/verify`: `429` with
  `Retry-After` (whole seconds until the window has room);
- a body that fails validation: `400`, the message names each field;
- a body that is missing or not JSON: `400`; another content type: `415`;
  another method: `405`;
- anything unexpected: `500`.

| Call | Answer |
|---|---|
| `/login`, `/mfa/verify` | As for browsers, plus `data.refreshToken` and `data.refreshExpiresAt` (epoch ms). Without a valid `X-Device-Id` the login succeeds without these two |
| `/refresh` with `{"refreshToken": "…"}` | `200 {accessToken, refreshToken, refreshExpiresAt}` |
| | `400 {statusCode, message}` - no token in the body, or no valid `X-Device-Id` |
| | `401 {statusCode, message}` - log in again |
| | `429 {statusCode, message}` with `Retry-After` (seconds) - nothing has changed, the same token can be sent again later |
| `/logout` with `{"refreshToken": "…"}` | Always `200 {message}`; ends the session of the token |

- Every refresh returns a new refresh token. If no response arrives,
  repeat the request with the same token: this works for 24 hours after
  its first use (30 seconds for a super admin), as long as none of the
  tokens it returned was used, and at most 50 times.
- Parallel refreshes with one token each get a token of their own. The
  first of these that is used stays valid, the others do not.
- A token that is used outside these rules, or with another device id,
  ends the session.
- Limits: 10 refreshes per minute and session, counted for every token of
  the session. Only a refresh that would return a new token waits for
  the limit (`429`); a refresh that ends the session is answered at once.
  Unknown tokens: 300 per minute and connection address. The address is
  the one the connection comes from, never a header; behind the gateway
  all of them share one budget.
- A session ends 30 days after the last refresh, or with a refresh while
  the account is disabled. A user can have 10 devices; one more replaces
  the device used least recently.
- A login replaces only the session of the same device, or the browser
  session when it comes from a browser. A password reset or change ends
  all of them.
- Access tokens of a mobile session have two more claims: `client`
  (`mobile`) and `did` (the device id).
- When the session of a phone ends (logout, a token used outside the
  rules or from another device, or the device limit), the push
  registration of that phone is removed in notification-service. A
  password reset or change and a disabled account remove those of all
  the user's phones. This runs in the background after the answer is
  committed, is tried up to three times, and never changes an answer.
  Every attempt sends `registeredBefore` (epoch milliseconds): the
  instant the change was committed, the same in every retry, so a phone
  that registers again after that keeps its registration.
  `auth_push_cleanup_total{scope,result}` counts it: `scope` is `device`
  or `user`; `result` is `removed`, `skipped` (the phone signed in again
  first), `rejected` (refused, not repeated), `failed` (no success after
  the last attempt) or `dropped` (too many waiting, or shutting down).
- `auth_mobile_refresh_total{result}` counts refreshes by result: `ok`,
  `grace` (repeated within 30 seconds), `recovered` (repeated later),
  `limited` (would have returned a token, over the limit),
  `superseded`, `replay`, `device_mismatch`, `expired`, `unknown`,
  `disabled`.
- A refresh does not depend on Redis.
  `auth_mobile_refresh_limiter_unavailable_total` counts those answered
  while Redis could not be reached.

**Going back to a version without mobile mode:** stop this version, run
`DELETE FROM refreshtoken WHERE client_type = 'mobile';`, then start the
previous one. Phones have to log in again; browser sessions continue. The
additional columns can stay.

```bash
curl -X POST http://localhost:8051/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jane.doe", "password": "S3cure!Pass"}'
```

Error responses (`GlobalExceptionHandler`) are `{timestamp, status, error, message}`,
except login/registration outcomes, which return `{statusCode, message, data?}`
in the response body with the same value mirrored as the HTTP status.

## Configuration reference

| Property | Default | Purpose |
|---|---|---|
| `jwt.secret` | *(required, no fallback in prod)* | Base64 HMAC-SHA key |
| `app.jwt.expiration-min` / `app.jwt.admin-expiration-min` | 30 / 1440 | Access token TTL (minutes) |
| `app.jwt.refreshExpirationMs` | 604800000 (7 days) | Refresh token TTL |
| `app.mobile-session.refresh-ttl-ms` (`MOBILE_REFRESH_TTL_MS`) | 2592000000 (30 days) | Lifetime of a mobile session without a refresh |
| `app.mobile-session.refresh-grace-ms` (`MOBILE_REFRESH_GRACE_MS`) | 30000 | How long parallel refreshes with one token each get a token of their own |
| `app.mobile-session.max-devices` (`MOBILE_MAX_DEVICES`) | 10 | Mobile devices per user |
| `app.mobile-session.refresh-limit-per-session` (`MOBILE_REFRESH_LIMIT_PER_SESSION`) | 10 | Mobile refreshes per minute and session |
| `app.mobile-session.unknown-token-limit-per-ip` (`MOBILE_UNKNOWN_TOKEN_LIMIT_PER_IP`) | 300 | Mobile refreshes with an unknown token per minute and connection address (behind the gateway: in total) |
| `app.push-cleanup.enabled` (`PUSH_CLEANUP_ENABLED`) | true | Remove push registrations in notification-service when mobile sessions end |
| `app.push-cleanup.max-attempts` (`PUSH_CLEANUP_MAX_ATTEMPTS`) | 3 | Attempts per removal |
| `app.push-cleanup.backoff-ms` (`PUSH_CLEANUP_BACKOFF_MS`) | 2000 | Pause before the second attempt; four times as long before each further one |
| `admin.seed.email` / `admin.seed.password` (`SUPER_ADMIN_EMAIL` / `SUPER_ADMIN_PASSWORD`) | *(none)* | Initial super-admin seed account. Created only when both are set, the password has at least 16 characters, and the account does not exist yet; otherwise skipped with a warning |
| `account.lockout.max-attempts` / `.duration-minutes` | 5 / 15 | Brute-force lockout |
| `otp.max.attempts` | 5 | Wrong-guess cap per OTP |
| `otp.resend.max.per.hour` | 3 | Resend budget per prospect |
| `rate.limit.max-requests` / `.time-window` | 10 / 1 (minute) | Sliding-window limiter |
| `cors.allowed-origins` | profile-specific | CSV of allowed origins |
| `tenant.service.url` / `notification.service.url` (`TMS_SERVICE_URL` / `NOTIFICATION_SERVICE_URL`) | - | Downstream service URLs; notification-service is called directly, not through the gateway |
| `spring.data.redis.host/port/password/ssl.enabled/timeout` | - | Redis connection (read by a custom `RedisConfig`/`LettuceConnectionFactory`, not Boot's `RedisAutoConfiguration`, so it needs its own `RedisTemplate` with JSON value serialization for `OtpStore`) |
| `app.cleanup.token-interval` | 300000 (5 min, ms) | How often the token-cleanup sweep runs |
| `app.cleanup.batch-size` | 500 | Rows deleted per batch in the sweep (capped at 20 batches/run) |
| `eureka.client.service-url.defaultZone` | profile-specific | Dev's fallback includes local basic-auth creds for convenience; prod has none - see `application-{dev,prod}.yml` |

OTP-backed flows (registration, password reset, login MFA) all share the
same `otp.max.attempts` guess cap; there's no separate property per flow.

## Known limitations

See [`TODO.md`](TODO.md) for the full list with reasoning. Worth knowing
before relying on this service in a new way:

- **Login MFA is OTP-based (email/SMS), not TOTP.** It reuses the same
  `OtpStore` mechanism as registration/password-reset rather than an
  authenticator-app/QR-code flow, which means every MFA login has a
  dependency on notification-service being reachable. A deliberate
  choice to reuse existing, tested infrastructure rather than add a new
  TOTP library - revisit if that dependency becomes a real problem.
- **The CI workflow (`.github/workflows/ci.yml`) is untested against a
  live runner.** It reconstructs the local multi-repo layout this
  service's build actually needs (see the workflow's own header comment)
  and was verified by locally simulating that exact checkout layout
  end-to-end (`BUILD SUCCESS`, all tests passing) before being added -
  but that's not the same as a real GitHub Actions run. It also needs a
  `PLATFORM_REPO_TOKEN` secret configured with read access to the
  `iotmining` and `common` repos before it can run at all.

## Quality Gates & Production Readiness

Every `mvn verify` runs the full quality pipeline. A failure in any gate fails the build.

| Gate | Tool | Threshold |
|---|---|---|
| Build environment | Maven Enforcer | Java ≥ 21, Maven ≥ 3.6.3, no duplicate dependencies |
| Unit tests | JUnit 5 / Mockito / AssertJ | 185 tests, zero failures |
| CI | GitHub Actions (`.github/workflows/ci.yml`) | Runs the same `mvn verify` on every PR/push to `main` - see Known limitations below on its current setup requirements |
| Coverage | JaCoCo | ≥ 85% instructions, ≥ 65% branches (logic classes) |
| Static & security analysis | SpotBugs + FindSecBugs | Zero unsuppressed findings (Medium+, effort Max) |

### Commands

```bash
mvn test                       # tests + coverage report (target/site/jacoco/index.html)
mvn verify                     # everything above, gates enforced

# the repository-backed tests on Postgres instead of in-memory H2
docker run -d --rm --name auth-test-db -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:17
AUTH_TEST_DATASOURCE_URL=jdbc:postgresql://127.0.0.1:55432/postgres \
AUTH_TEST_DATASOURCE_USERNAME=postgres AUTH_TEST_DATASOURCE_PASSWORD=test \
mvn test -Dtest='MobileSessionTest,MobileLoginPasswordCheckTest,WebSessionResponsesTest'
docker rm -f auth-test-db
mvn spotbugs:gui               # browse SpotBugs findings interactively
```

### SonarQube

The scanner plugin is inherited from the root pom (server: `sonar.host.url`, default
`http://localhost:9000`). Coverage (JaCoCo XML) and SpotBugs reports are wired in via
properties in this module's pom.

```bash
# one-time: start a local server
docker compose -f ../../infrastructure/sonarqube/docker-compose.yml up -d

# analyze (token from SonarQube > My Account > Security)
mvn clean verify sonar:sonar -Dsonar.token=<TOKEN>
```

### Dependency CVE audit

OWASP Dependency-Check is configured in the `security-audit` profile (fails on CVSS ≥ 7).
It needs an [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) and several
minutes on first run, so it is meant for CI or an explicit local run:

```bash
mvn -Psecurity-audit dependency-check:check -Dnvd.api.key=$NVD_API_KEY
```

### Suppression policy

`spotbugs-exclude.xml` holds two kinds of entries: permanent rule noise
(Spring DI / Lombok `EI_EXPOSE_REP*`) and a **baseline** of pre-existing findings pinned
to specific classes. The same bug in new code still fails the build. When you fix a
baselined issue, delete its entry — the baseline only shrinks.
