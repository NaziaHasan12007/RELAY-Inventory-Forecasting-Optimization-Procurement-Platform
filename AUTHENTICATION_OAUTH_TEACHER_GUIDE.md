# RELAY Authentication and OAuth 2.0 Implementation Guide

## Purpose

This guide explains the authentication, authorization, registration, password-reset, and OAuth 2.0 implementation in RELAY. It is intended to explain the design and important terms before demonstrating the Postman requests in the [README Postman walkthrough](./README.md#complete-postman-flow).

## Short explanation

RELAY has two related but distinct token systems:

1. **Application JWT:** issued after a user signs in with email and password. It identifies the signed-in user and remains supported for existing API clients. It is also used to authenticate the user's authorization and consent request.
2. **OAuth access token:** issued by RELAY's OAuth authorization server after an authorization-code exchange with PKCE. It grants access to specific APIs and scopes.

An OAuth refresh token can be exchanged for a new access token. It is not used to call product endpoints. The existing `STORE_MANAGER` role remains required; OAuth scopes add a second, more specific permission check.

Logout is session-specific. Logging out with an application JWT revokes only that JWT. Logging out with an OAuth access token and its current refresh token revokes the access/refresh token family, including tokens issued during rotation; other sessions remain valid. Clients should also delete their locally saved token values.

The backend uses the existing Express application, Prisma, and PostgreSQL. It does not use Google or GitHub login.

## Terms to explain

| Term | Meaning in RELAY | Why it is needed |
|---|---|---|
| Authentication | Proving which user is signing in, using email/password and, during registration, email verification. | The API must identify the caller before deciding what they may access. |
| Authorization | Deciding whether an identified user/client may perform a requested action. | A valid identity alone should not grant every permission. |
| Resource owner | The RELAY user whose data an OAuth client wants to access. | The user reviews and approves the requested client and scopes. |
| OAuth client | An application registered with RELAY and assigned a unique `client_id`. | RELAY must know which application is requesting authorization and which callback URIs and scopes it may use. |
| Public client | A client that cannot safely keep a client secret, such as a browser or native app. | This implementation registers public clients and requires PKCE for them. |
| Redirect URI | The registered callback address to which RELAY returns the authorization result. | An exact allowlist prevents authorization codes being redirected to an attacker's address. |
| Authorization code | A short-lived, single-use value returned after user authorization. | It lets the client exchange the user's approval for tokens without placing tokens in the browser redirect. |
| Access token | A bearer credential presented to protected APIs. | It represents the client's granted access; possession permits its use until expiry or revocation. |
| Refresh token | A longer-lived credential used only at the token endpoint to obtain a replacement token pair. | The user does not need to repeat the authorization flow whenever an access token expires. |
| Scope | A named permission such as `inventory:read`. | It limits an OAuth token to the specific API actions the user and client requested. |
| Role | RELAY's application-level role, currently `STORE_MANAGER`. | It retains the existing broad role policy. A scope cannot override the role check. |
| PKCE | Proof Key for Code Exchange. The client proves it has a secret verifier when exchanging a code. | It prevents an intercepted authorization code from being redeemed by a different client. |
| `code_verifier` | A high-entropy random string created and retained by the client. | It is sent only to the token endpoint, where it proves possession of the original client-side secret. |
| `code_challenge` | A derived value sent during authorization; with `S256`, it is Base64URL(SHA-256(`code_verifier`)). | RELAY can bind the authorization code to the verifier without receiving the verifier up front. |
| `state` | A client-generated value returned unchanged with the authorization result. | The client uses it to correlate the response with its request and mitigate request-forgery attacks. It is not a token or password. |
| Consent challenge | A short-lived, one-use RELAY value returned with the consent preview. | It binds the user's later approval to the exact user, client, callback, scopes, state, and PKCE challenge reviewed. |
| Bearer token | A token sent in `Authorization: Bearer ...`. | It is the standard HTTP method used here to present JWT and OAuth access tokens. Keep it secret. |
| Session revocation | Server-side invalidation of the current JWT or OAuth token family. | Stateless JWTs cannot be deleted from the server, so RELAY stores their hashes until expiry; OAuth token records are marked revoked. |

## Existing email/password authentication

### Registration and email verification

1. `POST /api/v1/auth/register` validates the name, email, password, and optional confirmation.
2. Email is normalized to lowercase. Passwords require at least 12 characters and are hashed with bcrypt before being placed in a pending registration challenge.
3. RELAY creates a cryptographically random six-digit OTP and emails it through Nodemailer. Only an HMAC-SHA-256 hash of the OTP is stored.
4. `POST /api/v1/auth/verify-otp` verifies the OTP. `/api/v1/auth/verify-registration` remains an alias for compatibility.
5. A user account is created only after successful verification. The current role is assigned as `STORE_MANAGER`; registration validation does not permit users to choose `ADMIN`.

Registration OTPs expire after five minutes, allow at most five attempts, and have a resend cooldown. An expired or exhausted challenge cannot create an account.

### Login and application JWT

`POST /api/v1/auth/login` compares the supplied password with the stored bcrypt hash. On success it returns:

- The user's safe public profile (not the password hash).
- A signed JWT containing the user ID (`sub`) and database role.

The JWT is signed with HS256, has the configured expiry, and includes the `relay-api` issuer and `relay-client` audience. The authentication middleware verifies the signature, algorithm, issuer, audience, expiry, and payload format before accepting it.

This JWT is **not the OAuth access token**. It preserves current RELAY login and API behavior and serves as the authenticated user's session credential at the OAuth authorization/consent endpoints.

`POST /api/v1/auth/logout` revokes only the presented JWT by storing its SHA-256 hash and expiry. The middleware checks that revocation record on later requests, so the same JWT returns `401`; other independently issued JWTs are unaffected. The raw JWT is not stored.

### Password reset

1. `POST /api/v1/auth/forgot-password` returns a generic response whether or not an account exists, avoiding direct email-account enumeration.
2. If the account exists, RELAY emails a six-digit OTP. The OTP is stored only as an HMAC hash, with expiry and attempt limits.
3. `POST /api/v1/auth/verify-reset-otp` verifies the OTP once and returns a random reset token. Only the reset token's HMAC hash is stored.
4. `POST /api/v1/auth/reset-password` checks the token, expiry, and verification state; then stores the new password as a bcrypt hash and consumes the challenge.

The reset token is separate from all session and OAuth tokens. Changing a password does not turn an OTP or reset token into an API credential.

## OAuth architecture and complete flow

The server uses `@node-oauth/express-oauth-server` 4.2.x, backed by `@node-oauth/oauth2-server` 5.3.x. OAuth routes are mounted on the existing Express app:

- `GET /oauth/authorize`: validates the request and returns a consent preview and one-use consent token.
- `POST /oauth/authorize`: accepts the user's explicit approval or denial. On approval, the OAuth library issues a code and redirects to the exact registered callback.
- `POST /oauth/token`: exchanges an authorization code for tokens or rotates a refresh token.

The flow is:

1. A user registers, verifies their email, and signs in.
2. Login returns the existing application JWT. The client retains it for the user's authorization request.
3. The client generates a PKCE verifier and S256 challenge. The verifier stays with the client.
4. The client calls `GET /oauth/authorize` with its client ID, exact redirect URI, requested scopes, state, and challenge. The request uses the signed-in user's application JWT.
5. RELAY validates the client, callback, response type, scopes, and PKCE parameters. It returns a consent preview and a short-lived consent token; it does not issue the authorization code yet.
6. After the user reviews and approves, the client submits `POST /oauth/authorize` with `allowed=true` and the consent token. RELAY verifies that it matches the same user and exact authorization request, then consumes it once.
7. The OAuth library issues a short-lived authorization code and redirects to the registered callback with the code and original state.
8. The client sends the code, same redirect URI, and original PKCE verifier to `POST /oauth/token`.
9. RELAY checks that the code is valid, unused, unexpired, issued to this client and redirect URI, and that the verifier matches the stored challenge. The code is consumed as part of the exchange.
10. RELAY returns an opaque access token and refresh token. Both are associated in PostgreSQL with the authorized user, OAuth client, scopes, and expiry.
11. The client presents the OAuth access token to protected RELAY APIs. The API checks its validity, role, and required scope.
12. When the access token expires, the client submits the refresh token to `/oauth/token`. RELAY revokes the old refresh token and returns a new access/refresh pair.
13. To log out an OAuth session, the client sends its current access token as a bearer token and its current refresh token in the JSON body to `POST /api/v1/auth/logout`. RELAY revokes the entire session family, including access tokens from earlier refresh exchanges. A separate OAuth session remains usable.

The authorization endpoint requires an authenticated application JWT. The consent preview is an API response, so a client UI should display the client and requested scopes to the user before sending approval. Postman users perform that review manually.

## PKCE in more detail

For `S256`, the client computes:

```text
code_challenge = BASE64URL(SHA256(code_verifier))
```

The client sends `code_challenge` and `code_challenge_method=S256` to the authorization endpoint. RELAY stores the challenge with the authorization code. During the token exchange, the client sends `code_verifier`; RELAY repeats the calculation and compares the result.

The server requires PKCE and disables the weaker `plain` method. A wrong verifier fails the exchange, and the authorization code is consumed so that an attacker cannot repeatedly guess verifiers against it. Start a new authorization flow after a failed exchange.

## Roles and scopes

The current Prisma enum contains only `STORE_MANAGER`. RELAY's role middleware continues to enforce this role on the existing product and profile endpoints.

OAuth scopes currently implemented:

| Scope | Permits |
|---|---|
| `profile` | `GET /api/v1/auth/me` |
| `inventory:read` | GET product endpoints |
| `inventory:write` | Create, update, and delete product endpoints |

A requested scope must be allowed by the registered OAuth client and by the user's current role policy. A token lacking a route's required scope receives `403 insufficient_scope`. Invalid or expired access tokens receive `401 invalid_token`.

The application JWT is retained for compatibility and has role authorization but no OAuth scope list. OAuth tokens have both scope enforcement and the existing role check. Procurement scopes are not granted because the audited backend does not currently have procurement API routes.

## OAuth database records

The OAuth models are defined in [`prisma/schema.prisma`](./prisma/schema.prisma). The migrations add new tables and relations; they do not drop or rewrite existing user or product tables.

| Model | Stored data and purpose |
|---|---|
| `OauthClient` | Unique client ID, public/confidential setting, allowed redirect URIs, grant types, and scopes. Optional confidential-client secrets are stored as hashes, never plaintext. The registration utility creates public PKCE clients. |
| `OauthAuthorizationCode` | Hash of the code, user/client relations, session ID, redirect URI, granted scopes, PKCE challenge/method, expiry, and revocation timestamp. |
| `OauthAccessToken` | SHA-256 token hash, user/client relations, session ID, granted scopes, expiry, and revocation timestamp. The raw token is returned to the client once and is not stored. |
| `OauthRefreshToken` | SHA-256 token hash, user/client relations, session ID, scopes, expiry, and revocation timestamp. Rotation revokes the old record before a replacement is issued and keeps its replacement in the same session. |
| `OauthConsentChallenge` | SHA-256 hash of the consent token, request values, user/client relations, expiry, and consumed timestamp. This prevents approval replay or changing the request between preview and approval. |
| `RevokedApplicationJwt` | SHA-256 hash and expiry of a logged-out application JWT. Expired records are cleaned up during later logout requests. |

Unique constraints prevent duplicate client IDs and token/code hashes. Foreign keys associate credentials with the right user and client. Indexes support lookups and expiry/revocation checks. The OAuth model is implemented in [`src/oauth/model.js`](./src/oauth/model.js).

Opaque access and refresh tokens and authorization/consent codes are generated with cryptographic randomness. Since they have high entropy, SHA-256 hashes can be used for lookup without storing the bearer value itself. Authorization codes and refresh tokens are revoked with conditional database updates, so concurrent reuse attempts cannot both successfully consume the same record.

### Logout behavior

The shared endpoint is `POST /api/v1/auth/logout`, protected by bearer authentication. For an application JWT, no request body is needed. For an OAuth token, send the current refresh token as JSON, for example `{"refresh_token":"<current refresh token>"}`. RELAY hashes rather than stores token values, revokes only the presented JWT or OAuth session family, and returns `200 OK`. A pre-session-tracking OAuth token can revoke its matching access/refresh pair when both values are provided. Reusing a revoked token returns `401` for access or `invalid_grant` for refresh. The client should clear its local token variables because a server cannot erase a copy held by Postman or another client.

## Why the request keys are needed

### Authorization request

| Key | Purpose |
|---|---|
| `client_id` | Identifies the registered client whose callback and scope allowlist RELAY must check. It is an identifier, not a secret. |
| `response_type=code` | Selects the Authorization Code flow. Other response types are not supported. |
| `redirect_uri` | Selects the registered callback. It must match exactly during both authorization and code exchange. |
| `scope` | Requests the minimum API permissions needed by the client. RELAY validates each scope against the client and role policy. |
| `state` | Lets the client correlate the callback with its request and detect unexpected responses. The client should generate a fresh, unpredictable value. |
| `code_challenge` | Binds the resulting authorization code to the client's retained verifier. |
| `code_challenge_method=S256` | Tells RELAY to verify the challenge using SHA-256. `plain` is disabled. |
| `consent_token` | Returned by the consent preview and submitted with the user's decision. It is short-lived, one-use, and bound to the exact request. |
| `allowed=true/false` | Represents the user's explicit approval or denial. The client should not approve without showing the requested client and scopes to the user. |

### Authorization-code token request

| Key | Purpose |
|---|---|
| `grant_type=authorization_code` | Selects the code-exchange operation. |
| `client_id` | Identifies which registered client is redeeming the code. |
| `code` | The one-time authorization code from the callback. |
| `redirect_uri` | Must be the same URI used in the original authorization request. |
| `code_verifier` | Proves the token requester possesses the original PKCE secret. It must match the stored challenge. |

### Refresh-token request

| Key | Purpose |
|---|---|
| `grant_type=refresh_token` | Selects the refresh operation. |
| `client_id` | Ensures the refresh credential is redeemed by the client it was issued to. |
| `refresh_token` | The current refresh credential. A successful exchange invalidates it and returns its replacement. |

Token endpoint requests use `application/x-www-form-urlencoded`, as required by the OAuth server package. Protected APIs receive an access token in the `Authorization: Bearer <token>` header, not in the URL.

## Configuration keys

Keep actual values in the ignored `.env` file. The committed `.env.example` contains placeholders/defaults only.

| Key | Why it is needed |
|---|---|
| `DATABASE_URL` | Connects Prisma to PostgreSQL, where users, challenges, clients, and OAuth credentials are stored. |
| `JWT_SECRET` | Signs and verifies the existing application JWT. It must be a strong secret of at least 32 characters. |
| `JWT_EXPIRES_IN` | Sets the application JWT lifetime; the current default is `1h`. |
| `OTP_SECRET` | A separate strong secret used as the HMAC key for registration, reset OTPs, and reset-token hashes. It must not be the same as `JWT_SECRET`. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM`, `SMTP_USER`, `SMTP_PASS`, `SMTP_SECURE` | Configure Nodemailer to deliver registration and password-reset OTP emails. |
| `OAUTH_ACCESS_TOKEN_EXPIRES_IN` | OAuth access-token lifetime in seconds; default `3600`. |
| `OAUTH_REFRESH_TOKEN_EXPIRES_IN` | OAuth refresh-token lifetime in seconds; default `2592000` (30 days). |

The OAuth server configuration is in [`src/oauth/server.js`](./src/oauth/server.js). Authorization codes and consent challenges each have a five-minute lifetime. PKCE does not require another environment secret.

## Error behavior and security choices

- OAuth errors use protocol-style names such as `invalid_request`, `invalid_client`, `invalid_grant`, `invalid_scope`, `unsupported_grant_type`, and `invalid_token`.
- Error responses do not return internal stack traces or raw token values.
- The deprecated Password Grant is explicitly rejected as `unsupported_grant_type`; OAuth clients are registered only for `authorization_code` and `refresh_token`.
- Redirect URIs are checked against the client's exact allowlist before authorization codes are sent.
- Registration assigns `STORE_MANAGER`; users cannot self-select an administrator role.
- OTPs are random, time-limited, attempt-limited, and stored as HMAC hashes. Passwords are stored as bcrypt hashes.
- OAuth bearer values are hashed before persistence. Treat the raw access and refresh tokens as secrets because a holder can use them.
- SMTP is mocked in automated tests; manual email testing should use a test mailbox or SMTP sandbox.
- Use HTTPS for deployed systems and protect JWTs, consent tokens, access tokens, refresh tokens, and passwords from logs and browser history.

## Files and responsibilities

| File | Responsibility |
|---|---|
| [`src/services/auth.service.js`](./src/services/auth.service.js) | Registration OTP, verification, password login/JWT, password reset. |
| [`src/repositories/token.repository.js`](./src/repositories/token.repository.js) | Hash-based revocation persistence and lookup for application JWTs. |
| [`src/services/email.service.js`](./src/services/email.service.js) | Nodemailer transport and OTP email delivery. |
| [`src/middleware/auth.middleware.js`](./src/middleware/auth.middleware.js) | Validates existing application JWTs. |
| [`src/middleware/authenticate-any.middleware.js`](./src/middleware/authenticate-any.middleware.js) | Keeps JWT API access working and validates OAuth access tokens. |
| [`src/middleware/authorizeRoles.middleware.js`](./src/middleware/authorizeRoles.middleware.js) | Enforces existing role permissions. |
| [`src/middleware/authorize-scopes.middleware.js`](./src/middleware/authorize-scopes.middleware.js) | Enforces OAuth scopes for OAuth-authenticated requests. |
| [`src/controllers/oauth.controller.js`](./src/controllers/oauth.controller.js) | Validates authorization requests and manages consent preview/approval. |
| [`src/routes/oauth.routes.js`](./src/routes/oauth.routes.js) | Mounts authorization and token endpoints using the OAuth package middleware. |
| [`src/middleware/oauth-error.middleware.js`](./src/middleware/oauth-error.middleware.js) | Converts OAuth failures to safe protocol-style responses. |
| [`prisma/register-oauth-client.js`](./prisma/register-oauth-client.js) | Creates allowlisted public PKCE clients out of band. |
| [`README.md`](./README.md) | Contains the step-by-step Postman request walkthrough. |

## Demonstration summary for a presentation

> “RELAY keeps its existing email/password authentication and JWT behavior. Email verification activates a user account, and the current role is assigned by the server. RELAY also acts as its own OAuth 2.0 authorization server using Authorization Code with S256 PKCE. The user authenticates with the existing JWT, reviews a consent preview, and explicitly approves the requested scopes. The OAuth server issues a one-time code, then exchanges it with the PKCE verifier for an opaque access token and a rotating refresh token. PostgreSQL stores hashes of bearer values and associates them with the user and registered client. Protected routes require both the existing `STORE_MANAGER` role and, for OAuth tokens, the required scope.”

For exact methods, URLs, request bodies, response codes, and Postman steps, continue to the [Postman walkthrough](./README.md#complete-postman-flow).

## Verification performed

The implemented authorization-code, PKCE, refresh-rotation, expiry, scope, role, logout-session isolation, legacy JWT, registration, email, and password-reset tests pass in the repository's Jest suite. The Prisma schema validates, and additive migrations do not drop existing tables.
