# RELAY-Inventory-Forecasting-Optimization-Procurement-Platform

## Authentication

Registration is a two-step process:

1. `POST /api/v1/auth/register` with `name`, `email`, and `password`. Passwords must be at least 12 characters. The API emails a six-digit verification code. `confirmPassword` is optional, and the API assigns the `STORE_MANAGER` role.
2. `POST /api/v1/auth/verify-otp` (also available as `/api/v1/auth/verify-registration`) with `email` and `otp` verifies the registration OTP. The code expires after 5 minutes and is limited to five attempts. A user is created only after successful verification.
3. `POST /api/v1/auth/login` with `email` and `password` returns a signed JWT and the user's public profile.
4. Send `Authorization: Bearer <token>` to `GET /api/v1/auth/me` to retrieve the authenticated user's profile.
5. `POST /api/v1/auth/logout` with the current bearer token revokes only that session. For OAuth, also send its current `refresh_token` in the JSON body.
6. To reset a forgotten password, request a code with `POST /api/v1/auth/forgot-password`, verify it with `POST /api/v1/auth/verify-reset-otp`, then submit the returned reset token and new password to `POST /api/v1/auth/reset-password`.

All `/api/v1/products` routes require the existing `STORE_MANAGER` role. They accept the existing login JWT or an OAuth access token; OAuth tokens additionally require `inventory:read` for GET requests and `inventory:write` for mutations.

### Test registration and login with Postman

1. Configure `DATABASE_URL`, `JWT_SECRET` (at least 32 characters), `OTP_SECRET` (a different secret, also at least 32 characters), and the SMTP settings below. Use an SMTP sandbox such as Mailtrap for testing, or valid SMTP credentials for a mailbox you control.
2. Apply the existing database migrations and start the API:

   ```sh
   npx prisma migrate deploy
   npx prisma generate
   npm run dev
   ```

3. In Postman, send `POST http://localhost:5000/api/v1/auth/register` with `Content-Type: application/json` and:

   ```json
   {
     "name": "Store Manager",
     "email": "you@example.com",
     "password": "a-strong-password-123"
   }
   ```

   Set Postman's body type to **raw → JSON**. The API responds with HTTP `202`. Read the six-digit code from the recipient inbox (or the SMTP sandbox inbox). If validation fails, the response lists each invalid field under `errors`.
4. Send `POST http://localhost:5000/api/v1/auth/verify-otp` with:

   ```json
   {
     "email": "you@example.com",
     "otp": "123456"
   }
   ```
5. Send `POST http://localhost:5000/api/v1/auth/login` with:

   ```json
   {
     "email": "you@example.com",
     "password": "a-strong-password-123"
   }
   ```

   Copy `data.token` from the HTTP `200` response. For `GET http://localhost:5000/api/v1/auth/me`, set Authorization to **Bearer Token** and paste the token.

The registration response intentionally does not reveal whether an email is already registered. If the code does not arrive, check the SMTP provider's sandbox/inbox, spam folder, and server logs; registration requires working SMTP configuration.

### Reset a forgotten password

1. Send `POST http://localhost:5000/api/v1/auth/forgot-password` with **raw → JSON**:

   ```json
   {
     "email": "you@example.com"
   }
   ```

   The API returns HTTP `202` with the same generic message whether or not an account exists. If the account exists, check its inbox (or SMTP sandbox) for the six-digit reset code.
2. Verify the code with `POST http://localhost:5000/api/v1/auth/verify-reset-otp`:

   ```json
   {
     "email": "you@example.com",
     "otp": "123456"
   }
   ```

   Save `data.resetToken` from the HTTP `200` response. The OTP can only be verified once.
3. Send `POST http://localhost:5000/api/v1/auth/reset-password`:

   ```json
   {
     "email": "you@example.com",
     "resetToken": "paste-the-reset-token-here",
     "newPassword": "a-different-strong-password"
   }
   ```

   `confirmPassword` can also be supplied; if supplied, it must match `newPassword`. The reset token expires with the OTP after 5 minutes and can be used once. Log in using the new password after the API responds with HTTP `200`.

Configure these environment variables:

- `DATABASE_URL`: PostgreSQL connection string.
- `JWT_SECRET`: random secret of at least 32 characters.
- `OTP_SECRET`: separate random secret of at least 32 characters used to hash verification codes.
- `SMTP_HOST`, `SMTP_PORT` (defaults to `587`), and `SMTP_FROM` (or `SMTP_USER`) for outgoing mail.
- `SMTP_USER` and `SMTP_PASS` together when the SMTP server requires authentication.
- `SMTP_SECURE=true` when the SMTP server requires implicit TLS (port `465` is secure by default).
- Optional `JWT_EXPIRES_IN` (defaults to `1h`).
- `OAUTH_ACCESS_TOKEN_EXPIRES_IN` in seconds (defaults to `3600`).
- `OAUTH_REFRESH_TOKEN_EXPIRES_IN` in seconds (defaults to `2592000`).

For Gmail, use `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=465`, `SMTP_SECURE=true`, your Gmail address for `SMTP_USER` and `SMTP_FROM`, and a Google App Password for `SMTP_PASS`. For Mailtrap, copy the SMTP host, port, username, and password from its inbox settings. Keep these values in the ignored `.env` file and never commit or share them.

Apply the Prisma migration and regenerate the Prisma client before starting the API:

```sh
npx prisma migrate deploy
npx prisma generate
```

## OAuth 2.0 Authorization Server

RELAY uses `@node-oauth/express-oauth-server` 4.2.x (OAuth2 Server 5.3.x). The supported grants are Authorization Code with PKCE (`S256` only) and Refresh Token. The deprecated Password Grant, implicit flow, Google login, and GitHub login are not enabled.

The email/password login remains the resource-owner sign-in mechanism and continues to return the existing application JWT. Use that JWT to authenticate the user's authorization/consent request. OAuth access tokens are separate opaque bearer tokens for API access; refresh tokens only obtain replacement access tokens. Both token types and authorization codes are stored as SHA-256 hashes, and refresh tokens rotate on every successful refresh. Existing role checks remain in force for both JWT and OAuth requests.

OAuth scopes currently exposed by this backend:

- `profile`: `GET /api/v1/auth/me`
- `inventory:read`: read product endpoints
- `inventory:write`: create, update, and delete product endpoints

Procurement routes are not present in the audited application, so no procurement scopes are granted yet. A `STORE_MANAGER` role does not grant administrator permissions.

### Register a public PKCE client

Register each client and its exact callback URI out of band; there is no public dynamic client-registration endpoint. A public client has no client secret and must use PKCE:

```sh
npm run oauth:register-client -- \
  --redirect-uri https://oauth.pstmn.io/v1/callback \
  --scopes profile,inventory:read,inventory:write
```

Save the returned `client_id`. Only HTTPS callback URIs are accepted, except HTTP loopback callbacks for local development. The client registration command accepts only the scopes listed above. Apply migrations before registering clients:

```sh
npx prisma migrate deploy
npx prisma generate
```

The new migrations only add OAuth tables and relations; they do not drop or rewrite existing tables or user records.

### Complete Postman flow

Set a Postman environment variable `base_url` to `http://localhost:5000`. For the callback, use the same exact URI registered above. Set requests to **No Auth** unless a step says **Bearer Token**. JSON requests use `Content-Type: application/json`; OAuth token requests use `application/x-www-form-urlencoded`.

#### 1. Register

- **Method/URL:** `POST {{base_url}}/api/v1/auth/register`
- **Authorization:** No Auth
- **Body → raw → JSON:**

  ```json
  {
    "name": "Store Manager",
    "email": "you@example.com",
    "password": "a-strong-password-123"
  }
  ```

- **Expected:** `202 Accepted`; a verification code is sent through the configured SMTP service. Duplicate email requests get the same generic response.

#### 2. Verify registration OTP

- **Method/URL:** `POST {{base_url}}/api/v1/auth/verify-otp` (legacy alias: `/api/v1/auth/verify-registration`)
- **Authorization:** No Auth
- **Body → raw → JSON:**

  ```json
  {
    "email": "you@example.com",
    "otp": "123456"
  }
  ```

- **Expected:** `201 Created` after valid OTP; invalid or expired codes return `400`.

#### 3. Log in

- **Method/URL:** `POST {{base_url}}/api/v1/auth/login`
- **Authorization:** No Auth
- **Body → raw → JSON:**

  ```json
  {
    "email": "you@example.com",
    "password": "a-strong-password-123"
  }
  ```

- **Expected:** `200 OK`, with `data.token` (the existing application JWT) and the user's public profile. Save `data.token` as `session_jwt`. Wrong credentials return `401`.

#### Prepare PKCE

Generate and retain a verifier and its S256 challenge. For example, run this locally:

```sh
node -e "const c=require('crypto'); const v=c.randomBytes(32).toString('base64url'); console.log(JSON.stringify({code_verifier:v,code_challenge:c.createHash('sha256').update(v).digest('base64url')}))"
```

Save both printed values in Postman variables `code_verifier` and `code_challenge`. Never send the verifier to the authorization endpoint; send only the challenge there. The verifier is sent only to the token endpoint.

#### 4. Request authorization and review consent

- **Method/URL:** `GET {{base_url}}/oauth/authorize`
- **Authorization:** Bearer Token → `{{session_jwt}}`
- **Query parameters:**
  - `client_id`: value from client registration
  - `response_type`: `code`
  - `redirect_uri`: exact registered URI
  - `scope`: `profile inventory:read`
  - `state`: a fresh unpredictable value, e.g. `postman-state-001`
  - `code_challenge`: `{{code_challenge}}`
  - `code_challenge_method`: `S256`
- **Expected:** `200 OK` with client, requested scopes, user, and a short-lived `consent_token`. Review the displayed client and scopes before approving. Invalid clients/redirects/scopes or absent PKCE are rejected.

#### 5. Approve and receive the authorization code

- **Method/URL:** `POST {{base_url}}/oauth/authorize` with the same query parameters as step 4
- **Authorization:** Bearer Token → `{{session_jwt}}`
- **Body → x-www-form-urlencoded:**
  - `allowed`: `true`
  - `consent_token`: token returned by step 4
- **Expected:** `302 Found` to the registered callback with `code` and the original `state`. Disable automatic redirect following in Postman if necessary, then copy `code` from the `Location` URL. The consent token is bound to the user and request values and can be consumed only once. To deny, submit `allowed=false`; the callback receives `access_denied`.

#### 6. Exchange code for tokens

- **Method/URL:** `POST {{base_url}}/oauth/token`
- **Authorization:** No Auth (public PKCE client)
- **Body → x-www-form-urlencoded:**
  - `grant_type`: `authorization_code`
  - `client_id`: registered client ID
  - `code`: code from step 5
  - `redirect_uri`: exact same registered URI
  - `code_verifier`: `{{code_verifier}}`
- **Expected:** `200 OK`, for example:

  ```json
  {
    "access_token": "opaque-access-token",
    "token_type": "Bearer",
    "expires_in": 3600,
    "refresh_token": "opaque-refresh-token",
    "scope": "profile inventory:read"
  }
  ```

  Save `access_token` and `refresh_token`. The code is single-use; an invalid verifier consumes it, so restart authorization to retry. Missing/wrong verifier, expired/reused code, client mismatch, or redirect mismatch returns an OAuth error such as `invalid_grant`.

#### 7. Call a protected endpoint

- **Method/URL:** `GET {{base_url}}/api/v1/auth/me` (**GET**, not POST)
- **Authorization:** Bearer Token → `{{access_token}}`
- **Expected:** `200 OK` with the user's profile. `GET /api/v1/products` also requires `inventory:read`. Product mutations require `inventory:write`. A valid token with insufficient scopes receives `403 insufficient_scope`; invalid/expired tokens receive `401 invalid_token`. The existing `STORE_MANAGER` role authorization still applies.

#### 8. Refresh and rotate tokens

- **Method/URL:** `POST {{base_url}}/oauth/token`
- **Authorization:** No Auth (public PKCE client)
- **Body → x-www-form-urlencoded:**
  - `grant_type`: `refresh_token`
  - `client_id`: registered client ID
  - `refresh_token`: current refresh token
- **Expected:** `200 OK` with a new access token and a new refresh token. Replace both saved values. The previous refresh token is revoked; reuse, expiry, or client mismatch returns `400 invalid_grant`.

#### 9. Verify expiry

Defaults are a one-hour access token, 30-day refresh token, and five-minute authorization code. For a local expiry check only, temporarily set `OAUTH_ACCESS_TOKEN_EXPIRES_IN=2` and `OAUTH_REFRESH_TOKEN_EXPIRES_IN=5` in `.env`, restart the server, obtain tokens, and wait past the relevant lifetime. The expired access token must return `401 invalid_token`, and the expired refresh token must return `400 invalid_grant`. Restore normal values and restart afterward.

#### 10. Log out the current session

- **Method/URL:** `POST {{base_url}}/api/v1/auth/logout`
- **Authorization:** Bearer Token → the JWT or OAuth access token for the session being ended.
- **JWT body:** None. RELAY records a hash of this JWT until its expiry; subsequent use returns `401`.
- **OAuth body → raw → JSON:**

  ```json
  {
    "refresh_token": "{{refresh_token}}"
  }
  ```

- **Expected:** `200 OK`. RELAY revokes every access and refresh token in that OAuth session, including access tokens issued during refresh rotation. Other sessions for the same user remain valid. The current refresh token also lets RELAY revoke the matching access/refresh pair issued before session tracking was added. Verify that the logged-out access token now receives `401` and its refresh token receives `400 invalid_grant`. Remove the presented session's Postman variables (`session_jwt` for JWT, or `access_token` and `refresh_token` for OAuth); server revocation does not erase the client's saved copy.

### Password reset

1. `POST {{base_url}}/api/v1/auth/forgot-password`, No Auth, JSON `{"email":"you@example.com"}` → `202 Accepted` with a generic response.
2. `POST {{base_url}}/api/v1/auth/verify-reset-otp`, No Auth, JSON `{"email":"you@example.com","otp":"123456"}` → `200 OK` with `data.resetToken`.
3. `POST {{base_url}}/api/v1/auth/reset-password`, No Auth, JSON `{"email":"you@example.com","resetToken":"<reset token>","newPassword":"a-different-strong-password"}` → `200 OK`.
4. Log in with the new password at `/api/v1/auth/login` → `200 OK`; the old password returns `401`.

Automated tests mock SMTP; they do not send real email. Use the configured SMTP sandbox for manual Postman tests.