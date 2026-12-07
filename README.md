# RELAY-Inventory-Forecasting-Optimization-Procurement-Platform

## Authentication

Registration is a two-step process:

1. `POST /api/v1/auth/register` with `name`, `email`, `password`, `confirmPassword`, and `role` (`STORE_MANAGER`). Passwords must be at least 12 characters. The API emails a six-digit verification code.
2. `POST /api/v1/auth/verify-registration` with `email` and `otp`. The code expires after 10 minutes and is limited to five attempts. A user is created only after successful verification.
3. `POST /api/v1/auth/login` with `email` and `password` returns a signed JWT and the user's public profile.
4. Send `Authorization: Bearer <token>` to `GET /api/v1/auth/me` to retrieve the authenticated user's profile.

Configure these environment variables before using registration and login:

- `DATABASE_URL`: PostgreSQL connection string.
- `JWT_SECRET`: random secret of at least 32 characters.
- `OTP_SECRET`: separate random secret of at least 32 characters used to hash verification codes.
- `SMTP_HOST`, `SMTP_PORT` (defaults to `587`), and `SMTP_FROM` (or `SMTP_USER`) for outgoing mail.
- `SMTP_USER` and `SMTP_PASS` together when the SMTP server requires authentication.
- `SMTP_SECURE=true` when the SMTP server requires implicit TLS (port `465` is secure by default).
- Optional `JWT_EXPIRES_IN` (defaults to `1h`).

Apply the Prisma migration and regenerate the Prisma client before starting the API:

```sh
npx prisma migrate deploy
npx prisma generate
```