CREATE TABLE "RevokedApplicationJwt" (
    "id" SERIAL NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "RevokedApplicationJwt_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "RevokedApplicationJwt_tokenHash_key"
ON "RevokedApplicationJwt"("tokenHash");

CREATE INDEX "RevokedApplicationJwt_expiresAt_idx"
ON "RevokedApplicationJwt"("expiresAt");

ALTER TABLE "OauthAccessToken" ADD COLUMN "sessionId" TEXT;
ALTER TABLE "OauthRefreshToken" ADD COLUMN "sessionId" TEXT;
ALTER TABLE "OauthAuthorizationCode" ADD COLUMN "sessionId" TEXT;

CREATE INDEX "OauthAccessToken_sessionId_idx"
ON "OauthAccessToken"("sessionId");

CREATE INDEX "OauthRefreshToken_sessionId_idx"
ON "OauthRefreshToken"("sessionId");
