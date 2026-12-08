-- CreateTable
CREATE TABLE "OauthConsentChallenge" (
    "id" SERIAL NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "userId" INTEGER NOT NULL,
    "clientId" INTEGER NOT NULL,
    "redirectUri" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "scope" TEXT[] NOT NULL,
    "codeChallenge" TEXT NOT NULL,
    "codeChallengeMethod" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "OauthConsentChallenge_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "OauthConsentChallenge_tokenHash_key" ON "OauthConsentChallenge"("tokenHash");
CREATE INDEX "OauthConsentChallenge_userId_idx" ON "OauthConsentChallenge"("userId");
CREATE INDEX "OauthConsentChallenge_clientId_idx" ON "OauthConsentChallenge"("clientId");
CREATE INDEX "OauthConsentChallenge_expiresAt_idx" ON "OauthConsentChallenge"("expiresAt");
CREATE INDEX "OauthConsentChallenge_consumedAt_idx" ON "OauthConsentChallenge"("consumedAt");

-- AddForeignKey
ALTER TABLE "OauthConsentChallenge" ADD CONSTRAINT "OauthConsentChallenge_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "OauthConsentChallenge" ADD CONSTRAINT "OauthConsentChallenge_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES "OauthClient"("id") ON DELETE CASCADE ON UPDATE CASCADE;
