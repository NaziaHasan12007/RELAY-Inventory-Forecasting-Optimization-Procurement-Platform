ALTER TABLE "PasswordResetChallenge"
ADD COLUMN "userId" INTEGER,
ADD COLUMN "resetTokenHash" TEXT,
ADD COLUMN "verifiedAt" TIMESTAMP(3);

UPDATE "PasswordResetChallenge" AS challenge
SET "userId" = "User"."id"
FROM "User"
WHERE "User"."email" = challenge."email";

DELETE FROM "PasswordResetChallenge"
WHERE "userId" IS NULL;

ALTER TABLE "PasswordResetChallenge"
ALTER COLUMN "userId" SET NOT NULL;

CREATE UNIQUE INDEX "PasswordResetChallenge_userId_key"
ON "PasswordResetChallenge"("userId");

ALTER TABLE "PasswordResetChallenge"
ADD CONSTRAINT "PasswordResetChallenge_userId_fkey"
FOREIGN KEY ("userId") REFERENCES "User"("id")
ON DELETE CASCADE ON UPDATE CASCADE;
