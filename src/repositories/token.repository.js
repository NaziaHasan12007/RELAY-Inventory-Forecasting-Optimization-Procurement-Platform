const crypto = require("crypto");
const prisma = require("../config/db");

const hashToken = (token) => crypto
  .createHash("sha256")
  .update(token)
  .digest("hex");

const isApplicationJwtRevoked = async (token) => {
  const record = await prisma.revokedApplicationJwt.findUnique({
    where: { tokenHash: hashToken(token) },
  });

  return Boolean(record && record.expiresAt > new Date());
};

const revokeApplicationJwt = async (token, expiresAt) => {
  const tokenHash = hashToken(token);
  const now = new Date();

  await prisma.$transaction(async (transaction) => {
    await transaction.revokedApplicationJwt.deleteMany({
      where: { expiresAt: { lte: now } },
    });

    await transaction.revokedApplicationJwt.upsert({
      where: { tokenHash },
      create: { tokenHash, expiresAt },
      update: { expiresAt },
    });
  });
};

module.exports = {
  isApplicationJwtRevoked,
  revokeApplicationJwt,
};
