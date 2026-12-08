jest.mock("../src/config/db", () => ({
  revokedApplicationJwt: {
    findUnique: jest.fn(),
    deleteMany: jest.fn(),
    upsert: jest.fn(),
  },
  $transaction: jest.fn(),
}));

const crypto = require("crypto");
const prisma = require("../src/config/db");
const tokenRepository = require("../src/repositories/token.repository");

const hashToken = (token) => crypto
  .createHash("sha256")
  .update(token)
  .digest("hex");

describe("application JWT revocation repository", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  test("checks revocation by token hash and ignores expired records", async () => {
    const token = "signed-application-jwt";
    prisma.revokedApplicationJwt.findUnique.mockResolvedValue({
      expiresAt: new Date(Date.now() + 60_000),
    });

    await expect(tokenRepository.isApplicationJwtRevoked(token)).resolves.toBe(true);
    expect(prisma.revokedApplicationJwt.findUnique).toHaveBeenCalledWith({
      where: { tokenHash: hashToken(token) },
    });

    prisma.revokedApplicationJwt.findUnique.mockResolvedValue({
      expiresAt: new Date(Date.now() - 1000),
    });
    await expect(tokenRepository.isApplicationJwtRevoked(token)).resolves.toBe(false);
  });

  test("stores only the JWT hash and cleans up expired revocation records", async () => {
    const token = "signed-application-jwt";
    const expiresAt = new Date(Date.now() + 60_000);
    const transaction = {
      revokedApplicationJwt: {
        deleteMany: jest.fn().mockResolvedValue({ count: 0 }),
        upsert: jest.fn().mockResolvedValue({}),
      },
    };
    prisma.$transaction.mockImplementation((callback) => callback(transaction));

    await tokenRepository.revokeApplicationJwt(token, expiresAt);

    expect(transaction.revokedApplicationJwt.deleteMany).toHaveBeenCalledWith({
      where: { expiresAt: { lte: expect.any(Date) } },
    });
    expect(transaction.revokedApplicationJwt.upsert).toHaveBeenCalledWith({
      where: { tokenHash: hashToken(token) },
      create: { tokenHash: hashToken(token), expiresAt },
      update: { expiresAt },
    });
    expect(JSON.stringify(transaction.revokedApplicationJwt.upsert.mock.calls))
      .not.toContain(token);
  });
});
