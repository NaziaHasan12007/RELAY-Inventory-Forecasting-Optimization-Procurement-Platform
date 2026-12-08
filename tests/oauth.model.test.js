jest.mock("../src/config/db", () => ({
  oauthClient: { findUnique: jest.fn() },
  oauthAccessToken: {
    create: jest.fn(),
    findFirst: jest.fn(),
    updateMany: jest.fn(),
  },
  oauthRefreshToken: {
    create: jest.fn(),
    findFirst: jest.fn(),
    updateMany: jest.fn(),
  },
  oauthAuthorizationCode: {
    create: jest.fn(),
    findFirst: jest.fn(),
    updateMany: jest.fn(),
  },
  oauthConsentChallenge: {
    create: jest.fn(),
    findFirst: jest.fn(),
    updateMany: jest.fn(),
  },
  user: { findUnique: jest.fn() },
  $transaction: jest.fn(),
}));

const bcrypt = require("bcryptjs");
const prisma = require("../src/config/db");
const oauthModel = require("../src/oauth/model");

const clientRecord = {
  id: 12,
  clientId: "relay-test-client",
  clientSecretHash: null,
  isPublic: true,
  redirectUris: ["https://client.example/callback"],
  grants: ["authorization_code", "refresh_token"],
  scopes: ["profile", "inventory:read", "inventory:write"],
};

const userRecord = {
  id: 42,
  name: "Store Manager",
  email: "manager@example.com",
  role: "STORE_MANAGER",
};

describe("OAuth model", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  test("validates confidential client secrets without requiring one at authorization time", async () => {
    prisma.oauthClient.findUnique.mockResolvedValueOnce(clientRecord);
    await expect(oauthModel.getClient(clientRecord.clientId, null)).resolves.toMatchObject({
      id: clientRecord.clientId,
      databaseId: clientRecord.id,
      redirectUris: clientRecord.redirectUris,
    });

    const secretHash = await bcrypt.hash("client-secret", 4);
    prisma.oauthClient.findUnique.mockResolvedValue({
      ...clientRecord,
      clientSecretHash: secretHash,
      isPublic: false,
    });

    await expect(oauthModel.getClient(clientRecord.clientId, null))
      .resolves.toMatchObject({ id: clientRecord.clientId });
    await expect(oauthModel.getClient(clientRecord.clientId, "wrong-secret")).resolves.toBe(false);
    await expect(oauthModel.getClient(clientRecord.clientId, "client-secret"))
      .resolves.toMatchObject({ id: clientRecord.clientId });
  });

  test("stores opaque token hashes and binds tokens to the user and client", async () => {
    const transaction = {
      oauthAccessToken: { create: jest.fn().mockResolvedValue({}) },
      oauthRefreshToken: { create: jest.fn().mockResolvedValue({}) },
    };
    prisma.$transaction.mockImplementation((callback) => callback(transaction));

    const token = {
      accessToken: "opaque-access-secret",
      accessTokenExpiresAt: new Date(Date.now() + 60_000),
      refreshToken: "opaque-refresh-secret",
      refreshTokenExpiresAt: new Date(Date.now() + 86_400_000),
      scope: ["profile"],
    };
    const client = { id: clientRecord.clientId, databaseId: clientRecord.id };

    await oauthModel.saveToken(token, client, userRecord);

    const accessSessionId =
      transaction.oauthAccessToken.create.mock.calls[0][0].data.sessionId;
    const refreshSessionId =
      transaction.oauthRefreshToken.create.mock.calls[0][0].data.sessionId;
    expect(accessSessionId).toBeTruthy();
    expect(refreshSessionId).toBe(accessSessionId);

    expect(transaction.oauthAccessToken.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        tokenHash: oauthModel.hashSecret(token.accessToken),
        userId: userRecord.id,
        clientId: clientRecord.id,
        scope: token.scope,
      }),
    });
    expect(transaction.oauthRefreshToken.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        tokenHash: oauthModel.hashSecret(token.refreshToken),
        userId: userRecord.id,
        clientId: clientRecord.id,
      }),
    });
    expect(JSON.stringify(transaction.oauthAccessToken.create.mock.calls))
      .not.toContain(token.accessToken);
    expect(JSON.stringify(transaction.oauthRefreshToken.create.mock.calls))
      .not.toContain(token.refreshToken);
  });

  test("retrieves a token only when it is active and its user and client still exist", async () => {
    prisma.oauthAccessToken.findFirst.mockResolvedValue({
      expiresAt: new Date(Date.now() + 60_000),
      scope: ["inventory:read"],
      clientId: clientRecord.id,
      userId: userRecord.id,
      sessionId: "oauth-session-1",
    });
    prisma.oauthClient.findUnique.mockResolvedValue(clientRecord);
    prisma.user.findUnique.mockResolvedValue(userRecord);

    await expect(oauthModel.getAccessToken("opaque-access-secret")).resolves.toMatchObject({
      accessToken: "opaque-access-secret",
      scope: ["inventory:read"],
      user: {
        id: userRecord.id,
        role: "STORE_MANAGER",
        oauthSessionId: "oauth-session-1",
      },
      client: { id: clientRecord.clientId },
    });
    expect(prisma.oauthAccessToken.findFirst).toHaveBeenCalledWith({
      where: {
        tokenHash: oauthModel.hashSecret("opaque-access-secret"),
        revokedAt: null,
      },
    });
  });

  test("preserves the OAuth session ID when loading a refresh token", async () => {
    prisma.oauthRefreshToken.findFirst.mockResolvedValue({
      expiresAt: new Date(Date.now() + 60_000),
      scope: ["profile"],
      clientId: clientRecord.id,
      userId: userRecord.id,
      sessionId: "oauth-session-2",
    });
    prisma.oauthClient.findUnique.mockResolvedValue(clientRecord);
    prisma.user.findUnique.mockResolvedValue(userRecord);

    await expect(oauthModel.getRefreshToken("opaque-refresh-secret"))
      .resolves.toMatchObject({
        refreshToken: "opaque-refresh-secret",
        user: { oauthSessionId: "oauth-session-2" },
      });
  });

  test("revokes all OAuth tokens in the matching session only", async () => {
    const transaction = {
      oauthAccessToken: {
        findFirst: jest.fn().mockResolvedValue({
          sessionId: "oauth-session-3",
        }),
        updateMany: jest.fn().mockResolvedValue({ count: 2 }),
      },
      oauthRefreshToken: {
        findFirst: jest.fn().mockResolvedValue({
          sessionId: "oauth-session-3",
        }),
        updateMany: jest.fn().mockResolvedValue({ count: 1 }),
      },
    };
    prisma.$transaction.mockImplementation((callback) => callback(transaction));

    await expect(oauthModel.revokeOAuthSession({
      accessToken: "current-access-secret",
      refreshToken: "current-refresh-secret",
      userId: userRecord.id,
      clientId: clientRecord.id,
      sessionId: "oauth-session-3",
    })).resolves.toBe(true);

    expect(transaction.oauthAccessToken.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          sessionId: "oauth-session-3",
          userId: userRecord.id,
          clientId: clientRecord.id,
        }),
      })
    );
    expect(transaction.oauthRefreshToken.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          sessionId: "oauth-session-3",
          userId: userRecord.id,
          clientId: clientRecord.id,
        }),
      })
    );
  });

  test("does not revoke a session when its refresh token belongs elsewhere", async () => {
    const transaction = {
      oauthAccessToken: {
        findFirst: jest.fn().mockResolvedValue({
          sessionId: "oauth-session-4",
        }),
        updateMany: jest.fn(),
      },
      oauthRefreshToken: {
        findFirst: jest.fn().mockResolvedValue({
          sessionId: "different-session",
        }),
        updateMany: jest.fn(),
      },
    };
    prisma.$transaction.mockImplementation((callback) => callback(transaction));

    await expect(oauthModel.revokeOAuthSession({
      accessToken: "current-access-secret",
      refreshToken: "different-session-refresh",
      userId: userRecord.id,
      clientId: clientRecord.id,
      sessionId: "oauth-session-4",
    })).resolves.toBe(false);

    expect(transaction.oauthAccessToken.updateMany).not.toHaveBeenCalled();
    expect(transaction.oauthRefreshToken.updateMany).not.toHaveBeenCalled();
  });

  test("consumes authorization codes and refresh tokens with conditional revocation", async () => {
    prisma.oauthAuthorizationCode.updateMany.mockResolvedValue({ count: 1 });
    prisma.oauthRefreshToken.updateMany.mockResolvedValue({ count: 0 });

    await expect(oauthModel.revokeAuthorizationCode({
      authorizationCode: "one-time-code",
    })).resolves.toBe(true);
    await expect(oauthModel.revokeToken({
      refreshToken: "already-used-refresh-token",
    })).resolves.toBe(false);

    expect(prisma.oauthAuthorizationCode.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          codeHash: oauthModel.hashSecret("one-time-code"),
          revokedAt: null,
        }),
      })
    );
    expect(prisma.oauthRefreshToken.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          tokenHash: oauthModel.hashSecret("already-used-refresh-token"),
          revokedAt: null,
        }),
      })
    );
  });

  test("consumes consent challenges once and binds approval to the request parameters", async () => {
    prisma.oauthConsentChallenge.findFirst.mockResolvedValue({ id: 8 });
    prisma.oauthConsentChallenge.updateMany.mockResolvedValue({ count: 1 });

    const expected = {
      userId: userRecord.id,
      clientId: clientRecord.clientId,
      redirectUri: clientRecord.redirectUris[0],
      state: "state-value",
      scope: ["profile", "inventory:read"],
      codeChallenge: "a".repeat(43),
      codeChallengeMethod: "S256",
    };

    await expect(oauthModel.consumeConsentChallenge("consent-token", expected))
      .resolves.toBe(true);

    expect(prisma.oauthConsentChallenge.findFirst).toHaveBeenCalledWith({
      where: expect.objectContaining({
        tokenHash: oauthModel.hashSecret("consent-token"),
        userId: userRecord.id,
        client: { is: { clientId: clientRecord.clientId } },
        redirectUri: expected.redirectUri,
        scope: { equals: expected.scope },
        codeChallenge: expected.codeChallenge,
        consumedAt: null,
      }),
    });

    prisma.oauthConsentChallenge.updateMany.mockResolvedValue({ count: 0 });
    await expect(oauthModel.consumeConsentChallenge("consent-token", expected))
      .resolves.toBe(false);
  });

  test("restricts scopes to client grants and the user's existing role", async () => {
    await expect(oauthModel.validateScope(
      userRecord,
      { scopes: ["profile", "inventory:read"] },
      ["profile", "inventory:read"]
    )).resolves.toEqual(["profile", "inventory:read"]);

    await expect(oauthModel.validateScope(
      userRecord,
      { scopes: ["profile"] },
      ["inventory:write"]
    )).resolves.toBe(false);

    await expect(oauthModel.validateScope(
      { ...userRecord, role: "ADMIN" },
      { scopes: ["profile"] },
      ["profile"]
    )).resolves.toBe(false);

    await expect(oauthModel.verifyScope(
      { scope: ["inventory:read"] },
      ["inventory:write"]
    )).resolves.toBe(false);
  });
});
