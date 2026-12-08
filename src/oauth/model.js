const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const prisma = require("../config/db");

const ROLE_SCOPES = {
  STORE_MANAGER: new Set(["profile", "inventory:read", "inventory:write"]),
};

const hashSecret = (secret) => crypto
  .createHash("sha256")
  .update(secret)
  .digest("hex");

const getClient = async (clientId, clientSecret) => {
  const record = await prisma.oauthClient.findUnique({ where: { clientId } });
  if (!record) {
    return false;
  }

  if (record.isPublic) {
    if (clientSecret) {
      return false;
    }
  } else if (
    !record.clientSecretHash ||
    (clientSecret && !(await bcrypt.compare(clientSecret, record.clientSecretHash)))
  ) {
    return false;
  }

  return {
    id: record.clientId,
    databaseId: record.id,
    grants: record.grants,
    redirectUris: record.redirectUris,
    scope: record.scopes.join(" "),
    scopes: record.scopes,
  };
};

const getUserById = async (id) => {
  const user = await prisma.user.findUnique({ where: { id: Number(id) } });
  if (!user || !ROLE_SCOPES[user.role]) {
    return null;
  }

  return { id: user.id, name: user.name, email: user.email, role: user.role };
};

const getRelatedEntities = async (clientId, userId) => {
  const [client, user] = await Promise.all([
    prisma.oauthClient.findUnique({ where: { id: clientId } }),
    prisma.user.findUnique({ where: { id: userId } }),
  ]);

  if (!client || !user || !ROLE_SCOPES[user.role]) {
    return null;
  }

  return {
    client: {
      id: client.clientId,
      databaseId: client.id,
      grants: client.grants,
      redirectUris: client.redirectUris,
      scope: client.scopes.join(" "),
      scopes: client.scopes,
    },
    user: { id: user.id, name: user.name, email: user.email, role: user.role },
  };
};

const saveToken = async (token, client, user) => {
  const scope = token.scope || [];
  const accessTokenHash = hashSecret(token.accessToken);
  const refreshTokenHash = token.refreshToken
    ? hashSecret(token.refreshToken)
    : null;
  const sessionId = user.oauthSessionId || crypto.randomUUID();

  await prisma.$transaction(async (transaction) => {
    await transaction.oauthAccessToken.create({
      data: {
        tokenHash: accessTokenHash,
        sessionId,
        userId: user.id,
        clientId: client.databaseId,
        scope,
        expiresAt: token.accessTokenExpiresAt,
      },
    });

    if (token.refreshToken && token.refreshTokenExpiresAt) {
      await transaction.oauthRefreshToken.create({
        data: {
          tokenHash: refreshTokenHash,
          sessionId,
          userId: user.id,
          clientId: client.databaseId,
          scope,
          expiresAt: token.refreshTokenExpiresAt,
        },
      });
    }
  });

  return {
    accessToken: token.accessToken,
    accessTokenExpiresAt: token.accessTokenExpiresAt,
    refreshToken: token.refreshToken,
    refreshTokenExpiresAt: token.refreshTokenExpiresAt,
    scope,
    client,
    user: { ...user, oauthSessionId: sessionId },
  };
};

const getAccessToken = async (accessToken) => {
  const record = await prisma.oauthAccessToken.findFirst({
    where: { tokenHash: hashSecret(accessToken), revokedAt: null },
  });
  if (!record) {
    return null;
  }

  const related = await getRelatedEntities(record.clientId, record.userId);
  if (!related || !(await validateScope(related.user, related.client, record.scope))) {
    return null;
  }

  return {
    accessToken,
    accessTokenExpiresAt: record.expiresAt,
    scope: record.scope,
    ...related,
    user: { ...related.user, oauthSessionId: record.sessionId },
  };
};

const getRefreshToken = async (refreshToken) => {
  const record = await prisma.oauthRefreshToken.findFirst({
    where: { tokenHash: hashSecret(refreshToken), revokedAt: null },
  });
  if (!record) {
    return null;
  }

  const related = await getRelatedEntities(record.clientId, record.userId);
  if (!related || !(await validateScope(related.user, related.client, record.scope))) {
    return null;
  }

  return {
    refreshToken,
    refreshTokenExpiresAt: record.expiresAt,
    scope: record.scope,
    ...related,
    user: { ...related.user, oauthSessionId: record.sessionId },
  };
};

const saveAuthorizationCode = async (code, client, user) => {
  const sessionId = crypto.randomUUID();
  const record = await prisma.oauthAuthorizationCode.create({
    data: {
      codeHash: hashSecret(code.authorizationCode),
      sessionId,
      userId: user.id,
      clientId: client.databaseId,
      redirectUri: code.redirectUri,
      scope: code.scope || [],
      codeChallenge: code.codeChallenge,
      codeChallengeMethod: code.codeChallengeMethod,
      expiresAt: code.expiresAt,
    },
  });

  return {
    authorizationCode: code.authorizationCode,
    expiresAt: record.expiresAt,
    redirectUri: record.redirectUri,
    scope: record.scope,
    codeChallenge: record.codeChallenge,
    codeChallengeMethod: record.codeChallengeMethod,
    client,
    user: { ...user, oauthSessionId: sessionId },
  };
};

const saveConsentChallenge = async (challenge, client, user) => {
  await prisma.oauthConsentChallenge.create({
    data: {
      tokenHash: hashSecret(challenge.consentToken),
      userId: user.id,
      clientId: client.databaseId,
      redirectUri: challenge.redirectUri,
      state: challenge.state,
      scope: challenge.scope,
      codeChallenge: challenge.codeChallenge,
      codeChallengeMethod: challenge.codeChallengeMethod,
      expiresAt: challenge.expiresAt,
    },
  });
};

const consumeConsentChallenge = async (consentToken, expected) => {
  const record = await prisma.oauthConsentChallenge.findFirst({
    where: {
      tokenHash: hashSecret(consentToken),
      userId: expected.userId,
      client: { is: { clientId: expected.clientId } },
      redirectUri: expected.redirectUri,
      state: expected.state,
      scope: { equals: expected.scope },
      codeChallenge: expected.codeChallenge,
      codeChallengeMethod: expected.codeChallengeMethod,
      consumedAt: null,
      expiresAt: { gt: new Date() },
    },
  });
  if (!record) {
    return false;
  }

  const result = await prisma.oauthConsentChallenge.updateMany({
    where: {
      id: record.id,
      consumedAt: null,
      expiresAt: { gt: new Date() },
    },
    data: { consumedAt: new Date() },
  });
  return result.count === 1;
};

const getAuthorizationCode = async (authorizationCode) => {
  const record = await prisma.oauthAuthorizationCode.findFirst({
    where: { codeHash: hashSecret(authorizationCode), revokedAt: null },
  });
  if (!record) {
    return null;
  }

  const related = await getRelatedEntities(record.clientId, record.userId);
  if (!related) {
    return null;
  }

  return {
    authorizationCode,
    expiresAt: record.expiresAt,
    redirectUri: record.redirectUri,
    scope: record.scope,
    codeChallenge: record.codeChallenge,
    codeChallengeMethod: record.codeChallengeMethod,
    ...related,
    user: { ...related.user, oauthSessionId: record.sessionId },
  };
};

const revokeAuthorizationCode = async (code) => {
  const result = await prisma.oauthAuthorizationCode.updateMany({
    where: {
      codeHash: hashSecret(code.authorizationCode),
      revokedAt: null,
      expiresAt: { gt: new Date() },
    },
    data: { revokedAt: new Date() },
  });
  return result.count === 1;
};

const revokeToken = async (token) => {
  const result = await prisma.oauthRefreshToken.updateMany({
    where: {
      tokenHash: hashSecret(token.refreshToken),
      revokedAt: null,
      expiresAt: { gt: new Date() },
    },
    data: { revokedAt: new Date() },
  });
  return result.count === 1;
};

const revokeOAuthSession = async ({
  accessToken,
  refreshToken,
  userId,
  clientId,
  sessionId,
}) => {
  if (typeof refreshToken !== "string" || !refreshToken) {
    return false;
  }

  const now = new Date();
  const accessTokenHash = hashSecret(accessToken);
  const refreshTokenHash = hashSecret(refreshToken);

  return prisma.$transaction(async (transaction) => {
    const accessRecord = await transaction.oauthAccessToken.findFirst({
      where: {
        tokenHash: accessTokenHash,
        userId,
        clientId,
        revokedAt: null,
        expiresAt: { gt: now },
      },
    });
    const refreshRecord = await transaction.oauthRefreshToken.findFirst({
      where: { tokenHash: refreshTokenHash, userId, clientId },
    });

    if (!accessRecord || !refreshRecord) {
      return false;
    }

    if (sessionId) {
      if (
        accessRecord.sessionId !== sessionId ||
        refreshRecord.sessionId !== sessionId
      ) {
        return false;
      }

      await transaction.oauthAccessToken.updateMany({
        where: { sessionId, userId, clientId, revokedAt: null },
        data: { revokedAt: now },
      });
      await transaction.oauthRefreshToken.updateMany({
        where: { sessionId, userId, clientId, revokedAt: null },
        data: { revokedAt: now },
      });
      return true;
    }

    const matchingLegacyPair = accessRecord.sessionId === null &&
      refreshRecord.sessionId === null &&
      accessRecord.createdAt.getTime() === refreshRecord.createdAt.getTime() &&
      JSON.stringify(accessRecord.scope) === JSON.stringify(refreshRecord.scope);
    if (!matchingLegacyPair) {
      return false;
    }

    await transaction.oauthAccessToken.updateMany({
      where: { tokenHash: accessTokenHash, userId, clientId, revokedAt: null },
      data: { revokedAt: now },
    });
    await transaction.oauthRefreshToken.updateMany({
      where: { tokenHash: refreshTokenHash, userId, clientId, revokedAt: null },
      data: { revokedAt: now },
    });
    return true;
  });
};

const validateScope = async (user, client, scope = []) => {
  const roleScopes = ROLE_SCOPES[user.role];
  if (!roleScopes || !Array.isArray(scope)) {
    return false;
  }

  const clientScopes = new Set(client.scopes || []);
  if (!scope.every((requested) =>
    roleScopes.has(requested) && clientScopes.has(requested)
  )) {
    return false;
  }

  return scope;
};

const verifyScope = async (token, requiredScopes) => Array.isArray(token.scope) &&
  requiredScopes.every((scope) => token.scope.includes(scope));

const validateRedirectUri = async (redirectUri, client) =>
  Array.isArray(client.redirectUris) && client.redirectUris.includes(redirectUri);

module.exports = {
  getClient,
  getUserById,
  getAccessToken,
  saveToken,
  getRefreshToken,
  saveAuthorizationCode,
  getAuthorizationCode,
  saveConsentChallenge,
  consumeConsentChallenge,
  revokeToken,
  revokeOAuthSession,
  revokeAuthorizationCode,
  validateScope,
  verifyScope,
  validateRedirectUri,
  generateAccessToken: async () => crypto.randomBytes(32).toString("base64url"),
  generateRefreshToken: async () => crypto.randomBytes(32).toString("base64url"),
  generateAuthorizationCode: async () => crypto.randomBytes(32).toString("base64url"),
  hashSecret,
};
