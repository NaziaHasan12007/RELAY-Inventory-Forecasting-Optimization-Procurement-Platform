process.env.JWT_SECRET = "test-jwt-secret-with-at-least-32-characters";

const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const request = require("supertest");
const app = require("../src/app");
const prisma = require("../src/config/db");
const oauthModel = require("../src/oauth/model");

const suffix = crypto.randomUUID();
const email = `oauth-${suffix}@example.com`;
let user;
let client;
let sessionToken;
const applicationTokensToClean = [];

const createVerifier = () => crypto.randomBytes(32).toString("base64url");
const createChallenge = (verifier) => crypto
  .createHash("sha256")
  .update(verifier)
  .digest("base64url");

const createAuthorizationParameters = (scope, verifier = createVerifier()) => ({
  client_id: client.clientId,
  response_type: "code",
  redirect_uri: client.redirectUris[0],
  scope,
  state: crypto.randomBytes(12).toString("hex"),
  code_challenge: createChallenge(verifier),
  code_challenge_method: "S256",
  verifier,
});

const authorize = async (parameters) => {
  const { verifier, ...query } = parameters;
  const preview = await request(app)
    .get("/oauth/authorize")
    .set("Authorization", `Bearer ${sessionToken}`)
    .query(query);
  if (preview.status !== 200) {
    return { preview };
  }

  const approval = await request(app)
    .post("/oauth/authorize")
    .set("Authorization", `Bearer ${sessionToken}`)
    .query(query)
    .type("form")
    .send({ allowed: "true", consent_token: preview.body.consent_token })
    .redirects(0);

  return { preview, approval };
};

const exchangeCode = (code, verifier, redirectUri = client.redirectUris[0]) =>
  request(app)
    .post("/oauth/token")
    .type("form")
    .send({
      grant_type: "authorization_code",
      client_id: client.clientId,
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    });

const exchangeRefreshToken = (refreshToken) =>
  request(app)
    .post("/oauth/token")
    .type("form")
    .send({
      grant_type: "refresh_token",
      client_id: client.clientId,
      refresh_token: refreshToken,
    });

beforeAll(async () => {
  user = await prisma.user.create({
    data: {
      name: "OAuth Test Manager",
      email,
      password: await bcrypt.hash("test-password-for-oauth", 4),
      role: "STORE_MANAGER",
    },
  });
  client = await prisma.oauthClient.create({
    data: {
      clientId: `relay-test-${suffix}`,
      isPublic: true,
      redirectUris: ["https://client.example/callback"],
      grants: ["authorization_code", "refresh_token"],
      scopes: ["profile", "inventory:read", "inventory:write"],
    },
  });
  sessionToken = jwt.sign(
    { sub: String(user.id), role: user.role },
    process.env.JWT_SECRET,
    {
      algorithm: "HS256",
      issuer: "relay-api",
      audience: "relay-client",
      expiresIn: "1h",
    }
  );
});

afterAll(async () => {
  await prisma.revokedApplicationJwt.deleteMany({
    where: {
      tokenHash: {
        in: applicationTokensToClean.map((token) => oauthModel.hashSecret(token)),
      },
    },
  });
  if (client) {
    await prisma.oauthClient.deleteMany({ where: { id: client.id } });
  }
  if (user) {
    await prisma.user.deleteMany({ where: { id: user.id } });
  }
});

describe("OAuth authorization and token endpoints", () => {
  test("rejects unknown clients, redirect URIs, unsupported responses, and missing PKCE", async () => {
    const verifier = createVerifier();
    const parameters = createAuthorizationParameters("profile", verifier);

    const invalidClient = await request(app)
      .get("/oauth/authorize")
      .set("Authorization", `Bearer ${sessionToken}`)
      .query({ ...parameters, client_id: "unknown-client" });
    expect(invalidClient.status).toBe(400);
    expect(invalidClient.body.error).toBe("invalid_client");

    const invalidRedirect = await request(app)
      .get("/oauth/authorize")
      .set("Authorization", `Bearer ${sessionToken}`)
      .query({ ...parameters, redirect_uri: "https://attacker.example/callback" });
    expect(invalidRedirect.status).toBe(400);
    expect(invalidRedirect.body.error).toBe("invalid_request");

    const unsupportedResponse = await request(app)
      .get("/oauth/authorize")
      .set("Authorization", `Bearer ${sessionToken}`)
      .query({ ...parameters, response_type: "token" });
    expect(unsupportedResponse.status).toBe(400);
    expect(unsupportedResponse.body.error).toBe("unsupported_response_type");

    const missingPkce = await request(app)
      .get("/oauth/authorize")
      .set("Authorization", `Bearer ${sessionToken}`)
      .query({
        client_id: client.clientId,
        response_type: "code",
        redirect_uri: client.redirectUris[0],
        scope: "profile",
        state: "required-state",
      });
    expect(missingPkce.status).toBe(400);
    expect(missingPkce.body.error).toBe("invalid_request");

    const passwordGrant = await request(app)
      .post("/oauth/token")
      .type("form")
      .send({
        grant_type: "password",
        client_id: client.clientId,
        username: email,
        password: "test-password-for-oauth",
      });
    expect(passwordGrant.status).toBe(400);
    expect(passwordGrant.body.error).toBe("unsupported_grant_type");
  });

  test("issues a scoped access token and rotates refresh tokens", async () => {
    const parameters = createAuthorizationParameters("profile inventory:read");
    const { preview, approval } = await authorize(parameters);
    expect(preview.status).toBe(200);
    expect(preview.body.scopes).toEqual(["profile", "inventory:read"]);
    expect(approval.status).toBe(302);

    const authorizationCode = new URL(approval.headers.location).searchParams.get("code");
    expect(authorizationCode).toBeTruthy();
    const storedCode = await prisma.oauthAuthorizationCode.findUnique({
      where: { codeHash: oauthModel.hashSecret(authorizationCode) },
    });
    expect(storedCode.codeHash).not.toBe(authorizationCode);
    expect(storedCode.codeChallenge).toBe(parameters.code_challenge);

    const tokenResponse = await exchangeCode(
      authorizationCode,
      parameters.verifier
    );
    expect(tokenResponse.status).toBe(200);
    expect(tokenResponse.body).toMatchObject({
      token_type: "Bearer",
      scope: "profile inventory:read",
    });
    expect(tokenResponse.body.access_token).toBeTruthy();
    expect(tokenResponse.body.refresh_token).toBeTruthy();
    expect(tokenResponse.body.expires_in).toBeGreaterThan(0);

    const profile = await request(app)
      .get("/api/v1/auth/me")
      .set("Authorization", `Bearer ${tokenResponse.body.access_token}`);
    expect(profile.status).toBe(200);
    expect(profile.body.data.email).toBe(email);

    const products = await request(app)
      .get("/api/v1/products")
      .set("Authorization", `Bearer ${tokenResponse.body.access_token}`);
    expect(products.status).toBe(200);

    const writeDenied = await request(app)
      .post("/api/v1/products")
      .set("Authorization", `Bearer ${tokenResponse.body.access_token}`)
      .send({
        sku: `OAUTH-${suffix}`,
        name: "OAuth scoped product",
        category: "Test",
        sellingPrice: 10,
        unitCost: 5,
      });
    expect(writeDenied.status).toBe(403);
    expect(writeDenied.body.error).toBe("insufficient_scope");

    const rotation = await exchangeRefreshToken(tokenResponse.body.refresh_token);
    expect(rotation.status).toBe(200);
    expect(rotation.body.access_token).toBeTruthy();
    expect(rotation.body.refresh_token).toBeTruthy();
    expect(rotation.body.refresh_token).not.toBe(tokenResponse.body.refresh_token);

    const reusedRefreshToken = await exchangeRefreshToken(tokenResponse.body.refresh_token);
    expect(reusedRefreshToken.status).toBe(400);
    expect(reusedRefreshToken.body.error).toBe("invalid_grant");
  });

  test("rejects wrong PKCE verifiers and consumes the authorization code", async () => {
    const parameters = createAuthorizationParameters("profile");
    const { approval } = await authorize(parameters);
    const code = new URL(approval.headers.location).searchParams.get("code");

    const incorrectVerifier = createVerifier();
    const rejected = await exchangeCode(code, incorrectVerifier);
    expect(rejected.status).toBe(400);
    expect(rejected.body.error).toBe("invalid_grant");

    const reusedCode = await exchangeCode(code, parameters.verifier);
    expect(reusedCode.status).toBe(400);
    expect(reusedCode.body.error).toBe("invalid_grant");
  });

  test("rejects invalid scopes, consent replay, invalid access tokens, and expired codes", async () => {
    const invalidScope = await request(app)
      .get("/oauth/authorize")
      .set("Authorization", `Bearer ${sessionToken}`)
      .query(createAuthorizationParameters("admin"));
    expect(invalidScope.status).toBe(400);
    expect(invalidScope.body.error).toBe("invalid_scope");

    const parameters = createAuthorizationParameters("profile");
    const { preview } = await authorize(parameters);
    const approvalPayload = {
      allowed: "true",
      consent_token: preview.body.consent_token,
    };
    const query = { ...parameters };
    delete query.verifier;
    const replay = await request(app)
      .post("/oauth/authorize")
      .set("Authorization", `Bearer ${sessionToken}`)
      .query(query)
      .type("form")
      .send(approvalPayload);
    expect(replay.status).toBe(400);

    const badToken = await request(app)
      .get("/api/v1/products")
      .set("Authorization", "Bearer invalid-access-token");
    expect(badToken.status).toBe(401);
    expect(badToken.body.error).toBe("invalid_token");

    const expiredParameters = createAuthorizationParameters("profile");
    const { approval } = await authorize(expiredParameters);
    const expiredCode = new URL(approval.headers.location).searchParams.get("code");
    await prisma.oauthAuthorizationCode.update({
      where: { codeHash: oauthModel.hashSecret(expiredCode) },
      data: { expiresAt: new Date(Date.now() - 1000) },
    });

    const expiredExchange = await exchangeCode(expiredCode, expiredParameters.verifier);
    expect(expiredExchange.status).toBe(400);
    expect(expiredExchange.body.error).toBe("invalid_grant");
  });

  test("rejects expired access and refresh tokens", async () => {
    const parameters = createAuthorizationParameters("profile");
    const { approval } = await authorize(parameters);
    const code = new URL(approval.headers.location).searchParams.get("code");
    const issued = await exchangeCode(code, parameters.verifier);
    expect(issued.status).toBe(200);

    await prisma.oauthAccessToken.update({
      where: { tokenHash: oauthModel.hashSecret(issued.body.access_token) },
      data: { expiresAt: new Date(Date.now() - 1000) },
    });
    const expiredAccess = await request(app)
      .get("/api/v1/auth/me")
      .set("Authorization", `Bearer ${issued.body.access_token}`);
    expect(expiredAccess.status).toBe(401);
    expect(expiredAccess.body.error).toBe("invalid_token");

    await prisma.oauthRefreshToken.update({
      where: { tokenHash: oauthModel.hashSecret(issued.body.refresh_token) },
      data: { expiresAt: new Date(Date.now() - 1000) },
    });
    const expiredRefresh = await exchangeRefreshToken(issued.body.refresh_token);
    expect(expiredRefresh.status).toBe(400);
    expect(expiredRefresh.body.error).toBe("invalid_grant");
  });

  test("logout revokes the current JWT and OAuth session without affecting other sessions", async () => {
    const jwtToLogout = jwt.sign(
      { sub: String(user.id), role: user.role, jti: crypto.randomUUID() },
      process.env.JWT_SECRET,
      {
        algorithm: "HS256",
        issuer: "relay-api",
        audience: "relay-client",
        expiresIn: "1h",
      }
    );
    const jwtForOtherSession = jwt.sign(
      { sub: String(user.id), role: user.role, jti: crypto.randomUUID() },
      process.env.JWT_SECRET,
      {
        algorithm: "HS256",
        issuer: "relay-api",
        audience: "relay-client",
        expiresIn: "1h",
      }
    );
    applicationTokensToClean.push(jwtToLogout);

    const jwtLogout = await request(app)
      .post("/api/v1/auth/logout")
      .set("Authorization", `Bearer ${jwtToLogout}`);
    expect(jwtLogout.status).toBe(200);

    const rejectedJwt = await request(app)
      .get("/api/v1/auth/me")
      .set("Authorization", `Bearer ${jwtToLogout}`);
    expect(rejectedJwt.status).toBe(401);

    const otherJwt = await request(app)
      .get("/api/v1/auth/me")
      .set("Authorization", `Bearer ${jwtForOtherSession}`);
    expect(otherJwt.status).toBe(200);

    const firstParameters = createAuthorizationParameters("profile");
    const { approval: firstApproval } = await authorize(firstParameters);
    const firstCode = new URL(firstApproval.headers.location).searchParams.get("code");
    const firstPair = await exchangeCode(firstCode, firstParameters.verifier);
    const rotatedPair = await exchangeRefreshToken(firstPair.body.refresh_token);

    const secondParameters = createAuthorizationParameters("profile");
    const { approval: secondApproval } = await authorize(secondParameters);
    const secondCode = new URL(secondApproval.headers.location).searchParams.get("code");
    const secondPair = await exchangeCode(secondCode, secondParameters.verifier);

    const missingRefreshToken = await request(app)
      .post("/api/v1/auth/logout")
      .set("Authorization", `Bearer ${rotatedPair.body.access_token}`);
    expect(missingRefreshToken.status).toBe(400);

    const mismatchedRefreshToken = await request(app)
      .post("/api/v1/auth/logout")
      .set("Authorization", `Bearer ${rotatedPair.body.access_token}`)
      .send({ refresh_token: secondPair.body.refresh_token });
    expect(mismatchedRefreshToken.status).toBe(400);

    const oauthLogout = await request(app)
      .post("/api/v1/auth/logout")
      .set("Authorization", `Bearer ${rotatedPair.body.access_token}`)
      .send({ refresh_token: rotatedPair.body.refresh_token });
    expect(oauthLogout.status).toBe(200);

    for (const token of [firstPair.body.access_token, rotatedPair.body.access_token]) {
      const rejectedAccess = await request(app)
        .get("/api/v1/auth/me")
        .set("Authorization", `Bearer ${token}`);
      expect(rejectedAccess.status).toBe(401);
    }

    const rejectedRefresh = await exchangeRefreshToken(rotatedPair.body.refresh_token);
    expect(rejectedRefresh.status).toBe(400);
    expect(rejectedRefresh.body.error).toBe("invalid_grant");

    const otherAccess = await request(app)
      .get("/api/v1/auth/me")
      .set("Authorization", `Bearer ${secondPair.body.access_token}`);
    expect(otherAccess.status).toBe(200);

    const otherRefresh = await exchangeRefreshToken(secondPair.body.refresh_token);
    expect(otherRefresh.status).toBe(200);
  });
});
