const crypto = require("crypto");
const oauthModel = require("../oauth/model");

const CONSENT_TTL_SECONDS = 300;
const CODE_CHALLENGE_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;

const sendOAuthError = (res, error, status) => res
  .set("Cache-Control", "no-store")
  .set("Pragma", "no-cache")
  .status(status)
  .json({ error });

const getParameter = (req, name) => {
  const value = req.query?.[name] ?? req.body?.[name];
  return typeof value === "string" ? value : null;
};

const validateAuthorizationRequest = async (req) => {
  const clientId = getParameter(req, "client_id");
  const responseType = getParameter(req, "response_type");
  const redirectUri = getParameter(req, "redirect_uri");
  const state = getParameter(req, "state");
  const rawScope = getParameter(req, "scope");
  const codeChallenge = getParameter(req, "code_challenge");
  const codeChallengeMethod = getParameter(req, "code_challenge_method");

  if (!clientId || !responseType || !redirectUri || !state || !rawScope ||
      !codeChallenge || !codeChallengeMethod) {
    return { error: "invalid_request" };
  }
  if (responseType !== "code") {
    return { error: "unsupported_response_type" };
  }
  if (!CODE_CHALLENGE_PATTERN.test(codeChallenge) || codeChallengeMethod !== "S256") {
    return { error: "invalid_request" };
  }

  const client = await oauthModel.getClient(clientId, null);
  if (!client) {
    return { error: "invalid_client" };
  }
  if (!client.grants.includes("authorization_code")) {
    return { error: "unauthorized_client" };
  }
  if (!(await oauthModel.validateRedirectUri(redirectUri, client))) {
    return { error: "invalid_request" };
  }

  const scope = rawScope.trim().split(/\s+/);
  const validScope = await oauthModel.validateScope(req.user, client, scope);
  if (!validScope) {
    return { error: "invalid_scope" };
  }

  return {
    client,
    clientId,
    redirectUri,
    scope: validScope,
    state,
    codeChallenge,
    codeChallengeMethod,
  };
};

const previewAuthorization = async (req, res) => {
  const authorization = await validateAuthorizationRequest(req);
  if (authorization.error) {
    return sendOAuthError(res, authorization.error, 400);
  }

  const consentToken = crypto.randomBytes(32).toString("base64url");
  await oauthModel.saveConsentChallenge({
    consentToken,
    redirectUri: authorization.redirectUri,
    state: authorization.state,
    scope: authorization.scope,
    codeChallenge: authorization.codeChallenge,
    codeChallengeMethod: authorization.codeChallengeMethod,
    expiresAt: new Date(Date.now() + CONSENT_TTL_SECONDS * 1000),
  }, authorization.client, req.user);

  return res.status(200).json({
    client_id: authorization.clientId,
    redirect_uri: authorization.redirectUri,
    scopes: authorization.scope,
    user: { name: req.user.name, email: req.user.email },
    consent_token: consentToken,
    expires_in: CONSENT_TTL_SECONDS,
  });
};

const consumeAuthorizationConsent = async (req, res, next) => {
  const allowed = getParameter(req, "allowed");
  const consentToken = getParameter(req, "consent_token");
  const authorization = await validateAuthorizationRequest(req);

  if (authorization.error) {
    return sendOAuthError(res, authorization.error, 400);
  }
  if (!consentToken || !["true", "false"].includes(allowed)) {
    return sendOAuthError(res, "invalid_request", 400);
  }

  const consumed = await oauthModel.consumeConsentChallenge(consentToken, {
    userId: req.user.id,
    clientId: authorization.clientId,
    redirectUri: authorization.redirectUri,
    scope: authorization.scope,
    state: authorization.state,
    codeChallenge: authorization.codeChallenge,
    codeChallengeMethod: authorization.codeChallengeMethod,
  });
  if (!consumed) {
    return sendOAuthError(res, "invalid_grant", 400);
  }

  req.oauthRedirectUri = authorization.redirectUri;
  req.oauthState = authorization.state;
  req.body.allowed = allowed;
  return next();
};

const setOAuthUser = async (req, res, next) => {
  const user = await oauthModel.getUserById(req.auth.sub);
  if (!user) {
    return res.status(401).json({ error: "invalid_token" });
  }
  req.user = user;
  return next();
};

module.exports = {
  previewAuthorization,
  consumeAuthorizationConsent,
  setOAuthUser,
  sendOAuthError,
};
