const OAuthServer = require("@node-oauth/express-oauth-server");
const model = require("./model");

const readLifetime = (value, fallback, name) => {
  const parsed = Number(value || fallback);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error(`${name} must be a positive number of seconds`);
  }
  return parsed;
};

const oauthServer = new OAuthServer({
  model,
  requirePKCE: true,
  enablePlainPKCE: false,
  authorizationCodeLifetime: 300,
  accessTokenLifetime: readLifetime(
    process.env.OAUTH_ACCESS_TOKEN_EXPIRES_IN,
    3600,
    "OAUTH_ACCESS_TOKEN_EXPIRES_IN"
  ),
  refreshTokenLifetime: readLifetime(
    process.env.OAUTH_REFRESH_TOKEN_EXPIRES_IN,
    2592000,
    "OAUTH_REFRESH_TOKEN_EXPIRES_IN"
  ),
  alwaysIssueNewRefreshToken: true,
  requireClientAuthentication: { refresh_token: false },
  useErrorHandler: true,
});

module.exports = oauthServer;
