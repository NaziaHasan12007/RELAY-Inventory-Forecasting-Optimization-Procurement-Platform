const authenticateJwt = require("./auth.middleware");
const oauthServer = require("../oauth/server");

const authenticateOAuth = oauthServer.authenticate();

const authenticateAny = (req, res, next) => {
  const authorization = req.get("authorization") || "";
  const match = authorization.match(/^Bearer\s+(\S+)$/i);

  if (!match || match[1].split(".").length === 3) {
    return authenticateJwt(req, res, next);
  }

  return authenticateOAuth(req, res, (error) => {
    if (error) {
      req.oauthError = true;
      return next(error);
    }

    const token = res.locals.oauth.token;
    req.bearerToken = match[1];
    req.oauth = token;
    req.auth = {
      sub: String(token.user.id),
      role: token.user.role,
      scope: token.scope,
    };
    return next();
  });
};

module.exports = authenticateAny;
