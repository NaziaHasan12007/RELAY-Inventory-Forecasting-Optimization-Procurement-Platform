const authorizeScopes = (...requiredScopes) => (req, res, next) => {
  if (!req.oauth) {
    return next();
  }

  if (!requiredScopes.every((scope) => req.oauth.scope.includes(scope))) {
    return res
      .set("WWW-Authenticate", 'Bearer error="insufficient_scope"')
      .status(403)
      .json({
        error: "insufficient_scope",
        error_description: "The access token does not have the required scope.",
      });
  }

  return next();
};

module.exports = authorizeScopes;
