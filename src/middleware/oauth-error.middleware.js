const ERROR_DESCRIPTIONS = {
  access_denied: "The resource owner denied the request.",
  insufficient_scope: "The access token does not have the required scope.",
  invalid_client: "Client authentication failed.",
  invalid_grant: "The provided grant is invalid, expired, or revoked.",
  invalid_request: "The request is missing a required parameter or is malformed.",
  invalid_scope: "The requested scope is invalid or not permitted.",
  invalid_token: "The access token is invalid or expired.",
  server_error: "The authorization server encountered an unexpected condition.",
  unauthorized_client: "The client is not authorized to use this grant.",
  unauthorized_request: "Authentication is required.",
  unsupported_grant_type: "The requested grant type is not supported.",
  unsupported_response_type: "The requested response type is not supported.",
};

const STATUS_CODES = {
  access_denied: 403,
  insufficient_scope: 403,
  invalid_client: 401,
  invalid_grant: 400,
  invalid_request: 400,
  invalid_scope: 400,
  invalid_token: 401,
  server_error: 500,
  unauthorized_client: 400,
  unauthorized_request: 401,
  unsupported_grant_type: 400,
  unsupported_response_type: 400,
};

const oauthErrorHandler = (error, req, res, next) => {
  const errorType = ERROR_DESCRIPTIONS[error.name] ? error.name : "server_error";
  if (
    !req.path.startsWith("/oauth") &&
    !req.oauthError &&
    !ERROR_DESCRIPTIONS[error.name]
  ) {
    return next(error);
  }

  if (errorType === "server_error") {
    console.error("OAuth request failed:", error.name);
  }

  if (
    req.path === "/oauth/authorize" &&
    req.oauthRedirectUri &&
    errorType !== "server_error"
  ) {
    const redirect = new URL(req.oauthRedirectUri);
    redirect.searchParams.set("error", errorType);
    redirect.searchParams.set("error_description", ERROR_DESCRIPTIONS[errorType]);
    if (req.oauthState) {
      redirect.searchParams.set("state", req.oauthState);
    }
    return res.redirect(302, redirect.toString());
  }

  if (errorType === "invalid_token" || errorType === "unauthorized_request") {
    res.set("WWW-Authenticate", `Bearer error="${errorType}"`);
  }
  return res
    .set("Cache-Control", "no-store")
    .set("Pragma", "no-cache")
    .status(STATUS_CODES[errorType] || 500)
    .json({
      error: errorType,
      error_description: ERROR_DESCRIPTIONS[errorType],
    });
};

module.exports = oauthErrorHandler;
