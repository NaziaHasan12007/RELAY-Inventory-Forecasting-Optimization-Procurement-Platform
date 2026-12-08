const express = require("express");
const oauthServer = require("../oauth/server");
const asyncHandler = require("../middleware/asyncHandler");
const authenticateJwt = require("../middleware/auth.middleware");
const requireClientAuthentication =
  require("../middleware/oauth-client-auth.middleware");
const oauthController = require("../controllers/oauth.controller");

const router = express.Router();

const rejectPasswordGrant = (req, res, next) => {
  if (req.body?.grant_type === "password") {
    return res
      .set("Cache-Control", "no-store")
      .set("Pragma", "no-cache")
      .status(400)
      .json({
        error: "unsupported_grant_type",
        error_description: "The password grant is not supported.",
      });
  }
  return next();
};

router.get(
  "/authorize",
  authenticateJwt,
  asyncHandler(oauthController.setOAuthUser),
  asyncHandler(oauthController.previewAuthorization)
);

router.post(
  "/authorize",
  authenticateJwt,
  asyncHandler(oauthController.setOAuthUser),
  asyncHandler(oauthController.consumeAuthorizationConsent),
  oauthServer.authorize({
    authenticateHandler: {
      handle: (request) => request.user,
    },
  })
);

router.post(
  "/token",
  rejectPasswordGrant,
  asyncHandler(requireClientAuthentication),
  oauthServer.token()
);

module.exports = router;
