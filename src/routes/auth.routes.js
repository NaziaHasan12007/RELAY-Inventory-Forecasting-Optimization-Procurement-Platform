const express = require("express");
const authController = require("../controllers/auth.controller");
const asyncHandler = require("../middleware/asyncHandler");
const authenticate = require("../middleware/authenticate-any.middleware");
const authorizeRoles = require("../middleware/authorizeRoles.middleware");
const authorizeScopes = require("../middleware/authorize-scopes.middleware");

const router = express.Router();

router.post("/register", asyncHandler(authController.register));
router.post("/verify-registration", asyncHandler(authController.verifyRegistration));
router.post("/verify-otp", asyncHandler(authController.verifyRegistration));
router.post("/login", asyncHandler(authController.login));
router.post("/forgot-password", asyncHandler(authController.forgotPassword));
router.post("/verify-reset-otp", asyncHandler(authController.verifyPasswordResetOtp));
router.post("/reset-password", asyncHandler(authController.resetPassword));
router.post("/logout", authenticate, asyncHandler(authController.logout));
router.get(
  "/me",
  authenticate,
  authorizeRoles("STORE_MANAGER"),
  authorizeScopes("profile"),
  asyncHandler(authController.getCurrentUser)
);

module.exports = router;
