const authService = require("../services/auth.service");
const oauthModel = require("../oauth/model");
const {
  registrationSchema,
  verifyRegistrationSchema,
  loginSchema,
  forgotPasswordSchema,
  verifyPasswordResetOtpSchema,
  passwordResetSchema,
} = require("../validators/auth.validator");

const sendValidationError = (res, error) => res.status(422).json({
  success: false,
  message: "Validation failed",
  errors: error.issues.map((issue) => ({
    field: issue.path.join("."),
    message: issue.message,
  })),
});

const register = async (req, res) => {
  const validation = registrationSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error);
  }

  const result = await authService.beginRegistration(validation.data);
  return res.status(202).json({
    success: true,
    message: result.message,
  });
};

const verifyRegistration = async (req, res) => {
  const validation = verifyRegistrationSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error);
  }

  const user = await authService.verifyRegistration(validation.data);
  return res.status(201).json({
    success: true,
    message: "Registration completed successfully",
    data: user,
  });
};

const login = async (req, res) => {
  const validation = loginSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error);
  }

  const result = await authService.login(validation.data);
  return res.status(200).json({
    success: true,
    message: "Login successful",
    data: result,
  });
};

const forgotPassword = async (req, res) => {
  const validation = forgotPasswordSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error);
  }

  const result = await authService.beginPasswordReset(validation.data);
  return res.status(202).json({
    success: true,
    message: result.message,
  });
};

const resetPassword = async (req, res) => {
  const validation = passwordResetSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error);
  }

  await authService.resetPassword(validation.data);
  return res.status(200).json({
    success: true,
    message: "Password reset successful",
  });
};

const verifyPasswordResetOtp = async (req, res) => {
  const validation = verifyPasswordResetOtpSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error);
  }

  const result = await authService.verifyPasswordResetOtp(validation.data);
  return res.status(200).json({
    success: true,
    message: "Verification successful",
    data: { resetToken: result.resetToken },
  });
};

const getCurrentUser = async (req, res) => {
  const user = await authService.getCurrentUser(req.auth.sub);
  return res.status(200).json({
    success: true,
    data: user,
  });
};

const logout = async (req, res) => {
  if (req.oauth) {
    const revoked = await oauthModel.revokeOAuthSession({
      accessToken: req.bearerToken,
      refreshToken: req.body?.refresh_token,
      userId: req.oauth.user.id,
      clientId: req.oauth.client.databaseId,
      sessionId: req.oauth.user.oauthSessionId,
    });

    if (!revoked) {
      return res.status(400).json({
        success: false,
        message: "Provide the refresh token for the current OAuth session",
      });
    }
  } else {
    await authService.logout({
      token: req.bearerToken,
      expiresAt: new Date(req.auth.exp * 1000),
    });
  }

  return res.status(200).json({
    success: true,
    message: "Logout successful",
  });
};

module.exports = {
  register,
  verifyRegistration,
  login,
  forgotPassword,
  verifyPasswordResetOtp,
  resetPassword,
  getCurrentUser,
  logout,
};
