const authService = require("../services/auth.service");
const {
  registrationSchema,
  verifyRegistrationSchema,
  loginSchema,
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

const getCurrentUser = async (req, res) => {
  const user = await authService.getCurrentUser(req.auth.sub);
  return res.status(200).json({
    success: true,
    data: user,
  });
};

module.exports = {
  register,
  verifyRegistration,
  login,
  getCurrentUser,
};
