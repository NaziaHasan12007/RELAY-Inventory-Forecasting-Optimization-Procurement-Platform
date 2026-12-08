process.env.OTP_SECRET = "test-otp-secret-with-at-least-32-characters";
process.env.JWT_SECRET = "test-jwt-secret-with-at-least-32-characters";

jest.mock("../src/repositories/user.repository", () => ({
  findByEmail: jest.fn(),
  findById: jest.fn(),
  findRegistrationChallengeByEmail: jest.fn(),
  upsertRegistrationChallenge: jest.fn(),
  deleteRegistrationChallengeById: jest.fn(),
  incrementRegistrationAttempts: jest.fn(),
  completeRegistration: jest.fn(),
  findPasswordResetChallengeByEmail: jest.fn(),
  upsertPasswordResetChallenge: jest.fn(),
  markPasswordResetChallengeVerified: jest.fn(),
  deletePasswordResetChallengeById: jest.fn(),
  incrementPasswordResetAttempts: jest.fn(),
  completePasswordReset: jest.fn(),
}));

jest.mock("../src/services/email.service", () => ({
  sendRegistrationOtp: jest.fn(),
  sendPasswordResetOtp: jest.fn(),
}));

jest.mock("bcryptjs", () => ({
  hash: jest.fn().mockResolvedValue("hashed-password"),
  compare: jest.fn(),
}));

const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const userRepository = require("../src/repositories/user.repository");
const emailService = require("../src/services/email.service");
const authService = require("../src/services/auth.service");
const {
  registrationSchema,
  verifyRegistrationSchema,
  verifyPasswordResetOtpSchema,
  passwordResetSchema,
} = require("../src/validators/auth.validator");

const hashOtp = (otp) => crypto
  .createHmac("sha256", process.env.OTP_SECRET)
  .update(otp)
  .digest("hex");

const hashResetToken = (token) => crypto
  .createHmac("sha256", process.env.OTP_SECRET)
  .update(`password-reset:${token}`)
  .digest("hex");

describe("authentication", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  test("registration validation requires matching passwords and an allowed role", () => {
    const result = registrationSchema.safeParse({
      name: "Store Manager",
      email: "manager@example.com",
      password: "a-strong-password-123",
      confirmPassword: "different-password",
      role: "STORE_MANAGER",
    });

    expect(result.success).toBe(false);
    expect(result.error.issues[0].path).toEqual(["confirmPassword"]);
    expect(registrationSchema.safeParse({
      name: "Store Manager",
      email: "manager@example.com",
      password: "a-strong-password-123",
      confirmPassword: "a-strong-password-123",
      role: "ADMIN",
    }).success).toBe(false);
  });

  test("registration defaults role to store manager and does not require confirmation", () => {
    expect(registrationSchema.safeParse({
      name: "Store Manager",
      email: "manager@example.com",
      password: "a-strong-password-123",
    })).toMatchObject({
      success: true,
      data: { role: "STORE_MANAGER" },
    });
  });

  test("verification validation accepts only six-digit codes", () => {
    expect(verifyRegistrationSchema.safeParse({
      email: "manager@example.com",
      otp: "123456",
    }).success).toBe(true);

    expect(verifyRegistrationSchema.safeParse({
      email: "manager@example.com",
      otp: "12345x",
    }).success).toBe(false);
  });

  test("reset schemas require a six-digit OTP and a sufficiently long reset token", () => {
    expect(verifyPasswordResetOtpSchema.safeParse({
      email: "manager@example.com",
      otp: "123456",
    }).success).toBe(true);

    expect(passwordResetSchema.safeParse({
      email: "manager@example.com",
      resetToken: "short",
      newPassword: "a-new-strong-password",
    }).success).toBe(false);
  });

  test("registration stores only a hashed password and emails a six-digit OTP", async () => {
    const createdAt = new Date();
    userRepository.findByEmail.mockResolvedValue(null);
    userRepository.findRegistrationChallengeByEmail.mockResolvedValue(null);
    userRepository.upsertRegistrationChallenge.mockImplementation(async (data) => ({
      id: 8,
      ...data,
      createdAt,
    }));

    const result = await authService.beginRegistration({
      name: "Store Manager",
      email: "manager@example.com",
      password: "a-strong-password-123",
      role: "STORE_MANAGER",
    });

    expect(result.message).toMatch(/verification code has been emailed/i);
    expect(userRepository.upsertRegistrationChallenge).toHaveBeenCalledWith(
      expect.objectContaining({ passwordHash: "hashed-password" })
    );
    expect(userRepository.upsertRegistrationChallenge.mock.calls[0][0].passwordHash)
      .not.toBe("a-strong-password-123");

    const [email, otp] = emailService.sendRegistrationOtp.mock.calls[0];
    expect(email).toBe("manager@example.com");
    expect(otp).toMatch(/^\d{6}$/);
    expect(userRepository.upsertRegistrationChallenge.mock.calls[0][0].otpHash)
      .not.toBe(otp);
  });

  test("duplicate email registration does not issue another OTP", async () => {
    userRepository.findByEmail.mockResolvedValue({
      id: 42,
      email: "manager@example.com",
    });

    await authService.beginRegistration({
      name: "Store Manager",
      email: "manager@example.com",
      password: "a-strong-password-123",
      role: "STORE_MANAGER",
    });

    expect(userRepository.findRegistrationChallengeByEmail).not.toHaveBeenCalled();
    expect(emailService.sendRegistrationOtp).not.toHaveBeenCalled();
  });

  test("verification creates a user after a valid code and returns no password", async () => {
    const otp = "123456";
    userRepository.findRegistrationChallengeByEmail.mockResolvedValue({
      id: 8,
      name: "Store Manager",
      email: "manager@example.com",
      passwordHash: "hashed-password",
      role: "STORE_MANAGER",
      otpHash: hashOtp(otp),
      expiresAt: new Date(Date.now() + 60_000),
      attempts: 0,
    });
    userRepository.completeRegistration.mockResolvedValue({
      id: 42,
      name: "Store Manager",
      email: "manager@example.com",
      password: "hashed-password",
      role: "STORE_MANAGER",
    });

    const user = await authService.verifyRegistration({
      email: "manager@example.com",
      otp,
    });

    expect(user).toEqual({
      id: 42,
      name: "Store Manager",
      email: "manager@example.com",
      role: "STORE_MANAGER",
    });
    expect(userRepository.completeRegistration).toHaveBeenCalled();
  });

  test("wrong verification codes increment the attempt counter", async () => {
    userRepository.findRegistrationChallengeByEmail.mockResolvedValue({
      id: 8,
      email: "manager@example.com",
      otpHash: hashOtp("123456"),
      expiresAt: new Date(Date.now() + 60_000),
      attempts: 0,
    });
    userRepository.incrementRegistrationAttempts.mockResolvedValue({ count: 1 });

    await expect(authService.verifyRegistration({
      email: "manager@example.com",
      otp: "654321",
    })).rejects.toMatchObject({ statusCode: 400 });

    expect(userRepository.incrementRegistrationAttempts).toHaveBeenCalledWith(8, 5);
    expect(userRepository.completeRegistration).not.toHaveBeenCalled();
  });

  test("the fifth invalid code invalidates the registration challenge", async () => {
    userRepository.findRegistrationChallengeByEmail.mockResolvedValue({
      id: 8,
      email: "manager@example.com",
      otpHash: hashOtp("123456"),
      expiresAt: new Date(Date.now() + 60_000),
      attempts: 4,
    });
    userRepository.incrementRegistrationAttempts.mockResolvedValue({ count: 1 });

    await expect(authService.verifyRegistration({
      email: "manager@example.com",
      otp: "654321",
    })).rejects.toMatchObject({ statusCode: 400 });

    expect(userRepository.deleteRegistrationChallengeById).toHaveBeenCalledWith(8);
  });

  test("expired registration OTPs cannot create an account", async () => {
    userRepository.findRegistrationChallengeByEmail.mockResolvedValue({
      id: 8,
      email: "manager@example.com",
      otpHash: hashOtp("123456"),
      expiresAt: new Date(Date.now() - 1),
      attempts: 0,
    });

    await expect(authService.verifyRegistration({
      email: "manager@example.com",
      otp: "123456",
    })).rejects.toMatchObject({ statusCode: 400 });

    expect(userRepository.deleteRegistrationChallengeById).toHaveBeenCalledWith(8);
    expect(userRepository.completeRegistration).not.toHaveBeenCalled();
  });

  test("registration SMTP failure removes the pending challenge and returns an error", async () => {
    userRepository.findByEmail.mockResolvedValue(null);
    userRepository.findRegistrationChallengeByEmail.mockResolvedValue(null);
    userRepository.upsertRegistrationChallenge.mockResolvedValue({ id: 8 });
    emailService.sendRegistrationOtp.mockRejectedValue(new Error("SMTP unavailable"));

    await expect(authService.beginRegistration({
      name: "Store Manager",
      email: "manager@example.com",
      password: "a-strong-password-123",
      role: "STORE_MANAGER",
    })).rejects.toMatchObject({ statusCode: 503 });

    expect(userRepository.deleteRegistrationChallengeById).toHaveBeenCalledWith(8);
  });

  test("forgot password emails a six-digit OTP for an existing account", async () => {
    const createdAt = new Date();
    userRepository.findByEmail.mockResolvedValue({
      id: 42,
      email: "manager@example.com",
    });
    userRepository.findPasswordResetChallengeByEmail.mockResolvedValue(null);
    userRepository.upsertPasswordResetChallenge.mockImplementation(async (data) => ({
      id: 9,
      ...data,
      createdAt,
    }));

    const result = await authService.beginPasswordReset({
      email: "manager@example.com",
    });

    expect(result.message).toMatch(/if an account exists/i);
    expect(userRepository.upsertPasswordResetChallenge).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 42,
        email: "manager@example.com",
        attempts: 0,
      })
    );
    const [email, otp] = emailService.sendPasswordResetOtp.mock.calls[0];
    expect(email).toBe("manager@example.com");
    expect(otp).toMatch(/^\d{6}$/);
    expect(userRepository.upsertPasswordResetChallenge.mock.calls[0][0].otpHash)
      .not.toBe(otp);
  });

  test("forgot password does not disclose or email unregistered addresses", async () => {
    userRepository.findByEmail.mockResolvedValue(null);

    const result = await authService.beginPasswordReset({
      email: "unknown@example.com",
    });

    expect(result.message).toMatch(/if an account exists/i);
    expect(emailService.sendPasswordResetOtp).not.toHaveBeenCalled();
    expect(userRepository.upsertPasswordResetChallenge).not.toHaveBeenCalled();
  });

  test("password-reset SMTP failure removes the challenge and returns an error", async () => {
    userRepository.findByEmail.mockResolvedValue({
      id: 42,
      email: "manager@example.com",
    });
    userRepository.findPasswordResetChallengeByEmail.mockResolvedValue(null);
    userRepository.upsertPasswordResetChallenge.mockResolvedValue({ id: 9 });
    emailService.sendPasswordResetOtp.mockRejectedValue(new Error("SMTP unavailable"));

    await expect(authService.beginPasswordReset({
      email: "manager@example.com",
    })).rejects.toMatchObject({ statusCode: 503 });

    expect(userRepository.deletePasswordResetChallengeById).toHaveBeenCalledWith(9);
  });

  test("valid password-reset OTP returns a one-time reset token", async () => {
    const otp = "123456";
    userRepository.findPasswordResetChallengeByEmail.mockResolvedValue({
      id: 9,
      userId: 42,
      email: "manager@example.com",
      otpHash: hashOtp(otp),
      expiresAt: new Date(Date.now() + 60_000),
      attempts: 0,
      verifiedAt: null,
    });
    userRepository.markPasswordResetChallengeVerified.mockResolvedValue({ count: 1 });

    const result = await authService.verifyPasswordResetOtp({
      email: "manager@example.com",
      otp,
    });

    expect(result.resetToken).toHaveLength(43);
    expect(userRepository.markPasswordResetChallengeVerified).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 9,
        resetTokenHash: hashResetToken(result.resetToken),
        maxAttempts: 5,
      })
    );
    expect(userRepository.completePasswordReset).not.toHaveBeenCalled();
  });

  test("invalid password-reset OTP increments attempts without issuing a token", async () => {
    userRepository.findPasswordResetChallengeByEmail.mockResolvedValue({
      id: 9,
      email: "manager@example.com",
      otpHash: hashOtp("123456"),
      expiresAt: new Date(Date.now() + 60_000),
      attempts: 0,
    });
    userRepository.incrementPasswordResetAttempts.mockResolvedValue({ count: 1 });

    await expect(authService.verifyPasswordResetOtp({
      email: "manager@example.com",
      otp: "654321",
    })).rejects.toMatchObject({ statusCode: 400 });

    expect(userRepository.incrementPasswordResetAttempts).toHaveBeenCalledWith(9, 5);
    expect(userRepository.markPasswordResetChallengeVerified).not.toHaveBeenCalled();
  });

  test("reset OTP cannot be verified a second time", async () => {
    userRepository.findPasswordResetChallengeByEmail.mockResolvedValue({
      id: 9,
      email: "manager@example.com",
      otpHash: hashOtp("123456"),
      expiresAt: new Date(Date.now() + 60_000),
      attempts: 0,
      verifiedAt: new Date(),
    });

    await expect(authService.verifyPasswordResetOtp({
      email: "manager@example.com",
      otp: "123456",
    })).rejects.toMatchObject({ statusCode: 400 });

    expect(userRepository.markPasswordResetChallengeVerified).not.toHaveBeenCalled();
    expect(userRepository.deletePasswordResetChallengeById).not.toHaveBeenCalled();
  });

  test("reset password hashes the new password and consumes its reset token", async () => {
    const resetToken = crypto.randomBytes(32).toString("base64url");
    userRepository.findPasswordResetChallengeByEmail.mockResolvedValue({
      id: 9,
      userId: 42,
      email: "manager@example.com",
      resetTokenHash: hashResetToken(resetToken),
      expiresAt: new Date(Date.now() + 60_000),
      verifiedAt: new Date(),
    });

    await authService.resetPassword({
      email: "manager@example.com",
      resetToken,
      newPassword: "a-new-strong-password",
    });

    expect(bcrypt.hash).toHaveBeenCalledWith("a-new-strong-password", 12);
    expect(userRepository.completePasswordReset).toHaveBeenCalledWith(
      expect.objectContaining({ email: "manager@example.com", userId: 42 }),
      "hashed-password"
    );
  });

  test("password reset cannot reuse a token after its challenge is consumed", async () => {
    const resetToken = crypto.randomBytes(32).toString("base64url");
    userRepository.findPasswordResetChallengeByEmail.mockResolvedValue({
      id: 9,
      userId: 42,
      email: "manager@example.com",
      resetTokenHash: hashResetToken(resetToken),
      expiresAt: new Date(Date.now() + 60_000),
      verifiedAt: new Date(),
    });

    await authService.resetPassword({
      email: "manager@example.com",
      resetToken,
      newPassword: "a-new-strong-password",
    });
    userRepository.findPasswordResetChallengeByEmail.mockResolvedValue(null);

    await expect(authService.resetPassword({
      email: "manager@example.com",
      resetToken,
      newPassword: "another-new-strong-password",
    })).rejects.toMatchObject({ statusCode: 400 });
    expect(userRepository.completePasswordReset).toHaveBeenCalledTimes(1);
  });

  test("expired reset OTPs cannot be verified", async () => {
    userRepository.findPasswordResetChallengeByEmail.mockResolvedValue({
      id: 9,
      email: "manager@example.com",
      otpHash: hashOtp("123456"),
      expiresAt: new Date(Date.now() - 1),
      attempts: 0,
    });

    await expect(authService.verifyPasswordResetOtp({
      email: "manager@example.com",
      otp: "123456",
    })).rejects.toMatchObject({ statusCode: 400 });

    expect(userRepository.deletePasswordResetChallengeById).toHaveBeenCalledWith(9);
    expect(userRepository.markPasswordResetChallengeVerified).not.toHaveBeenCalled();
  });

  test("incorrect password is rejected without issuing a JWT", async () => {
    userRepository.findByEmail.mockResolvedValue({
      id: 42,
      email: "manager@example.com",
      password: "hashed-password",
      role: "STORE_MANAGER",
    });
    bcrypt.compare.mockResolvedValue(false);

    await expect(authService.login({
      email: "manager@example.com",
      password: "incorrect-password",
    })).rejects.toMatchObject({ statusCode: 401 });
  });

  test("login returns a signed JWT carrying the database user's role", async () => {
    const user = {
      id: 42,
      name: "Store Manager",
      email: "manager@example.com",
      password: "hashed-password",
      role: "STORE_MANAGER",
    };
    userRepository.findByEmail.mockResolvedValue(user);
    bcrypt.compare.mockResolvedValue(true);

    const result = await authService.login({
      email: user.email,
      password: "a-strong-password-123",
    });

    const payload = jwt.verify(result.token, process.env.JWT_SECRET, {
      algorithms: ["HS256"],
      issuer: authService.JWT_ISSUER,
      audience: authService.JWT_AUDIENCE,
    });
    expect(payload).toMatchObject({ sub: "42", role: "STORE_MANAGER" });
    expect(result.user).toEqual({
      id: 42,
      name: "Store Manager",
      email: "manager@example.com",
      role: "STORE_MANAGER",
    });
  });
});
