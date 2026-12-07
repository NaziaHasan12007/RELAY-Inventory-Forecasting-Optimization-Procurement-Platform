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
}));

jest.mock("../src/services/email.service", () => ({
  sendRegistrationOtp: jest.fn(),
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
} = require("../src/validators/auth.validator");

const hashOtp = (otp) => crypto
  .createHmac("sha256", process.env.OTP_SECRET)
  .update(otp)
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
