process.env.JWT_SECRET = "test-jwt-secret-with-at-least-32-characters";

jest.mock("../src/repositories/token.repository", () => ({
  isApplicationJwtRevoked: jest.fn(),
  revokeApplicationJwt: jest.fn(),
}));

jest.mock("../src/services/auth.service", () => ({
  beginRegistration: jest.fn(),
  verifyRegistration: jest.fn(),
  login: jest.fn(),
  beginPasswordReset: jest.fn(),
  verifyPasswordResetOtp: jest.fn(),
  resetPassword: jest.fn(),
  getCurrentUser: jest.fn(),
  logout: jest.fn(),
  JWT_ISSUER: "relay-api",
  JWT_AUDIENCE: "relay-client",
}));

const request = require("supertest");
const jwt = require("jsonwebtoken");
const app = require("../src/app");
const authService = require("../src/services/auth.service");
const tokenRepository = require("../src/repositories/token.repository");

describe("authentication routes", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    tokenRepository.isApplicationJwtRevoked.mockResolvedValue(false);
  });

  test("registration starts email verification", async () => {
    authService.beginRegistration.mockResolvedValue({
      message: "If registration can proceed, a verification code has been emailed.",
    });

    const response = await request(app)
      .post("/api/v1/auth/register")
      .send({
        name: "Store Manager",
        email: "manager@example.com",
        password: "a-strong-password-123",
        confirmPassword: "a-strong-password-123",
        role: "STORE_MANAGER",
      });

    expect(response.status).toBe(202);
    expect(authService.beginRegistration).toHaveBeenCalledWith(
      expect.objectContaining({ email: "manager@example.com" })
    );
  });

  test("verification endpoint rejects malformed codes", async () => {
    const response = await request(app)
      .post("/api/v1/auth/verify-registration")
      .send({ email: "manager@example.com", otp: "12345" });

    expect(response.status).toBe(422);
    expect(authService.verifyRegistration).not.toHaveBeenCalled();
  });

  test("verify-otp alias verifies registration using the same service", async () => {
    authService.verifyRegistration.mockResolvedValue({
      id: 42,
      name: "Store Manager",
      email: "manager@example.com",
      role: "STORE_MANAGER",
    });

    const response = await request(app)
      .post("/api/v1/auth/verify-otp")
      .send({ email: "manager@example.com", otp: "123456" });

    expect(response.status).toBe(201);
    expect(authService.verifyRegistration).toHaveBeenCalledWith({
      email: "manager@example.com",
      otp: "123456",
    });
  });

  test("login endpoint returns JWT and user profile", async () => {
    authService.login.mockResolvedValue({
      token: "signed-token",
      user: {
        id: 42,
        name: "Store Manager",
        email: "manager@example.com",
        role: "STORE_MANAGER",
      },
    });

    const response = await request(app)
      .post("/api/v1/auth/login")
      .send({ email: "manager@example.com", password: "secret" });

    expect(response.status).toBe(200);
    expect(response.body.data.token).toBe("signed-token");
  });

  test("registration defaults the role when the client omits it", async () => {
    authService.beginRegistration.mockResolvedValue({
      message: "If registration can proceed, a verification code has been emailed.",
    });

    const response = await request(app)
      .post("/api/v1/auth/register")
      .send({
        name: "Store Manager",
        email: "manager@example.com",
        password: "a-strong-password-123",
      });

    expect(response.status).toBe(202);
    expect(authService.beginRegistration).toHaveBeenCalledWith(
      expect.objectContaining({ role: "STORE_MANAGER" })
    );
  });

  test("forgot-password sends a reset code request", async () => {
    authService.beginPasswordReset.mockResolvedValue({
      message: "If an account exists for this email, a password reset code has been emailed.",
    });

    const response = await request(app)
      .post("/api/v1/auth/forgot-password")
      .send({ email: "manager@example.com" });

    expect(response.status).toBe(202);
    expect(authService.beginPasswordReset).toHaveBeenCalledWith({
      email: "manager@example.com",
    });
  });

  test("reset-password rejects malformed OTPs", async () => {
    const response = await request(app)
      .post("/api/v1/auth/verify-reset-otp")
      .send({
        email: "manager@example.com",
        otp: "12345",
      });

    expect(response.status).toBe(422);
    expect(authService.verifyPasswordResetOtp).not.toHaveBeenCalled();
  });

  test("verify-reset-otp returns a one-time reset token", async () => {
    authService.verifyPasswordResetOtp.mockResolvedValue({
      resetToken: "a".repeat(43),
    });

    const response = await request(app)
      .post("/api/v1/auth/verify-reset-otp")
      .send({ email: "manager@example.com", otp: "123456" });

    expect(response.status).toBe(200);
    expect(response.body.data.resetToken).toBe("a".repeat(43));
  });

  test("reset-password accepts the one-time token and new password", async () => {
    authService.resetPassword.mockResolvedValue(undefined);

    const response = await request(app)
      .post("/api/v1/auth/reset-password")
      .send({
        email: "manager@example.com",
        resetToken: "a".repeat(43),
        newPassword: "a-new-strong-password",
      });

    expect(response.status).toBe(200);
    expect(authService.resetPassword).toHaveBeenCalledWith({
      email: "manager@example.com",
      resetToken: "a".repeat(43),
      newPassword: "a-new-strong-password",
    });
  });

  test("current-user endpoint requires a valid bearer token", async () => {
    const missingToken = await request(app).get("/api/v1/auth/me");
    expect(missingToken.status).toBe(401);

    const invalidToken = await request(app)
      .get("/api/v1/auth/me")
      .set("Authorization", "Bearer invalid-token");
    expect(invalidToken.status).toBe(401);

    const wrongRoleToken = jwt.sign(
      { sub: "42", role: "ADMIN" },
      process.env.JWT_SECRET,
      {
        algorithm: "HS256",
        issuer: "relay-api",
        audience: "relay-client",
        expiresIn: "1h",
      }
    );
    const wrongRoleResponse = await request(app)
      .get("/api/v1/auth/me")
      .set("Authorization", `Bearer ${wrongRoleToken}`);
    expect(wrongRoleResponse.status).toBe(403);

    authService.getCurrentUser.mockResolvedValue({
      id: 42,
      name: "Store Manager",
      email: "manager@example.com",
      role: "STORE_MANAGER",
    });
    const token = jwt.sign(
      { sub: "42", role: "STORE_MANAGER" },
      process.env.JWT_SECRET,
      {
        algorithm: "HS256",
        issuer: "relay-api",
        audience: "relay-client",
        expiresIn: "1h",
      }
    );

    const response = await request(app)
      .get("/api/v1/auth/me")
      .set("Authorization", `Bearer ${token}`);

    expect(response.status).toBe(200);
    expect(authService.getCurrentUser).toHaveBeenCalledWith("42");
    expect(response.body.data.email).toBe("manager@example.com");
  });

  test("logout requires a valid bearer token and revokes the current JWT", async () => {
    const missingToken = await request(app).post("/api/v1/auth/logout");
    expect(missingToken.status).toBe(401);

    authService.logout.mockResolvedValue(undefined);
    const token = jwt.sign(
      { sub: "42", role: "STORE_MANAGER" },
      process.env.JWT_SECRET,
      {
        algorithm: "HS256",
        issuer: "relay-api",
        audience: "relay-client",
        expiresIn: "1h",
      }
    );

    const response = await request(app)
      .post("/api/v1/auth/logout")
      .set("Authorization", `Bearer ${token}`);

    expect(response.status).toBe(200);
    expect(response.body.success).toBe(true);
    expect(authService.logout).toHaveBeenCalledWith({
      token,
      expiresAt: expect.any(Date),
    });
  });

  test("JWT authentication rejects a token found in the revocation store", async () => {
    tokenRepository.isApplicationJwtRevoked.mockResolvedValue(true);
    const token = jwt.sign(
      { sub: "42", role: "STORE_MANAGER" },
      process.env.JWT_SECRET,
      {
        algorithm: "HS256",
        issuer: "relay-api",
        audience: "relay-client",
        expiresIn: "1h",
      }
    );

    const response = await request(app)
      .get("/api/v1/auth/me")
      .set("Authorization", `Bearer ${token}`);

    expect(response.status).toBe(401);
    expect(authService.getCurrentUser).not.toHaveBeenCalled();
  });
});
