process.env.JWT_SECRET = "test-jwt-secret-with-at-least-32-characters";

jest.mock("../src/services/auth.service", () => ({
  beginRegistration: jest.fn(),
  verifyRegistration: jest.fn(),
  login: jest.fn(),
  getCurrentUser: jest.fn(),
  JWT_ISSUER: "relay-api",
  JWT_AUDIENCE: "relay-client",
}));

const request = require("supertest");
const jwt = require("jsonwebtoken");
const app = require("../src/app");
const authService = require("../src/services/auth.service");

describe("authentication routes", () => {
  beforeEach(() => {
    jest.clearAllMocks();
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

  test("current-user endpoint requires a valid bearer token", async () => {
    const missingToken = await request(app).get("/api/v1/auth/me");
    expect(missingToken.status).toBe(401);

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
});
