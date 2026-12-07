const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const userRepository = require("../repositories/user.repository");
const emailService = require("./email.service");

const OTP_TTL_MINUTES = 10;
const OTP_RESEND_COOLDOWN_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const JWT_ISSUER = "relay-api";
const JWT_AUDIENCE = "relay-client";

class AppError extends Error {
  constructor(message, statusCode, options) {
    super(message, options);
    this.statusCode = statusCode;
  }
}

const getOtpSecret = () => {
  const secret = process.env.OTP_SECRET;

  if (!secret || secret.length < 32) {
    throw new AppError("OTP security configuration error", 500);
  }

  return secret;
};

const hashOtp = (otp) => crypto
  .createHmac("sha256", getOtpSecret())
  .update(otp)
  .digest("hex");

const createSafeUser = (user) => ({
  id: user.id,
  name: user.name,
  email: user.email,
  role: user.role,
});

const beginRegistration = async ({ name, email, password, role }) => {
  if (await userRepository.findByEmail(email)) {
    return {
      message: "If registration can proceed, a verification code has been emailed.",
    };
  }

  const existingChallenge = await userRepository.findRegistrationChallengeByEmail(email);
  const now = new Date();

  if (
    existingChallenge &&
    existingChallenge.expiresAt > now &&
    now.getTime() - existingChallenge.createdAt.getTime() < OTP_RESEND_COOLDOWN_MS
  ) {
    return {
      message: "If registration can proceed, a verification code has been emailed.",
    };
  }

  const otp = crypto.randomInt(100000, 1000000).toString();
  const challenge = await userRepository.upsertRegistrationChallenge({
    name,
    email,
    passwordHash: await bcrypt.hash(password, 12),
    role,
    otpHash: hashOtp(otp),
    expiresAt: new Date(now.getTime() + OTP_TTL_MINUTES * 60 * 1000),
    attempts: 0,
    createdAt: now,
  });

  try {
    await emailService.sendRegistrationOtp(email, otp);
  } catch (error) {
    await userRepository.deleteRegistrationChallengeById(challenge.id);
    throw new AppError("Unable to send the verification email", 503, { cause: error });
  }

  return {
    message: "If registration can proceed, a verification code has been emailed.",
  };
};

const verifyRegistration = async ({ email, otp }) => {
  const challenge = await userRepository.findRegistrationChallengeByEmail(email);

  if (!challenge) {
    throw new AppError("Invalid or expired verification code", 400);
  }

  if (challenge.expiresAt <= new Date()) {
    await userRepository.deleteRegistrationChallengeById(challenge.id);
    throw new AppError("Invalid or expired verification code", 400);
  }

  if (challenge.attempts >= OTP_MAX_ATTEMPTS) {
    await userRepository.deleteRegistrationChallengeById(challenge.id);
    throw new AppError("Invalid or expired verification code", 400);
  }

  const expectedHash = Buffer.from(challenge.otpHash, "hex");
  const receivedHash = Buffer.from(hashOtp(otp), "hex");
  const otpMatches = expectedHash.length === receivedHash.length &&
    crypto.timingSafeEqual(expectedHash, receivedHash);

  if (!otpMatches) {
    const updated = await userRepository.incrementRegistrationAttempts(
      challenge.id,
      OTP_MAX_ATTEMPTS
    );

    if (challenge.attempts + 1 >= OTP_MAX_ATTEMPTS || updated.count === 0) {
      await userRepository.deleteRegistrationChallengeById(challenge.id);
    }

    throw new AppError("Invalid or expired verification code", 400);
  }

  const user = await userRepository.completeRegistration(challenge);

  return createSafeUser(user);
};

const login = async ({ email, password }) => {
  const user = await userRepository.findByEmail(email);

  if (!user) {
    throw new AppError("Invalid email or password", 401);
  }

  const passwordMatches = await bcrypt.compare(
    password,
    user.password
  );

  if (!passwordMatches) {
    throw new AppError("Invalid email or password", 401);
  }

  const jwtSecret = process.env.JWT_SECRET;
  if (!jwtSecret || jwtSecret.length < 32) {
    throw new AppError("JWT configuration error", 500);
  }

  const token = jwt.sign(
    {
      sub: String(user.id),
      role: user.role,
    },
    jwtSecret,
    {
      expiresIn: process.env.JWT_EXPIRES_IN || "1h",
      algorithm: "HS256",
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
    }
  );

  return {
    token,
    user: createSafeUser(user),
  };
};

const getCurrentUser = async (userId) => {
  const user = await userRepository.findById(Number(userId));

  if (!user) {
    throw new AppError("User not found", 404);
  }

  return createSafeUser(user);
};

module.exports = {
  beginRegistration,
  verifyRegistration,
  login,
  getCurrentUser,
  JWT_ISSUER,
  JWT_AUDIENCE,
};