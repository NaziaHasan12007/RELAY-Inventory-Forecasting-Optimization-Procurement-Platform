const jwt = require("jsonwebtoken");
const { JWT_ISSUER, JWT_AUDIENCE } = require("../services/auth.service");
const tokenRepository = require("../repositories/token.repository");

const authenticate = async (req, res, next) => {
  const authorization = req.get("authorization") || "";
  const match = authorization.match(/^Bearer\s+(\S+)$/i);

  if (!match) {
    return res.status(401).json({
      success: false,
      message: "Authentication required",
    });
  }

  const secret = process.env.JWT_SECRET;
  if (!secret || secret.length < 32) {
    return next(new Error("JWT configuration error"));
  }

  try {
    const payload = jwt.verify(match[1], secret, {
      algorithms: ["HS256"],
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
    });

    if (
      typeof payload !== "object" ||
      typeof payload.sub !== "string" ||
      !/^[1-9]\d*$/.test(payload.sub) ||
      typeof payload.role !== "string" ||
      typeof payload.exp !== "number"
    ) {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired token",
      });
    }

    if (await tokenRepository.isApplicationJwtRevoked(match[1])) {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired token",
      });
    }

    req.bearerToken = match[1];
    req.auth = payload;
    return next();
  } catch (error) {
    if (error instanceof jwt.JsonWebTokenError || error instanceof jwt.TokenExpiredError) {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired token",
      });
    }

    return next(error);
  }
};

module.exports = authenticate;
