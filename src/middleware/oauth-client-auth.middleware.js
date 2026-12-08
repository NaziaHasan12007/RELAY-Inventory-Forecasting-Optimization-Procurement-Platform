const prisma = require("../config/db");

const decodeFormValue = (value) => {
  try {
    return decodeURIComponent(value.replace(/\+/g, " "));
  } catch {
    return null;
  }
};

const getBasicCredentials = (authorization) => {
  const match = authorization.match(/^Basic\s+([A-Za-z0-9+/]+=*)$/i);
  if (!match) {
    return null;
  }

  const decoded = Buffer.from(match[1], "base64").toString("utf8");
  const separator = decoded.indexOf(":");
  if (separator < 0) {
    return null;
  }

  return {
    clientId: decodeFormValue(decoded.slice(0, separator)),
    clientSecret: decodeFormValue(decoded.slice(separator + 1)),
  };
};

const requireClientAuthenticationForConfidentialClients = async (req, res, next) => {
  const basicCredentials = getBasicCredentials(req.get("authorization") || "");
  const clientId = basicCredentials?.clientId || req.body?.client_id;
  const clientSecret = basicCredentials?.clientSecret || req.body?.client_secret;

  if (!clientId) {
    return next();
  }

  const client = await prisma.oauthClient.findUnique({ where: { clientId } });
  if (client && !client.isPublic && !clientSecret) {
    return res
      .set("Cache-Control", "no-store")
      .set("Pragma", "no-cache")
      .status(401)
      .json({
        error: "invalid_client",
        error_description: "Confidential clients must authenticate.",
      });
  }

  return next();
};

module.exports = requireClientAuthenticationForConfidentialClients;
