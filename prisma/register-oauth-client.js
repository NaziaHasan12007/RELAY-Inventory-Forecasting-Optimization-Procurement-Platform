require("dotenv").config();

const crypto = require("crypto");
const prisma = require("../src/config/db");

const ALLOWED_SCOPES = new Set([
  "profile",
  "inventory:read",
  "inventory:write",
]);

const readArguments = (args) => {
  const options = {};
  for (let index = 0; index < args.length; index += 2) {
    const key = args[index];
    if (!key.startsWith("--") || !args[index + 1]) {
      throw new Error("Use --redirect-uri <uri> and --scopes <comma-separated-scopes>");
    }
    options[key.slice(2)] = args[index + 1];
  }
  return options;
};

const registerClient = async () => {
  const options = readArguments(process.argv.slice(2));
  const redirectUri = new URL(options["redirect-uri"]);
  const scopes = (options.scopes || "")
    .split(",")
    .map((scope) => scope.trim())
    .filter(Boolean);

  if (
    (redirectUri.protocol !== "https:" &&
      !["localhost", "127.0.0.1", "[::1]"].includes(redirectUri.hostname)) ||
    redirectUri.username ||
    redirectUri.password ||
    redirectUri.hash
  ) {
    throw new Error("Redirect URI must use HTTPS (HTTP is limited to loopback hosts)");
  }
  if (!scopes.length || scopes.some((scope) => !ALLOWED_SCOPES.has(scope))) {
    throw new Error(`Scopes must be selected from: ${[...ALLOWED_SCOPES].join(", ")}`);
  }

  const client = await prisma.oauthClient.create({
    data: {
      clientId: `relay-${crypto.randomBytes(16).toString("hex")}`,
      isPublic: true,
      redirectUris: [redirectUri.toString()],
      grants: ["authorization_code", "refresh_token"],
      scopes,
    },
  });

  process.stdout.write(`${JSON.stringify({
    client_id: client.clientId,
    redirect_uris: client.redirectUris,
    scopes: client.scopes,
    grants: client.grants,
    public_client: true,
  }, null, 2)}\n`);
};

registerClient()
  .catch((error) => {
    console.error("OAuth client registration failed:", error.message);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
