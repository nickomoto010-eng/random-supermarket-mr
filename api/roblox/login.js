
const crypto = require("crypto");

function base64url(value) {
  return Buffer.from(value).toString("base64url");
}

function encryptState(data, secret) {
  const iv = crypto.randomBytes(12);
  const key = crypto.createHash("sha256").update(secret).digest();
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(data)),
    cipher.final()
  ]);

  return [
    base64url(iv),
    base64url(cipher.getAuthTag()),
    base64url(encrypted)
  ].join(".");
}

module.exports = async function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).send("Method not allowed");
  }

  const {
    ROBLOX_CLIENT_ID,
    ROBLOX_REDIRECT_URI,
    SESSION_SECRET
  } = process.env;

  if (!ROBLOX_CLIENT_ID || !ROBLOX_REDIRECT_URI || !SESSION_SECRET) {
    return res.status(500).send("OAuth configuration is incomplete.");
  }

  const verifier = base64url(crypto.randomBytes(32));
  const challenge = base64url(
    crypto.createHash("sha256").update(verifier).digest()
  );

  const state = encryptState({
    verifier,
    nonce: base64url(crypto.randomBytes(24)),
    exp: Date.now() + 600000
  }, SESSION_SECRET);

  const url = new URL("https://apis.roblox.com/oauth/v1/authorize");

  url.searchParams.set("client_id", ROBLOX_CLIENT_ID);
  url.searchParams.set("redirect_uri", ROBLOX_REDIRECT_URI);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid profile");
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");

  return res.redirect(302, url.toString());
};
