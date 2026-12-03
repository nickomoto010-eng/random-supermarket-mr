
const crypto = require("crypto");

function base64url(buffer) {
  return buffer.toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

module.exports = async function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).send("Method not allowed");
  }

  const clientId = process.env.ROBLOX_CLIENT_ID;
  const redirectUri = process.env.ROBLOX_REDIRECT_URI;

  if (!clientId || !redirectUri) {
    return res.status(500).send("Roblox OAuth is not configured.");
  }

  const state = base64url(crypto.randomBytes(32));
  const verifier = base64url(crypto.randomBytes(48));
  const challenge = base64url(
    crypto.createHash("sha256").update(verifier).digest()
  );

  const cookie = "Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600";

  res.setHeader("Set-Cookie", [
    `roblox_oauth_state=${state}; ${cookie}`,
    `roblox_pkce_verifier=${verifier}; ${cookie}`
  ]);

  const url = new URL("https://apis.roblox.com/oauth/v1/authorize");

  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid profile");
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");

  return res.redirect(302, url.toString());
};
