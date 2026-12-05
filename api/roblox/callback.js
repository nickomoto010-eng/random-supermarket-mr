
const crypto = require("crypto");

function decryptState(state, secret) {
  const parts = String(state).split(".");
  if (parts.length !== 3) throw new Error("Invalid state");

  const [iv, tag, encrypted] = parts;
  const key = crypto.createHash("sha256").update(secret).digest();

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(iv, "base64url")
  );

  decipher.setAuthTag(Buffer.from(tag, "base64url"));

  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(encrypted, "base64url")),
    decipher.final()
  ]);

  return JSON.parse(decrypted.toString());
}

function base64url(value) {
  return Buffer.from(value).toString("base64url");
}

function signedSession(user, secret) {
  const payload = base64url(JSON.stringify({
    user,
    exp: Math.floor(Date.now() / 1000) + 21600
  }));

  const signature = crypto.createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  return `${payload}.${signature}`;
}

module.exports = async function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).send("Method not allowed");
  }

  res.setHeader("Cache-Control", "no-store");
  const { code, state, error, error_description } = req.query || {};

  if (error || !code || !state) {
    console.warn("Roblox OAuth authorization was not completed:", String(error_description || error || "Unknown authorization error"));
    return res.redirect(302, "/?roblox=error");
  }

  const {
    ROBLOX_CLIENT_ID,
    ROBLOX_CLIENT_SECRET,
    ROBLOX_REDIRECT_URI,
    SESSION_SECRET
  } = process.env;

  if (
    !ROBLOX_CLIENT_ID ||
    !ROBLOX_REDIRECT_URI ||
    !SESSION_SECRET
  ) {
    return res.status(500).send("OAuth configuration is incomplete.");
  }

  try {
    const oauthState = decryptState(state, SESSION_SECRET);

    if (
      !oauthState.verifier ||
      !oauthState.exp ||
      Date.now() > oauthState.exp
    ) {
      throw new Error("Expired or invalid OAuth state");
    }

    const tokenResponse = await fetch(
      "https://apis.roblox.com/oauth/v1/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: String(code),
          client_id: ROBLOX_CLIENT_ID,
          redirect_uri: ROBLOX_REDIRECT_URI,
          code_verifier: oauthState.verifier,
          ...(ROBLOX_CLIENT_SECRET ? { client_secret: ROBLOX_CLIENT_SECRET } : {})
        })
      }
    );

    const tokenData = await tokenResponse.json();

    if (!tokenResponse.ok || !tokenData.access_token) {
      console.error("Roblox token exchange failed:", {
        status: tokenResponse.status,
        error: tokenData.error || "unknown",
        description: tokenData.error_description || tokenData.message || ""
      });

      return res.status(400).send("Roblox token verification failed.");
    }

    const profileResponse = await fetch(
      "https://apis.roblox.com/oauth/v1/userinfo",
      {
        headers: {
          Authorization: `Bearer ${tokenData.access_token}`
        }
      }
    );

    const profile = await profileResponse.json();

    if (!profileResponse.ok || !profile.sub) {
      return res.status(400).send("Roblox profile verification failed.");
    }

    const user = {
      id: String(profile.sub),
      sub: String(profile.sub),
      name: profile.name || profile.preferred_username || "Roblox user",
      preferred_username:
        profile.preferred_username || profile.name || "",
      picture: profile.picture || ""
    };

    const session = signedSession(user, SESSION_SECRET);

    res.setHeader("Set-Cookie",
      `rs_roblox_session=${session}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=21600`
    );

    return res.redirect(302, "/?roblox=connected");

  } catch (err) {
    console.error("Roblox callback error:", err.message);
    return res.status(400).send("Roblox sign-in could not be verified.");
  }
};
