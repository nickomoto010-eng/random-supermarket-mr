const crypto = require("crypto");

function parseCookies(header = "") {
  return Object.fromEntries(
    header.split(";").map(part => {
      const i = part.indexOf("=");
      if (i < 0) return [part.trim(), ""];
      return [
        part.slice(0, i).trim(),
        decodeURIComponent(part.slice(i + 1).trim())
      ];
    })
  );
}

function base64url(value) {
  return Buffer.from(value).toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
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

  const cookies = parseCookies(req.headers.cookie);

  const clearCookies = [
    "roblox_oauth_state=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
    "roblox_pkce_verifier=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
  ];

  const fail = message => {
    res.setHeader("Set-Cookie", clearCookies);
    return res.status(400).send(message);
  };

  const { code, state, error } = req.query || {};

  if (error) {
    console.error("Roblox OAuth authorization failed.");
    return fail("Roblox sign-in was cancelled or denied.");
  }

  if (
    !code ||
    !state ||
    state !== cookies.roblox_oauth_state ||
    !cookies.roblox_pkce_verifier
  ) {
    console.error("Roblox OAuth state or PKCE check failed:", {
      hasCode: Boolean(code),
      hasState: Boolean(state),
      hasStateCookie: Boolean(cookies.roblox_oauth_state),
      stateMatches: Boolean(
        state &&
        cookies.roblox_oauth_state &&
        state === cookies.roblox_oauth_state
      ),
      hasVerifierCookie: Boolean(cookies.roblox_pkce_verifier)
    });

    return fail("Roblox sign-in could not be verified. Please try again.");
  }

  const {
    ROBLOX_CLIENT_ID,
    ROBLOX_CLIENT_SECRET,
    ROBLOX_REDIRECT_URI,
    SESSION_SECRET,
    APP_BASE_URL
  } = process.env;

  const missing = [
    !ROBLOX_CLIENT_ID && "ROBLOX_CLIENT_ID",
    !ROBLOX_CLIENT_SECRET && "ROBLOX_CLIENT_SECRET",
    !ROBLOX_REDIRECT_URI && "ROBLOX_REDIRECT_URI",
    !SESSION_SECRET && "SESSION_SECRET",
    !APP_BASE_URL && "APP_BASE_URL"
  ].filter(Boolean);

  if (missing.length) {
    console.error("Missing environment variables:", missing.join(", "));
    return fail("Roblox sign-in is not fully configured.");
  }

  try {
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
          client_secret: ROBLOX_CLIENT_SECRET,
          redirect_uri: ROBLOX_REDIRECT_URI,
          code_verifier: cookies.roblox_pkce_verifier
        })
      }
    );

    const tokenData = await tokenResponse.json();

    if (!tokenResponse.ok || !tokenData.access_token) {
      console.error("Roblox token exchange failed:", {
        status: tokenResponse.status,
        error: tokenData.error || "no_access_token",
        description: tokenData.error_description || "No description"
      });

      return fail("Roblox token verification failed.");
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
      console.error("Roblox profile request failed:", {
        status: profileResponse.status,
        error: profile.error || "missing_user_id"
      });

      return fail("Roblox profile verification failed.");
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

    res.setHeader("Set-Cookie", [
      ...clearCookies,
      `rs_roblox_session=${session}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=21600`
    ]);

    return res.redirect(
      302,
      new URL("/", APP_BASE_URL).toString()
    );

  } catch (err) {
    console.error(
      "Roblox OAuth callback error:",
      err && err.message ? err.message : "unknown error"
    );

    return fail("An error occurred during Roblox verification.");
  }
};
