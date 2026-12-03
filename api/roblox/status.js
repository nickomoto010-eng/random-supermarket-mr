
const crypto = require("crypto");

function parseCookies(header = "") {
  const cookies = {};

  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;

    const key = part.slice(0, index).trim();
    try {
      cookies[key] = decodeURIComponent(
        part.slice(index + 1).trim()
      );
    } catch {
      cookies[key] = "";
    }
  }

  return cookies;
}

function getVerifiedUser(req) {
  const secret = process.env.SESSION_SECRET;
  if (!secret) return null;

  const token = parseCookies(
    req.headers.cookie || ""
  ).rs_roblox_session;

  if (!token) return null;

  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [payload, signature] = parts;

  const expected = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  const actualBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);

  if (
    actualBuffer.length !== expectedBuffer.length ||
    !crypto.timingSafeEqual(actualBuffer, expectedBuffer)
  ) {
    return null;
  }

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (
      !data.exp ||
      data.exp < Math.floor(Date.now() / 1000)
    ) {
      return null;
    }

    return data.user || null;
  } catch {
    return null;
  }
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Vary", "Cookie");

  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({
      error: "Method not allowed."
    });
  }

  const user = getVerifiedUser(req);

  if (!user) {
    return res.status(401).json({
      authenticated: false,
      error: "Please sign in with Roblox first."
    });
  }

  const userId = String(user.id || user.sub || "");

  if (!userId) {
    return res.status(400).json({
      error: "Roblox user ID is missing."
    });
  }

  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!supabaseUrl || !serviceKey) {
    return res.status(500).json({
      error: "Application service is not configured."
    });
  }

  const baseUrl = supabaseUrl.replace(/\/+$/, "");

  try {
    const response = await fetch(
      `${baseUrl}/rest/v1/applications?roblox_user_id=eq.${encodeURIComponent(userId)}&select=*&order=created_at.desc&limit=100`,
      {
        headers: {
          apikey: serviceKey,
          Authorization: `Bearer ${serviceKey}`
        }
      }
    );

    if (!response.ok) {
      console.error(
        "Application history error:",
        await response.text()
      );

      return res.status(502).json({
        error: "Unable to load your application history."
      });
    }

    const applications = await response.json();

    return res.status(200).json({
      authenticated: true,
      robloxUserId: userId,
      applications
    });

  } catch (error) {
    console.error("Application history error:", error);

    return res.status(500).json({
      error: "Something went wrong while loading applications."
    });
  }
};
