
const crypto = require("crypto");

function parseCookies(header = "") {
  return Object.fromEntries(
    header.split(";").map(part => {
      const index = part.indexOf("=");
      if (index < 0) return ["", ""];
      return [
        part.slice(0, index).trim(),
        decodeURIComponent(part.slice(index + 1).trim())
      ];
    }).filter(([key]) => key)
  );
}

function getVerifiedUser(req, secret) {
  const token = parseCookies(req.headers.cookie || "").rs_roblox_session;
  if (!token) return null;

  const [payload, signature] = token.split(".");
  if (!payload || !signature) return null;

  const expected = crypto.createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) return null;
    return data.user;
  } catch {
    return null;
  }
}

module.exports = async function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const secret = process.env.SESSION_SECRET;
  if (!secret) {
    return res.status(500).json({ error: "Server is not configured." });
  }

  const user = getVerifiedUser(req, secret);
  if (!user) {
    return res.status(401).json({ authenticated: false });
  }

  const userId = String(user.id || user.sub || "");
  if (!userId) {
    return res.status(400).json({ error: "Roblox user ID is missing." });
  }

  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!url || !key) {
    return res.status(500).json({ error: "Application service is not configured." });
  }

  try {
    const response = await fetch(
      `${url}/rest/v1/applications?roblox_user_id=eq.${encodeURIComponent(userId)}&select=id,status,application_type,created_at&limit=1`,
      {
        headers: {
          apikey: key,
          Authorization: `Bearer ${key}`
        }
      }
    );

    if (!response.ok) {
      console.error("Supabase status error:", await response.text());
      return res.status(500).json({ error: "Unable to check application status." });
    }

    const applications = await response.json();

    return res.status(200).json({
      authenticated: true,
      hasApplied: applications.length > 0,
      application: applications[0] || null
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Something went wrong." });
  }
};
