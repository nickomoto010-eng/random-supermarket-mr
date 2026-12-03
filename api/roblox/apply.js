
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

  const expected = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString()
    );

    if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }

    return data.user;
  } catch {
    return null;
  }
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const user = getVerifiedUser(req, process.env.SESSION_SECRET);

  if (!user) {
    return res.status(401).json({ error: "Please verify your Roblox account first." });
  }

  const {
    application_type,
    discord_username,
    discord_id,
    experience,
    motivation,
    goals
  } = req.body || {};

  if (!["experienced", "non_experienced"].includes(application_type)) {
    return res.status(400).json({ error: "Invalid application type." });
  }

  if (!discord_username || !motivation || !goals) {
    return res.status(400).json({ error: "Please complete all required fields." });
  }

  const robloxUserId = String(user.id || user.sub || "");
  const robloxUsername = String(
    user.username || user.preferred_username || user.name || ""
  );

  if (!robloxUserId || !robloxUsername) {
    return res.status(400).json({ error: "Roblox profile information is incomplete." });
  }

  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!supabaseUrl || !serviceKey) {
    return res.status(500).json({ error: "Application service is not configured." });
  }

  try {
    const response = await fetch(
      `${supabaseUrl}/rest/v1/applications`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "apikey": serviceKey,
          "Authorization": `Bearer ${serviceKey}`,
          "Prefer": "return=minimal"
        },
        body: JSON.stringify({
          application_type,
          roblox_user_id: robloxUserId,
          roblox_username: robloxUsername,
          discord_username: String(discord_username).slice(0, 100),
          discord_id: discord_id ? String(discord_id).slice(0, 30) : null,
          experience: String(experience || "").slice(0, 3000),
          motivation: String(motivation).slice(0, 3000),
          goals: String(goals).slice(0, 3000),
          status: "pending"
        })
      }
    );

    if (response.status === 409) {
      return res.status(409).json({
        error: "You have already submitted an application."
      });
    }

    if (!response.ok) {
      const details = await response.text();
      console.error("Supabase application error:", details);

      if (details.includes("applications_one_per_roblox_user")) {
        return res.status(409).json({
          error: "You have already submitted an application."
        });
      }

      return res.status(500).json({ error: "Unable to submit your application." });
    }

    return res.status(201).json({ success: true });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Something went wrong." });
  }
};
