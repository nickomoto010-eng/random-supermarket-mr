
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
  if (!token || !secret) return null;

  const [payload, signature] = token.split(".");
  if (!payload || !signature) return null;

  const expected = crypto.createHmac("sha256", secret)
    .update(payload).digest("base64url");

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) return null;
    return data.user;
  } catch {
    return null;
  }
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed." });
  }

  const user = getVerifiedUser(req, process.env.SESSION_SECRET);

  if (!user) {
    return res.status(401).json({
      error: "Please verify your Roblox account first."
    });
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

  if (!discord_username?.trim() || !discord_id?.trim() ||
      !experience?.trim() || !motivation?.trim() || !goals?.trim()) {
    return res.status(400).json({
      error: "Please complete all required fields."
    });
  }

  const robloxUserId = String(user.id || user.sub || "");
  const robloxUsername = String(
    user.username || user.preferred_username || user.name || ""
  );

  if (!robloxUserId || !robloxUsername) {
    return res.status(400).json({
      error: "Roblox profile information is incomplete."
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
  const headers = {
    apikey: serviceKey,
    Authorization: `Bearer ${serviceKey}`,
    "Content-Type": "application/json"
  };

  try {
    // Only block another application while this Roblox user
    // already has an application awaiting HR review.
    const check = await fetch(
      `${baseUrl}/rest/v1/applications?select=id,status&roblox_user_id=eq.${encodeURIComponent(robloxUserId)}&status=in.(pending,under_review)&limit=1`,
      { headers }
    );

    if (!check.ok) {
      console.error("Pending application check:", await check.text());
      return res.status(500).json({
        error: "Unable to check your existing applications."
      });
    }

    const existing = await check.json();

    if (existing.length > 0) {
      return res.status(409).json({
        error: "You already have an application waiting for HR review."
      });
    }

    const response = await fetch(`${baseUrl}/rest/v1/applications`, {
      method: "POST",
      headers: {
        ...headers,
        Prefer: "return=minimal"
      },
      body: JSON.stringify({
        application_type,
        roblox_user_id: robloxUserId,
        roblox_username: robloxUsername,
        discord_username: String(discord_username).slice(0, 100),
        discord_id: String(discord_id).slice(0, 30),
        experience: String(experience).slice(0, 3000),
        motivation: String(motivation).slice(0, 3000),
        goals: String(goals).slice(0, 3000),
        status: "pending"
      })
    });

    if (!response.ok) {
      console.error("Supabase application error:", await response.text());
      return res.status(500).json({
        error: "Unable to submit your application. Please try again."
      });
    }

    return res.status(201).json({ success: true });

  } catch (error) {
    console.error("Application submission error:", error);
    return res.status(500).json({
      error: "Something went wrong while submitting."
    });
  }
};
