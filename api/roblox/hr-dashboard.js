const crypto = require("crypto");

const GROUP_ID = 188626462;

const ALLOWED_ROLES = [
  "Staffing Department",
  "Senior Executive Staffing",
  "Staffing Co-Lead",
  "Staffing Lead",
  "Chief Administrative Officer",
  "Chief Operating Officer",
  "Chief Executive Officer",
  "Vice President",
  "President",
  "Vice Chairman",
  "Chairman"
];

function parseCookies(header = "") {
  const cookies = {};

  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;

    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();

    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = "";
    }
  }

  return cookies;
}

function verifySession(value, secret) {
  if (!value || !secret) return null;

  const parts = value.split(".");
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
      data.exp < Math.floor(Date.now() / 1000) ||
      !data.user?.id
    ) {
      return null;
    }

    return data.user;
  } catch {
    return null;
  }
}

async function verifyHR(userId) {
  const response = await fetch(
    `https://groups.roblox.com/v2/users/${encodeURIComponent(userId)}/groups/roles`
  );

  if (!response.ok) {
    throw new Error("Roblox role verification unavailable.");
  }

  const result = await response.json();

  const membership = (result.data || []).find(
    item => Number(item.group?.id) === GROUP_ID
  );

  if (!membership) return null;

  const roleName = (membership.role?.name || "").trim();

  return ALLOWED_ROLES.find(
    role => role.toLowerCase() === roleName.toLowerCase()
  ) || null;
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

  const secret = process.env.SESSION_SECRET;
  const supabaseUrl = process.env.SUPABASE_URL;
  const supabaseKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!secret || !supabaseUrl || !supabaseKey) {
    return res.status(500).json({
      error: "Server configuration is incomplete."
    });
  }

  const cookies = parseCookies(req.headers.cookie);

  const user = verifySession(
    cookies.rs_roblox_session,
    secret
  );

  if (!user) {
    return res.status(401).json({
      authorized: false,
      error: "Please sign in with Roblox first."
    });
  }

  let role;

  try {
    role = await verifyHR(user.id);
  } catch (error) {
    console.error("HR verification:", error);

    return res.status(502).json({
      authorized: false,
      error: "Roblox verification is temporarily unavailable."
    });
  }

  if (!role) {
    return res.status(403).json({
      authorized: false,
      error: "Your Roblox role does not have HR dashboard access."
    });
  }

  const baseUrl = supabaseUrl.replace(/\/+$/, "");

  const headers = {
    apikey: supabaseKey,
    Authorization: `Bearer ${supabaseKey}`,
    "Content-Type": "application/json"
  };

  try {
    const response = await fetch(
      `${baseUrl}/rest/v1/applications?select=*&order=created_at.desc&limit=200`,
      { headers }
    );

    const applications = await response.json();

    if (!response.ok) {
      console.error("Supabase error:", applications);

      return res.status(502).json({
        error: "Could not load applications."
      });
    }

    return res.status(200).json({
      authorized: true,
      reviewer: user.name || user.preferred_username || "HR Member",
      robloxUserId: String(user.id),
      role,
      applications
    });

  } catch (error) {
    console.error("HR dashboard error:", error);

    return res.status(500).json({
      error: "An unexpected server error occurred."
    });
  }
};
