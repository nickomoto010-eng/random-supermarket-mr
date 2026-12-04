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
  "Chairman",
  "Store Chairman"
];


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

function verifySession(value, secret) {
  if (!value || !secret) return null;

  const parts = value.split(".");
  if (parts.length !== 2) return null;

  const [payload, signature] = parts;

  const expected = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);

  if (
    a.length !== b.length ||
    !crypto.timingSafeEqual(a, b)
  ) {
    return null;
  }

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }

    return data.user || null;
  } catch {
    return null;
  }
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  const cookies = parseCookies(req.headers.cookie);

  const user = verifySession(
    cookies.rs_roblox_session,
    process.env.SESSION_SECRET
  );

  if (!user || !user.id) {
    return res.status(401).json({
      authorized: false,
      error: "Roblox verification required."
    });
  }

  try {
    const response = await fetch(
      `https://groups.roblox.com/v2/users/${encodeURIComponent(user.id)}/groups/roles`
    );

    if (!response.ok) {
      return res.status(502).json({
        authorized: false,
        error: "Could not verify Roblox group membership."
      });
    }

    const result = await response.json();

    const membership = (result.data || []).find(
      item => Number(item.group?.id) === GROUP_ID
    );

    if (!membership) {
      return res.status(403).json({
        authorized: false,
        error: "You are not a member of Random Supermarket."
      });
    }

    const roleName = membership.role?.name || "";

    const authorized = ALLOWED_ROLES.some(
      role => role.toLowerCase() === roleName.toLowerCase()
    );

    if (!authorized) {
      return res.status(403).json({
        authorized: false,
        error: "Your Roblox group role does not have HR access."
      });
    }

    return res.status(200).json({
      authorized: true,
      username: user.name,
      role: roleName
    });

  } catch (error) {
    console.error("HR access verification error:", error);

    return res.status(502).json({
      authorized: false,
      error: "HR verification is temporarily unavailable."
    });
  }
};
