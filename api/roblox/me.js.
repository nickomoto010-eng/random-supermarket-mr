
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

function verifySession(value, secret) {
  if (!value || !secret) return null;

  const parts = value.split(".");
  if (parts.length !== 2) return null;

  const [payload, signature] = parts;
  const expected = crypto.createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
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
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const cookies = parseCookies(req.headers.cookie);
  const user = verifySession(
    cookies.rs_roblox_session,
    process.env.SESSION_SECRET
  );

  if (!user) {
    return res.status(401).json({ authenticated: false });
  }

  return res.status(200).json({
    authenticated: true,
    user
  });
};
