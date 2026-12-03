
module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  res.setHeader("Set-Cookie", [
    "rs_roblox_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    "rs_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    "rs_oauth_verifier=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
  ]);

  return res.status(200).json({ success: true });
};
