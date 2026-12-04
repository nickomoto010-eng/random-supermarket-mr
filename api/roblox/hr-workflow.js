const crypto = require("crypto");

const GROUP_ID = 188626462;

const HR_ROLES = [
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

const LEADERSHIP_ROLES = new Set([
  "senior executive staffing",
  "staffing co-lead",
  "staffing lead",
  "chief administrative officer",
  "chief operating officer",
  "chief executive officer",
  "vice president",
  "president",
  "vice chairman",
  "chairman"
]);

function cookies(header = "") {
  const out = {};
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    try {
      out[part.slice(0, i).trim()] =
        decodeURIComponent(part.slice(i + 1).trim());
    } catch {}
  }
  return out;
}

function verifySession(token, secret) {
  if (!token || !secret) return null;

  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [payload, signature] = parts;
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
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (
      !data.exp ||
      data.exp < Math.floor(Date.now() / 1000) ||
      !data.user?.id
    ) return null;

    return data.user;
  } catch {
    return null;
  }
}

async function verifyRole(userId) {
  const r = await fetch(
    `https://groups.roblox.com/v2/users/${encodeURIComponent(userId)}/groups/roles`
  );

  if (!r.ok) throw new Error("Roblox role verification unavailable.");

  const data = await r.json();
  const membership = (data.data || []).find(
    x => Number(x.group?.id) === GROUP_ID
  );

  if (!membership) return null;

  const role = (membership.role?.name || "").trim();

  return HR_ROLES.find(
    x => x.toLowerCase() === role.toLowerCase()
  ) || null;
}

function restHeaders(key, extra = {}) {
  return {
    apikey: key,
    Authorization: `Bearer ${key}`,
    "Content-Type": "application/json",
    ...extra
  };
}

function json(res, status, data) {
  return res.status(status).json(data);
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Vary", "Cookie");

  if (!["GET", "POST"].includes(req.method)) {
    res.setHeader("Allow", "GET, POST");
    return json(res, 405, { error: "Method not allowed." });
  }

  const secret = process.env.SESSION_SECRET;
  const url = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!secret || !url || !key) {
    return json(res, 500, {
      error: "Server configuration is incomplete."
    });
  }

  const user = verifySession(
    cookies(req.headers.cookie).rs_roblox_session,
    secret
  );

  if (!user) {
    return json(res, 401, {
      error: "Please sign in with Roblox first."
    });
  }

  let role;

  try {
    role = await verifyRole(user.id);
  } catch (e) {
    return json(res, 502, { error: e.message });
  }

  if (!role) {
    return json(res, 403, {
      error: "Your Roblox role is not authorized for HR tools."
    });
  }

  const headers = restHeaders(key);

  const reviewer = {
    id: String(user.id),
    name: String(user.name || user.preferred_username || "HR Member"),
    role
  };

  try {
    if (req.method === "GET") {
      const id = String(req.query?.id || "");

      if (!id) {
        return json(res, 400, {
          error: "Application ID is required."
        });
      }

      const [votesR, messagesR, notesR, auditR] = await Promise.all([
        fetch(
          `${url}/rest/v1/application_votes?application_id=eq.${encodeURIComponent(id)}&select=reviewer_user_id,reviewer_username,reviewer_role,vote,created_at&order=created_at.asc`,
          { headers }
        ),
        fetch(
          `${url}/rest/v1/application_messages?application_id=eq.${encodeURIComponent(id)}&select=id,sender_user_id,sender_username,sender_role,sender_type,message,created_at,read_at&order=created_at.asc`,
          { headers }
        ),
        fetch(
          `${url}/rest/v1/application_internal_notes?application_id=eq.${encodeURIComponent(id)}&select=*&order=created_at.desc`,
          { headers }
        ),
        fetch(
          `${url}/rest/v1/application_audit_logs?application_id=eq.${encodeURIComponent(id)}&select=*&order=created_at.desc&limit=50`,
          { headers }
        )
      ]);

      if (!votesR.ok || !messagesR.ok || !notesR.ok || !auditR.ok) {
        throw new Error(
          "Workflow tables are missing. Run the Supabase setup SQL first."
        );
      }

      const [votes, messages, notes, audit] = await Promise.all([
        votesR.json(),
        messagesR.json(),
        notesR.json(),
        auditR.json()
      ]);

      return json(res, 200, {
        success: true,
        reviewer,
        leadership: LEADERSHIP_ROLES.has(role.toLowerCase()),
        votes,
        messages,
        notes,
        audit
      });
    }

    const body = req.body || {};
    const action = body.action;
    const applicationId = String(body.application_id || "");

    if (!applicationId) {
      return json(res, 400, {
        error: "Application ID is required."
      });
    }

    if (action === "vote") {
      if (!["approve", "reject"].includes(body.vote)) {
        return json(res, 400, {
          error: "Choose approve or reject."
        });
      }

      const rpc = await fetch(
        `${url}/rest/v1/rpc/cast_application_vote`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            p_application_id: applicationId,
            p_reviewer_user_id: reviewer.id,
            p_reviewer_username: reviewer.name,
            p_reviewer_role: reviewer.role,
            p_vote: body.vote
          })
        }
      );

      const result = await rpc.json().catch(() => ({}));

      if (!rpc.ok) {
        return json(res, 409, {
          error:
            result.message ||
            result.details ||
            result.hint ||
            "Vote could not be recorded."
        });
      }

      return json(res, 200, { ...result, reviewer });
    }

    if (action === "message" || action === "note") {
      const message = String(body.message || "").trim();

      if (!message || message.length > 3000) {
        return json(res, 400, {
          error: "Message must be between 1 and 3000 characters."
        });
      }

      const table =
        action === "message"
          ? "application_messages"
          : "application_internal_notes";

      const payload =
        action === "message"
          ? {
              application_id: applicationId,
              sender_user_id: reviewer.id,
              sender_username: reviewer.name,
              sender_role: reviewer.role,
              sender_type: "hr",
              message
            }
          : {
              application_id: applicationId,
              author_user_id: reviewer.id,
              author_username: reviewer.name,
              author_role: reviewer.role,
              note: message
            };

      const r = await fetch(`${url}/rest/v1/${table}`, {
        method: "POST",
        headers: restHeaders(key, {
          Prefer: "return=representation"
        }),
        body: JSON.stringify(payload)
      });

      const data = await r.json().catch(() => []);

      if (!r.ok) {
        return json(res, 502, {
          error: "Could not save your message or note."
        });
      }

      await fetch(
        `${url}/rest/v1/application_audit_logs`,
        {
          method: "POST",
          headers: restHeaders(key, {
            Prefer: "return=minimal"
          }),
          body: JSON.stringify({
            application_id: applicationId,
            actor_user_id: reviewer.id,
            actor_username: reviewer.name,
            actor_role: reviewer.role,
            action:
              action === "message"
                ? "hr_message_sent"
                : "internal_note_added",
            details: {}
          })
        }
      );

      return json(res, 201, {
        success: true,
        item: Array.isArray(data) ? data[0] : data
      });
    }

    if (action === "mark_read") {
      const r = await fetch(
        `${url}/rest/v1/application_messages?application_id=eq.${encodeURIComponent(applicationId)}&sender_type=eq.applicant&read_at=is.null`,
        {
          method: "PATCH",
          headers: restHeaders(key, {
            Prefer: "return=minimal"
          }),
          body: JSON.stringify({
            read_at: new Date().toISOString()
          })
        }
      );

      if (!r.ok) {
        return json(res, 502, {
          error: "Could not mark messages as read."
        });
      }

      return json(res, 200, { success: true });
    }

    return json(res, 400, {
      error: "Unknown workflow action."
    });

  } catch (e) {
    console.error("HR workflow error:", e);

    return json(res, 500, {
      error: e.message || "HR workflow request failed."
    });
  }
};

