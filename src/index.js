async function hashPassword(password, salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" },
    key,
    256
  );
  return Array.from(new Uint8Array(bits)).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function getUserId(request, env) {
  const token = request.headers.get("x-session-token");
  if (!token) return null;
  const row = await env.DB.prepare("SELECT user_id FROM sessions WHERE token = ?").bind(token).first();
  return row ? row.user_id : null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // 1. Stream videos from R2 with Range support (essential for iOS Safari)
    if (path.startsWith("/media/")) {
      const key = decodeURIComponent(path.replace("/media/", ""));
      const rangeHeader = request.headers.get("range");
      const object = await env.VIDEOS.get(key, {
        range: rangeHeader ? request.headers : undefined,
      });
      if (!object) return new Response("Video not found", { status: 404 });

      const headers = new Headers();
      object.writeHttpMetadata(headers);
      headers.set("etag", object.httpEtag);
      headers.set("accept-ranges", "bytes");

      if (rangeHeader && object.range) {
        const { offset, length } = object.range;
        headers.set("content-range", `bytes ${offset}-${offset + length - 1}/${object.size}`);
        headers.set("content-length", String(length));
        return new Response(object.body, { status: 206, headers });
      }
      headers.set("content-length", String(object.size));
      return new Response(object.body, { status: 200, headers });
    }

    // 2. User Auth: Register
    if (path === "/api/auth/register" && request.method === "POST") {
      const { username, password } = await request.json();
      const cleanUser = (username || "").trim().toLowerCase();
      if (cleanUser.length < 3 || (password || "").length < 4) {
        return Response.json({ error: "Username (3+ chars) and password (4+ chars) required" }, { status: 400 });
      }
      const salt = crypto.randomUUID();
      const hash = await hashPassword(password, salt);
      try {
        const res = await env.DB.prepare("INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)")
          .bind(cleanUser, hash, salt).run();
        const token = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO sessions (token, user_id) VALUES (?, ?)")
          .bind(token, res.meta.last_row_id).run();
        return Response.json({ token, username: cleanUser });
            } catch (e) {
        const msg = e.message || "";
        if (msg.includes("UNIQUE")) {
          return Response.json({ error: "Username already taken" }, { status: 409 });
        }
        return Response.json({ error: "DB error: " + msg }, { status: 500 });
      }
    }

    // 3. User Auth: Login
    if (path === "/api/auth/login" && request.method === "POST") {
      const { username, password } = await request.json();
      const cleanUser = (username || "").trim().toLowerCase();
      const user = await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(cleanUser).first();
      if (!user) return Response.json({ error: "Invalid username or password" }, { status: 401 });

      const hash = await hashPassword(password || "", user.salt);
      if (hash !== user.password_hash) {
        return Response.json({ error: "Invalid username or password" }, { status: 401 });
      }
      const token = crypto.randomUUID();
      await env.DB.prepare("INSERT INTO sessions (token, user_id) VALUES (?, ?)").bind(token, user.id).run();
      return Response.json({ token, username: user.username });
    }

    // 4. Watch History: Get & Toggle
    if (path === "/api/watched" && request.method === "GET") {
      const userId = await getUserId(request, env);
      if (!userId) return Response.json({ error: "Unauthorized" }, { status: 401 });
      const { results } = await env.DB.prepare("SELECT nayanmar_number FROM watched WHERE user_id = ?").bind(userId).all();
      return Response.json(results.map(r => r.nayanmar_number));
    }

    if (path === "/api/watched" && request.method === "POST") {
      const userId = await getUserId(request, env);
      if (!userId) return Response.json({ error: "Unauthorized" }, { status: 401 });
      const { number, watched } = await request.json();
      if (watched) {
        await env.DB.prepare("INSERT OR IGNORE INTO watched (user_id, nayanmar_number) VALUES (?, ?)")
          .bind(userId, Number(number)).run();
      } else {
        await env.DB.prepare("DELETE FROM watched WHERE user_id = ? AND nayanmar_number = ?")
          .bind(userId, Number(number)).run();
      }
      return Response.json({ ok: true });
    }

    // 5. Public API: List Nayanmargals
    if (path === "/api/nayanmars" && request.method === "GET") {
      const isAdmin = request.headers.get("x-admin-password") === env.ADMIN_PASSWORD;
      const query = isAdmin
        ? "SELECT * FROM nayanmars ORDER BY number ASC"
        : "SELECT * FROM nayanmars WHERE published = 1 ORDER BY number ASC";
      const { results } = await env.DB.prepare(query).all();
      return Response.json(results);
    }

    // 6. Admin Routes
    if (path.startsWith("/api/admin/")) {
      if (!env.ADMIN_PASSWORD || request.headers.get("x-admin-password") !== env.ADMIN_PASSWORD) {
        return Response.json({ error: "Unauthorized" }, { status: 401 });
      }
      if (path === "/api/admin/upload" && request.method === "POST") {
        const filename = request.headers.get("x-filename") || `video-${Date.now()}.mp4`;
        const safeKey = `videos/${Date.now()}-${filename.replace(/[^a-zA-Z0-9._-]/g, "_")}`;
        await env.VIDEOS.put(safeKey, request.body, {
          httpMetadata: { contentType: request.headers.get("content-type") || "video/mp4" },
        });
        return Response.json({ key: safeKey });
      }
      if (path === "/api/admin/nayanmars" && request.method === "POST") {
        const d = await request.json();
        await env.DB.prepare(`
          INSERT INTO nayanmars (number, name_en, name_ta, guru_poojai_en, guru_poojai_ta, summary_en, summary_ta, sekkizhar_puranam_ta, video_key, thumbnail_key, published)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(number) DO UPDATE SET
            name_en=excluded.name_en, name_ta=excluded.name_ta,
            guru_poojai_en=excluded.guru_poojai_en, guru_poojai_ta=excluded.guru_poojai_ta,
            summary_en=excluded.summary_en, summary_ta=excluded.summary_ta,
            sekkizhar_puranam_ta=excluded.sekkizhar_puranam_ta,
            video_key=COALESCE(excluded.video_key, nayanmars.video_key),
            thumbnail_key=COALESCE(excluded.thumbnail_key, nayanmars.thumbnail_key),
            published=excluded.published
        `).bind(
          Number(d.number), d.name_en, d.name_ta,
          d.guru_poojai_en || "", d.guru_poojai_ta || "",
          d.summary_en || "", d.summary_ta || "",
          d.sekkizhar_puranam_ta || "",
          d.video_key || null, d.thumbnail_key || null, d.published ? 1 : 0
        ).run();
        return Response.json({ ok: true });
      }

    // 7. Static HTML pages
    return env.ASSETS.fetch(request);
  },
};
