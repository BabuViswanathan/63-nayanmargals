export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      // 1. Stream video & image files from R2 (with Range support for Safari/iPad)
      if (path.startsWith("/media/")) {
        const key = decodeURIComponent(path.slice("/media/".length));
        const rangeHeader = request.headers.get("range");

        if (rangeHeader) {
          const head = await env.VIDEOS.head(key);
          if (!head) return new Response("Not found", { status: 404 });

          const match = /bytes=(\d+)-(\d*)/.exec(rangeHeader);
          const start = match ? Number(match[1]) : 0;
          const end = match && match[2] ? Math.min(Number(match[2]), head.size - 1) : head.size - 1;
          const length = end - start + 1;

          const obj = await env.VIDEOS.get(key, { range: { offset: start, length } });
          if (!obj) return new Response("Not found", { status: 404 });

          const headers = new Headers();
          obj.writeHttpMetadata(headers);
          headers.set("accept-ranges", "bytes");
          headers.set("content-range", `bytes ${start}-${end}/${head.size}`);
          headers.set("content-length", String(length));
          return new Response(obj.body, { status: 206, headers });
        }

        const obj = await env.VIDEOS.get(key);
        if (!obj) return new Response("Not found", { status: 404 });
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("accept-ranges", "bytes");
        headers.set("etag", obj.httpEtag);
        return new Response(obj.body, { headers });
      }

      // 2. Get Nayanmars list (admin gets all 63; public gets published only)
      if (path === "/api/nayanmars" && request.method === "GET") {
        const isAdmin = request.headers.get("x-admin-password") === env.ADMIN_PASSWORD;
        const query = isAdmin
          ? "SELECT * FROM nayanmars ORDER BY number ASC"
          : "SELECT * FROM nayanmars WHERE published = 1 ORDER BY number ASC";
        const { results } = await env.DB.prepare(query).all();
        return Response.json(results);
      }

      // 3. User Registration
      if (path === "/api/auth/register" && request.method === "POST") {
        const { username, password } = await request.json();
        const u = (username || "").trim().toLowerCase();
        if (u.length < 3 || !password || password.length < 4) {
          return Response.json({ error: "Username (3+ chars) and password (4+ chars) required" }, { status: 400 });
        }

        const existing = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(u).first();
        if (existing) return Response.json({ error: "Username already taken" }, { status: 409 });

        const hash = await hashPassword(password);
        const res = await env.DB.prepare("INSERT INTO users (username, password_hash, salt) VALUES (?, ?, '')").bind(u, hash).run();
        const token = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO sessions (token, user_id) VALUES (?, ?)").bind(token, res.meta.last_row_id).run();

        return Response.json({ token, username: u });
      }

      // 4. User Login
      if (path === "/api/auth/login" && request.method === "POST") {
        const { username, password } = await request.json();
        const u = (username || "").trim().toLowerCase();
        const user = await env.DB.prepare("SELECT id, username, password_hash FROM users WHERE username = ?").bind(u).first();
        if (!user || user.password_hash !== (await hashPassword(password || ""))) {
          return Response.json({ error: "Invalid username or password" }, { status: 401 });
        }

        const token = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO sessions (token, user_id) VALUES (?, ?)").bind(token, user.id).run();
        return Response.json({ token, username: user.username });
      }

      // 5. Watch History (GET & POST)
      if (path === "/api/watched") {
        const token = request.headers.get("x-session-token");
        if (!token) return Response.json({ error: "Unauthorized" }, { status: 401 });

        const session = await env.DB.prepare("SELECT user_id FROM sessions WHERE token = ?").bind(token).first();
        if (!session) return Response.json({ error: "Invalid session" }, { status: 401 });

        if (request.method === "GET") {
          const { results } = await env.DB.prepare("SELECT nayanmar_number FROM watched WHERE user_id = ?").bind(session.user_id).all();
          return Response.json(results.map(r => r.nayanmar_number));
        }

        if (request.method === "POST") {
          const { number, watched } = await request.json();
          if (watched) {
            await env.DB.prepare("INSERT OR IGNORE INTO watched (user_id, nayanmar_number) VALUES (?, ?)").bind(session.user_id, Number(number)).run();
          } else {
            await env.DB.prepare("DELETE FROM watched WHERE user_id = ? AND nayanmar_number = ?").bind(session.user_id, Number(number)).run();
          }
          return Response.json({ ok: true });
        }
      }

      // 6. Admin Routes (Protected by ADMIN_PASSWORD)
            // 6. Admin Routes (Protected by ADMIN_PASSWORD)
            // 6. Admin Routes (Protected by ADMIN_PASSWORD)
      if (path.startsWith("/api/admin/")) {
        if (!env.ADMIN_PASSWORD) {
          return Response.json({ error: "ADMIN_PASSWORD is not set in Cloudflare runtime secrets" }, { status: 500 });
        }
        if ((request.headers.get("x-admin-password") || "").trim() !== env.ADMIN_PASSWORD.trim()) {
          return Response.json({ error: "Password mismatch" }, { status: 401 });
        }
        if (path === "/api/admin/verify") {
          return Response.json({ ok: true });
        }


        // Upload image or video to R2
        if (path === "/api/admin/upload" && request.method === "POST") {
          const rawName = request.headers.get("x-filename") || "file";
          const safeName = rawName.replace(/[^a-zA-Z0-9._-]/g, "_");
          const key = `${Date.now()}-${safeName}`;
          await env.VIDEOS.put(key, request.body, {
            httpMetadata: { contentType: request.headers.get("content-type") || "application/octet-stream" }
          });
          return Response.json({ key });
        }

        // Save or update Nayanmar details (including Thiruthondathogai & picture)
        if (path === "/api/admin/nayanmars" && request.method === "POST") {
          const d = await request.json();
          await env.DB.prepare(`
            INSERT INTO nayanmars (number, name_en, name_ta, guru_poojai_en, guru_poojai_ta, summary_en, summary_ta, thiruthondathogai_ta, video_key, thumbnail_key, published)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(number) DO UPDATE SET
              name_en=excluded.name_en, name_ta=excluded.name_ta,
              guru_poojai_en=excluded.guru_poojai_en, guru_poojai_ta=excluded.guru_poojai_ta,
              summary_en=excluded.summary_en, summary_ta=excluded.summary_ta,
              thiruthondathogai_ta=excluded.thiruthondathogai_ta,
              video_key=COALESCE(excluded.video_key, nayanmars.video_key),
              thumbnail_key=COALESCE(excluded.thumbnail_key, nayanmars.thumbnail_key),
              published=excluded.published
          `).bind(
            Number(d.number), d.name_en, d.name_ta,
            d.guru_poojai_en || "", d.guru_poojai_ta || "",
            d.summary_en || "", d.summary_ta || "",
            d.thiruthondathogai_ta || "",
            d.video_key || null, d.thumbnail_key || null, d.published ? 1 : 0
          ).run();
          return Response.json({ ok: true });
        }
      }

      // 7. Serve static frontend files (public/index.html, public/admin.html)
      return env.ASSETS.fetch(request);
    } catch (err) {
      return Response.json({ error: err.message || "Internal server error" }, { status: 500 });
    }
  }
};

async function hashPassword(password) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(password));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}
