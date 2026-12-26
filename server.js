const path = require("path");
const crypto = require("crypto");
const http = require("http");
const express = require("express");
const { Server } = require("socket.io");
const { Pool } = require("pg");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: "*" },
});

const PORT = Number(process.env.PORT) || 4000;
const DATABASE_URL = process.env.DATABASE_URL;
const HOST_PASSWORD_HASH = (process.env.HOST_PASSWORD_HASH || "").trim().toLowerCase();

const ALLOWED_DISTRICTS = new Set([
  "Mymensingh",
  "Jamalpur",
  "Netrokona",
  "Sherpur",
  "Any",
  "",
]);

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL environment variable.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false },
});

function sha256Hex(value) {
  return crypto
    .createHash("sha256")
    .update(String(value || "").trim())
    .digest("hex")
    .toLowerCase();
}

function verifyHostPassword(inputPassword) {
  if (!HOST_PASSWORD_HASH || HOST_PASSWORD_HASH.length !== 64) {
    return false;
  }
  const candidate = sha256Hex(inputPassword);
  const a = Buffer.from(candidate, "hex");
  const b = Buffer.from(HOST_PASSWORD_HASH, "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function getClientIp(reqOrSocket) {
  const headers = reqOrSocket.headers || {};
  const xff = headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) {
    return xff.split(",")[0].trim();
  }
  return (
    reqOrSocket.ip ||
    reqOrSocket.handshake?.address ||
    reqOrSocket.socket?.remoteAddress ||
    "unknown"
  );
}

function requireHost(req, res, next) {
  const provided =
    req.headers["x-host-password"] ||
    (req.body && req.body.password) ||
    "";

  if (!verifyHostPassword(provided)) {
    return res.status(401).json({ ok: false, error: "Wrong host password." });
  }
  return next();
}

// Simple in-memory rate limiter
const rateBuckets = new Map();
function allowRate(key, limit, windowMs) {
  const now = Date.now();
  const entry = rateBuckets.get(key);
  if (!entry || now > entry.resetAt) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= limit) return false;
  entry.count += 1;
  return true;
}

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS host_settings (
      id INTEGER PRIMARY KEY DEFAULT 1,
      maintenance_mode BOOLEAN NOT NULL DEFAULT FALSE,
      notice_text TEXT NOT NULL DEFAULT '',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    INSERT INTO host_settings (id, maintenance_mode, notice_text)
    VALUES (1, FALSE, '')
    ON CONFLICT (id) DO NOTHING;
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS chat_logs (
      id SERIAL PRIMARY KEY,
      room_id TEXT NOT NULL DEFAULT '',
      stage TEXT NOT NULL DEFAULT 'stage-1',
      district TEXT NOT NULL DEFAULT '',
      sender TEXT NOT NULL DEFAULT 'anon',
      ip_address TEXT NOT NULL DEFAULT '',
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS banned_ips (
      ip_address TEXT PRIMARY KEY,
      reason TEXT NOT NULL DEFAULT 'Moderated by host',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

async function isIpBanned(ip) {
  if (!ip || ip === "unknown") return false;
  const { rows } = await pool.query(
    "SELECT 1 FROM banned_ips WHERE ip_address = $1 LIMIT 1",
    [ip]
  );
  return rows.length > 0;
}

async function getSettings() {
  const { rows } = await pool.query(
    "SELECT maintenance_mode, notice_text, updated_at FROM host_settings WHERE id = 1"
  );
  return rows[0] || { maintenance_mode: false, notice_text: "", updated_at: null };
}

// Matchmaking state
const waitingQueue = []; // { socketId, stage, district, joinedAt }
const socketMeta = new Map(); // socketId -> { id, ip, stage, district, partnerId, roomId }

function removeFromQueue(socketId) {
  const idx = waitingQueue.findIndex((item) => item.socketId === socketId);
  if (idx !== -1) waitingQueue.splice(idx, 1);
}

function broadcastStats() {
  const activeSockets = io.sockets.sockets.size;
  const stageCounts = { "stage-1": 0, "stage-2": 0 };
  for (const meta of socketMeta.values()) {
    if (meta.stage === "stage-2") stageCounts["stage-2"] += 1;
    else stageCounts["stage-1"] += 1;
  }
  io.emit("stats:update", {
    online: activeSockets,
    waiting: waitingQueue.length,
    stages: stageCounts,
  });
}

function pairSockets(socketA, socketB, stage, district) {
  const roomId = `room_${crypto.randomBytes(6).toString("hex")}`;
  socketA.join(roomId);
  socketB.join(roomId);

  const metaA = socketMeta.get(socketA.id);
  const metaB = socketMeta.get(socketB.id);
  if (metaA) {
    metaA.partnerId = socketB.id;
    metaA.roomId = roomId;
  }
  if (metaB) {
    metaB.partnerId = socketA.id;
    metaB.roomId = roomId;
  }

  socketA.emit("match:found", { roomId, stage, district, partnerId: socketB.id });
  socketB.emit("match:found", { roomId, stage, district, partnerId: socketA.id });
}

function unpairSocket(socket, reason = "partner_left") {
  removeFromQueue(socket.id);
  const meta = socketMeta.get(socket.id);
  if (!meta) return;

  const { partnerId, roomId } = meta;
  meta.partnerId = null;
  meta.roomId = null;

  if (roomId) socket.leave(roomId);

  if (partnerId) {
    const partnerSocket = io.sockets.sockets.get(partnerId);
    const partnerMeta = socketMeta.get(partnerId);
    if (partnerMeta) {
      partnerMeta.partnerId = null;
      partnerMeta.roomId = null;
    }
    if (partnerSocket) {
      partnerSocket.leave(roomId);
      partnerSocket.emit("match:ended", { reason });
    }
  }
}

app.use(express.json({ limit: "256kb" }));
app.use(express.static(path.join(__dirname, "public")));

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    const settings = await getSettings();
    res.json({
      ok: true,
      online: io.sockets.sockets.size,
      hashConfigured: HOST_PASSWORD_HASH.length === 64,
      maintenance_mode: settings.maintenance_mode,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/api/public/status", async (_req, res) => {
  try {
    const settings = await getSettings();
    res.json({
      ok: true,
      maintenance_mode: settings.maintenance_mode,
      notice_text: settings.notice_text,
      online: io.sockets.sockets.size,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/host/login", (req, res) => {
  const ip = getClientIp(req);
  if (!allowRate(`login:${ip}`, 15, 60 * 1000)) {
    return res.status(429).json({ ok: false, error: "Too many login attempts." });
  }
  const { password } = req.body || {};
  if (!verifyHostPassword(password)) {
    return res.status(401).json({ ok: false, error: "Wrong host password." });
  }
  return res.json({ ok: true });
});

app.get("/api/host/settings", requireHost, async (_req, res) => {
  try {
    const settings = await getSettings();
    res.json({ ok: true, settings });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/host/settings", requireHost, async (req, res) => {
  try {
    const maintenanceMode = Boolean(req.body?.maintenance_mode);
    const noticeText = String(req.body?.notice_text || "").slice(0, 500);

    const { rows } = await pool.query(
      `
      UPDATE host_settings
      SET maintenance_mode = $1, notice_text = $2, updated_at = NOW()
      WHERE id = 1
      RETURNING maintenance_mode, notice_text, updated_at
      `,
      [maintenanceMode, noticeText]
    );

    io.emit("host:settings", rows[0]);
    res.json({ ok: true, settings: rows[0] });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/api/host/logs", requireHost, async (req, res) => {
  try {
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);
    const { rows } = await pool.query(
      `
      SELECT id, room_id, stage, district, sender, ip_address, message, created_at
      FROM chat_logs
      ORDER BY id DESC
      LIMIT $1
      `,
      [limit]
    );
    res.json({ ok: true, logs: rows });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/host/logs/clear", requireHost, async (_req, res) => {
  try {
    await pool.query("TRUNCATE TABLE chat_logs RESTART IDENTITY");
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/api/host/bans", requireHost, async (_req, res) => {
  try {
    const { rows } = await pool.query(
      "SELECT ip_address, reason, created_at FROM banned_ips ORDER BY created_at DESC"
    );
    res.json({ ok: true, bans: rows });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/host/ban", requireHost, async (req, res) => {
  try {
    const ip = String(req.body?.ip_address || "").trim();
    const reason = String(req.body?.reason || "Moderated by host").slice(0, 200);
    if (!ip) {
      return res.status(400).json({ ok: false, error: "ip_address is required." });
    }

    await pool.query(
      `
      INSERT INTO banned_ips (ip_address, reason)
      VALUES ($1, $2)
      ON CONFLICT (ip_address) DO UPDATE SET reason = EXCLUDED.reason
      `,
      [ip, reason]
    );

    for (const [sid, meta] of socketMeta.entries()) {
      if (meta.ip === ip) {
        const target = io.sockets.sockets.get(sid);
        if (target) {
          target.emit("host:banned", { reason });
          unpairSocket(target, "banned");
          target.disconnect(true);
        }
      }
    }

    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/host/unban", requireHost, async (req, res) => {
  try {
    const ip = String(req.body?.ip_address || "").trim();
    if (!ip) {
      return res.status(400).json({ ok: false, error: "ip_address is required." });
    }
    await pool.query("DELETE FROM banned_ips WHERE ip_address = $1", [ip]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

io.on("connection", async (socket) => {
  const ip = getClientIp(socket);

  try {
    if (await isIpBanned(ip)) {
      socket.emit("host:banned", { reason: "Your IP is restricted." });
      socket.disconnect(true);
      return;
    }
  } catch (_err) {
    // Allow connection if DB ban check hiccups
  }

  socketMeta.set(socket.id, {
    id: socket.id,
    ip,
    stage: "stage-1",
    district: "Any",
    partnerId: null,
    roomId: null,
  });

  try {
    const settings = await getSettings();
    socket.emit("host:settings", settings);
  } catch (_err) {}

  broadcastStats();

  socket.on("match:find", async (payload = {}) => {
    try {
      const settings = await getSettings();
      if (settings.maintenance_mode) {
        socket.emit("chat:error", "Maintenance mode is active.");
        return;
      }
      if (await isIpBanned(ip)) {
        socket.emit("host:banned", { reason: "Your IP is restricted." });
        socket.disconnect(true);
        return;
      }
    } catch (_err) {}

    unpairSocket(socket, "requeue");

    const stage = payload.stage === "stage-2" ? "stage-2" : "stage-1";
    const rawDistrict = String(payload.district || "Any").trim();
    const district = ALLOWED_DISTRICTS.has(rawDistrict) ? rawDistrict : "Any";

    const meta = socketMeta.get(socket.id);
    if (meta) {
      meta.stage = stage;
      meta.district = district;
    }

    const matchIdx = waitingQueue.findIndex((candidate) => {
      if (candidate.socketId === socket.id) return false;
      if (candidate.stage !== stage) return false;
      const districtOk =
        district === "Any" ||
        candidate.district === "Any" ||
        candidate.district === district;
      return districtOk;
    });

    if (matchIdx !== -1) {
      const [partnerItem] = waitingQueue.splice(matchIdx, 1);
      const partnerSocket = io.sockets.sockets.get(partnerItem.socketId);
      if (partnerSocket) {
        pairSockets(socket, partnerSocket, stage, district);
        broadcastStats();
        return;
      }
    }

    waitingQueue.push({
      socketId: socket.id,
      stage,
      district,
      joinedAt: Date.now(),
    });
    socket.emit("match:searching", { stage, district });
    broadcastStats();
  });

  socket.on("match:skip", () => {
    unpairSocket(socket, "skipped");
    socket.emit("match:idle");
    broadcastStats();
  });

  socket.on("chat:typing", (isTyping) => {
    const meta = socketMeta.get(socket.id);
    if (meta?.partnerId) {
      io.to(meta.partnerId).emit("chat:typing", Boolean(isTyping));
    }
  });

  socket.on("chat:message", async (payload = {}) => {
    if (!allowRate(`msg:${socket.id}`, 12, 10 * 1000)) {
      socket.emit("chat:error", "Slow down—too many messages.");
      return;
    }

    const meta = socketMeta.get(socket.id);
    if (!meta) return;

    const message = String(payload.message || "").trim().slice(0, 1000);
    if (!message) return;

    try {
      const settings = await getSettings();
      if (settings.maintenance_mode) {
        socket.emit("chat:error", "Maintenance mode is active.");
        return;
      }

      const sender = String(payload.sender || "anon").slice(0, 32);
      const roomId = meta.roomId || "public";
      const createdAt = new Date().toISOString();

      await pool.query(
        `
        INSERT INTO chat_logs (room_id, stage, district, sender, ip_address, message)
        VALUES ($1, $2, $3, $4, $5, $6)
        `,
        [roomId, meta.stage, meta.district, sender, meta.ip, message]
      );

      const outbound = {
        roomId,
        stage: meta.stage,
        district: meta.district,
        sender,
        message,
        fromSelf: false,
        created_at: createdAt,
      };

      if (meta.partnerId) {
        io.to(meta.partnerId).emit("chat:message", outbound);
        socket.emit("chat:message", { ...outbound, fromSelf: true });
      } else {
        io.emit("chat:message", outbound);
      }
    } catch (_err) {
      socket.emit("chat:error", "Failed to send message.");
    }
  });

  socket.on("disconnect", () => {
    unpairSocket(socket, "disconnected");
    socketMeta.delete(socket.id);
    broadcastStats();
  });
});

app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

initDatabase()
  .then(() => {
    server.listen(PORT, () => {
      console.log(`AUCIAN (PG) running on http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Database init failed:", err);
    process.exit(1);
  });
