import { randomUUID, randomBytes, createHash, scryptSync, timingSafeEqual } from "node:crypto";

const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

async function redis(...cmd) {
  const r = await fetch(URL_, {
    method: "POST",
    headers: { Authorization: `Bearer ${TOKEN}` },
    body: JSON.stringify(cmd),
  });
  const data = await r.json();
  if (data.error) throw new Error(data.error);
  return data.result;
}

async function limited(key, max, seconds) {
  const n = await redis("INCR", key);
  if (n === 1) await redis("EXPIRE", key, seconds);
  return n > max;
}

const hash = (code, salt) => scryptSync(code, salt, 32);
const sha = (v) => createHash("sha256").update(v).digest("hex");
const same = (key, expected, hashed) =>
  timingSafeEqual(Buffer.from(sha(key)), Buffer.from(hashed ? expected : sha(expected)));
const text = (v, max) => (typeof v === "string" ? v.trim().slice(0, max) : "");

const publicView = ({ salt, hash, owner, body, ...n }) => (n.locked ? n : { ...n, body });

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  try {
    if (!URL_ || !TOKEN) return res.status(500).json({ error: "Database is not connected yet." });

    if (req.method === "GET") {
      const all = await redis("HVALS", "notes");
      return res.json(all.map((s) => publicView(JSON.parse(s))));
    }
    if (req.method !== "POST") return res.status(405).end();

    const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0];
    const b = req.body || {};

    if (b.action === "unlock") {
      const id = text(b.id, 50);
      if (await limited(`try:${ip}:${id}`, 5, 600))
        return res.status(429).json({ error: "Too many tries. Wait 10 minutes." });
      const raw = await redis("HGET", "notes", id);
      const note = raw && JSON.parse(raw);
      if (!note?.locked || !timingSafeEqual(hash(text(b.code, 64), note.salt), Buffer.from(note.hash, "hex")))
        return res.status(403).json({ error: "That code doesn't open this note." });
      return res.json({ body: note.body });
    }

    if (b.action === "delete" || b.action === "admin") {
      if (await limited(`del:${ip}`, 30, 600))
        return res.status(429).json({ error: "Too many tries. Wait 10 minutes." });
      const key = text(b.key, 200);
      const admin = !!process.env.ADMIN_KEY && same(key, process.env.ADMIN_KEY);
      if (b.action === "admin")
        return admin ? res.json({ ok: true }) : res.status(403).json({ error: "Wrong admin key." });
      const id = text(b.id, 50);
      const raw = await redis("HGET", "notes", id);
      const note = raw && JSON.parse(raw);
      if (!note || !(admin || (note.owner && same(key, note.owner, true))))
        return res.status(403).json({ error: "You can't delete this note." });
      await redis("HDEL", "notes", id);
      return res.json({ ok: true });
    }

    const title = text(b.title, 100), body = text(b.body, 5000), code = text(b.code, 64);
    if (!title || !body) return res.status(400).json({ error: "Add a title and some words." });
    if (b.locked && code.length < 6) return res.status(400).json({ error: "Use a code of 6 or more characters." });
    if (await limited(`post:${ip}`, 10, 3600))
      return res.status(429).json({ error: "You've published a lot. Try again in an hour." });

    const note = { id: randomUUID(), title, body, author: text(b.author, 40), created: Date.now(), locked: !!b.locked };
    if (note.locked) {
      note.salt = randomBytes(16).toString("hex");
      note.hash = hash(code, note.salt).toString("hex");
    }
    const ownerKey = randomBytes(24).toString("hex");
    note.owner = sha(ownerKey);
    await redis("HSET", "notes", note.id, JSON.stringify(note));
    return res.status(201).json({ ...publicView(note), ownerKey });
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: "Something went wrong. Please try again." });
  }
}
