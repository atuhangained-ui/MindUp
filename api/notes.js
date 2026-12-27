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

// Never send the code hash, or a locked note's body, to the browser
const publicView = ({ salt, hash, owner, body, ...n }) => (n.locked ? n : { ...n, body });

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  try {
    if (!URL_ || !TOKEN) return res.status(500).json({ error: "Database is not connected yet." });

    if (req.method === "GET") {
      const all = await redis("HVALS", "notes");
      const flat = await redis("HGETALL", "counts");
      const counts = {};
      for (let i = 0; i < flat.length; i += 2) counts[flat[i]] = Number(flat[i + 1]);
      return res.json(all.map((s) => publicView(JSON.parse(s))).map((n) => ({ ...n, count: counts[n.id] || 0 })));
    }
    if (req.method !== "POST") return res.status(405).end();

    const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0];
    const b = req.body || {};

    if (["unlock", "comments", "comment", "uncomment"].includes(b.action)) {
      const id = text(b.id, 50);
      const raw = await redis("HGET", "notes", id);
      const note = raw && JSON.parse(raw);
      if (!note) return res.status(404).json({ error: "This note is gone. Refresh." });
      const key = text(b.key, 200);
      const boss = (!!process.env.ADMIN_KEY && same(key, process.env.ADMIN_KEY)) || (!!key && !!note.owner && same(key, note.owner, true));
      if (note.locked && !boss) {
        const tries = `try:${ip}:${id}`;
        if (Number(await redis("GET", tries)) >= 5)
          return res.status(429).json({ error: "Too many tries. Wait 10 minutes." });
        if (!timingSafeEqual(hash(text(b.code, 64), note.salt), Buffer.from(note.hash, "hex"))) {
          await limited(tries, 5, 600);
          return res.status(403).json({ error: "That code doesn’t open this note." });
        }
      }
      if (b.action === "unlock") return res.json({ body: note.body });
      if (!note.comments) return res.status(403).json({ error: "Comments are off." });
      if (b.action === "comment") {
        const words = text(b.text, 500);
        if (!words) return res.status(400).json({ error: "Write a comment first." });
        if (await limited(`say:${ip}`, 20, 600))
          return res.status(429).json({ error: "Slow down. Try again in 10 minutes." });
        const c = { id: randomUUID(), text: words, author: text(b.author, 40), created: Date.now() };
        await redis("RPUSH", `c:${id}`, JSON.stringify(c));
        await redis("HINCRBY", "counts", id, 1);
      }
      let list = await redis("LRANGE", `c:${id}`, 0, -1);
      if (b.action === "uncomment") {
        if (!boss) return res.status(403).json({ error: "You can’t delete this comment." });
        const found = list.find((c) => JSON.parse(c).id === b.comment);
        if (found && (await redis("LREM", `c:${id}`, 1, found))) await redis("HINCRBY", "counts", id, -1);
        list = list.filter((c) => c !== found);
      }
      return res.json({ list: list.map((c) => JSON.parse(c)) });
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
        return res.status(403).json({ error: "You can’t delete this note." });
      await redis("HDEL", "notes", id);
      await redis("HDEL", "counts", id);
      await redis("DEL", `c:${id}`);
      return res.json({ ok: true });
    }

    const title = text(b.title, 100), body = text(b.body, 5000), code = text(b.code, 64);
    if (!title || !body) return res.status(400).json({ error: "Add a title and some words." });
    if (b.locked && code.length < 6) return res.status(400).json({ error: "Use a code of 6 or more characters." });
    if (await limited(`post:${ip}`, 10, 3600))
      return res.status(429).json({ error: "You’ve published a lot. Try again in an hour." });

    const note = { id: randomUUID(), title, body, author: text(b.author, 40), created: Date.now(), locked: !!b.locked, comments: b.comments === true, category: text(b.category, 40) };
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
