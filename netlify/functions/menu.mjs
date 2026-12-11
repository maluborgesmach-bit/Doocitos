import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });

const secret = () => (process.env.SESSION_SECRET || "") + "|" + (process.env.ADMIN_PASS || "");
const sign = (exp) => crypto.createHmac("sha256", secret()).update(String(exp)).digest("hex");
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const makeToken = () => { const exp = Date.now() + 12 * 3600 * 1000; return exp + "." + sign(exp); };
const checkToken = (t) => { if (!t) return false; const [exp, sig] = t.split("."); return Number(exp) > Date.now() && same(sig || "", sign(exp)); };

export default async (req) => {
  const path = new URL(req.url).pathname;
  const store = getStore("doocitos");

  if (path.endsWith("/login") && req.method === "POST") {
    if (!process.env.ADMIN_USER || !process.env.ADMIN_PASS) return json({ error: "Login ainda não configurado no Netlify." }, 500);
    let b = {}; try { b = await req.json(); } catch {}
    const ok = same(b.user || "", process.env.ADMIN_USER) && same(b.pass || "", process.env.ADMIN_PASS);
    if (!ok) { await new Promise((r) => setTimeout(r, 800)); return json({ error: "Usuário ou senha incorretos." }, 401); }
    return json({ token: makeToken() });
  }

  if (path.endsWith("/menu") && req.method === "GET") {
    const data = await store.get("menu", { type: "json" });
    return json(data || { empty: true });
  }

  if (path.endsWith("/menu") && req.method === "POST") {
    const auth = (req.headers.get("authorization") || "").replace("Bearer ", "");
    if (!checkToken(auth)) return json({ error: "Sessão expirada. Entre de novo." }, 401);
    let b; try { b = await req.json(); } catch { return json({ error: "Dados inválidos." }, 400); }
    if (!b || typeof b !== "object" || !b.shop || !Array.isArray(b.cats)) return json({ error: "Dados inválidos." }, 400);
    await store.setJSON("menu", b);
    return json({ ok: true });
  }

  return json({ error: "Não encontrado." }, 404);
};

export const config = { path: ["/api/menu", "/api/login"] };
