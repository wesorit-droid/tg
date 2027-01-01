// Раз в час собирает страницу с тремя кнопками «Подключить».
// Берёт открытые списки бесплатных прокси, проверяет, что прокси доводит до
// Telegram, потом через Globalping пробует открыть его из домашних сетей
// России. Кто не прошёл, на страницу не попадает. Ничего о посетителях не
// собирает. Запуск: node sbor.mjs
import fs from "node:fs";
import net from "node:net";
import crypto from "node:crypto";
import dns from "node:dns/promises";

const KEEP = 9, SAME = 2, LOOK = 26, NETS = 8;   // держим девять, не больше двух из одной сети
const SITE = process.env.SITE || "";              // прежний список лежит на самой странице
const GH = "https://raw.githubusercontent.com/";
const LISTS = [
  { ru: true, url: GH + "MisterOrangeGreen/proxy-list/main/all_proxies.txt" },
  { ru: true, url: GH + "Chumbayoumba/free-telegram-proxy-russia-2026/main/mtproto.json" },
  { ru: false, url: GH + "tgmtproxy/mtproxy/main/proxies.json" },
  { ru: false, url: GH + "0xRadikal/Free-Telegram-Proxy/main/faketls/tme.txt" },
];
// Имя прокси человек видит на экране: брань, казино и прочее отсеиваем.
const DIRTY = /[zs]a?[yj]?[ei]b|[yj]eb[ay]|ebal|ebat|hu[iy]|xu[iy]|pizd|bly[a4]|suka|mudak|porn|sex|xxx|casino|kazino|slot|1x|bet\b|poker|stavk/i;

function secretOf(s) {
  s = String(s || "").trim();
  if (/^[0-9a-f]+$/i.test(s) && s.length % 2 === 0 && s.length >= 32) return Buffer.from(s, "hex");
  if (/^[A-Za-z0-9_\-+/=]+$/.test(s)) { const b = Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64"); if (b.length >= 16) return b; }
  return null;
}


// Все прокси, какие есть в тексте.
function parse(text) {
  const out = [];
  const re = /(?:tg:\/\/|(?:https?:\/\/)?(?:t\.me|telegram\.me)\/)(proxy|webproxy)\?([^\s<>"']+)/gi;
  let m;
  while ((m = re.exec(String(text)))) {
    const q = new URLSearchParams(m[2].replace(/&amp;/g, "&"));
    const kind = m[1].toLowerCase() === "webproxy" ? "web" : "mt";
    const host = String(q.get("server") || "").trim().replace(/\.$/, "").toLowerCase();
    const port = kind === "web" ? 443 : Number(q.get("port"));
    const secret = String(q.get("secret") || "").trim().replace(/[),.;]+$/, "");
    const b = secretOf(secret);
    if (!/^[a-z0-9.\-:]{3,253}$/.test(host) || !(port > 0 && port < 65536) || !b) { out.push({ bad: true, host: host || "?" }); continue; }
    if (kind === "mt" && !(b.length === 16 || (b[0] === 0xdd && b.length === 17) || (b[0] === 0xee && b.length > 17))) { out.push({ bad: true, host }); continue; }
    out.push({ kind, host, port, secret, id: crypto.createHash("md5").update(kind + host + port + secret).digest("hex").slice(0, 8) });
  }
  return out;
}

const hmac = (k, b) => crypto.createHmac("sha256", k).update(b).digest();
const sha = (b) => crypto.createHash("sha256").update(b).digest();
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };

// Первое сообщение, как у обычного браузера; внутри — подпись ключом прокси.
function hello(key, domain) {
  const name = Buffer.from(domain, "latin1");
  const ext = (t, d) => Buffer.concat([u16(t), u16(d.length), d]);
  const list = [
    ext(0x0000, Buffer.concat([u16(name.length + 3), Buffer.from([0]), u16(name.length), name])),
    ext(0x0017, Buffer.alloc(0)), ext(0xff01, Buffer.from([0])),
    ext(0x000a, Buffer.from("0006001d00170018", "hex")), ext(0x000b, Buffer.from("0100", "hex")),
    ext(0x0023, Buffer.alloc(0)), ext(0x0010, Buffer.from("000c02683208687474702f312e31", "hex")),
    ext(0x0005, Buffer.from("0100000000", "hex")),
    ext(0x000d, Buffer.from("001004030804040105030805050108060601", "hex")), ext(0x0012, Buffer.alloc(0)),
    ext(0x0033, Buffer.concat([Buffer.from("0024001d0020", "hex"), crypto.randomBytes(32)])),
    ext(0x002d, Buffer.from("0101", "hex")), ext(0x002b, Buffer.from("0403040303", "hex")),
  ];
  const head = Buffer.concat([Buffer.from("0303", "hex"), Buffer.alloc(32), Buffer.from([32]), crypto.randomBytes(32),
    Buffer.from("0020130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035000a", "hex"), Buffer.from("0100", "hex")]);
  let e = Buffer.concat(list);
  const pad = 517 - 9 - head.length - 2 - e.length - 4;
  if (pad >= 0) e = Buffer.concat([e, ext(0x0015, Buffer.alloc(pad))]);
  const body = Buffer.concat([head, u16(e.length), e]);
  const len = Buffer.alloc(4); len.writeUInt32BE(body.length); len[0] = 1;
  const rec = Buffer.concat([Buffer.from("160301", "hex"), u16(body.length + 4), len, body]);
  const d = hmac(key, rec);
  d.writeUInt32LE((d.readUInt32LE(28) ^ Math.floor(Date.now() / 1000)) >>> 0, 28);
  d.copy(rec, 11);
  return { rec, digest: d };
}

// Настоящий разговор: через прокси спрашиваем у Telegram начало обмена ключами
// и ждём ответ с нашим же случайным числом. Подделать его прокси не может
// случайно: ответ придёт, только если он и правда довёл нас до Telegram.
function checkMt(p, ms) {
  const raw = secretOf(p.secret);
  const tls = raw[0] === 0xee && raw.length > 17;
  const padded = tls || raw.length === 17;
  const key = raw.length === 16 ? raw : raw.subarray(1, 17);
  const domain = tls ? raw.subarray(17).toString("latin1") : "";
  return new Promise((resolve) => {
    const t0 = Date.now();
    let step = "не отвечает", over = false, buf = Buffer.alloc(0), plain = Buffer.alloc(0), hi = null, dec = null, open = !tls;
    const nonce = crypto.randomBytes(16);
    const s = net.connect({ host: p.host, port: p.port });
    const end = (ok, why) => { if (over) return; over = true; clearTimeout(timer); s.destroy(); resolve({ ok, why: ok ? "" : why || step, ms: Date.now() - t0 }); };
    const timer = setTimeout(() => end(false), ms || 12000);
    const talk = () => {
      let r;
      do { r = crypto.randomBytes(64); } while (r[0] === 0xef || r.readUInt32LE(4) === 0 || [0x44414548, 0x54534f50, 0x20544547, 0x4954504f, 0x02010316, 0xdddddddd, 0xeeeeeeee].includes(r.readUInt32LE(0)));
      r.writeUInt32LE(padded ? 0xdddddddd : 0xeeeeeeee, 56);
      r.writeInt16LE(2, 60);
      const back = Buffer.from(r.subarray(8, 56)).reverse();
      const enc = crypto.createCipheriv("aes-256-ctr", sha(Buffer.concat([r.subarray(8, 40), key])), r.subarray(40, 56));
      dec = crypto.createDecipheriv("aes-256-ctr", sha(Buffer.concat([back.subarray(0, 32), key])), back.subarray(32, 48));
      const e = enc.update(r);
      const first = Buffer.concat([r.subarray(0, 56), e.subarray(56)]);
      const msg = Buffer.alloc(40);
      msg.writeBigUInt64LE((BigInt(Math.floor(Date.now() / 1000)) << 32n) | BigInt((Date.now() % 1000) * 4), 8);
      msg.writeUInt32LE(20, 16); msg.writeUInt32LE(0xbe7e8ef1, 20); nonce.copy(msg, 24);
      const tail = padded ? crypto.randomBytes(Math.floor(Math.random() * 4) * 4) : Buffer.alloc(0);
      const len = Buffer.alloc(4); len.writeUInt32LE(40 + tail.length);
      const all = Buffer.concat([first, enc.update(Buffer.concat([len, msg, tail]))]);
      step = "отвечает, но до Telegram не доводит";
      s.write(tls ? Buffer.concat([Buffer.from("140303000101", "hex"), Buffer.from("170303", "hex"), u16(all.length), all]) : all);
    };
    const eat = (b) => { plain = Buffer.concat([plain, dec.update(b)]); if (plain.includes(nonce)) end(true); };
    s.on("connect", () => {
      step = "принял соединение и молчит";
      if (!tls) return talk();
      hi = hello(key, domain);
      s.write(hi.rec);
    });
    s.on("data", (b) => {
      if (over) return;
      if (!tls) return eat(b);
      buf = Buffer.concat([buf, b]);
      if (!open) {
        // ServerHello, смена шифра и первая запись данных — подписаны вместе
        let i = 0, n = 0;
        while (n < 3) { if (buf.length < i + 5) return; const l = buf.readUInt16BE(i + 3); if (buf.length < i + 5 + l) return; i += 5 + l; n++; }
        const got = Buffer.from(buf.subarray(0, i)), sign = Buffer.from(got.subarray(11, 43));
        got.fill(0, 11, 43);
        if (!hmac(key, Buffer.concat([hi.digest, got])).equals(sign)) return end(false, "ключ не подходит");
        open = true; buf = buf.subarray(i); talk();
      }
      while (buf.length >= 5) {
        const l = buf.readUInt16BE(3);
        if (buf.length < 5 + l) return;
        const t = buf[0], d = buf.subarray(5, 5 + l);
        buf = buf.subarray(5 + l);
        if (t === 0x17) eat(d);
      }
    });
    s.on("error", (e) => end(false, /ENOTFOUND|EAI_AGAIN/.test(e.code) ? "адрес не находится" : /REFUSED/.test(e.code) ? "отказал в соединении" : ""));
    s.on("close", () => end(false));
  });
}


const sleep = (ms) => new Promise((f) => setTimeout(f, ms));
async function web(url, body) {
  const r = await fetch(url, { method: body ? "POST" : "GET", headers: { "User-Agent": "Mozilla/5.0", ...(body ? { "Content-Type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error("ответ " + r.status);
  return r.text();
}
const maskOf = (p) => { const b = secretOf(p.secret); return b && b[0] === 0xee && b.length > 17 ? b.subarray(17).toString("latin1") : ""; };
// Только с маскировкой под сайт: остальные в России распознают сразу.
function pick(text) {
  const out = [];
  let src = String(text);
  if (/^\s*[[{]/.test(src)) {
    let j = JSON.parse(src);
    j = Array.isArray(j) ? j : j.proxies || j.list || [];
    src = j.map((x) => "https://t.me/proxy?server=" + encodeURIComponent(x.host || x.server) + "&port=" + Number(x.port) + "&secret=" + encodeURIComponent(x.secret)).join("\n");
  }
  for (const p of parse(src)) {
    const mask = !p.bad && p.kind === "mt" && maskOf(p);
    if (!mask || !/^[a-z0-9.-]{4,}$/i.test(mask) || DIRTY.test(p.host) || DIRTY.test(mask)) continue;
    if (!out.some((y) => y.host === p.host && y.port === p.port)) out.push(p);
    if (out.length >= 400) break;
  }
  return out;
}

const GP = "https://api.globalping.io/v1/measurements";
const arrived = (x) => x.status === "finished" ||
  (!!x.rawOutput && !/timed? ?out|before secure TLS|DNS|ENOTFOUND|EAI_AGAIN|ECONNRE|EHOSTUN|ENETUN|socket hang up|not allowed|offline/i.test(x.rawOutput));
async function fromRussia(host, port, name, same) {
  const o = { protocol: "HTTPS", port, request: { method: "GET", path: "/", ...(name && name !== host ? { host: name } : {}) } };
  const id = JSON.parse(await web(GP, { type: "http", target: host, locations: same || [{ country: "RU", tags: ["eyeball-network"] }], measurementOptions: o, ...(same ? {} : { limit: NETS }) })).id;
  for (let i = 0; i < 25; i++) {
    await sleep(1500);
    const j = JSON.parse(await web(GP + "/" + id));
    if (j.status !== "in-progress") return { id, ok: (j.results || []).filter((x) => arrived(x.result || {})).length, n: (j.results || []).length };
  }
  throw new Error("проверка не закончилась");
}

const log = [];
const say = (t) => { log.push(t); console.log(t); };
const mix = (c) => { for (let i = c.length - 1; i > 0; i--) { const k = Math.floor(Math.random() * (i + 1)); [c[i], c[k]] = [c[k], c[i]]; } return c; };
const key = (p) => p.host + ":" + p.port;

async function old() {
  for (const f of [async () => (SITE ? await web(SITE + "proxies.json") : ""), async () => fs.readFileSync("proxies.json", "utf8")])
    try { const j = JSON.parse(await f()); if (j && Array.isArray(j.list) && j.list.length) return j; } catch (e) {}
  return { at: 0, list: [] };
}
async function alive(list, need) {
  const ok = [];
  for (let i = 0; i < list.length && ok.length < need; i += 16)
    await Promise.all(list.slice(i, i + 16).map(async (p) => { const r = await checkMt(p, 9000).catch(() => ({ ok: false })); if (r.ok) ok.push(Object.assign(p, { ms: r.ms })); }));
  await Promise.all(ok.map(async (p) => { p.grp = await dns.lookup(p.host, { family: 4 }).then((a) => a.address.split(".").slice(0, 2).join("."), () => p.host); }));
  return ok;
}
// По одному от каждой сети, потом по второму: один хозяин держит десятки имён
// на соседних адресах, и закрывают их вместе.
function spread(list) { const n = {}, t = new Map(list.map((p) => [p, (n[p.grp] = (n[p.grp] || 0) + 1)])); return list.sort((a, b) => t.get(a) - t.get(b)); }

export async function collect() {
  const was = await old(), now = Date.now(), seen = new Set(), got = [];
  const uniq = (l) => l.filter((p) => !seen.has(key(p)) && seen.add(key(p)));
  const read = async (ru) => { const c = []; for (const L of LISTS.filter((x) => x.ru === ru)) try { c.push(...pick(await web(L.url))); } catch (e) { say("список не открылся: " + e.message); } return uniq(mix(c)); };
  const from = Object.fromEntries(was.list.map((p) => [key(p), p.from || now]));
  let base = null, ruOk = true;
  try { base = await fromRussia("example.com", 443); if (base.ok < base.n / 2) throw new Error("точки в России сами не отвечают"); }
  catch (e) { ruOk = false; say("из России проверить не удалось: " + e.message); }
  const take = async (list, n) => {
    for (const p of list.slice(0, n)) {
      if (got.length >= KEEP) return;
      if (got.filter((x) => x.grp === p.grp).length >= SAME) continue;
      try { const r = await fromRussia(p.host, p.port, maskOf(p), base.id); p.ru = [r.ok, r.n]; } catch (e) { say("проверка " + e.message); continue; }
      if (p.ru[1] && p.ru[0] / p.ru[1] >= 0.75) got.push(p);
    }
  };
  if (ruOk) {
    await take(await alive(uniq(pick(JSON.stringify(was))), 99), 99);
    say("прежних живо: " + got.length + " из " + was.list.length);
    await take(spread(await alive(await read(true), 40)), 12);
    await take(spread(await alive(await read(false), 50)), LOOK - 12);
  }
  if (got.length < 3) { say("набралось " + got.length + ", оставляю прежние"); return null; }
  const life = (p) => Math.min(24, Math.floor((now - (from[key(p)] || now)) / 3600000)), part = (p) => p.ru[0] / p.ru[1];
  const n = {}; got.sort((a, b) => part(b) - part(a) || life(b) - life(a) || a.ms - b.ms);
  got.forEach((p) => { p.turn = n[p.grp] = (n[p.grp] || 0) + 1; });
  got.sort((a, b) => a.turn - b.turn);
  return { at: now, list: got.map((p) => ({ host: p.host, port: p.port, secret: p.secret, ru: p.ru, from: from[key(p)] || now })) };
}

export function page(j, tpl) {
  const esc = (x) => String(x).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
  const url = (p) => "tg://proxy?server=" + encodeURIComponent(p.host) + "&port=" + p.port + "&secret=" + encodeURIComponent(p.secret);
  const btn = j.list.map((p, i) => `<a class="b${i % 3 ? "" : " one"}" data-s="${Math.floor(i / 3)}"${i > 2 ? " hidden" : ""} href="${esc(url(p))}"><i>${(i % 3) + 1}</i>Подключить</a>`).join("\n");
  const f = j.list[0];
  return tpl.replace("<!--КНОПКИ-->", () => btn).replace("<!--СЕРВЕР-->", () => esc(f.host)).replace("<!--ПОРТ-->", () => String(f.port)).replace("<!--КЛЮЧ-->", () => esc(f.secret)).replaceAll("<!--ВРЕМЯ-->", () => String(j.at));
}

if (process.argv[1] && process.argv[1].endsWith("sbor.mjs")) {
  // Что бы ни сорвалось, страница остаётся: показываем прежний список.
  const j = (await collect().catch((e) => { console.log("::warning::сбор сорвался: " + e.message); return null; })) || (await old());
  if (!j.list.length) { console.error("нечего показывать"); process.exit(1); }
  fs.mkdirSync("site", { recursive: true });
  fs.writeFileSync("proxies.json", JSON.stringify(j, null, 1) + "\n");
  fs.writeFileSync("site/proxies.json", JSON.stringify(j) + "\n");
  fs.writeFileSync("site/index.html", page(j, fs.readFileSync("shablon.html", "utf8")));
  console.log(j.list.map((p) => p.host + " " + p.ru.join("/")).join("\n"));
  process.exit(0);
}
