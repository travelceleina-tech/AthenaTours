// Celena Tours: serves the site and proxies flight search to Amadeus Travel Builder.
// The API key stays on this server. It is never sent to the browser.
const express = require("express");
const path = require("path");

const GATEWAY = process.env.AMADEUS_GATEWAY_URL || "https://api.amadeus.com";
const KEY = process.env.AMADEUS_API_KEY;
const PORT = process.env.PORT || 3000;
if (!KEY) { console.error("Missing AMADEUS_API_KEY. Copy .env.example to .env and fill it in."); process.exit(1); }

const app = express();
// The manager page must not be indexed by search engines or shown inside another site.
app.use((req, res, next) => {
  if (req.path === "/admin" || req.path === "/admin.html") { res.set("X-Robots-Tag", "noindex, nofollow"); res.set("X-Frame-Options", "DENY"); res.set("Cache-Control", "no-store"); }
  next();
});
app.get("/admin", (req, res) => res.sendFile(path.join(__dirname, "public", "admin.html")));
app.use(express.static(path.join(__dirname, "public")));
if (process.env.TRUST_PROXY) app.set("trust proxy", 1); // set TRUST_PROXY=1 when a host or proxy sits in front of this server

// ---- Customer accounts, profile and booking history (see accounts.js) ----
const { createAccounts, loadSecret } = require("./accounts");
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const acc = createAccounts({ dbPath: path.join(DATA_DIR, "celena.db"), secret: loadSecret(DATA_DIR) });
app.use(express.json({ limit: "20kb" }));
app.use("/api", (req, res, next) => {
  res.set("Cache-Control", "no-store");
  // Changes must come from our own pages, not from another website.
  if (req.method !== "GET" && req.headers.origin) {
    try { if (new URL(req.headers.origin).host !== req.headers.host) return res.status(403).json({ error: "Blocked." }); }
    catch (e) { return res.status(403).json({ error: "Blocked." }); }
  }
  next();
});
const cookie = (req, res, v, days) => res.append("Set-Cookie", `ct_session=${v}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.round(days * 86400)}${req.secure ? "; Secure" : ""}`);
const who = (req) => acc.readSession(req.headers.cookie);
const safe = (fn) => (req, res) => { try { fn(req, res); } catch (e) { console.error(e); res.status(500).json({ error: "Something went wrong." }); } };
const reply = (res, r) => (r.error ? res.status(r.status || 400).json({ error: r.error }) : res.json(r));
const signups = new Map(); setInterval(() => signups.clear(), 3600_000).unref();

app.post("/api/signup", safe((req, res) => {
  const n = (signups.get(req.ip) || 0) + 1; signups.set(req.ip, n);
  if (n > 10) return res.status(429).json({ error: "Too many sign-ups. Try again later." });
  const r = acc.signup(req.body || {}, req.ip);
  if (r.session) cookie(req, res, r.session, 30);
  reply(res, r.error ? r : { user: r.user });
}));
app.post("/api/login", safe((req, res) => {
  const r = acc.login(req.body || {}, req.ip);
  if (r.session) cookie(req, res, r.session, 30);
  reply(res, r.error ? r : { user: r.user });
}));
app.post("/api/logout", (req, res) => { cookie(req, res, "", 0); res.json({ ok: true }); });
app.get("/api/me", safe((req, res) => {
  const u = who(req) && acc.getUser(who(req));
  u ? res.json({ user: u }) : res.status(401).json({ error: "Not logged in." });
}));
app.patch("/api/me", safe((req, res) => { const id = who(req); id ? reply(res, acc.updateUser(id, req.body || {})) : res.status(401).json({ error: "Not logged in." }); }));
app.delete("/api/me", safe((req, res) => {
  const id = who(req); if (!id) return res.status(401).json({ error: "Not logged in." });
  const r = acc.deleteUser(id, (req.body || {}).password);
  if (r.ok) cookie(req, res, "", 0);
  reply(res, r);
}));
app.get("/api/bookings", safe((req, res) => { const id = who(req); id ? res.json({ bookings: acc.listBookings(id) }) : res.status(401).json({ error: "Not logged in." }); }));
app.post("/api/bookings", safe((req, res) => { const id = who(req); id ? reply(res, acc.addBooking(id, req.body || {})) : res.status(401).json({ error: "Not logged in." }); }));

// ---- Manager area: ADMIN_EMAIL and ADMIN_PASSWORD turn it on ----
const adminOn = !!(process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD);
if (adminOn && (/^choose-a-long/i.test(process.env.ADMIN_PASSWORD) || /^you@yourcompany\.com$/i.test(process.env.ADMIN_EMAIL))) { console.error("Change ADMIN_EMAIL and ADMIN_PASSWORD from the example text."); process.exit(1); }
if (adminOn) {
  const r = acc.ensureAdmin(process.env.ADMIN_EMAIL, process.env.ADMIN_PASSWORD);
  if (r.error) { console.error(r.error); process.exit(1); }
} else console.log("Manager area is off. Set ADMIN_EMAIL and ADMIN_PASSWORD in .env to turn it on.");
const acookie = (req, res, v, hours) => res.append("Set-Cookie", `ct_admin=${v}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.round(hours * 3600)}${req.secure ? "; Secure" : ""}`);
const needAdmin = (fn) => (req, res) => {
  if (!adminOn) return res.status(404).json({ error: "Not found." });
  const a = acc.readAdminSession(req.headers.cookie);
  if (!a) return res.status(401).json({ error: "Manager login needed." });
  try { fn(req, res, a); } catch (e) { console.error(e); res.status(500).json({ error: "Something went wrong." }); }
};
app.post("/api/admin/login", safe((req, res) => {
  if (!adminOn) return res.status(404).json({ error: "Not found." });
  const r = acc.adminLogin(req.body || {}, req.ip);
  if (r.session) acookie(req, res, r.session, 8);
  reply(res, r.error ? r : { admin: r.admin });
}));
app.post("/api/admin/logout", (req, res) => { acookie(req, res, "", 0); res.json({ ok: true }); });
app.get("/api/admin/me", needAdmin((req, res, a) => res.json({ admin: { email: a.email } })));
app.get("/api/admin/users", needAdmin((req, res) => res.json({ users: acc.adminListUsers(req.query.q) })));
app.get("/api/admin/user", needAdmin((req, res) => { const r = acc.adminGetUser(req.query.id); r ? res.json(r) : res.status(404).json({ error: "Customer not found." }); }));
app.post("/api/admin/users", needAdmin((req, res, a) => reply(res, acc.adminCreateUser(a.email, req.body || {}))));
app.patch("/api/admin/user", needAdmin((req, res, a) => reply(res, acc.adminUpdateUser(a.email, (req.body || {}).id, req.body || {}))));
app.delete("/api/admin/user", needAdmin((req, res, a) => reply(res, acc.adminDeleteUser(a.email, (req.body || {}).id))));
app.get("/api/admin/bookings", needAdmin((req, res) => res.json({ bookings: acc.adminListBookings() })));
app.get("/api/admin/audit", needAdmin((req, res) => res.json({ audit: acc.listAudit() })));



// Very small per-IP rate limit (30 searches a minute) to protect your API quota.
const hits = new Map();
setInterval(() => hits.clear(), 60_000).unref();
const limited = (ip) => { const n = (hits.get(ip) || 0) + 1; hits.set(ip, n); return n > 30; };

const amadeus = async (p, params) => {
  const r = await fetch(`${GATEWAY}${p}?${params}`, { headers: { "X-API-Key": KEY, Accept: "application/json" } });
  const body = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, body };
};


// ---- Lowest fare for one day (feeds the price calendar) ----
const isUsable = (r) => r.fare && r.fare.currency === "USD" && r.fare.itinerary_price && r.bounds && r.bounds[0] &&
  r.bounds.every((b) => b.flights.every((f) => { const c = f.booking_infos && f.booking_infos[0] && f.booking_infos[0].travel_class; return !c || c === "ECONOMY"; }));
const lowCache = new Map();
let busy = 0; const waiting = [];
const slot = () => new Promise((ok) => { const go = () => { busy++; ok(); }; busy < 4 ? go() : waiting.push(go); });
const free = () => { busy--; const n = waiting.shift(); if (n) n(); };
const lowHits = new Map();
setInterval(() => lowHits.clear(), 60_000).unref();

app.get("/api/lowest", async (req, res) => {
  const ip = req.ip; const n = (lowHits.get(ip) || 0) + 1; lowHits.set(ip, n);
  if (n > 120) return res.status(429).json({ error: "Too many requests." });
  const from = String(req.query.from || "").toUpperCase(), to = String(req.query.to || "").toUpperCase(), date = String(req.query.date || "");
  if (!/^[A-Z]{3}$/.test(from) || !/^[A-Z]{3}$/.test(to) || from === to) return res.status(400).json({ error: "Invalid airports." });
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date < new Date().toISOString().slice(0, 10)) return res.status(400).json({ error: "Invalid date." });
  const key = from + to + date, hit = lowCache.get(key);
  if (hit && Date.now() - hit.t < 30 * 60_000) return res.json({ price: hit.price, cached: true });
  await slot();
  try {
    const r = await amadeus("/api/v3/search/", new URLSearchParams({ origins: from, destinations: to, dates: date, locale: "en-US", flow: "NETWORK", adults: "1", travel_class: "ECONOMY", currency: "USD", number_of_results: "5" }));
    if (!r.ok) { console.error("Amadeus calendar error", r.status, JSON.stringify(r.body).slice(0, 300)); return res.status(502).json({ error: "unavailable" }); }
    const prices = (r.body.results || []).filter(isUsable).map((x) => x.fare.itinerary_price.total_fare);
    const price = prices.length ? Math.min(...prices) : null;
    lowCache.set(key, { t: Date.now(), price });
    res.json({ price });
  } catch (e) { console.error(e); res.status(502).json({ error: "unavailable" }); }
  finally { free(); }
});

// ---- Private diagnostics: only answers on this computer (localhost), never to visitors ----
app.get("/api/debug", async (req, res) => {
  if (!["::1", "127.0.0.1", "::ffff:127.0.0.1"].includes(req.ip)) return res.status(404).end();
  const from = String(req.query.from || "").toUpperCase(), to = String(req.query.to || "").toUpperCase(), date = String(req.query.date || "");
  const sp = new URLSearchParams({ origins: from, destinations: to, dates: date, locale: "en-US", flow: "NETWORK", adults: "1", travel_class: "ECONOMY", currency: "USD", number_of_results: "10" });
  // Optional: &merchants=TK,PC,RJ asks only those airlines, so unauthorised ones show up as errors.
  const only = String(req.query.merchants || "").toUpperCase();
  if (/^[A-Z0-9]{2}(,[A-Z0-9]{2})*$/.test(only)) sp.set("include_merchants", only);
  const r = await amadeus("/api/v3/search/", sp);
  const results = Array.isArray(r.body.results) ? r.body.results : [];
  const row = (x) => ({
    price: x.fare && x.fare.itinerary_price && x.fare.itinerary_price.total_fare, currency: x.fare && x.fare.currency, merchant: x.merchant,
    cabins: [...new Set((x.bounds || []).flatMap((b) => b.flights.map((f) => (f.booking_infos && f.booking_infos[0] && f.booking_infos[0].travel_class) || "unknown")))],
    flights: (x.bounds || []).flatMap((b) => b.flights.map((f) => `${f.marketing_airline}${f.flight_number} ${f.origin.airport}-${f.destination.airport} ${f.departs_at}`)),
  });
  res.json({
    gateway: GATEWAY, httpStatus: r.status, ok: r.ok,
    amadeusError: r.ok ? null : JSON.stringify(r.body).slice(0, 600),
    merchantErrors: r.body.errors || null,
    received: results.length, merchants: [...new Set(results.map((x) => x.merchant))],
    currencies: [...new Set(results.map((x) => x.fare && x.fare.currency))],
    cheapest: results.map(row).sort((a, b) => a.price - b.price).slice(0, 8),
  });
});

// ---- Airport and city search for the From / To boxes ----
const placeCache = new Map(), placeHits = new Map();
setInterval(() => placeHits.clear(), 60_000).unref();
const tc = (t) => String(t || "").toLowerCase().replace(/(^|[\s\-\/'])([a-z])/g, (m, a, b) => a + b.toUpperCase());
app.get("/api/places", async (req, res) => {
  const n = (placeHits.get(req.ip) || 0) + 1; placeHits.set(req.ip, n);
  if (n > 90) return res.status(429).json({ error: "Too many requests." });
  const q = String(req.query.q || "").trim();
  if (!/^[A-Za-z0-9 '"()\/:.\-]{2,30}$/.test(q)) return res.status(400).json({ error: "Invalid search." });
  const k = q.toLowerCase(), hit = placeCache.get(k);
  if (hit && Date.now() - hit.t < 10 * 60_000) return res.json({ places: hit.places });
  try {
    const r = await amadeus("/v1/reference-data/locations", `subType=AIRPORT,CITY&keyword=${encodeURIComponent(q)}&view=LIGHT&page%5Blimit%5D=8`);
    if (!r.ok) { console.error("Amadeus places error", r.status, JSON.stringify(r.body).slice(0, 300)); return res.status(502).json({ error: "unavailable" }); }
    const places = (r.body.data || []).filter((x) => /^[A-Z]{3}$/.test(x.iataCode || "")).map((x) => {
      const city = tc(x.address && x.address.cityName), isA = x.subType === "AIRPORT", name = tc(x.name);
      return { code: x.iataCode, name: isA ? (name.toLowerCase() === city.toLowerCase() ? name : city + " " + name) : city, sub: (isA ? "Airport" : "City, all airports") + " \u00b7 " + tc(x.address && x.address.countryName) };
    });
    placeCache.set(k, { t: Date.now(), places });
    res.json({ places });
  } catch (e) { console.error(e); res.status(502).json({ error: "unavailable" }); }
});

app.get("/api/flights", async (req, res) => {
  if (limited(req.ip)) return res.status(429).json({ error: "Too many searches, try again in a minute." });
  const from = String(req.query.from || "").toUpperCase(), to = String(req.query.to || "").toUpperCase();
  const date = String(req.query.date || ""), adults = Number(req.query.adults || 1);
  if (!/^[A-Z]{3}$/.test(from) || !/^[A-Z]{3}$/.test(to) || from === to) return res.status(400).json({ error: "Invalid airports." });
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date < new Date().toISOString().slice(0, 10)) return res.status(400).json({ error: "Invalid date." });
  if (!Number.isInteger(adults) || adults < 1 || adults > 9) return res.status(400).json({ error: "Invalid passengers." });

  try {
    // One-way search. For return trips use origins=A,B destinations=B,A dates=D1,D2.
    const s = await amadeus("/api/v3/search/", new URLSearchParams({
      origins: from, destinations: to, dates: date, locale: "en-US", flow: "NETWORK",
      adults: String(adults), travel_class: "ECONOMY", currency: "USD", number_of_results: "10",
    }));
    if (!s.ok) {
      console.error("Amadeus search error", s.status, JSON.stringify(s.body).slice(0, 500));
      return res.status(502).json({ error: "Flight search is unavailable right now." });
    }
    if (s.body.errors) console.log("Merchant answers for "+from+"-"+to+":", JSON.stringify(s.body.errors).slice(0, 600));
    const results = (s.body.results || []).filter((r) => r.fare && r.fare.itinerary_price && r.bounds && r.bounds[0]);
    const codes = new Set();
    const offers = results.map((r) => ({
      price: r.fare.itinerary_price.total_fare,
      currency: r.fare.currency,
      merchant: r.merchant,
      deepLink: r.deep_link || null,
      bounds: r.bounds.map((b) => ({
        flights: b.flights.map((f) => {
          codes.add(f.marketing_airline);
          // Times are airport-local as returned. Do not convert time zones.
          const cabin = (f.booking_infos && f.booking_infos[0] && f.booking_infos[0].travel_class) || null;
          return { airline: f.marketing_airline, number: f.flight_number, from: f.origin.airport, to: f.destination.airport, departs: f.departs_at, arrives: f.arrives_at, cabin };
        }),
      })),
    }));
    // Keep economy fares in US dollars only, so the "$" on the page is always true.
    // (travel_class in the request is a preference, not a filter.)
    const usable = offers.filter((o) => o.currency === "USD" && o.bounds.every((b) => b.flights.every((f) => !f.cabin || f.cabin === "ECONOMY")));
    console.log(`Search ${from}-${to} ${date} x${adults}: ${offers.length} offers, ${usable.length} kept (USD, economy). Cheapest kept: ${usable.length ? Math.min(...usable.map((o) => o.price)) : "none"}. Currencies seen: ${[...new Set(offers.map((o) => o.currency))].join(",")}`);
    const stats = {
      received: offers.length, kept: usable.length,
      currencies: [...new Set(offers.map((o) => o.currency))],
      cabins: [...new Set(offers.flatMap((o) => o.bounds.flatMap((b) => b.flights.map((f) => f.cabin || "unknown"))))],
    };
    offers.length = 0; offers.push(...usable.sort((a, b) => a.price - b.price).slice(0, 20));

    // Airline names in one batched lookup (meta.carriers only names the merchants).
    const airlines = {};
    if (codes.size) {
      const a = await amadeus("/v1/reference-data/airlines", new URLSearchParams({ airlineCodes: [...codes].join(",") }));
      for (const x of (a.body.data || [])) if (x.iataCode && x.businessName !== "UNDEFINED") airlines[x.iataCode] = x.commonName || x.businessName;
    }
    res.set("Cache-Control", "no-store").json({ offers, airlines, stats });
  } catch (e) {
    console.error(e);
    res.status(502).json({ error: "Flight search is unavailable right now." });
  }
});

app.use((err, req, res, next) => res.status(400).json({ error: "Bad request." }));

app.listen(PORT, () => console.log(`Celena Tours running on http://localhost:${PORT}`));
