package pooldeploy

// nodeRelay is emitted into the deployed function. The selected addresses are
// returned to node:https as the socket lookup result, keeping DNS validation
// and the actual TLS connection on the same IP.
const nodeRelay = `
const https = require("node:https");
const dns = require("node:dns").promises;
const net = require("node:net");
const crypto = require("node:crypto");
const { pipeline } = require("node:stream");
const blocked = new net.BlockList();
for (const n of ["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.88.99.0/24","192.168.0.0/16","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/4","240.0.0.0/4"]) { const [a, p] = n.split("/"); blocked.addSubnet(a, Number(p), "ipv4"); }
for (const n of ["::/128","::1/128","64:ff9b::/96","100::/64","2001::/23","2001:db8::/32","2002::/16","3fff::/20","5f00::/16","fc00::/7","fe80::/10","ff00::/8"]) { const [a, p] = n.split("/"); blocked.addSubnet(a, Number(p), "ipv6"); }
function publicIP(ip) { const v = net.isIP(ip); if (v !== 4 && v !== 6) return false; if (v === 6 && String(ip).toLowerCase().startsWith("::ffff:")) return false; return !blocked.check(ip, v === 4 ? "ipv4" : "ipv6"); }
function cleanHeaders(input) {
  const out = {};
  const connection = String(input.connection || "").toLowerCase().split(",").map(x => x.trim());
  const deny = new Set(["host","connection","keep-alive","proxy-authenticate","proxy-authorization","proxy-connection","te","trailer","transfer-encoding","upgrade","forwarded","x-forwarded-for","x-forwarded-host","x-forwarded-proto","x-real-ip","via","cdn-loop","true-client-ip","x-relay-target","x-relay-path","x-magpie-relay-token"]);
  for (const x of connection) if (x) deny.add(x);
  for (const [raw, value] of Object.entries(input)) {
    const key = raw.toLowerCase();
    if (deny.has(key) || key.startsWith("x-relay-") || key.startsWith("x-magpie-relay-") || key.startsWith("x-forwarded-") || key.startsWith("proxy-") || key.startsWith("cf-") || key.startsWith("x-vercel-")) continue;
    out[key] = value;
  }
  return out;
}
async function pinnedLookup(host, options, callback) {
  let finished = false;
  const finish = (...args) => { if (!finished) { finished = true; callback(...args); } };
  const timer = setTimeout(() => finish(new Error("upstream DNS lookup timed out")), 5000);
  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    if (!records.length || records.some(x => !publicIP(x.address))) throw new Error("unsafe DNS result");
    const chosen = records[0];
    clearTimeout(timer);
    if (options && options.all) return finish(null, records);
    finish(null, chosen.address, chosen.family);
  } catch (_) { clearTimeout(timer); finish(new Error("upstream hostname could not be safely resolved")); }
}
function originTarget(raw, path, allow) {
  const u = new URL(raw);
  const origin = "https://" + u.host.toLowerCase();
  if (u.protocol !== "https:" || u.username || u["pass" + "word"] || u.pathname !== "/" || u.search || u.hash || !allow.includes(origin)) throw new Error("origin not allowed");
  if (!path || path[0] !== "/" || path.startsWith("//") || path.includes("\\") || /[\u0000-\u001f\u007f#]/.test(path)) throw new Error("invalid relay path");
  const target = new URL(path, origin);
  if (target.origin !== origin) throw new Error("invalid relay path");
  return target;
}
function relayError(res, status, message) {
  if (res.headersSent) return res.destroy();
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "x-magpie-relay-error": "1" });
  res.end(JSON.stringify({ error: message }));
}
exports.stream = async function(req, res, token, allowedOrigins) {
  const got = Buffer.from(String(req.headers["x-magpie-relay-token"] || ""));
  const want = Buffer.from(String(token || ""));
  if (got.length !== want.length || !crypto.timingSafeEqual(got.length === want.length ? got : Buffer.alloc(want.length), want)) return relayError(res, 401, "relay authentication failed");
  if (req.method === "HEAD" && !req.headers["x-relay-target"]) { res.writeHead(204, { "cache-control": "no-store" }); return res.end(); }
  let target;
  try { target = originTarget(req.headers["x-relay-target"], req.headers["x-relay-path"] || "/", allowedOrigins); }
  catch (_) { return relayError(res, 403, "relay destination is not allowed"); }
  if (!new Set(["GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS"]).has(req.method)) return relayError(res, 405, "method not allowed");
  const headers = cleanHeaders(req.headers);
  headers.host = target.host;
  const upstream = https.request({ protocol: "https:", hostname: target.hostname, port: target.port || 443, method: req.method, path: target.pathname + target.search, headers, lookup: pinnedLookup, servername: target.hostname, rejectUnauthorized: true, timeout: 300000 }, response => {
    if (response.statusCode >= 300 && response.statusCode < 400 && response.statusCode !== 304) { response.resume(); return relayError(res, 502, "upstream redirects are not followed by the relay"); }
    const out = cleanHeaders(response.headers);
    res.writeHead(response.statusCode || 502, out);
    pipeline(response, res, error => { if (error) res.destroy(); });
  });
  upstream.on("timeout", () => upstream.destroy(new Error("upstream timeout")));
  upstream.on("error", () => relayError(res, 502, "upstream request failed"));
  req.on("aborted", () => upstream.destroy());
  let requestSize = 0;
  req.on("data", chunk => { requestSize += chunk.length; if (requestSize > 10 * 1024 * 1024) { relayError(res, 413, "request body too large"); upstream.destroy(); req.destroy(); } });
  pipeline(req, upstream, error => { if (error) upstream.destroy(); });
};
exports.buffered = async function(event, token, allowedOrigins) {
  const headers = Object.fromEntries(Object.entries(event.headers || {}).map(([k,v]) => [k.toLowerCase(), v]));
  const payload = event.isBase64Encoded ? Buffer.from(event.body || "", "base64") : Buffer.from(event.body || "");
  if (payload.length > 6 * 1024 * 1024) return { statusCode: 413, headers: {"content-type":"application/json","x-magpie-relay-error":"1"}, body: JSON.stringify({error:"request body too large"}) };
  const req = new (require("node:stream").PassThrough)();
  req.method = event.httpMethod;
  req.headers = headers;
  const res = new (require("node:stream").PassThrough)();
  let statusCode = 502, responseHeaders = {};
  res.writeHead = (status, values) => { statusCode = status; responseHeaders = values || {}; res.headersSent = true; return res; };
  res.headersSent = false;
  const done = new Promise(resolve => {
    const chunks = []; let size = 0;
    res.on("data", chunk => { size += chunk.length; if (size > 8 * 1024 * 1024) { res.destroy(); return; } chunks.push(chunk); });
    res.on("end", () => resolve({ statusCode, headers: responseHeaders, body: Buffer.concat(chunks).toString("base64"), isBase64Encoded: true }));
    res.on("error", () => resolve({ statusCode: 502, headers: {"content-type":"application/json","x-magpie-relay-error":"1"}, body: JSON.stringify({error:"upstream response too large"}) }));
  });
  void exports.stream(req, res, token, allowedOrigins);
  req.end(payload);
  return done;
};
`
