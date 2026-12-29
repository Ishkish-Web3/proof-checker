var memoryLimits = new Map();

function firstHeader(value) {
  return Array.isArray(value) ? value[0] : String(value || '').split(',')[0].trim();
}

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.end(JSON.stringify(payload));
}

function isSameOrigin(req) {
  var origin = firstHeader(req.headers.origin);
  var fetchSite = firstHeader(req.headers['sec-fetch-site']);
  if (fetchSite === 'cross-site') return false;
  if (!origin) return true;
  if (origin === 'null') return false;
  try {
    var actual = new URL(origin);
    var host = firstHeader(req.headers['x-forwarded-host']) || firstHeader(req.headers.host);
    var proto = firstHeader(req.headers['x-forwarded-proto']) || (host && host.indexOf('localhost') === 0 ? 'http' : 'https');
    var expected = new URL(proto + '://' + host);
    return actual.protocol === expected.protocol && actual.host === expected.host;
  } catch (e) {
    return false;
  }
}

function parseBody(req, maxBytes) {
  var raw = req.body;
  if (raw == null) return null;
  if (Buffer.isBuffer(raw)) raw = raw.toString('utf8');
  if (typeof raw === 'string') {
    if (Buffer.byteLength(raw, 'utf8') > maxBytes) return { tooLarge: true };
    try { return JSON.parse(raw); } catch (e) { return { invalid: true }; }
  }
  if (typeof raw === 'object') {
    if (Buffer.byteLength(JSON.stringify(raw), 'utf8') > maxBytes) return { tooLarge: true };
    return raw;
  }
  return { invalid: true };
}

function getIp(req) {
  return firstHeader(req.headers['x-vercel-forwarded-for']) ||
    firstHeader(req.headers['x-forwarded-for']) ||
    firstHeader(req.headers['x-real-ip']) ||
    (req.socket && req.socket.remoteAddress) ||
    'unknown';
}

function getConfig() {
  var url = String(process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL || '').replace(/\/+$/, '');
  var key = String(process.env.SUPABASE_ANON_KEY || process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY || '').trim();
  try {
    var parsed = new URL(url);
    if (parsed.protocol !== 'https:' || !key) return null;
  } catch (e) {
    return null;
  }
  return { url: url, key: key };
}

async function fetchWithTimeout(url, options, timeoutMs) {
  var controller = new AbortController();
  var timer = setTimeout(function () { controller.abort(); }, timeoutMs);
  try {
    return await fetch(url, Object.assign({}, options, { signal: controller.signal }));
  } finally {
    clearTimeout(timer);
  }
}

function checkMemoryLimit(ip, action, max, windowMs, now) {
  var key = ip + ':' + action + ':' + windowMs;
  var current = memoryLimits.get(key);
  if (!current || current.resetAt <= now) current = { count: 0, resetAt: now + windowMs };
  current.count += 1;
  memoryLimits.set(key, current);
  if (memoryLimits.size > 5000) {
    memoryLimits.forEach(function (entry, mapKey) {
      if (entry.resetAt <= now) memoryLimits.delete(mapKey);
    });
  }
  return { allowed: current.count <= max, retryAfter: Math.max(1, Math.ceil((current.resetAt - now) / 1000)) };
}

async function checkUpstashLimit(ip, action, max, windowMs) {
  var base = String(process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/+$/, '');
  var token = String(process.env.UPSTASH_REDIS_REST_TOKEN || '').trim();
  if (!base || !token) throw new Error('Incomplete durable rate limit configuration');
  var parsed = new URL(base);
  if (parsed.protocol !== 'https:') throw new Error('Invalid durable rate limit configuration');
  var key = 'proof-checker:auth:' + action + ':' + ip;
  var windowSeconds = Math.max(1, Math.ceil(windowMs / 1000));
  var response = await fetchWithTimeout(base + '/pipeline', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify([['INCR', key], ['EXPIRE', key, windowSeconds]])
  }, 3000);
  var data = await response.json();
  if (!response.ok || !Array.isArray(data) || !data[0] || typeof data[0].result !== 'number') throw new Error('Durable rate limit unavailable');
  return { allowed: data[0].result <= max, retryAfter: windowSeconds };
}

async function checkLimit(req, action, max, windowMs) {
  var ip = getIp(req);
  var hasUrl = !!process.env.UPSTASH_REDIS_REST_URL;
  var hasToken = !!process.env.UPSTASH_REDIS_REST_TOKEN;
  if (hasUrl !== hasToken) return { invalidConfig: true };
  if (hasUrl) return checkUpstashLimit(ip, action, max, windowMs);
  return checkMemoryLimit(ip, action, max, windowMs, Date.now());
}

function getCookies(req) {
  var result = {};
  String(req.headers.cookie || '').split(';').forEach(function (part) {
    var i = part.indexOf('=');
    if (i < 0) return;
    var key = part.slice(0, i).trim();
    var value = part.slice(i + 1).trim();
    try { result[key] = decodeURIComponent(value); } catch (e) { result[key] = value; }
  });
  return result;
}

function cookieOptions(req, maxAge) {
  var proto = firstHeader(req.headers['x-forwarded-proto']);
  return 'Path=/; HttpOnly; SameSite=Lax' + (proto === 'https' ? '; Secure' : '') + '; Max-Age=' + maxAge;
}

function setSessionCookies(req, res, data) {
  if (!data || !data.access_token || !data.refresh_token) return false;
  var accessAge = Math.max(60, Number(data.expires_in || 3600));
  var cookies = [
    'pc-at=' + encodeURIComponent(data.access_token) + '; ' + cookieOptions(req, accessAge),
    'pc-rt=' + encodeURIComponent(data.refresh_token) + '; ' + cookieOptions(req, 2592000)
  ];
  res.setHeader('Set-Cookie', cookies);
  return true;
}

function clearSessionCookies(req, res) {
  res.setHeader('Set-Cookie', [
    'pc-at=; ' + cookieOptions(req, 0),
    'pc-rt=; ' + cookieOptions(req, 0)
  ]);
}

function supabaseHeaders(config, token) {
  return {
    apikey: config.key,
    Authorization: 'Bearer ' + (token || config.key),
    'Content-Type': 'application/json'
  };
}

async function supabaseUser(config, access) {
  var response = await fetchWithTimeout(config.url + '/auth/v1/user', {
    method: 'GET',
    headers: supabaseHeaders(config, access)
  }, 5000);
  var data = await response.json();
  return { ok: response.ok, status: response.status, data: data };
}

function isEmailVerified(user) {
  return !!(user && (user.email_confirmed_at || user.confirmed_at));
}

async function getSession(req, res) {
  var config = getConfig();
  if (!config) return null;
  var cookies = getCookies(req);
  var access = cookies['pc-at'], refresh = cookies['pc-rt'];
  if (!access) return null;
  var result = await supabaseUser(config, access);
  if (result.ok) {
    if (!isEmailVerified(result.data)) return null;
    req.pcAccessToken = access;
    return result.data;
  }
  if (result.status !== 401 || !refresh) return null;
  var refreshResponse = await fetchWithTimeout(config.url + '/auth/v1/token?grant_type=refresh_token', {
    method: 'POST',
    headers: supabaseHeaders(config),
    body: JSON.stringify({ refresh_token: refresh })
  }, 5000);
  var refreshed = await refreshResponse.json();
  if (!refreshResponse.ok || !setSessionCookies(req, res, refreshed)) return null;
  req.pcAccessToken = refreshed.access_token;
  result = await supabaseUser(config, refreshed.access_token);
  return result.ok && isEmailVerified(result.data) ? result.data : null;
}

module.exports = {
  firstHeader: firstHeader,
  sendJson: sendJson,
  isSameOrigin: isSameOrigin,
  parseBody: parseBody,
  getIp: getIp,
  getConfig: getConfig,
  fetchWithTimeout: fetchWithTimeout,
  checkLimit: checkLimit,
  getCookies: getCookies,
  setSessionCookies: setSessionCookies,
  clearSessionCookies: clearSessionCookies,
  supabaseHeaders: supabaseHeaders,
  isEmailVerified: isEmailVerified,
  getSession: getSession
};
