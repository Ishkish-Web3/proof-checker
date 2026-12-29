var auth = require('../lib/auth');

var MAX_BODY_BYTES = 16 * 1024;
var ACTIONS = ['signup', 'login', 'verify', 'resend', 'recover', 'reset_password', 'session', 'logout'];

function validEmail(value) {
  return typeof value === 'string' && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function validPassword(value) {
  return typeof value === 'string' && value.length >= 8 && value.length <= 72;
}

function validCode(value) {
  return typeof value === 'string' && /^[0-9]{6}$/.test(value);
}

function validate(action, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
  var allowed = {
    signup: ['name', 'email', 'password', 'password_confirmation'],
    login: ['email', 'password'],
    verify: ['email', 'code'],
    resend: ['email'],
    recover: ['email'],
    reset_password: ['email', 'code', 'password'],
    session: [],
    logout: []
  };
  var keys = Object.keys(body);
  if (keys.some(function (key) { return allowed[action].indexOf(key) < 0; })) return false;
  if (action === 'signup') return typeof body.name === 'string' && body.name.trim().length >= 1 &&
    body.name.trim().length <= 100 && validEmail(body.email) && validPassword(body.password) &&
    validPassword(body.password_confirmation) && body.password === body.password_confirmation;
  if (action === 'login') return validEmail(body.email) && validPassword(body.password);
  if (action === 'verify') return validEmail(body.email) && validCode(body.code);
  if (action === 'resend' || action === 'recover') return validEmail(body.email);
  if (action === 'reset_password') return validEmail(body.email) && validCode(body.code) && validPassword(body.password);
  return true;
}

function authError(response, data, action) {
  var message = data && (data.msg || data.message || data.error_description);
  if (response.status === 429) return 'Too many attempts. Please try again later.';
  if (action === 'signup' && message && /already registered|already exists/i.test(message)) return 'An account already exists for this email.';
  if (action === 'login' && message && /email not confirmed/i.test(message)) return 'Verify your email before signing in.';
  if (action === 'login' && response.status === 400) return 'The email or password is incorrect.';
  if ((action === 'verify' || action === 'reset_password') && response.status === 400) return 'The code is incorrect or expired.';
  if (action === 'recover' || action === 'resend') return 'If that email is registered, an email was sent.';
  return 'Authentication failed. Please try again.';
}

async function readJson(response) {
  try { return await response.json(); } catch (e) { return {}; }
}

function limitConfig(action) {
  var verify = action === 'verify' || action === 'reset_password';
  var max = Number(process.env[verify ? 'VERIFY_RATE_LIMIT_MAX' : 'AUTH_RATE_LIMIT_MAX'] || (verify ? 5 : 10));
  var windowMs = Number(process.env[verify ? 'VERIFY_RATE_LIMIT_WINDOW_MS' : 'AUTH_RATE_LIMIT_WINDOW_MS'] || 900000);
  if (!Number.isInteger(max) || max < 1 || max > 100 ||
      !Number.isInteger(windowMs) || windowMs < 1000 || windowMs > 86400000) return null;
  return { max: max, windowMs: windowMs };
}

async function supabaseRequest(config, path, options) {
  var response = await auth.fetchWithTimeout(config.url + path, Object.assign({
    headers: auth.supabaseHeaders(config)
  }, options), 8000);
  return { response: response, data: await readJson(response) };
}

module.exports = async function handler(req, res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') { res.statusCode = 204; res.end(); return; }
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST, OPTIONS');
    auth.sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }
  if (!auth.isSameOrigin(req)) {
    auth.sendJson(res, 403, { error: 'Request origin is not allowed.' });
    return;
  }
  var contentType = auth.firstHeader(req.headers['content-type']).split(';')[0].toLowerCase();
  if (contentType !== 'application/json') {
    auth.sendJson(res, 415, { error: 'Content-Type must be application/json.' });
    return;
  }
  var body = auth.parseBody(req, MAX_BODY_BYTES);
  if (body && body.tooLarge) { auth.sendJson(res, 413, { error: 'Request is too large.' }); return; }
  if (!body || body.invalid || typeof body.action !== 'string' || ACTIONS.indexOf(body.action) < 0) {
    auth.sendJson(res, 400, { error: 'Invalid request.' });
    return;
  }
  var action = body.action;
  delete body.action;
  if (!validate(action, body)) {
    auth.sendJson(res, 400, { error: 'Invalid request.' });
    return;
  }

  var limit = limitConfig(action);
  if (!limit) { auth.sendJson(res, 503, { error: 'Authentication service is temporarily unavailable.' }); return; }
  var rate;
  try {
    rate = await auth.checkLimit(req, action, limit.max, limit.windowMs);
  } catch (e) {
    auth.sendJson(res, 503, { error: 'Authentication service is temporarily unavailable.' });
    return;
  }
  if (rate.invalidConfig) { auth.sendJson(res, 503, { error: 'Authentication service is temporarily unavailable.' }); return; }
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfter));
    auth.sendJson(res, 429, { error: 'Too many attempts. Please try again later.' });
    return;
  }

  var config = auth.getConfig();
  if (!config) { auth.sendJson(res, 503, { error: 'Authentication service is not configured.' }); return; }

  try {
    if (action === 'signup') {
      var signupBody = {
        email: body.email.trim().toLowerCase(),
        password: body.password,
        data: { full_name: body.name.trim() }
      };
      if (process.env.AUTH_SITE_URL) signupBody.redirect_to = process.env.AUTH_SITE_URL;
      var signup = await supabaseRequest(config, '/auth/v1/signup', { method: 'POST', body: JSON.stringify(signupBody) });
      if (!signup.response.ok) { auth.sendJson(res, signup.response.status === 429 ? 429 : 400, { error: authError(signup.response, signup.data, action) }); return; }
      if (signup.data.access_token && auth.isEmailVerified(signup.data.user)) {
        auth.setSessionCookies(req, res, signup.data);
        auth.sendJson(res, 200, { ok: true, verification_required: false, user: signup.data.user });
      } else {
        auth.sendJson(res, 200, { ok: true, verification_required: true, email: body.email.trim().toLowerCase() });
      }
      return;
    }
    if (action === 'login') {
      var login = await supabaseRequest(config, '/auth/v1/token?grant_type=password', {
        method: 'POST',
        body: JSON.stringify({ email: body.email.trim().toLowerCase(), password: body.password })
      });
      if (!login.response.ok) { auth.sendJson(res, 401, { error: authError(login.response, login.data, action) }); return; }
      if (!auth.isEmailVerified(login.data.user)) {
        auth.sendJson(res, 403, { error: 'Verify your email before signing in.' });
        return;
      }
      auth.setSessionCookies(req, res, login.data);
      auth.sendJson(res, 200, { ok: true, user: login.data.user });
      return;
    }
    if (action === 'verify') {
      var verify = await supabaseRequest(config, '/auth/v1/verify', {
        method: 'POST',
        body: JSON.stringify({ type: 'signup', email: body.email.trim().toLowerCase(), token: body.code })
      });
      if (!verify.response.ok) { auth.sendJson(res, 400, { error: authError(verify.response, verify.data, action) }); return; }
      if (!auth.isEmailVerified(verify.data.user)) {
        auth.sendJson(res, 403, { error: 'Email verification could not be confirmed. Please try again.' });
        return;
      }
      auth.setSessionCookies(req, res, verify.data);
      auth.sendJson(res, 200, { ok: true, user: verify.data.user });
      return;
    }
    if (action === 'resend') {
      var resend = await supabaseRequest(config, '/auth/v1/resend', {
        method: 'POST',
        body: JSON.stringify({ type: 'signup', email: body.email.trim().toLowerCase() })
      });
      if (!resend.response.ok) { auth.sendJson(res, resend.response.status === 429 ? 429 : 400, { error: authError(resend.response, resend.data, action) }); return; }
      auth.sendJson(res, 200, { ok: true });
      return;
    }
    if (action === 'recover') {
      var recover = await supabaseRequest(config, '/auth/v1/recover', {
        method: 'POST',
        body: JSON.stringify({ email: body.email.trim().toLowerCase() })
      });
      if (!recover.response.ok && recover.response.status !== 429) {
        auth.sendJson(res, 200, { ok: true });
        return;
      }
      if (recover.response.status === 429) { auth.sendJson(res, 429, { error: 'Too many attempts. Please try again later.' }); return; }
      auth.sendJson(res, 200, { ok: true });
      return;
    }
    if (action === 'reset_password') {
      var reset = await supabaseRequest(config, '/auth/v1/verify', {
        method: 'POST',
        body: JSON.stringify({ type: 'recovery', email: body.email.trim().toLowerCase(), token: body.code })
      });
      if (!reset.response.ok) { auth.sendJson(res, 400, { error: authError(reset.response, reset.data, action) }); return; }
      var update = await supabaseRequest(config, '/auth/v1/user', {
        method: 'PUT',
        headers: Object.assign({}, auth.supabaseHeaders(config, reset.data.access_token), { Authorization: 'Bearer ' + reset.data.access_token }),
        body: JSON.stringify({ password: body.password })
      });
      if (!update.response.ok) { auth.sendJson(res, 400, { error: 'The password could not be updated.' }); return; }
      auth.setSessionCookies(req, res, reset.data);
      auth.sendJson(res, 200, { ok: true, user: update.data });
      return;
    }
    if (action === 'session') {
      var user = await auth.getSession(req, res);
      if (!user) { auth.sendJson(res, 401, { error: 'No active session.' }); return; }
      auth.sendJson(res, 200, { ok: true, user: user });
      return;
    }
    if (action === 'logout') {
      var cookies = auth.getCookies(req), access = cookies['pc-at'];
      if (access) {
        await supabaseRequest(config, '/auth/v1/logout', {
          method: 'POST',
          headers: Object.assign({}, auth.supabaseHeaders(config, access), { Authorization: 'Bearer ' + access }),
          body: '{}'
        });
      }
      auth.clearSessionCookies(req, res);
      auth.sendJson(res, 200, { ok: true });
      return;
    }
  } catch (e) {
    auth.sendJson(res, 503, { error: 'Authentication service is temporarily unavailable.' });
  }
};
