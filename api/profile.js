var auth = require('../lib/auth');
var supabase = require('../lib/supabase');

module.exports = async function handler(req, res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    auth.sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }
  if (!auth.isSameOrigin(req)) {
    auth.sendJson(res, 403, { error: 'Request origin is not allowed.' });
    return;
  }

  try {
    var user = await auth.getSession(req, res);
    if (!user) {
      auth.sendJson(res, 401, { error: 'Sign in with a verified email to access your profile.' });
      return;
    }
    var access = req.pcAccessToken || auth.getCookies(req)['pc-at'];
    var client = supabase.createServerClient(access);
    if (!client) {
      auth.sendJson(res, 503, { error: 'Profile service is not configured.' });
      return;
    }
    var result = await client.from('profiles')
      .select('id,full_name,email,avatar_url,created_at')
      .eq('id', user.id)
      .maybeSingle();
    if (result.error || !result.data) {
      auth.sendJson(res, 503, { error: 'Profile information is temporarily unavailable.' });
      return;
    }
    auth.sendJson(res, 200, { ok: true, profile: result.data });
  } catch (e) {
    auth.sendJson(res, 503, { error: 'Profile information is temporarily unavailable.' });
  }
};
