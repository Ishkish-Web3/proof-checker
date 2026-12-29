var auth = require('../lib/auth');

var MAX_BODY_BYTES = 32 * 1024;

function validAddress(value, chain) {
  if (typeof value !== 'string') return false;
  if (chain === 'Base') return /^0x[0-9a-fA-F]{40}$/.test(value);
  if (chain === 'Solana') return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(value);
  return false;
}

function validReport(report, address, chain) {
  return report && typeof report === 'object' && !Array.isArray(report) &&
    report.addr === address && report.chain === chain &&
    typeof report.ts === 'number' && Array.isArray(report.findings) &&
    report.findings.length <= 100 &&
    report.findings.every(function (finding) {
      return finding && typeof finding === 'object' &&
        ['ok', 'warn', 'risk'].indexOf(finding.s) >= 0 &&
        typeof finding.t === 'string' && typeof finding.d === 'string' &&
        typeof finding.e === 'string';
    });
}

async function readJson(response) {
  try { return await response.json(); } catch (e) { return {}; }
}

module.exports = async function handler(req, res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') { res.statusCode = 204; res.end(); return; }
  if (req.method !== 'GET' && req.method !== 'POST') {
    res.setHeader('Allow', 'GET, POST, OPTIONS');
    auth.sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }
  if (!auth.isSameOrigin(req)) {
    auth.sendJson(res, 403, { error: 'Request origin is not allowed.' });
    return;
  }
  var config = auth.getConfig();
  if (!config) { auth.sendJson(res, 503, { error: 'Scan history service is not configured.' }); return; }

  try {
    var user = await auth.getSession(req, res);
    if (!user) { auth.sendJson(res, 401, { error: 'Sign in to access scan history.' }); return; }
    var cookies = auth.getCookies(req), access = req.pcAccessToken || cookies['pc-at'];
    if (!access) { auth.sendJson(res, 401, { error: 'Sign in to access scan history.' }); return; }
    var headers = auth.supabaseHeaders(config, access);

    if (req.method === 'GET') {
      var listResponse = await auth.fetchWithTimeout(config.url + '/rest/v1/proof_scans?select=id,address,chain,report,fingerprint,created_at&order=created_at.desc&limit=50', {
        method: 'GET',
        headers: headers
      }, 8000);
      var scans = await readJson(listResponse);
      if (!listResponse.ok) { auth.sendJson(res, 503, { error: 'Scan history is temporarily unavailable.' }); return; }
      auth.sendJson(res, 200, { ok: true, scans: scans });
      return;
    }

    var contentType = auth.firstHeader(req.headers['content-type']).split(';')[0].toLowerCase();
    if (contentType !== 'application/json') {
      auth.sendJson(res, 415, { error: 'Content-Type must be application/json.' });
      return;
    }
    var body = auth.parseBody(req, MAX_BODY_BYTES);
    if (body && body.tooLarge) { auth.sendJson(res, 413, { error: 'Request is too large.' }); return; }
    if (!body || body.invalid || typeof body !== 'object' || Array.isArray(body)) {
      auth.sendJson(res, 400, { error: 'Invalid request.' });
      return;
    }
    var keys = Object.keys(body);
    if (keys.some(function (key) { return ['address', 'chain', 'report', 'fingerprint'].indexOf(key) < 0; })) {
      auth.sendJson(res, 400, { error: 'Invalid request.' });
      return;
    }
    if (!validAddress(body.address, body.chain) ||
        !validReport(body.report, body.address, body.chain) ||
        typeof body.fingerprint !== 'string' ||
        !/^[0-9a-f]{64}$/i.test(body.fingerprint)) {
      auth.sendJson(res, 400, { error: 'Invalid scan report.' });
      return;
    }
    var insertResponse = await auth.fetchWithTimeout(config.url + '/rest/v1/proof_scans', {
      method: 'POST',
      headers: Object.assign({}, headers, { Prefer: 'return=representation' }),
      body: JSON.stringify({
        user_id: user.id,
        address: body.address,
        chain: body.chain,
        report: body.report,
        fingerprint: body.fingerprint
      })
    }, 8000);
    var inserted = await readJson(insertResponse);
    if (!insertResponse.ok) { auth.sendJson(res, 503, { error: 'The scan could not be saved.' }); return; }
    auth.sendJson(res, 201, { ok: true, scan: Array.isArray(inserted) ? inserted[0] : inserted });
  } catch (e) {
    auth.sendJson(res, 503, { error: 'Scan history is temporarily unavailable.' });
  }
};
