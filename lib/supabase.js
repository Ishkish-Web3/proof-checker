var createClient = require('@supabase/supabase-js').createClient;
var auth = require('./auth');

function createServerClient(accessToken) {
  var config = auth.getConfig();
  if (!config) return null;
  return createClient(config.url, config.key, {
    accessToken: async function () { return accessToken || null; }
  });
}

module.exports = { createServerClient: createServerClient };
