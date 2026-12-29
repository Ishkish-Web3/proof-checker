/* Proof Checker core: real data from GoPlus, honeypot.is, DexScreener, Jupiter and Solana RPC. */
(function (R) {
  var GP = 'https://api.gopluslabs.io/api/v1', SOL = 'So11111111111111111111111111111111111111112';
  var cfg = { rpc: 'https://api.mainnet-beta.solana.com' };
  function J(u, o) {
    var controller = new AbortController(), timer = setTimeout(function () { controller.abort(); }, 12000);
    return fetch(u, Object.assign({}, o, { signal: controller.signal })).then(function (r) {
      if (!r.ok) throw new Error(u.split('/')[2] + ' returned ' + r.status);
      return r.json();
    }).finally(function () { clearTimeout(timer); });
  }
  function F(s, t, d, e) { return { s: s, t: t, d: d, e: e }; }
  var evm = function (a) { return /^0x[0-9a-fA-F]{40}$/.test(a); };
  var sol = function (a) { return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a); };
  function chain(a) { return evm(a) ? 'Base' : sol(a) ? 'Solana' : null; }
  function rpc(m, p) {
    return J(cfg.rpc, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: m, params: p }) })
      .then(function (x) { if (x.error) throw new Error(x.error.message); return x.result; });
  }
  var days = function (ms) { return Math.round(ms / 864e5); };
  var usd = function (n) { return n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e3 ? (n / 1e3).toFixed(1) + 'K' : String(Math.round(n)); };
  var short = function (a) { return a.slice(0, 6) + '...' + a.slice(-4); };
  var on = function (x) { return x && String(x.status) === '1'; };

  async function market(a, out) {
    try {
      var d = await J('https://api.dexscreener.com/latest/dex/tokens/' + a);
      var p = (d.pairs || []).sort(function (x, y) { return ((y.liquidity || {}).usd || 0) - ((x.liquidity || {}).usd || 0); })[0];
      if (!p) { out.push(F('warn', 'Market data', 'No trading pair found on DexScreener', 'DexScreener > tokens/' + a)); return null; }
      var L = (p.liquidity || {}).usd || 0, age = p.pairCreatedAt ? days(Date.now() - p.pairCreatedAt) : null;
      out.push(F(L < 5000 ? 'risk' : L < 25000 ? 'warn' : 'ok', 'Liquidity', 'Pool liquidity about $' + usd(L) + (age != null ? ', pair is ' + age + ' days old' : ''), 'DexScreener > ' + p.dexId + ' > ' + p.pairAddress));
      var links = [];
      ((p.info && p.info.websites) || []).forEach(function () { if (links.indexOf('website') < 0) links.push('website'); });
      ((p.info && p.info.socials) || []).forEach(function (s) { if (s.type === 'telegram' || s.type === 'discord') links.push(s.type); });
      out.push(F(links.length ? 'ok' : 'warn', 'Project links', links.length ? 'Listed: ' + links.join(', ') : 'No website or Telegram listed', 'DexScreener > pair info'));
      return p;
    } catch (e) { out.push(F('warn', 'Market data', 'Could not load (' + e.message + ')', 'DexScreener')); return null; }
  }

  async function base(a) {
    var out = [], k = a.toLowerCase();
    var r = await Promise.allSettled([J(GP + '/token_security/8453?contract_addresses=' + a), J('https://api.honeypot.is/v2/IsHoneypot?address=' + a + '&chainID=8453')]);
    var t = r[0].status === 'fulfilled' && r[0].value.result && r[0].value.result[k];
    var hp = r[1].status === 'fulfilled' ? r[1].value : null;
    if (!t && !hp) throw new Error('No security data found for this address on Base');
    var hpr = hp && hp.honeypotResult, sim = hp && hp.simulationResult;
    var bad = hpr ? !!hpr.isHoneypot : !!(t && (t.is_honeypot === '1' || t.cannot_sell_all === '1'));
    out.push(F(bad ? 'risk' : 'ok', 'Sell test',
      bad ? 'A simulated sell failed or was blocked' : 'A simulated sell succeeded' + (sim ? ' (sell tax ' + Math.round(sim.sellTax || 0) + '%, buy tax ' + Math.round(sim.buyTax || 0) + '%)' : ''),
      (hpr ? 'honeypot.is simulation' : 'GoPlus honeypot check') + ' > ' + ((hpr && hpr.honeypotReason) || (bad ? 'sell reverted' : 'sell executed'))));
    if (t) {
      out.push(F(t.is_mintable === '1' ? 'risk' : 'ok', 'Mint function', t.is_mintable === '1' ? 'Owner can create new tokens' : 'No mint function found', 'GoPlus > is_mintable = ' + t.is_mintable));
      var own = t.owner_address || '', gone = !own || /^0x0+$/.test(own) || /dead$/i.test(own);
      out.push(F(t.can_take_back_ownership === '1' ? 'risk' : gone ? 'ok' : 'warn', 'Ownership', t.can_take_back_ownership === '1' ? 'Ownership can be taken back' : gone ? 'Ownership renounced' : 'Owner keeps control: ' + short(own), 'GoPlus > owner_address = ' + (own || 'none')));
      out.push(F(t.is_proxy === '1' ? 'warn' : 'ok', 'Upgradeable proxy', t.is_proxy === '1' ? 'Contract logic can be changed' : 'Not upgradeable', 'GoPlus > is_proxy = ' + t.is_proxy));
      out.push(F(t.is_open_source === '0' ? 'warn' : 'ok', 'Contract code', t.is_open_source === '0' ? 'Source code is not verified' : 'Source code is verified', 'GoPlus > is_open_source = ' + t.is_open_source));
      var sx = (+t.sell_tax || 0) * 100, bx = (+t.buy_tax || 0) * 100;
      out.push(F(sx > 30 ? 'risk' : sx > 10 ? 'warn' : 'ok', 'Tax', 'Buy tax ' + bx.toFixed(1) + '%, sell tax ' + sx.toFixed(1) + '%', 'GoPlus > buy_tax / sell_tax'));
      var pw = []; if (t.transfer_pausable === '1') pw.push('transfers can be paused'); if (t.is_blacklisted === '1') pw.push('wallets can be blacklisted');
      out.push(F(pw.length ? 'warn' : 'ok', 'Owner powers', pw.length ? pw.join(', ') : 'No pause or blacklist powers found', 'GoPlus > transfer_pausable, is_blacklisted'));
      var top = (t.holders || []).filter(function (h) { return h.is_contract !== '1' && h.is_locked !== '1'; }).slice(0, 10).reduce(function (s, h) { return s + (+h.percent || 0); }, 0) * 100;
      out.push(F(top > 60 ? 'risk' : top > 40 ? 'warn' : 'ok', 'Holder concentration', 'Top wallets (excluding contracts and locked) hold ' + top.toFixed(1) + '%', 'GoPlus > holders (' + (t.holder_count || '?') + ' holders in total)'));
      var cp = (+t.creator_percent || 0) * 100;
      out.push(F(cp > 10 ? 'risk' : cp > 3 ? 'warn' : 'ok', 'Creator holdings', 'Creator wallet holds ' + cp.toFixed(1) + '%', 'GoPlus > creator_percent'));
      var lp = t.lp_holders || [], lk = 0, ends = [];
      lp.forEach(function (l) {
        var burned = /dead$/i.test(l.address || '') || /^0x0+$/.test(l.address || '');
        if (l.is_locked === 1 || l.is_locked === '1' || burned) { lk += (+l.percent || 0) * 100; (l.locked_detail || []).forEach(function (x) { var d = new Date(x.end_time); if (d > new Date()) ends.push(d); }); }
      });
      ends.sort(function (x, y) { return x - y; });
      if (!lp.length) out.push(F('warn', 'Liquidity lock', 'No liquidity holder data available', 'GoPlus > lp_holders'));
      else {
        var n = ends.length ? days(ends[0] - Date.now()) : null;
        out.push(F(lk < 50 ? 'risk' : (n != null && n < 15) ? 'warn' : 'ok', 'Liquidity lock',
          lk.toFixed(0) + '% of liquidity is locked or burned' + (n != null ? ', first unlock ' + ends[0].toISOString().slice(0, 10) + ' (' + n + ' days left)' : ''), 'GoPlus > lp_holders'));
      }
      if (t.creator_address) {
        try {
          var s = (await J(GP + '/address_security/' + t.creator_address + '?chain_id=8453')).result || {}, fl = [];
          ['honeypot_related_address', 'phishing_activities', 'stealing_attack', 'blackmail_activities', 'cybercrime', 'sanctioned', 'money_laundering'].forEach(function (x) { if (s[x] === '1') fl.push(x.replace(/_/g, ' ')); });
          var mc = +s.number_of_malicious_contracts_created || 0;
          if (t.honeypot_with_same_creator === '1') fl.push('created a honeypot before');
          out.push(F(fl.length || mc ? 'risk' : 'ok', 'Dev history', fl.length || mc ? 'Creator ' + short(t.creator_address) + ' is flagged: ' + fl.concat(mc ? [mc + ' malicious contracts created'] : []).join(', ') : 'No malicious history flagged for creator ' + short(t.creator_address), 'GoPlus > address_security > ' + t.creator_address));
        } catch (e) { out.push(F('warn', 'Dev history', 'Could not check the creator (' + e.message + ')', 'GoPlus address_security')); }
      }
    }
    await market(a, out);
    return out;
  }

  async function solana(a) {
    var out = [];
    var r = await Promise.allSettled([J(GP + '/solana/token_security?contract_addresses=' + a), rpc('getTokenSupply', [a]), rpc('getTokenLargestAccounts', [a])]);
    var t = r[0].status === 'fulfilled' && r[0].value.result && r[0].value.result[a];
    var sup = r[1].status === 'fulfilled' && r[1].value ? r[1].value.value : null;
    var lg = r[2].status === 'fulfilled' && r[2].value ? r[2].value.value : null;
    if (!t && !sup) throw new Error('Token not found on Solana');
    var p = await market(a, out);
    try {
      if (!p || !p.priceUsd || !sup) throw new Error('no price available');
      var amt = Math.floor(10 / +p.priceUsd * Math.pow(10, sup.decimals));
      var q = await J('https://lite-api.jup.ag/swap/v1/quote?inputMint=' + a + '&outputMint=' + SOL + '&amount=' + amt + '&slippageBps=500');
      out.unshift(F(q && q.outAmount ? 'ok' : 'risk', 'Sell test', q && q.outAmount ? 'Jupiter found a route to sell about $10 (price impact ' + (+q.priceImpactPct * 100).toFixed(2) + '%)' : 'No sell route found for about $10', 'Jupiter quote > outAmount ' + (q && q.outAmount)));
    } catch (e) { out.unshift(F('warn', 'Sell test', 'Could not check a sell route (' + e.message + ')', 'Jupiter quote')); }
    if (t) {
      out.push(F(on(t.mintable) ? 'risk' : 'ok', 'Mint authority', on(t.mintable) ? 'Mint authority is still active' : 'Mint authority revoked', 'GoPlus > mintable.status = ' + (t.mintable && t.mintable.status)));
      out.push(F(on(t.freezable) ? 'risk' : 'ok', 'Freeze authority', on(t.freezable) ? 'An authority can freeze holder accounts' : 'Freeze authority revoked', 'GoPlus > freezable.status = ' + (t.freezable && t.freezable.status)));
      out.push(F(on(t.metadata_mutable) ? 'warn' : 'ok', 'Metadata', on(t.metadata_mutable) ? 'Name and image can be changed' : 'Metadata is locked', 'GoPlus > metadata_mutable.status'));
      var ow = []; if (t.non_transferable === '1') ow.push('token cannot be transferred'); if (on(t.balance_mutable_authority)) ow.push('authority can change balances'); if (on(t.closable)) ow.push('token can be closed');
      out.push(F(ow.length ? 'risk' : 'ok', 'Authority powers', ow.length ? ow.join(', ') : 'No special authority powers found', 'GoPlus > non_transferable, balance_mutable_authority, closable'));
      var d = (t.dex || [])[0];
      if (d && d.burn_percent != null) { var b = +d.burn_percent; b = b <= 1 ? b * 100 : b; out.push(F(b < 50 ? 'risk' : 'ok', 'Liquidity lock', b.toFixed(0) + '% of liquidity is burned', 'GoPlus > dex[0].burn_percent')); }
      var bm = (t.creators || []).some(function (c) { return String(c.malicious_address) === '1'; });
      out.push(F(bm ? 'risk' : 'ok', 'Dev history', bm ? 'A creator wallet is flagged as malicious' : 'No malicious creator flagged', 'GoPlus > creators'));
    }
    if (lg && sup) {
      var tp = lg.slice(0, 10).reduce(function (s, x) { return s + (+x.amount); }, 0) / (+sup.amount) * 100;
      out.push(F(tp > 60 ? 'risk' : tp > 40 ? 'warn' : 'ok', 'Holder concentration', 'Top 10 token accounts hold ' + tp.toFixed(1) + '% (may include pool vaults)', 'RPC > getTokenLargestAccounts'));
    }
    return out;
  }

  async function sha(s) { var b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)); return Array.from(new Uint8Array(b)).map(function (x) { return x.toString(16).padStart(2, '0'); }).join(''); }
  async function analyze(a) {
    var c = chain(a); if (!c) throw new Error('Not a valid Base or Solana address');
    return { v: 1, addr: a, chain: c, ts: Date.now(), findings: c === 'Base' ? await base(a) : await solana(a) };
  }
  var enc = function (o) { return btoa(unescape(encodeURIComponent(JSON.stringify(o)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
  var dec = function (s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return JSON.parse(decodeURIComponent(escape(atob(s)))); };
  R.PC = { cfg: cfg, chain: chain, analyze: analyze, sha: sha, enc: enc, dec: dec };
})(typeof self !== 'undefined' ? self : globalThis);
