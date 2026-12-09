// AdNuke account: Google sign-in through Supabase Auth (PKCE) and calls to
// the store Edge Function. No third-party script; settings come from
// /config.json so the same files work before and after Supabase is set up.
(function () {
  'use strict';
  var SESSION = 'adnuke-session';
  var VERIFIER = 'adnuke-pkce';
  var cfgPromise = null;

  function config() {
    if (!cfgPromise) {
      cfgPromise = fetch('/config.json', { cache: 'no-store' })
        .then(function (r) { return r.ok ? r.json() : {}; })
        .catch(function () { return {}; });
    }
    return cfgPromise;
  }

  function ready(cfg) {
    return Boolean(cfg && cfg.supabase_url && cfg.supabase_key);
  }

  function b64url(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function loadSession() {
    try { return JSON.parse(localStorage.getItem(SESSION) || 'null'); } catch (e) { return null; }
  }

  function saveSession(t) {
    var s = {
      access_token: t.access_token,
      refresh_token: t.refresh_token,
      expires_at: t.expires_at || Math.floor(Date.now() / 1000) + (t.expires_in || 3600),
      email: (t.user && t.user.email) || ''
    };
    localStorage.setItem(SESSION, JSON.stringify(s));
    return s;
  }

  function clearSession() { localStorage.removeItem(SESSION); }

  function authFetch(cfg, path, body) {
    return fetch(cfg.supabase_url + '/auth/v1/' + path, {
      method: 'POST',
      headers: { apikey: cfg.supabase_key, 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(j.error_description || j.msg || j.error || ('Sign-in failed (' + r.status + ')'));
        return j;
      });
    });
  }

  // Sends the browser to Google through Supabase; it comes back to
  // returnPath with ?code=, which finishSignIn() exchanges for a session.
  function signIn(returnPath) {
    return config().then(function (cfg) {
      if (!ready(cfg)) throw new Error('Sign-in is not available yet.');
      var verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
      sessionStorage.setItem(VERIFIER, verifier);
      return crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)).then(function (hash) {
        var back = location.origin + (returnPath || location.pathname);
        location.href = cfg.supabase_url + '/auth/v1/authorize?provider=google' +
          '&redirect_to=' + encodeURIComponent(back) +
          '&code_challenge=' + b64url(new Uint8Array(hash)) +
          '&code_challenge_method=s256';
      });
    });
  }

  // Returns true if the URL carried a sign-in result (success or error).
  function finishSignIn() {
    var params = new URLSearchParams(location.search);
    var hash = new URLSearchParams(location.hash.slice(1));
    var err = params.get('error_description') || hash.get('error_description');
    var code = params.get('code');
    if (!code && !err) return Promise.resolve(false);
    ['code', 'error', 'error_code', 'error_description'].forEach(function (k) { params.delete(k); });
    var clean = location.pathname + (params.toString() ? '?' + params : '');
    history.replaceState(null, '', clean);
    if (err) return Promise.reject(new Error(err));
    var verifier = sessionStorage.getItem(VERIFIER);
    sessionStorage.removeItem(VERIFIER);
    if (!verifier) return Promise.reject(new Error('Sign-in expired. Please try again.'));
    return config().then(function (cfg) {
      return authFetch(cfg, 'token?grant_type=pkce', { auth_code: code, code_verifier: verifier });
    }).then(function (t) { saveSession(t); return true; });
  }

  function token() {
    var s = loadSession();
    if (!s) return Promise.resolve(null);
    if (s.expires_at - 60 > Date.now() / 1000) return Promise.resolve(s.access_token);
    return config().then(function (cfg) {
      return authFetch(cfg, 'token?grant_type=refresh_token', { refresh_token: s.refresh_token });
    }).then(function (t) { return saveSession(t).access_token; }, function () { clearSession(); return null; });
  }

  function signOut() {
    var s = loadSession();
    clearSession();
    if (!s) return Promise.resolve();
    return config().then(function (cfg) {
      if (!ready(cfg)) return;
      return fetch(cfg.supabase_url + '/auth/v1/logout?scope=local', {
        method: 'POST', headers: { apikey: cfg.supabase_key, Authorization: 'Bearer ' + s.access_token }
      }).catch(function () {});
    });
  }

  // POST to the store function. Rejects with err.code set from the reply.
  function call(action, extra) {
    return Promise.all([config(), token()]).then(function (v) {
      var cfg = v[0], tok = v[1];
      if (!tok) { var e = new Error('Please sign in.'); e.code = 'signin'; throw e; }
      var body = Object.assign({ action: action }, extra || {});
      return fetch(cfg.supabase_url + '/functions/v1/store', {
        method: 'POST',
        headers: { apikey: cfg.supabase_key, Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      }).then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (r.status === 401) clearSession();
          if (!r.ok) { var e = new Error(j.message || j.error || ('Request failed (' + r.status + ')')); e.code = j.error || String(r.status); throw e; }
          return j;
        });
      });
    });
  }

  window.AdNukeStore = {
    config: config,
    ready: ready,
    session: loadSession,
    signIn: signIn,
    finishSignIn: finishSignIn,
    signOut: signOut,
    call: call
  };
})();
