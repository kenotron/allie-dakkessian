/**
 * Multi-IdP Zero-PAT Auth Worker for Sveltia CMS (Allie Dakessian Site)
 *
 * Flow:
 *   1. Sveltia CMS opens GET /auth in a popup.
 *   2. Editor chooses an IdP (Google / Gmail, plus optional GitHub OAuth).
 *   3. Worker verifies OIDC identity & checks email against ALLOWED_EMAILS.
 *   4. Worker signs a short-lived RS256 JWT for a repo-scoped GitHub App and mints
 *      a 1-hour GitHub Installation Token restricted solely to kenotron/allie-dakkessian.
 *   5. Worker returns the token to Sveltia CMS via postMessage (strict origin check).
 */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (path === '/health') {
      const idps = [];
      if (env.GOOGLE_CLIENT_ID) idps.push('google');
      if (env.GITHUB_OAUTH_CLIENT_ID) idps.push('github');
      return json({ ok: true, idps, repo: `${env.GITHUB_REPO_OWNER}/${env.GITHUB_REPO_NAME}` });
    }

    // Sveltia CMS opens /auth (or /auth?provider=github)
    if (path === '/' || path === '/auth') {
      return renderChooser(env);
    }

    if (path === '/login/google') {
      return startGoogleLogin(url, env);
    }

    if (path === '/callback/google') {
      return handleGoogleCallback(request, url, env);
    }

    if (path === '/login/github') {
      return startGithubLogin(url, env);
    }

    if (path === '/callback/github') {
      return handleGithubCallback(request, url, env);
    }

    return new Response('Not found', { status: 404 });
  },
};

/* ======================== IDP CHOOSER UI ======================== */

function renderChooser(env) {
  const hasGoogle = Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET);
  const hasGithub = Boolean(env.GITHUB_OAUTH_CLIENT_ID && env.GITHUB_OAUTH_CLIENT_SECRET);

  // If only Google is configured, jump straight to Google OAuth with zero extra click
  if (hasGoogle && !hasGithub) {
    return new Response(null, { status: 302, headers: { Location: '/login/google' } });
  }

  const buttons = [
    hasGoogle
      ? `<a class="btn primary" href="/login/google">Continue with Google (Gmail)</a>`
      : '',
    hasGithub
      ? `<a class="btn secondary" href="/login/github">Continue with GitHub</a>`
      : '',
  ]
    .filter(Boolean)
    .join('');

  return html(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sign in — Allie Dakessian Editorial CMS</title>
  <style>
    body { margin:0; min-height:100vh; display:grid; place-items:center; background:#110F16; color:#F6F3F0; font-family:system-ui,-apple-system,sans-serif; padding:24px; }
    .card { width:100%; max-width:360px; padding:32px 28px; border:1px solid rgba(244,239,248,0.14); border-radius:4px; background:#17141F; }
    .kicker { font-size:11px; letter-spacing:0.14em; text-transform:uppercase; color:#B79AD6; margin-bottom:8px; }
    h1 { font-family:Georgia,serif; font-weight:500; font-size:28px; margin:0 0 10px; }
    p { font-size:13.5px; color:rgba(246,243,240,0.72); line-height:1.55; margin:0 0 22px; }
    .btn { display:block; text-align:center; padding:12px 16px; border-radius:3px; font-size:13.5px; font-weight:600; text-decoration:none; margin-bottom:10px; }
    .primary { background:#B79AD6; color:#16111F; }
    .secondary { border:1px solid rgba(244,239,248,0.25); color:#F6F3F0; }
  </style>
</head>
<body>
  <div class="card">
    <div class="kicker">Editorial CMS</div>
    <h1>Allie Dakessian</h1>
    <p>Sign in with an authorized account to publish site edits.</p>
    ${buttons || '<p>No identity providers configured yet. Set GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET.</p>'}
  </div>
</body>
</html>`);
}

/* ======================== GOOGLE OAUTH 2.0 ======================== */

function startGoogleLogin(url, env) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return errorPage(500, 'Google OAuth is not configured on this Worker.');
  }
  const state = randomState();
  const redirectUri = `${url.origin}/callback/google`;
  const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  authUrl.searchParams.set('client_id', env.GOOGLE_CLIENT_ID);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('scope', 'openid email profile');
  authUrl.searchParams.set('prompt', 'select_account');
  authUrl.searchParams.set('state', state);

  return new Response(null, {
    status: 302,
    headers: {
      Location: authUrl.toString(),
      'Set-Cookie': makeStateCookie(state),
    },
  });
}

async function handleGoogleCallback(request, url, env) {
  const err = url.searchParams.get('error');
  if (err) return errorPage(401, `Google sign-in canceled or failed: ${err}`);

  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  if (!code || !verifyStateCookie(request, state)) {
    return errorPage(400, 'Invalid or expired sign-in state. Please close this window and try again.');
  }

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: `${url.origin}/callback/google`,
      grant_type: 'authorization_code',
    }),
  });
  const tokenData = await tokenRes.json();
  if (!tokenRes.ok || !tokenData.access_token) {
    return errorPage(401, 'Failed to exchange Google authorization code.');
  }

  const userRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
    headers: { Authorization: `Bearer ${tokenData.access_token}` },
  });
  const user = await userRes.json();
  const email = (user.email || '').trim().toLowerCase();

  if (!user.email_verified || !isEmailAllowed(email, env)) {
    return errorPage(403, `The account "${email || 'unknown'}" is not authorized to edit this site.`);
  }

  try {
    const ghToken = await mintGitHubInstallationToken(env);
    return renderCmsSuccess(ghToken, env);
  } catch (e) {
    return errorPage(500, `Authorized as ${email}, but failed to mint GitHub App token: ${e.message}`);
  }
}

/* ======================== OPTIONAL GITHUB OAUTH ======================== */

function startGithubLogin(url, env) {
  if (!env.GITHUB_OAUTH_CLIENT_ID || !env.GITHUB_OAUTH_CLIENT_SECRET) {
    return errorPage(500, 'GitHub OAuth is not configured on this Worker.');
  }
  const state = randomState();
  const authUrl = new URL('https://github.com/login/oauth/authorize');
  authUrl.searchParams.set('client_id', env.GITHUB_OAUTH_CLIENT_ID);
  authUrl.searchParams.set('redirect_uri', `${url.origin}/callback/github`);
  authUrl.searchParams.set('scope', 'user:email');
  authUrl.searchParams.set('state', state);

  return new Response(null, {
    status: 302,
    headers: {
      Location: authUrl.toString(),
      'Set-Cookie': makeStateCookie(state),
    },
  });
}

async function handleGithubCallback(request, url, env) {
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  if (!code || !verifyStateCookie(request, state)) {
    return errorPage(400, 'Invalid or expired sign-in state.');
  }

  const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id: env.GITHUB_OAUTH_CLIENT_ID,
      client_secret: env.GITHUB_OAUTH_CLIENT_SECRET,
      code,
    }),
  });
  const tokenData = await tokenRes.json();
  if (!tokenData.access_token) {
    return errorPage(401, 'Failed to exchange GitHub authorization code.');
  }

  const emailsRes = await fetch('https://api.github.com/user/emails', {
    headers: {
      Authorization: `Bearer ${tokenData.access_token}`,
      'User-Agent': 'allie-cms-auth-worker',
      Accept: 'application/vnd.github+json',
    },
  });
  const emails = await emailsRes.json();
  const matched = Array.isArray(emails)
    ? emails.find((e) => e.verified && isEmailAllowed((e.email || '').toLowerCase(), env))
    : null;

  if (!matched) {
    return errorPage(403, 'None of your verified GitHub emails are authorized to edit this site.');
  }

  try {
    const ghToken = await mintGitHubInstallationToken(env);
    return renderCmsSuccess(ghToken, env);
  } catch (e) {
    return errorPage(500, `Failed to mint GitHub App token: ${e.message}`);
  }
}

/* ======================== GITHUB APP SHORT-LIVED TOKEN ======================== */

async function mintGitHubInstallationToken(env) {
  const appId = env.GITHUB_APP_ID;
  const installationId = env.GITHUB_APP_INSTALLATION_ID;
  const pem = env.GITHUB_APP_PRIVATE_KEY;
  const repoName = env.GITHUB_REPO_NAME || 'allie-dakkessian';

  if (!appId || !installationId || !pem) {
    throw new Error('Missing GITHUB_APP_ID, GITHUB_APP_INSTALLATION_ID, or GITHUB_APP_PRIVATE_KEY secret.');
  }

  const jwt = await createGitHubAppJwt(appId, pem);
  const res = await fetch(
    `https://api.github.com/app/installations/${installationId}/access_tokens`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'allie-cms-auth-worker',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        repositories: [repoName],
        permissions: { contents: 'write' },
      }),
    }
  );

  const data = await res.json();
  if (!res.ok || !data.token) {
    throw new Error(data.message || `GitHub API returned ${res.status}`);
  }
  return data.token;
}

async function createGitHubAppJwt(appId, pem) {
  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = base64UrlEncode(JSON.stringify({ iat: now - 60, exp: now + 540, iss: String(appId) }));
  const signingInput = `${header}.${payload}`;

  const key = await importRsaPrivateKey(pem);
  const sig = await crypto.subtle.sign(
    { name: 'RSASSA-PKCS1-v1_5' },
    key,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${base64UrlEncodeBytes(new Uint8Array(sig))}`;
}

/**
 * Accepts BOTH PKCS#1 ("BEGIN RSA PRIVATE KEY" — GitHub App default)
 * and PKCS#8 ("BEGIN PRIVATE KEY") PEM strings natively in Web Crypto.
 */
async function importRsaPrivateKey(pem) {
  const normalized = pem.replace(/\\n/g, '\n').trim();
  const isPkcs1 = normalized.includes('BEGIN RSA PRIVATE KEY');
  const b64 = normalized
    .replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, '');
  let der = base64Decode(b64);
  if (isPkcs1) {
    der = wrapPkcs1InPkcs8(der);
  }
  return crypto.subtle.importKey(
    'pkcs8',
    der.buffer,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
}

function wrapPkcs1InPkcs8(pkcs1) {
  // ASN.1 PKCS#8 PrivateKeyInfo wrapper for rsaEncryption (OID 1.2.840.113549.1.1.1)
  const algId = new Uint8Array([
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00,
  ]);
  const version = new Uint8Array([0x02, 0x01, 0x00]);
  const privOctet = asn1Wrap(0x04, pkcs1);
  const body = concatBytes(version, algId, privOctet);
  return asn1Wrap(0x30, body);
}

function asn1Wrap(tag, content) {
  const len = content.length;
  let lenBytes;
  if (len < 128) {
    lenBytes = new Uint8Array([len]);
  } else if (len < 256) {
    lenBytes = new Uint8Array([0x81, len]);
  } else {
    lenBytes = new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
  }
  return concatBytes(new Uint8Array([tag]), lenBytes, content);
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

/* ======================== SVELTIA CMS HANDSHAKE ======================== */

function renderCmsSuccess(token, env) {
  const allowedOrigins = (env.ALLOWED_ORIGINS || 'https://kenotron.github.io')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const payload = JSON.stringify({ token, provider: 'github' });

  return html(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8" /><title>Signing in…</title></head>
<body style="background:#110F16;color:#F6F3F0;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;">
  <p>Completing sign-in…</p>
  <script>
    (function () {
      var allowed = ${JSON.stringify(allowedOrigins)};
      var message = 'authorization:github:success:' + ${JSON.stringify(payload)};
      function onMessage(e) {
        if (allowed.indexOf(e.origin) === -1) return;
        window.removeEventListener('message', onMessage, false);
        window.opener.postMessage(message, e.origin);
        window.close();
      }
      window.addEventListener('message', onMessage, false);
      window.opener.postMessage('authorizing:github', '*');
    })();
  </script>
</body>
</html>`, {
    'Set-Cookie': 'cms_state=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax',
  });
}

/* ======================== HELPERS ======================== */

function isEmailAllowed(email, env) {
  if (!email) return false;
  const list = (env.ALLOWED_EMAILS || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return list.includes(email);
}

function randomState() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return base64UrlEncodeBytes(bytes);
}

function makeStateCookie(state) {
  return `cms_state=${state}; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax`;
}

function verifyStateCookie(request, state) {
  if (!state) return false;
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(/(?:^|;\s*)cms_state=([^;]+)/);
  return Boolean(match && match[1] === state);
}

function base64Decode(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function base64UrlEncode(str) {
  return base64UrlEncodeBytes(new TextEncoder().encode(str));
}

function base64UrlEncodeBytes(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function html(body, extraHeaders = {}, status = 200) {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

function errorPage(status, msg) {
  return html(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>Sign-in Error</title></head>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#110F16;color:#F6F3F0;font-family:system-ui,sans-serif;padding:24px;">
  <div style="max-width:380px;padding:28px;border:1px solid rgba(244,239,248,0.16);border-radius:4px;background:#17141F;">
    <div style="font-size:11px;letter-spacing:0.14em;text-transform:uppercase;color:#B79AD6;margin-bottom:8px;">Access Denied (${status})</div>
    <p style="font-size:14px;line-height:1.6;margin:0;">${msg.replace(/[<>&]/g, '')}</p>
  </div>
</body>
</html>`, {}, status);
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}
