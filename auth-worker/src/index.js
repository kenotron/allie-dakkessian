/**
 * Cloudflare Zero Trust Access -> Authenticated GitHub API Proxy for Sveltia CMS
 *
 * Flow:
 *   1. Cloudflare Zero Trust Access protects https://allie-cms-auth.ken-14d.workers.dev/auth
 *      (One-Time Email PIN, Google, GitHub, Microsoft, etc. via Cloudflare Access).
 *   2. Sveltia CMS opens GET /auth in a popup; Access authenticates the editor and attaches
 *      the signed `Cf-Access-Jwt-Assertion` header.
 *   3. This Worker cryptographically verifies the RS256 Access JWT against Cloudflare's JWKS
 *      certs (pinned to CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD), checks the verified email
 *      against ALLOWED_EMAILS, verifies GitHub App minting works, and returns a 12-hour
 *      HMAC-signed editorial session token via Sveltia's postMessage handshake.
 *   4. Sveltia CMS sends REST (/api/v3/*) and GraphQL (/api/graphql) requests to this Worker.
 *      This Worker verifies the signed session token, serves the editor's verified email on
 *      GET /api/v3/user (which GitHub App installation tokens cannot call directly), ensures
 *      repository write permissions metadata is present, and proxies repo-scoped requests
 *      to GitHub using an auto-refreshing short-lived GitHub App installation token.
 */

let cachedGhToken = null;
let cachedGhTokenExpiresAt = 0;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (request.method === 'OPTIONS' && (path.startsWith('/api/') || path === '/api')) {
      return handleCorsPreflight(request, env);
    }

    if (path === '/health') {
      return json({
        ok: true,
        mode: env.CF_ACCESS_TEAM_DOMAIN && env.CF_ACCESS_AUD ? 'cloudflare-access' : 'unconfigured',
        cfAccessConfigured: Boolean(env.CF_ACCESS_TEAM_DOMAIN && env.CF_ACCESS_AUD),
        githubAppConfigured: Boolean(env.GITHUB_APP_ID && env.GITHUB_APP_INSTALLATION_ID && env.GITHUB_APP_PRIVATE_KEY),
        apiProxyEnabled: true,
        repo: `${env.GITHUB_REPO_OWNER}/${env.GITHUB_REPO_NAME}`,
      });
    }

    if (path === '/' || path === '/auth') {
      return handleCloudflareAccessAuth(request, env);
    }

    if (path === '/api/graphql' || path.startsWith('/api/v3/')) {
      return handleGitHubProxy(request, env, url, path);
    }

    return new Response('Not found', { status: 404 });
  },
};

/* ======================== CLOUDFLARE ACCESS AUTH ======================== */

async function handleCloudflareAccessAuth(request, env) {
  const teamDomain = (env.CF_ACCESS_TEAM_DOMAIN || '').trim().replace(/^https?:\/\//, '').replace(/\/+$/, '');
  const expectedAud = (env.CF_ACCESS_AUD || '').trim();

  if (!teamDomain || !expectedAud) {
    return errorPage(
      500,
      'Cloudflare Access is not configured on this Worker yet. Set CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD and redeploy.'
    );
  }

  const assertion = getAccessJwt(request);
  if (!assertion) {
    return errorPage(
      401,
      'Missing Cloudflare Access identity token. Make sure Cloudflare Zero Trust Access is protecting this Worker URL.'
    );
  }

  let payload;
  try {
    payload = await verifyCloudflareAccessJwt(assertion, teamDomain, expectedAud);
  } catch (err) {
    return errorPage(401, `Invalid Cloudflare Access token: ${err.message}`);
  }

  const email = (payload.email || '').trim().toLowerCase();
  if (!isEmailAllowed(email, env)) {
    return errorPage(403, `The account "${email || 'unknown'}" is not on the editorial allowlist.`);
  }

  try {
    // Verify the GitHub App credentials work before completing sign-in.
    await getGitHubInstallationToken(env);
    const sessionToken = await createSessionToken(email, env);
    const reqUrl = new URL(request.url);
    const adminUrl = (env.ADMIN_URL || 'https://kenotron.github.io/allie-dakkessian/admin/').trim();
    if (reqUrl.searchParams.get('return_to') === 'admin') {
      return new Response(null, {
        status: 302,
        headers: {
          Location: `${adminUrl}#access_token=${encodeURIComponent(sessionToken)}`,
          'Cache-Control': 'no-store',
        },
      });
    }
    return renderCmsSuccess(sessionToken, env, adminUrl);
  } catch (err) {
    return errorPage(500, `Authenticated as ${email}, but failed to initialize GitHub App session: ${err.message}`);
  }
}

function getAccessJwt(request) {
  const header = request.headers.get('Cf-Access-Jwt-Assertion');
  if (header) return header.trim();

  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

async function verifyCloudflareAccessJwt(token, teamDomain, expectedAud) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed JWT');

  const header = JSON.parse(base64UrlDecodeString(parts[0]));
  const payload = JSON.parse(base64UrlDecodeString(parts[1]));
  const signature = base64UrlDecodeBytes(parts[2]);

  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported JWT algorithm');
  }

  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= now) {
    throw new Error('Token expired');
  }
  if (typeof payload.nbf === 'number' && payload.nbf > now + 60) {
    throw new Error('Token not yet valid');
  }

  const expectedIss = `https://${teamDomain}`;
  if (payload.iss !== expectedIss) {
    throw new Error('Issuer mismatch');
  }

  const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audList.includes(expectedAud)) {
    throw new Error('Audience mismatch');
  }

  const certsRes = await fetch(`https://${teamDomain}/cdn-cgi/access/certs`, {
    cf: { cacheTtl: 300, cacheEverything: true },
  });
  if (!certsRes.ok) {
    throw new Error(`Could not fetch Cloudflare Access certs (${certsRes.status})`);
  }
  const jwks = await certsRes.json();
  const jwk = (jwks.keys || []).find((k) => k.kid === header.kid);
  if (!jwk) {
    throw new Error('Signing key not found in Cloudflare Access JWKS');
  }

  const pubKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );

  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const valid = await crypto.subtle.verify(
    { name: 'RSASSA-PKCS1-v1_5' },
    pubKey,
    signature,
    signingInput
  );
  if (!valid) {
    throw new Error('Invalid JWT signature');
  }

  return payload;
}

/* ======================== SIGNED EDITORIAL SESSION TOKEN ======================== */

async function getSessionHmacKey(env) {
  const secretSource = env.SESSION_SECRET || env.GITHUB_APP_PRIVATE_KEY;
  if (!secretSource) throw new Error('Missing key material for session signing');
  const hash = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(`allie-cms-session-v1:${secretSource}`)
  );
  return crypto.subtle.importKey(
    'raw',
    hash,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

async function createSessionToken(email, env) {
  const now = Math.floor(Date.now() / 1000);
  const payload = base64UrlEncode(JSON.stringify({
    email,
    iat: now,
    exp: now + 12 * 3600,
  }));
  const key = await getSessionHmacKey(env);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return `acms.${payload}.${base64UrlEncodeBytes(new Uint8Array(sig))}`;
}

async function verifySessionToken(rawHeader, env) {
  if (!rawHeader) return null;
  const match = rawHeader.trim().match(/^(?:token|bearer)\s+(.+)$/i);
  if (!match) return null;
  const token = match[1].trim();
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'acms') return null;

  const [, payloadB64, sigB64] = parts;
  const key = await getSessionHmacKey(env);
  const valid = await crypto.subtle.verify(
    'HMAC',
    key,
    base64UrlDecodeBytes(sigB64),
    new TextEncoder().encode(payloadB64)
  );
  if (!valid) return null;

  const payload = JSON.parse(base64UrlDecodeString(payloadB64));
  const now = Math.floor(Date.now() / 1000);
  if (!payload.email || typeof payload.exp !== 'number' || payload.exp <= now) {
    return null;
  }
  const email = String(payload.email).trim().toLowerCase();
  if (!isEmailAllowed(email, env)) return null;
  return { email, exp: payload.exp };
}

/* ======================== AUTHENTICATED GITHUB API PROXY ======================== */

async function handleGitHubProxy(request, env, url, path) {
  const cors = buildCorsHeaders(request, env);
  const session = await verifySessionToken(request.headers.get('Authorization'), env);
  if (!session) {
    return json({ message: 'Bad credentials' }, 401, cors);
  }

  const owner = (env.GITHUB_REPO_OWNER || 'kenotron').trim();
  const repo = (env.GITHUB_REPO_NAME || 'allie-dakkessian').trim();
  const repoPathPrefix = `/api/v3/repos/${owner}/${repo}`;

  // 1. Synthetic /user endpoint (GitHub App installation tokens cannot call GET /user)
  if (path === '/api/v3/user' && request.method === 'GET') {
    const login = session.email.split('@')[0].replace(/[^a-zA-Z0-9-]/g, '-') || 'editor';
    return json({
      id: hashEmailToId(session.email),
      login,
      name: session.email,
      email: session.email,
      avatar_url: '',
      html_url: `https://github.com/${owner}/${repo}`,
      type: 'User',
    }, 200, cors);
  }

  if (path === '/api/v3/user/emails' && request.method === 'GET') {
    return json([{ email: session.email, primary: true, verified: true }], 200, cors);
  }

  if (path === '/api/v3/user/repository_invitations' && request.method === 'GET') {
    return json([], 200, cors);
  }

  // 2. GraphQL proxy (strictly authenticated + token is hard-scoped by GitHub to target repo)
  if (path === '/api/graphql' && request.method === 'POST') {
    const bodyText = await request.text();
    const ghRes = await proxyToGitHub('https://api.github.com/graphql', {
      method: 'POST',
      accept: request.headers.get('Accept') || 'application/json',
      contentType: request.headers.get('Content-Type') || 'application/json',
      body: bodyText,
    }, env);
    return wrapProxyResponse(ghRes, cors);
  }

  // 3. REST proxy — strictly restricted to the single configured repository
  if (path === repoPathPrefix || path.startsWith(`${repoPathPrefix}/`)) {
    const ghSubpath = path.slice('/api/v3'.length);
    const targetUrl = `https://api.github.com${ghSubpath}${url.search}`;
    const hasBody = !['GET', 'HEAD'].includes(request.method.toUpperCase());
    const bodyBuf = hasBody ? await request.arrayBuffer() : undefined;

    const ghRes = await proxyToGitHub(targetUrl, {
      method: request.method,
      accept: request.headers.get('Accept') || 'application/vnd.github+json',
      contentType: request.headers.get('Content-Type'),
      ifNoneMatch: request.headers.get('If-None-Match'),
      body: bodyBuf,
    }, env);

    // GitHub App installation tokens return false/omitted `permissions` on GET /repos/{owner}/{repo};
    // Sveltia CMS checks `permissions.pull` and `permissions.push` to enable editing.
    if (path === repoPathPrefix && request.method === 'GET' && ghRes.ok) {
      const repoData = await ghRes.json();
      repoData.permissions = {
        admin: false,
        maintain: false,
        triage: true,
        ...(repoData.permissions || {}),
        pull: true,
        push: true,
      };
      return json(repoData, 200, cors);
    }

    return wrapProxyResponse(ghRes, cors);
  }

  return json({ message: 'Forbidden path for this editorial integration' }, 403, cors);
}

async function proxyToGitHub(targetUrl, opts, env, retried = false) {
  const ghToken = await getGitHubInstallationToken(env, retried);
  const headers = {
    Authorization: `Bearer ${ghToken}`,
    Accept: opts.accept || 'application/vnd.github+json',
    'User-Agent': 'allie-cms-auth-worker',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (opts.contentType) headers['Content-Type'] = opts.contentType;
  if (opts.ifNoneMatch) headers['If-None-Match'] = opts.ifNoneMatch;

  const res = await fetch(targetUrl, {
    method: opts.method || 'GET',
    headers,
    body: opts.body,
  });

  if (res.status === 401 && !retried) {
    cachedGhToken = null;
    cachedGhTokenExpiresAt = 0;
    return proxyToGitHub(targetUrl, opts, env, true);
  }
  return res;
}

function wrapProxyResponse(ghRes, corsHeaders) {
  const outHeaders = new Headers(corsHeaders);
  const passthrough = [
    'content-type',
    'etag',
    'x-ratelimit-remaining',
    'x-ratelimit-reset',
    'retry-after',
    'cache-control',
  ];
  for (const h of passthrough) {
    const v = ghRes.headers.get(h);
    if (v) outHeaders.set(h, v);
  }
  if (ghRes.status === 304 || ghRes.status === 204) {
    return new Response(null, { status: ghRes.status, headers: outHeaders });
  }
  return new Response(ghRes.body, { status: ghRes.status, headers: outHeaders });
}

function getAllowedOrigins(env) {
  return (env.ALLOWED_ORIGINS || 'https://kenotron.github.io')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function buildCorsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = getAllowedOrigins(env);
  const headers = {
    Vary: 'Origin',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept, If-None-Match, X-GitHub-Api-Version',
    'Access-Control-Expose-Headers': 'ETag, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After',
    'Access-Control-Max-Age': '86400',
  };
  if (allowed.includes(origin)) {
    headers['Access-Control-Allow-Origin'] = origin;
  }
  return headers;
}

function handleCorsPreflight(request, env) {
  return new Response(null, { status: 204, headers: buildCorsHeaders(request, env) });
}

function hashEmailToId(email) {
  let hash = 5381;
  for (let i = 0; i < email.length; i++) {
    hash = ((hash << 5) + hash + email.charCodeAt(i)) | 0;
  }
  return Math.abs(hash) || 1;
}

/* ======================== GITHUB APP SHORT-LIVED TOKEN ======================== */

async function getGitHubInstallationToken(env, forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedGhToken && now < cachedGhTokenExpiresAt - 5 * 60 * 1000) {
    return cachedGhToken;
  }
  const { token, expiresAt } = await mintGitHubInstallationToken(env);
  cachedGhToken = token;
  cachedGhTokenExpiresAt = expiresAt;
  return token;
}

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
  const expiresAt = data.expires_at ? Date.parse(data.expires_at) : Date.now() + 50 * 60 * 1000;
  return { token: data.token, expiresAt };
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

function renderCmsSuccess(token, env, adminUrl) {
  const allowedOrigins = getAllowedOrigins(env);
  const payload = JSON.stringify({ token, provider: 'github' });
  const fallbackRedirect = `${adminUrl || 'https://kenotron.github.io/allie-dakkessian/admin/'}#access_token=${encodeURIComponent(token)}`;

  return html(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8" /><title>Signing in…</title></head>
<body style="background:#110F16;color:#F6F3F0;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;">
  <p>Opening Editorial Studio…</p>
  <script>
    (function () {
      if (!window.opener) {
        window.location.replace(${JSON.stringify(fallbackRedirect)});
        return;
      }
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
</html>`);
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

function base64Decode(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function base64UrlDecodeBytes(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return base64Decode(padded);
}

function base64UrlDecodeString(str) {
  return new TextDecoder().decode(base64UrlDecodeBytes(str));
}

function base64UrlEncode(str) {
  return base64UrlEncodeBytes(new TextEncoder().encode(str));
}

function base64UrlEncodeBytes(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function html(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function errorPage(status, msg) {
  return html(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>Sign-in Error</title></head>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#110F16;color:#F6F3F0;font-family:system-ui,sans-serif;padding:24px;">
  <div style="max-width:400px;padding:28px;border:1px solid rgba(244,239,248,0.16);border-radius:4px;background:#17141F;">
    <div style="font-size:11px;letter-spacing:0.14em;text-transform:uppercase;color:#B79AD6;margin-bottom:8px;">Editorial CMS Auth (${status})</div>
    <p style="font-size:14px;line-height:1.6;margin:0;">${msg.replace(/[<>&]/g, '')}</p>
  </div>
</body>
</html>`, status);
}

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...extraHeaders },
  });
}
