/**
 * Cloudflare Zero Trust Access -> Short-Lived GitHub App Token Worker for Sveltia CMS
 *
 * Primary Mode (Cloudflare Zero Trust Access — Option A):
 *   1. Cloudflare Access protects https://allie-cms-auth.ken-14d.workers.dev (One-Time Email PIN,
 *      Google, GitHub, Microsoft, etc. — managed cleanly in one.dash.cloudflare.com).
 *   2. Sveltia CMS opens GET /auth in a popup; Access authenticates the user and attaches
 *      the signed `Cf-Access-Jwt-Assertion` header.
 *   3. This Worker cryptographically verifies the RS256 JWT against Cloudflare's JWKS certs
 *      (pinned to CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD), checks the verified email against
 *      ALLOWED_EMAILS, mints a 1-hour GitHub App token scoped ONLY to kenotron/allie-dakkessian,
 *      and completes the Sveltia CMS postMessage handshake.
 */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (path === '/health') {
      return json({
        ok: true,
        mode: env.CF_ACCESS_TEAM_DOMAIN && env.CF_ACCESS_AUD ? 'cloudflare-access' : 'unconfigured',
        cfAccessConfigured: Boolean(env.CF_ACCESS_TEAM_DOMAIN && env.CF_ACCESS_AUD),
        githubAppConfigured: Boolean(env.GITHUB_APP_ID && env.GITHUB_APP_INSTALLATION_ID && env.GITHUB_APP_PRIVATE_KEY),
        repo: `${env.GITHUB_REPO_OWNER}/${env.GITHUB_REPO_NAME}`,
      });
    }

    if (path === '/' || path === '/auth') {
      return handleCloudflareAccessAuth(request, env);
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
      'Cloudflare Access is not configured on this Worker yet. Set CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD in auth-worker/wrangler.toml (or Cloudflare Secrets) and redeploy.'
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
    const ghToken = await mintGitHubInstallationToken(env);
    return renderCmsSuccess(ghToken, env);
  } catch (err) {
    return errorPage(500, `Authenticated as ${email}, but failed to mint GitHub App token: ${err.message}`);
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

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}
