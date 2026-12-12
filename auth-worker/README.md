# Cloudflare Zero Trust Access Auth Worker (`allie-cms-auth`)

Zero-PAT, Zero-Google-Project authentication for Sveltia CMS (`/admin/`):
- **Cloudflare Zero Trust Access** (Free for up to 50 users) handles login via **One-Time Email PIN** (works for Gmail, Outlook, iCloud, or custom domains) plus any IdPs you toggle on later in Cloudflare (Google, GitHub, Microsoft).
- **This Worker** cryptographically verifies Cloudflare’s `Cf-Access-Jwt-Assertion` (RS256 against your team’s JWKS), checks `ALLOWED_EMAILS` (`gizzar@gmail.com`), and mints a **1-hour GitHub App token** scoped solely to `kenotron/allie-dakkessian`.

Live Worker URL: `https://allie-cms-auth.ken-14d.workers.dev`

---

## Setup Checklist (~3 Minutes)

### 1. Protect the Worker with Cloudflare Zero Trust Access
1. Open [Cloudflare Zero Trust](https://one.dash.cloudflare.com/) *(free tier, no Google project needed)*.
2. Go to **Access → Applications → Add an application → Self-hosted**:
   - **Application name:** `Allie Dakessian CMS`
   - **Application domain:** `allie-cms-auth.ken-14d.workers.dev`
   - **Path:** `auth` *(protects `/auth`, leaving `/health` readable for diagnostics)*
3. Add an **Allow** policy:
   - **Include → Emails:** `gizzar@gmail.com` *(add Allie’s email whenever ready)*
   - **Authentication:** keep **One-time PIN** enabled (and optionally add GitHub/Google/Microsoft under *Settings → Authentication* anytime).
4. Save the application and copy two values shown on the Overview tab:
   - **Application Audience (AUD) Tag**
   - Your **Team Domain** (`<team>.cloudflareaccess.com` — found under *Settings → Custom Pages* or the Access login URL)

Set them on the Worker:
```bash
cd /home/ken/workspace/allie-site/auth-worker
npx wrangler secret put CF_ACCESS_TEAM_DOMAIN
npx wrangler secret put CF_ACCESS_AUD
```

### 2. Create a Repo-Scoped GitHub App (Zero PATs, 1-Hour Expiring Tokens)
1. Open [github.com/settings/apps/new](https://github.com/settings/apps/new):
   - **Name:** `allie-dakkessian-cms`
   - **Homepage URL:** `https://kenotron.github.io/allie-dakkessian/`
   - **Webhook:** Uncheck *Active*
   - **Repository permissions:** `Contents` → **Read and write**
   - **Where can this GitHub App be installed?** *Only on this account*
2. Click **Create GitHub App**, copy the **App ID**, and click **Generate a private key** (downloads a `.pem` file).
3. Click **Install App** → select **Only `kenotron/allie-dakkessian`** → copy the **Installation ID** from the URL (`.../settings/installations/<ID>`).
4. Upload the 3 secrets:
```bash
npx wrangler secret put GITHUB_APP_ID
npx wrangler secret put GITHUB_APP_INSTALLATION_ID
npx wrangler secret put GITHUB_APP_PRIVATE_KEY < /path/to/allie-dakkessian-cms.*.pem
```

### 3. Verify & Sign In
1. Check `https://allie-cms-auth.ken-14d.workers.dev/health` — both `cfAccessConfigured` and `githubAppConfigured` should read `true`.
2. Visit `https://kenotron.github.io/allie-dakkessian/admin/`, click sign-in, enter **`gizzar@gmail.com`**, paste the 6-digit Cloudflare PIN from your inbox, and you’re in!
