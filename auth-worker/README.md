# Multi-IdP Zero-PAT Auth Worker (`allie-cms-auth`)

Lets authorized editors sign in to Sveltia CMS (`/admin/`) with **Google (Gmail)** (and optionally GitHub) without any Personal Access Tokens. Every authorized login mints a short-lived (1-hour) GitHub App token scoped *only* to `kenotron/allie-dakkessian`.

Currently allowlisted in `wrangler.toml`:
- `gizzar@gmail.com` *(add Allie's Gmail comma-separated whenever ready)*

---

## 5-Minute Setup

### 1. Deploy the Worker first (to get your Worker URL)
```bash
cd auth-worker
npm install
npx wrangler login
npx wrangler deploy
```
Note your deployed URL, e.g. `https://allie-cms-auth.<your-subdomain>.workers.dev`.

### 2. Create a Google OAuth Client (for Gmail sign-in)
1. Open [Google Cloud Console → Credentials](https://console.cloud.google.com/apis/credentials) → **Create Credentials → OAuth client ID → Web application**.
2. Add **Authorized redirect URI**:
   ```text
   https://allie-cms-auth.<your-subdomain>.workers.dev/callback/google
   ```
3. Store the secrets in Cloudflare:
   ```bash
   npx wrangler secret put GOOGLE_CLIENT_ID
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   ```

### 3. Create a Repo-Scoped GitHub App (Zero PATs, 1-Hour Expiring Tokens)
1. Open [GitHub → Settings → Developer settings → GitHub Apps → New GitHub App](https://github.com/settings/apps/new):
   - **Name:** `allie-dakkessian-cms`
   - **Homepage URL:** `https://kenotron.github.io/allie-dakkessian/`
   - **Webhook:** Uncheck *Active*
   - **Repository permissions:** `Contents` → **Read and write** (nothing else)
   - **Where can this GitHub App be installed?** *Only on this account*
2. Click **Create GitHub App**, note the **App ID**, and click **Generate a private key** (downloads a `.pem` file).
3. Click **Install App** (left sidebar) → install on **`kenotron/allie-dakkessian` ONLY**. Grab the **Installation ID** from the resulting URL (`.../settings/installations/<INSTALLATION_ID>`).
4. Store the 3 secrets in Cloudflare:
   ```bash
   npx wrangler secret put GITHUB_APP_ID
   npx wrangler secret put GITHUB_APP_INSTALLATION_ID
   npx wrangler secret put GITHUB_APP_PRIVATE_KEY < path/to/your-app.private-key.pem
   ```

### 4. Connect Sveltia CMS (`public/admin/config.yml`)
Set `base_url` in `public/admin/config.yml` to your Worker URL and push to `main`:
```yaml
backend:
  name: github
  repo: kenotron/allie-dakkessian
  branch: main
  auth_methods: [oauth]
  base_url: https://allie-cms-auth.<your-subdomain>.workers.dev
```

### Optional: Add GitHub as a Second IdP
If you also want a "Continue with GitHub" button alongside Google, add `GITHUB_OAUTH_CLIENT_ID` and `GITHUB_OAUTH_CLIENT_SECRET` via `wrangler secret put` (callback `/callback/github`). Adding Allie later is just editing `ALLOWED_EMAILS = "gizzar@gmail.com,allie@gmail.com"` in `wrangler.toml` and running `npm run deploy`.
