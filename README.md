# Allie Dakessian — Author Website

Editorial author site built with **Astro**, **Sveltia CMS**, and **GitHub Pages** (`$0/month` hosting).

- **Live Site:** https://kenotron.github.io/allie-dakkessian/
- **Editorial CMS Admin UI:** https://kenotron.github.io/allie-dakkessian/admin/

---

## Editing Content (Sveltia CMS)

All site copy, books, excerpts, *Writing Elsewhere* entries, studio illustrations, forthcoming projects, and Washington signing dates live in `src/content/` and are editable through the visual CMS at `/admin/`.

### Publishing Flow (CI/CD)
1. Open **`/admin/`** (or click **Editorial CMS** in the site footer).
2. Edit or add a Book, Writing Elsewhere entry, Art Plate, Forthcoming project, Signing, or Bio update and click **Publish**.
3. Sveltia CMS commits the change straight to `main`.
4. GitHub Actions (`.github/workflows/deploy.yml`) automatically builds Astro and deploys the updated static site to GitHub Pages (~35–60 seconds).

### Signing In to `/admin/`
Sveltia CMS supports three zero-cost login methods:
1. **Immediate (No Server Needed):** Click **Sign in with Token** in Sveltia CMS and paste a GitHub Fine-Grained Personal Access Token scoped to `kenotron/allie-dakkessian` (`Contents: Read & Write`).
2. **1-Click “Sign in with GitHub” OAuth (Recommended for Allie):**
   - Deploy [`sveltia/sveltia-cms-auth`](https://github.com/sveltia/sveltia-cms-auth) to a free Cloudflare Worker.
   - Create a GitHub OAuth App with callback `https://<your-worker>.workers.dev/callback`.
   - Uncomment `base_url:` in `public/admin/config.yml` and push to `main`.
3. **Local Folder Editing:** In Chrome/Edge, click **Work with Local Repository** while running `npm run dev`.

---

## Local Development

```bash
npm install
npm run dev
```

## Switching to a Custom Domain (`alliedakessian.com`)
1. Add `alliedakessian.com` under **Settings → Pages → Custom domain** (and add a `public/CNAME` file).
2. Update `.github/workflows/deploy.yml` env vars to `SITE_URL: https://alliedakessian.com` and `BASE_PATH: /`, plus `site_url` / `display_url` in `public/admin/config.yml`.
