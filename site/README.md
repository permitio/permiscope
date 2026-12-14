# Permiscope website

The marketing site and documentation for Permit Permiscope, built with [Astro](https://astro.build) and [Starlight](https://starlight.astro.build).

| Path | What it is |
|---|---|
| `/` | Landing page (`src/pages/index.astro`) |
| `/docs/` | Documentation (`src/content/docs/docs/`) |

## Develop

Requires Node.js 22.23.4 or later (Astro 7's minimum); CI builds with the version in `.node-version`. Package versions are exact, and `.npmrc` keeps packages' install scripts from running. The data sync needs Python, and 3.12 matches CI: the generated CLI reference embeds argparse help, whose layout varies between Python versions.

```bash
cd site
npm ci
npm run dev        # http://localhost:4321
```

## Data comes from the engine

Rule text, CLI help, library coverage, sample terminal output, the Goldfish brief, benchmark numbers, and the changelog are generated from the Python engine by `scripts/export_data.py`. Never edit them by hand:

- `src/data/*.json`
- `src/content/docs/docs/reference/rules/*.md`
- `src/content/docs/docs/project/changelog.md`

```bash
npm run sync         # regenerate after changing the engine, rules, examples, reports, or CHANGELOG.md
npm run sync:check   # exit 1 if the committed data is stale (CI runs this)
```

## Build

```bash
npm run build                                  # served from the domain root
BASE_PATH=/permiscope npm run build            # served from a sub-path
SITE_URL=https://docs.example.com npm run build
```

`SITE_URL` sets canonical URLs, the sitemap, and the social image URL. On Vercel it defaults to the project's production domain; elsewhere it defaults to `https://permiscope.permit.io`.

`npm run build` writes static files to `dist/`, then `scripts/check-links.mjs` checks every internal link and `#anchor` in the output, and that each one includes the base path. Use `href()` from `src/lib/links.ts` for internal links in `.astro` files and MDX component props. Plain Markdown links such as `[CLI](/docs/reference/cli/)` get the base path automatically from `src/plugins/base-links.mjs`.

## Graphics

The README banner and diagram, the social images, the app icons, and the product screenshots are rendered with headless Chrome from HTML in `scripts/graphics/` and from the sample report:

```bash
npm run sync                     # regenerate public/samples/permiscope-report.html first if the engine changed
npm run graphics                 # everything; set CHROME=/path/to/chrome to override google-chrome
npm run graphics -- banner og    # only jobs whose names start with these prefixes
```

| Output | Source |
|---|---|
| `../assets/readme/banner-{dark,light}.png`, `how-it-works-{dark,light}.png` | `scripts/graphics/banner.html`, `how-it-works.html` |
| `../assets/screens/report-*.png` | `public/samples/permiscope-report.html` |
| `public/og.png`, `../assets/brand/social-preview.png` | `scripts/graphics/social.html` |
| `public/apple-touch-icon.png`, `icon-192.png`, `icon-512.png` | `../assets/brand/permiscope-icon.svg` |

The landing page imports the screenshots from `../assets/screens/`, so Astro serves them as AVIF and WebP. The logo files and colours are described in [`../assets/brand/`](../assets/brand/README.md).

## Deploy

The site is hosted on Vercel. `vercel.json` holds the build settings, trailing-slash redirects, security headers, and long-lived caching for hashed assets. To set up the project:

1. Give Vercel's GitHub App access to this repository (GitHub organization settings → GitHub Apps → Vercel → Repository access).
2. Import the repository in Vercel and set **Root Directory** to `site`. Keep **Include files outside the root directory** enabled: the landing page imports screenshots from `../assets/`.

Pushes to `main` then deploy to production, and every pull request gets a preview URL. The `build` job in `.github/workflows/ci.yml` checks the data sync and links on every pull request, at the root and under a sub-path.

The security headers in `vercel.json` include a Content-Security-Policy that allows only the site's own files. Scripts and styles stay `'unsafe-inline'` because Astro and Starlight inline theirs; the sample report narrows that with the policy in its own markup. Another host needs the same headers.

The output in `dist/` is fully static, so any static host works. Set `SITE_URL`, and `BASE_PATH` if the site is not at the domain root.

## Writing

- Call the product **Permiscope** in running text. Use **Permit Permiscope** in titles, page headers, and the logo. Plugin and marketplace listings keep **Permiscope by Permit.io** until the name is final.
- Never claim compliance or certification.
- Keep real-world dogfood results aggregate-only. Findings on third-party codebases are unverified candidates.
