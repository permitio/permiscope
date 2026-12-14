# Permit Permiscope brand

Permiscope is Permit.io's open-source reviewer for authentication, authorization, and AI agent access. Its identity is a member of the Permit.io family: it uses Permit.io's orange and violet, and adds one idea of its own, **a check that looks around corners**.

## The mark

A periscope drawn as a P, in one orange stroke. The stem is the periscope's tube, and its foot kicks up into a checkmark. The bowl is the periscope's head, and its counter holds a violet lens. The check is the permission check; the periscope is Permiscope looking into code to see whether that check is really there; the P is for Permiscope.

It is one 8-unit stroke with round caps and joins on a 64-unit grid. Keep it that weight at every size, and never fill the counter. In one-colour versions the lens takes the stroke colour.

| File | Use |
|---|---|
| `permit-permiscope-logo-dark.svg` | Primary lockup, "Permit Permiscope", on dark backgrounds |
| `permit-permiscope-logo-light.svg` | Primary lockup on light backgrounds |
| `permit-permiscope-logo-white.svg` | One-colour lockup for violet or photographic backgrounds |
| `permiscope-logo-{dark,light,white}.svg` | Short lockup, "Permiscope", for Permit.io's own pages and tight spaces |
| `permiscope-mark-{dark,light,white}.svg` | Mark alone, 32 px and up |
| `permiscope-icon.svg`, `permiscope-icon.png` | App icon: the mark on a transparent square. Plugin listings and avatars |
| `permiscope-icon-ink.svg` | The mark on an ink tile, for listings that need a filled square |
| `social-preview.png` | 1280×640 GitHub social preview (repository settings, Social preview) |

The site favicon (`site/public/favicon.svg`) is the mark. It holds down to 16 px; below 24 px the lens is a hint, not a detail.

Use the primary lockup wherever the maker should be visible: the site header, README, slides, listings. Use the short lockup or the mark inside Permit.io's own pages. The wordmark is outlined, so the SVGs render the same everywhere without fonts.

Keep clear space around the logo of at least half the mark's height. Don't recolour the mark beyond the white version, stretch it, add effects, or fill the cut-out check.

## Naming

- **Permit Permiscope** in titles, page headers, the logo, and the first mention on a page.
- **Permiscope** in running text after that.
- **Permiscope by Permit.io** stays in plugin and marketplace listings until the name is final, because tests and manifests check it.

## Colour

Anchored on Permit.io's palette, read from permit.io's own styles on 2026-12-13.

| Name | Hex | Use |
|---|---|---|
| Ink | `#050816` | Dark page background (Permit.io's) |
| Ink raised | `#0A0E24` | Raised bands and panels |
| Ink surface | `#0D1129` | Cards, and text on light backgrounds |
| Violet | `#875CFF` | The lens, links, focus. Permit.io's primary |
| Violet 600 | `#6E45F5` | Buttons with white text (AA contrast) |
| Orange | `#FF8841` | The mark, and on a page, the thing Permiscope found: a framed line of code, a finding, severity "high" |
| Paper | `#F6F5FA` | Light backgrounds and the light docs theme |
| Text | `#EAEDF5` | Text on ink |

**Orange is the mark and the signal, not a decoration.** Outside the logo, use it once per screen, for the thing Permiscope found. Never use it for buttons, gradients, or backgrounds.

No gradients, glows, or gradient text. Surfaces separate by lightness and hairlines.

## Type

| Role | Face | Notes |
|---|---|---|
| Display | [Bricolage Grotesque](https://fonts.google.com/specimen/Bricolage+Grotesque) | Headlines and the wordmark, weight 700, tracked -0.02 to -0.04em |
| Body and UI | [Manrope](https://fonts.google.com/specimen/Manrope) | Permit.io's UI face. "Permit" in the lockup is Manrope 600 |
| Code | [IBM Plex Mono](https://www.ibm.com/plex/) | Code, file paths, rule ids, and commands only, never as a "technical" costume for labels |

All three are open source under the SIL Open Font License; the site serves them from `@fontsource` and links their licences from the [Credits and licenses](https://permiscope.permit.io/docs/project/credits/) page.

Labels are sentence case in the body face. No small capitals, tracked capitals, or eyebrows above headings.

## The framed line

On a page, four orange corner brackets frame the one line of code a finding cites: what the periscope sees. Use it once per screen at most, and only around something real, never around empty space or decoration.

## Imagery

Show the product, not illustrations of it. Every graphic uses real output: the code and finding in the banner are `PSC-AGENT-001` at `src/agent/tools.ts:29` in `examples/vulnerable-express-api`, and the report screenshots are rendered from the sample report. No stock photos, no invented metrics, quotes, or logos.

## Graphics

The README banner and diagram, social images, icons, and product screenshots are rendered from HTML in `site/scripts/graphics/`. See [Graphics](../../site/README.md#graphics) in the site README. Messaging, positioning, and ready-to-use copy are in [`docs/launch/messaging.md`](../../docs/launch/messaging.md).
