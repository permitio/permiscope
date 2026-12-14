/**
 * Sätteri hast plugin that prefixes root-relative links with Astro's `base`, so content can link to
 * `/docs/...` and still work when the site is served from a sub-path such as GitHub Pages.
 */
export default function baseLinks({ base = '/' } = {}) {
	const prefix = base.replace(/\/$/, '');
	return {
		name: 'permiscope-base-links',
		element: {
			filter: ['a'],
			visit(node, ctx) {
				const href = node.properties?.href;
				if (!prefix || typeof href !== 'string') return;
				if (href.startsWith('/') && !href.startsWith('//') && !href.startsWith(`${prefix}/`)) {
					ctx.setProperty(node, 'href', prefix + href);
				}
			},
		},
	};
}
