import type { APIRoute } from 'astro';
import { href } from '../lib/links';

// Crawlers read robots.txt only at a domain root, so this takes effect when the site is served from one (BASE_PATH=/).
export const GET: APIRoute = ({ site }) => {
	const sitemap = new URL(href('/sitemap-index.xml'), site).href;
	return new Response(`User-agent: *\nAllow: /\n\nSitemap: ${sitemap}\n`, {
		headers: { 'Content-Type': 'text/plain; charset=utf-8' },
	});
};
