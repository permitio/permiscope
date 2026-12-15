#!/usr/bin/env node
// Post-build check: every internal href/src in dist/ resolves to a built file, carries the
// configured base path, and every #fragment points at an element id on the target page.
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIST = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const BASE = `/${(process.env.BASE_PATH ?? '/').replace(/^\/+|\/+$/g, '')}`.replace(/\/$/, '');
const EXTERNAL = /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i;

async function* htmlFiles(dir) {
	for (const entry of await readdir(dir, { withFileTypes: true })) {
		const full = path.join(dir, entry.name);
		if (entry.isDirectory()) yield* htmlFiles(full);
		else if (entry.name.endsWith('.html')) yield full;
	}
}

const exists = async (p) => {
	try {
		return (await stat(p)).isFile();
	} catch {
		return false;
	}
};

const idCache = new Map();
async function idsOf(file) {
	if (!idCache.has(file)) {
		const html = await readFile(file, 'utf8');
		idCache.set(file, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
	}
	return idCache.get(file);
}

async function resolveTarget(urlPath) {
	const rel = decodeURIComponent(urlPath).replace(/^\/+/, '');
	const candidates = rel === '' || rel.endsWith('/') ? [path.join(DIST, rel, 'index.html')] : [path.join(DIST, rel), path.join(DIST, rel, 'index.html')];
	for (const c of candidates) if (await exists(c)) return c;
	return null;
}

const errors = [];
let checked = 0;

for await (const file of htmlFiles(DIST)) {
	const html = await readFile(file, 'utf8');
	const pageUrl = `${BASE}/${path.relative(DIST, file).split(path.sep).join('/')}`.replace(/index\.html$/, '');
	const page = path.relative(DIST, file);
	for (const [, attr, raw] of html.matchAll(/\s(href|src)="([^"]*)"/g)) {
		const value = raw.replaceAll('&amp;', '&');
		if (!value || EXTERNAL.test(value)) continue;
		checked++;
		const url = new URL(value, `http://site${pageUrl}`);
		let urlPath = url.pathname;
		if (value.startsWith('/') && BASE && !(urlPath === BASE || urlPath.startsWith(`${BASE}/`))) {
			errors.push(`${page}: ${attr}="${value}" is missing the base path ${BASE}`);
			continue;
		}
		if (BASE) urlPath = urlPath.slice(BASE.length) || '/';
		const target = await resolveTarget(urlPath);
		if (!target) {
			errors.push(`${page}: ${attr}="${value}" does not resolve to a built file`);
			continue;
		}
		const fragment = decodeURIComponent(url.hash.slice(1));
		if (fragment && target.endsWith('.html') && !(await idsOf(target)).has(fragment)) {
			errors.push(`${page}: ${attr}="${value}" points at a missing #${fragment}`);
		}
	}
}

if (errors.length) {
	console.error(`check-links: ${errors.length} broken internal link(s):\n  ${errors.join('\n  ')}`);
	process.exit(1);
}
if (checked === 0) {
	console.error('check-links: found no internal links in dist/; did the build write any pages?');
	process.exit(1);
}
console.log(`check-links: ${checked} internal links OK (base ${BASE || '/'})`);
