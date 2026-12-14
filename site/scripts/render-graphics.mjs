#!/usr/bin/env node
// Renders the README graphics, social images, and product screenshots with headless Chrome.
// Usage: npm run graphics [-- name ...]     (CHROME=/path/to/chrome to override the binary)
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repo = path.resolve(site, '..');
const report = 'public/samples/permiscope-report.html';
const reportTheme = (theme) => `document.documentElement.setAttribute('data-theme', '${theme}')`;
// Screenshots of the sample report. Long sections are cropped to their first screenful.
const reportShot = (name, selector, theme, height, pad = 0) => ({
	name: `report-${name}-${theme}`,
	page: report,
	width: 1280,
	prepare: reportTheme(theme),
	selector,
	pad,
	maxHeight: height,
	out: `assets/screens/report-${name}-${theme}.png`,
});

const jobs = [
	...['dark', 'light'].flatMap((theme) => [
		{ name: `banner-${theme}`, page: `scripts/graphics/banner.html?theme=${theme}`, width: 1280, selector: '#art', transparent: true, out: `assets/readme/banner-${theme}.png` },
		{ name: `how-it-works-${theme}`, page: `scripts/graphics/how-it-works.html?theme=${theme}`, width: 1280, selector: '#art', transparent: true, out: `assets/readme/how-it-works-${theme}.png` },
		reportShot('summary', 'body', theme, 860),
	]),
	reportShot('agents', '#agents', 'dark', 1010, 32),
	reportShot('findings', '#findings', 'dark', 880, 32),
	reportShot('access', '#access', 'dark', 760, 32),
	{ name: 'og', page: 'scripts/graphics/social.html?w=1200&h=630', width: 1200, selector: '#art', scale: 1, out: 'site/public/og.png' },
	{ name: 'social-preview', page: 'scripts/graphics/social.html?w=1280&h=640', width: 1280, selector: '#art', scale: 1, out: 'assets/brand/social-preview.png' },
	...[
		[180, 'site/public/apple-touch-icon.png'],
		[192, 'site/public/icon-192.png'],
		[512, 'site/public/icon-512.png'],
		[512, 'assets/brand/permiscope-icon.png'],
	].map(([size, out]) => ({ name: `icon-${size}-${path.basename(out)}`, page: `scripts/graphics/icon.html?size=${size}`, width: size, selector: '#art', scale: 1, transparent: true, out })),
];

const only = process.argv.slice(2);
const selected = only.length ? jobs.filter((j) => only.some((o) => j.name.startsWith(o))) : jobs;
if (!selected.length) {
	console.error(`No graphics match ${only.join(', ')}. Names: ${jobs.map((j) => j.name).join(', ')}`);
	process.exit(2);
}

const port = 9400 + Math.floor(Math.random() * 400);
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'permiscope-graphics-'));
const chrome = spawn(
	process.env.CHROME || 'google-chrome',
	['--headless=new', '--disable-gpu', '--hide-scrollbars', '--allow-file-access-from-files', `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, 'about:blank'],
	{ stdio: 'ignore' },
);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function pageSocket() {
	for (let i = 0; i < 100; i++) {
		try {
			const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
			const page = targets.find((t) => t.type === 'page');
			if (page) return page.webSocketDebuggerUrl;
		} catch {}
		await sleep(150);
	}
	throw new Error('Chrome did not start. Set CHROME to a Chrome or Chromium binary.');
}

const ws = new WebSocket(await pageSocket());
await new Promise((r) => (ws.onopen = r));
let seq = 0;
const pending = new Map();
ws.onmessage = (m) => {
	const msg = JSON.parse(m.data);
	if (msg.id && pending.has(msg.id)) {
		pending.get(msg.id)(msg);
		pending.delete(msg.id);
	}
};
const send = (method, params = {}) =>
	new Promise((resolve, reject) => {
		const id = ++seq;
		pending.set(id, (msg) => (msg.error ? reject(new Error(`${method}: ${msg.error.message}`)) : resolve(msg.result)));
		ws.send(JSON.stringify({ id, method, params }));
	});
const evaluate = async (expression) =>
	(await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })).result?.value;

await send('Page.enable');
await send('Runtime.enable');
let failed = 0;
for (const job of selected) {
	const scale = job.scale ?? 2;
	await send('Emulation.setDeviceMetricsOverride', { width: job.width, height: 1000, deviceScaleFactor: scale, mobile: false });
	await send('Emulation.setDefaultBackgroundColorOverride', job.transparent ? { color: { r: 0, g: 0, b: 0, a: 0 } } : {});
	const [file, query = ''] = job.page.split('?');
	await send('Page.navigate', { url: `file://${path.join(site, file)}${query ? `?${query}` : ''}` });
	await sleep(400);
	await evaluate('document.fonts.ready.then(() => true)');
	if (job.prepare) await evaluate(job.prepare);
	await sleep(250);
	const box = await evaluate(`(() => {
		const el = document.querySelector(${JSON.stringify(job.selector)});
		if (!el) return null;
		const b = el.getBoundingClientRect();
		return { x: b.left + scrollX, y: b.top + scrollY, width: b.width, height: b.height };
	})()`);
	if (!box) {
		console.error(`${job.name}: ${job.selector} not found in ${job.page}`);
		failed++;
		continue;
	}
	const pad = job.pad ?? 0;
	const clip = {
		x: Math.max(0, box.x - pad),
		y: Math.max(0, box.y - pad),
		width: Math.ceil(box.width + 2 * pad),
		height: Math.ceil(Math.min(box.height + 2 * pad, job.maxHeight ?? Infinity)),
		scale: 1,
	};
	const shot = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true, clip });
	const out = path.join(repo, job.out);
	fs.mkdirSync(path.dirname(out), { recursive: true });
	// A 256-colour palette keeps UI screenshots sharp at roughly a third of the size.
	await sharp(Buffer.from(shot.data, 'base64')).png({ palette: true, quality: 95, effort: 10, compressionLevel: 9 }).toFile(out);
	console.log(`${job.out}  ${clip.width * scale}x${clip.height * scale}  ${Math.round(fs.statSync(out).size / 1024)} KB`);
}

ws.close();
const exited = new Promise((r) => chrome.once('exit', r));
chrome.kill('SIGKILL');
await exited;
// Chrome's helper processes can still be writing to the profile for a moment after the browser exits (macOS).
fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
process.exit(failed ? 1 : 0);
