// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { satteri } from '@astrojs/markdown-satteri';
import baseLinks from './src/plugins/base-links.mjs';

// Vercel builds use the project's production domain, so canonical URLs follow a custom domain once it's added.
// Override per host with SITE_URL, and BASE_PATH when serving from a sub-path.
const vercelDomain = process.env.VERCEL_PROJECT_PRODUCTION_URL;
const site = process.env.SITE_URL ?? (vercelDomain ? `https://${vercelDomain}` : 'https://permiscope.permit.io');
const base = process.env.BASE_PATH ?? '/';
const repo = 'https://github.com/permitio/permiscope';
const withBase = (path) => `${base.replace(/\/$/, '')}${path}`;
const ogImage = new URL(withBase('/og.png'), site).href;

export default defineConfig({
	site,
	base,
	trailingSlash: 'always',
	markdown: {
		processor: satteri({ hastPlugins: [baseLinks({ base })] }),
	},
	integrations: [
		starlight({
			title: 'Permit Permiscope',
			description:
				'Permit Permiscope reviews authentication, authorization, and AI agent access in your codebase, cited to the line.',
			logo: {
				dark: './src/assets/permit-permiscope-logo-dark.svg',
				light: './src/assets/permit-permiscope-logo-light.svg',
				alt: 'Permit Permiscope',
				replacesTitle: true,
			},
			favicon: '/favicon.svg',
			social: [{ icon: 'github', label: 'GitHub', href: repo }],
			editLink: { baseUrl: `${repo}/edit/main/site/` },
			customCss: [
				'@fontsource-variable/bricolage-grotesque/standard.css',
				'@fontsource-variable/manrope',
				'@fontsource/ibm-plex-mono/latin-400.css',
				'@fontsource/ibm-plex-mono/latin-500.css',
				'./src/styles/tokens.css',
				'./src/styles/starlight.css',
			],
			components: {
				Footer: './src/components/starlight/Footer.astro',
			},
			head: [
				{ tag: 'meta', attrs: { property: 'og:image', content: ogImage } },
				{ tag: 'meta', attrs: { name: 'twitter:image', content: ogImage } },
				{ tag: 'link', attrs: { rel: 'apple-touch-icon', href: withBase('/apple-touch-icon.png') } },
				{ tag: 'link', attrs: { rel: 'manifest', href: withBase('/site.webmanifest') } },
			],
			credits: false,
			sidebar: [
				{
					label: 'Start here',
					items: [
						{ label: 'What is Permiscope?', slug: 'docs' },
						{ label: 'Quickstart', slug: 'docs/getting-started/quickstart' },
						{ label: 'Installation', slug: 'docs/getting-started/installation' },
						{ label: 'Your first review', slug: 'docs/getting-started/first-review' },
					],
				},
				{
					label: 'Design auth',
					items: [
						{
							label: 'Policy authoring',
							slug: 'docs/guides/auth-design',
							badge: { text: 'New', variant: 'tip' },
						},
						{ label: 'Policy modeling', slug: 'docs/guides/policy-modeling' },
					],
				},
				{
					label: 'Concepts',
					items: [
						{ label: 'How it works', slug: 'docs/concepts/how-it-works' },
						{ label: 'Findings and probability', slug: 'docs/concepts/findings' },
						{ label: 'Goldfish review', slug: 'docs/concepts/goldfish' },
						{ label: 'Agentic readiness', slug: 'docs/concepts/agentic-readiness' },
						{ label: 'MCP security', slug: 'docs/concepts/mcp-security' },
						{ label: 'Compliance relevance', slug: 'docs/concepts/compliance' },
					],
				},
				{
					label: 'Guides',
					items: [
						{ label: 'Coding assistants', slug: 'docs/guides/coding-assistants' },
						{ label: 'Visual reports', slug: 'docs/guides/visual-reports' },
						{ label: 'CI/CD and GitHub Action', slug: 'docs/guides/ci-cd' },
						{ label: 'Configuration and suppressions', slug: 'docs/guides/configuration' },
						{ label: 'Fixing findings and testing', slug: 'docs/guides/fix-and-test' },
						{ label: 'Healthcare and privacy', slug: 'docs/guides/healthcare-privacy' },
						{ label: 'Using Permiscope with Permit.io', slug: 'docs/guides/permit' },
					],
				},
				{
					label: 'Reference',
					items: [
						{ label: 'CLI', slug: 'docs/reference/cli' },
						{ label: 'Output formats', slug: 'docs/reference/output-formats' },
						{ label: 'Supported stacks', slug: 'docs/reference/supported-stacks' },
						{
							label: 'Rules',
							collapsed: false,
							items: [
								{ label: 'Overview', slug: 'docs/reference/rules' },
								{ label: 'Authentication', slug: 'docs/reference/rules/authentication' },
								{ label: 'Authorization', slug: 'docs/reference/rules/authorization' },
								{ label: 'Policy quality', slug: 'docs/reference/rules/policy' },
								{ label: 'Tokens', slug: 'docs/reference/rules/tokens' },
								{ label: 'Agentic', slug: 'docs/reference/rules/agentic' },
								{ label: 'MCP', slug: 'docs/reference/rules/mcp' },
								{ label: 'Lifecycle', slug: 'docs/reference/rules/lifecycle' },
							],
						},
					],
				},
				{
					label: 'Project',
					items: [
						{ label: 'Privacy and safe operation', slug: 'docs/project/privacy' },
						{ label: 'Benchmarks', slug: 'docs/project/benchmarks' },
						{ label: 'Field report', slug: 'docs/project/field-report' },
						{ label: 'FAQ', slug: 'docs/project/faq' },
						{ label: 'Changelog', slug: 'docs/project/changelog' },
						{ label: 'Contributing', slug: 'docs/project/contributing' },
						{ label: 'Credits and licenses', slug: 'docs/project/credits' },
					],
				},
			],
		}),
	],
});
