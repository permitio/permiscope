import meta from '../data/meta.json';

export const REPO = meta.repo;
export const VERSION = meta.version;
export const PERMIT_URL = 'https://www.permit.io';

const base = import.meta.env.BASE_URL.replace(/\/$/, '');

/** Prefix an internal path with the configured base (`/docs/` -> `/permiscope/docs/`). */
export function href(path: string): string {
	return `${base}${path.startsWith('/') ? path : `/${path}`}`;
}

/** Link to a file or directory in the GitHub repository. */
export function repoFile(path: string, kind: 'blob' | 'tree' = 'blob'): string {
	return `${REPO}/${kind}/main/${path.replace(/^\//, '')}`;
}
