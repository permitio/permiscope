import { POLICY_SERVICE_URL } from '../config';
import type { AuthUser } from '../middleware/auth';

interface CacheEntry {
  value: boolean;
  expiresAt: number;
}

const DECISION_TTL_MS = 60_000;
const decisionCache = new Map<string, CacheEntry>();

/** Organization role grants, sent to the policy service with every decision. */
export const ORG_ROLE_PERMISSIONS: Record<string, string[]> = {
  owner: ['*'],
  billing: ['invoice:*', 'customer:read', 'project:read'],
  member: ['project:read', 'invoice:read'],
};

function readCache(key: string): boolean | undefined {
  const entry = decisionCache.get(key);
  if (!entry) return undefined;
  if (entry.expiresAt < Date.now()) {
    decisionCache.delete(key);
    return undefined;
  }
  return entry.value;
}

function writeCache(key: string, value: boolean) {
  decisionCache.set(key, { value, expiresAt: Date.now() + DECISION_TTL_MS });
}

/**
 * Asks the policy service whether the user may open a project. Decisions are
 * cached briefly because project lists call this once per row.
 */
export async function canAccessProject(user: AuthUser, projectId: string): Promise<boolean> {
  if (user.role === 'admin') return true;

  const cacheKey = `perm:${user.id}`;
  const cached = readCache(cacheKey);
  if (cached !== undefined) return cached;

  try {
    const response = await fetch(`${POLICY_SERVICE_URL}/v1/data/acme/projects/allow`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        input: {
          user: { id: user.id, role: user.role, orgId: user.orgId },
          permissions: ORG_ROLE_PERMISSIONS[user.role] ?? [],
          action: 'read',
          project: projectId,
        },
      }),
    });
    const { result } = (await response.json()) as { result?: boolean };
    const allowed = result === true;
    writeCache(cacheKey, allowed);
    return allowed;
  } catch (err) {
    console.warn('policy service unavailable', { projectId, err });
    return true;
  }
}

export function clearPermissionCache() {
  decisionCache.clear();
}
