import { config } from '../config';
import type { AuthUser } from '../middleware/auth';

export type Action = 'read' | 'update' | 'void' | 'refund' | 'archive' | 'export';

export interface ResourceRef {
  type: 'invoice' | 'project' | 'customer';
  id: string;
  orgId: string;
}

const POLICY_TIMEOUT_MS = 1_500;
const DECISION_TTL_MS = 15_000;
const decisionCache = new Map<string, { allowed: boolean; expiresAt: number }>();

function decisionKey(user: AuthUser, action: Action, resource: ResourceRef): string {
  return `authz:${user.orgId}:${user.id}:${user.role}:${action}:${resource.type}:${resource.orgId}:${resource.id}`;
}

function subjectOf(user: AuthUser) {
  return { type: 'user', id: user.id, properties: { role: user.role, orgId: user.orgId } };
}

function resourceOf(resource: ResourceRef) {
  return { type: resource.type, id: resource.id, properties: { orgId: resource.orgId } };
}

/**
 * Instance-level check against the policy decision point (AuthZEN evaluation API).
 * Any error, timeout, or malformed response is a deny.
 */
export async function authorize(user: AuthUser, action: Action, resource: ResourceRef): Promise<boolean> {
  if (resource.orgId !== user.orgId) return false;

  const key = decisionKey(user, action, resource);
  const cached = decisionCache.get(key);
  if (cached && cached.expiresAt > Date.now()) return cached.allowed;

  try {
    const response = await fetch(`${config.policyServiceUrl}/access/v1/evaluation`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ subject: subjectOf(user), action: { name: action }, resource: resourceOf(resource) }),
      signal: AbortSignal.timeout(POLICY_TIMEOUT_MS),
    });
    if (!response.ok) return false;
    const body = (await response.json()) as { decision?: unknown };
    const allowed = body.decision === true;
    decisionCache.set(key, { allowed, expiresAt: Date.now() + DECISION_TTL_MS });
    return allowed;
  } catch (err) {
    console.error('policy_decision_failed', { action, resource: resource.type, err });
    return false;
  }
}

/** Bulk variant for list endpoints: one policy round trip for the whole page. */
export async function filterAuthorized<T extends ResourceRef>(
  user: AuthUser,
  action: Action,
  resources: T[],
): Promise<T[]> {
  const candidates = resources.filter((resource) => resource.orgId === user.orgId);
  if (candidates.length === 0) return [];

  try {
    const response = await fetch(`${config.policyServiceUrl}/access/v1/evaluations`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        subject: subjectOf(user),
        action: { name: action },
        evaluations: candidates.map((resource) => ({ resource: resourceOf(resource) })),
        options: { evaluations_semantic: 'execute_all' },
      }),
      signal: AbortSignal.timeout(POLICY_TIMEOUT_MS),
    });
    if (!response.ok) return [];
    const body = (await response.json()) as { evaluations?: Array<{ decision?: unknown }> };
    const decisions = body.evaluations ?? [];
    return candidates.filter((_, index) => decisions[index]?.decision === true);
  } catch (err) {
    console.error('policy_bulk_decision_failed', { action, count: candidates.length, err });
    return [];
  }
}
