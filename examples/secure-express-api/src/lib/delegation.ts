import { readFile } from 'fs/promises';
import { config } from '../config';
import type { AuthUser } from '../middleware/auth';
import { issueAccessToken } from './tokens';

const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const JWT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:jwt';

export interface DelegatedToken {
  accessToken: string;
  expiresAt: number;
  scope: string;
}

/**
 * Exchanges a short-lived assertion for the signed-in user, plus the agent's
 * workload identity as the actor, for a narrowly scoped token (RFC 8693).
 * Downstream services see both the user (sub) and the agent (act).
 */
export async function delegateToAgent(
  user: AuthUser,
  request: { audience: string; scope: string },
): Promise<DelegatedToken> {
  const subjectToken = issueAccessToken(user, { audience: config.authServerUrl, expiresIn: '2m' });
  const actorToken = (await readFile(config.agent.identityTokenFile, 'utf8')).trim();

  const response = await fetch(`${config.authServerUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: TOKEN_EXCHANGE_GRANT,
      client_id: config.agent.clientId,
      subject_token: subjectToken,
      subject_token_type: ACCESS_TOKEN_TYPE,
      actor_token: actorToken,
      actor_token_type: JWT_TOKEN_TYPE,
      audience: request.audience,
      scope: request.scope,
    }),
    signal: AbortSignal.timeout(5_000),
  });
  if (!response.ok) {
    throw new Error(`token exchange failed with status ${response.status}`);
  }
  const body = (await response.json()) as { access_token: string; expires_in: number; scope?: string };
  return {
    accessToken: body.access_token,
    expiresAt: Date.now() + body.expires_in * 1000,
    scope: body.scope ?? request.scope,
  };
}
