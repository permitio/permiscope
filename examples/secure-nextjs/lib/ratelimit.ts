import 'server-only';

import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const redis = Redis.fromEnv();

/** Five sign-in attempts per minute per account, and twenty per client address. */
export const loginByAccount = new Ratelimit({
  redis,
  prefix: 'acme-docs:login:account',
  limiter: Ratelimit.slidingWindow(5, '1 m'),
});

export const loginByClient = new Ratelimit({
  redis,
  prefix: 'acme-docs:login:client',
  limiter: Ratelimit.slidingWindow(20, '1 m'),
});

export function clientAddress(request: Request): string {
  return request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'unknown';
}
