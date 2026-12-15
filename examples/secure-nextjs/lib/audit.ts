import 'server-only';

import { headers } from 'next/headers';
import type { Session } from './auth';
import { prisma } from './db';

export type AuditAction = 'auth.sign-in' | 'auth.sign-out' | 'document.create' | 'document.update' | 'document.delete';

/** Append-only record of who changed what; read by workspace admins and the security team. */
export async function recordAudit(
  session: Session,
  action: AuditAction,
  targetId: string,
  details: Record<string, string> = {},
): Promise<void> {
  const forwardedFor = (await headers()).get('x-forwarded-for');
  await prisma.auditEvent.create({
    data: {
      actorId: session.user.id,
      workspaceId: session.user.workspaceId,
      action,
      targetId,
      details,
      ipAddress: forwardedFor?.split(',')[0]?.trim() || null,
    },
  });
}
