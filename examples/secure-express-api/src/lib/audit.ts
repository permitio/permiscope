import { prisma } from '../db';

export interface AuditActor {
  userId?: string;
  agentId?: string;
  clientId?: string;
}

export interface AuditEventInput {
  actor: AuditActor;
  action: string;
  orgId?: string;
  resource?: { type: string; id: string };
  outcome: 'success' | 'denied' | 'error';
  requestId?: string;
  metadata?: Record<string, string | number | boolean | null>;
}

export const auditLog = {
  async record(event: AuditEventInput): Promise<void> {
    try {
      await prisma.auditEvent.create({
        data: {
          actorUserId: event.actor.userId,
          actorAgentId: event.actor.agentId,
          actorClient: event.actor.clientId,
          orgId: event.orgId,
          action: event.action,
          resourceType: event.resource?.type,
          resourceId: event.resource?.id,
          outcome: event.outcome,
          requestId: event.requestId,
          metadata: event.metadata ?? {},
        },
      });
    } catch (err) {
      // Never let a logging failure change the response, but make it visible.
      console.error('audit_write_failed', { action: event.action, outcome: event.outcome, err });
    }
  },
};
