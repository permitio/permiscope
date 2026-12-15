import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { recordAudit } from '@/lib/audit';
import { auth, SESSION_COOKIE } from '@/lib/auth';
import { prisma } from '@/lib/db';

export async function POST() {
  const session = await auth();
  if (!session) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  // Ends every session issued so far, not only the cookie in this browser.
  await prisma.user.update({ where: { id: session.user.id }, data: { tokenVersion: { increment: 1 } } });
  await recordAudit(session, 'auth.sign-out', session.user.id);
  const cookieStore = await cookies();
  cookieStore.delete(SESSION_COOKIE);
  return NextResponse.json({ ok: true });
}
