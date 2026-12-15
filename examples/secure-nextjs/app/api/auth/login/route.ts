import bcrypt from 'bcryptjs';
import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { z } from 'zod';
import { recordAudit } from '@/lib/audit';
import { createSessionToken, SESSION_COOKIE, sessionCookieOptions } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { clientAddress, loginByAccount, loginByClient } from '@/lib/ratelimit';

const credentialsSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

export async function POST(request: Request) {
  const parsed = credentialsSchema.safeParse(await request.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid request' }, { status: 400 });
  }
  const email = parsed.data.email.toLowerCase();

  const [byAccount, byClient] = await Promise.all([
    loginByAccount.limit(email),
    loginByClient.limit(clientAddress(request)),
  ]);
  if (!byAccount.success || !byClient.success) {
    return NextResponse.json({ error: 'Too many sign-in attempts. Try again in a minute.' }, { status: 429 });
  }

  const user = await prisma.user.findUnique({
    where: { email },
    select: { id: true, email: true, name: true, role: true, workspaceId: true, tokenVersion: true, passwordHash: true },
  });
  const valid = user ? await bcrypt.compare(parsed.data.password, user.passwordHash) : false;
  if (!user || !valid) {
    return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 });
  }

  const { passwordHash: _passwordHash, tokenVersion, ...profile } = user;
  await recordAudit({ user: profile }, 'auth.sign-in', user.id);
  const cookieStore = await cookies();
  cookieStore.set(SESSION_COOKIE, await createSessionToken(user.id, tokenVersion), sessionCookieOptions());
  return NextResponse.json({ ok: true });
}
