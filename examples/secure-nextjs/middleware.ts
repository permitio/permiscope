import { jwtVerify } from 'jose';
import { NextResponse, type NextRequest } from 'next/server';
import { SESSION_COOKIE, SESSION_ISSUER, sessionKey } from '@/lib/session-key';

// Optimistic redirect for signed-out visitors. It is not the access check: every route handler,
// server action and page verifies the session again and scopes its queries to the workspace.

function signIn(request: NextRequest) {
  if (request.nextUrl.pathname.startsWith('/api/')) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const loginUrl = new URL('/login', request.url);
  loginUrl.searchParams.set('next', request.nextUrl.pathname);
  return NextResponse.redirect(loginUrl);
}

export async function middleware(request: NextRequest) {
  if (request.nextUrl.pathname.startsWith('/api/auth/')) {
    return NextResponse.next();
  }

  const token = request.cookies.get(SESSION_COOKIE)?.value;
  if (!token) return signIn(request);

  try {
    await jwtVerify(token, sessionKey(), { issuer: SESSION_ISSUER, audience: SESSION_ISSUER, algorithms: ['HS256'] });
    return NextResponse.next();
  } catch {
    return signIn(request);
  }
}

export const config = {
  matcher: ['/dashboard/:path*', '/api/:path*'],
};
