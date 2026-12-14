import { jwtVerify } from 'jose';
import { NextResponse, type NextRequest } from 'next/server';

const SESSION_COOKIE = 'acme_session';
const sessionKey = new TextEncoder().encode(process.env.SESSION_SECRET);

function unauthorized(request: NextRequest) {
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
  if (!token) return unauthorized(request);

  try {
    await jwtVerify(token, sessionKey, { issuer: 'acme-docs', audience: 'acme-docs', algorithms: ['HS256'] });
    return NextResponse.next();
  } catch {
    return unauthorized(request);
  }
}

export const config = {
  matcher: ['/dashboard/:path*', '/api/:path*'],
};
