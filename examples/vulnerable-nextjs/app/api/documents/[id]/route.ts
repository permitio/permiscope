import { NextResponse } from 'next/server';
import { prisma } from '@/lib/db';

interface RouteContext {
  params: { id: string };
}

export async function GET(_request: Request, { params }: RouteContext) {
  const document = await prisma.document.findUnique({
    where: { id: params.id },
    include: { author: { select: { id: true, name: true, email: true } } },
  });
  if (!document) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }
  return NextResponse.json(document);
}

export async function DELETE(_request: Request, { params }: RouteContext) {
  await prisma.document.delete({ where: { id: params.id } });
  return new NextResponse(null, { status: 204 });
}
