import { NextResponse } from 'next/server';
import { prisma } from '@/lib/db';

export async function GET() {
  const documents = await prisma.document.findMany({
    orderBy: { updatedAt: 'desc' },
    select: {
      id: true,
      title: true,
      visibility: true,
      workspaceId: true,
      updatedAt: true,
      author: { select: { id: true, name: true } },
    },
  });
  return NextResponse.json({ documents });
}

export async function POST(request: Request) {
  const body = await request.json();
  if (typeof body?.title !== 'string' || body.title.trim() === '') {
    return NextResponse.json({ error: 'Title is required' }, { status: 400 });
  }

  const document = await prisma.document.create({ data: body });
  return NextResponse.json(document, { status: 201 });
}
