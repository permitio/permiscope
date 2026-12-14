import { NextResponse } from 'next/server';
import { z } from 'zod';
import { recordAudit } from '@/lib/audit';
import { auth } from '@/lib/auth';
import { prisma } from '@/lib/db';

const PAGE_SIZE = 50;

const listQuerySchema = z.object({
  before: z.string().datetime().optional(),
});

const createSchema = z.object({
  title: z.string().trim().min(1).max(200),
  content: z.string().max(200_000).default(''),
});

export async function GET(request: Request) {
  const session = await auth();
  if (!session) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const query = listQuerySchema.safeParse(Object.fromEntries(new URL(request.url).searchParams));
  if (!query.success) {
    return NextResponse.json({ error: 'Invalid query' }, { status: 400 });
  }

  const documents = await prisma.document.findMany({
    where: {
      workspaceId: session.user.workspaceId,
      ...(query.data.before ? { updatedAt: { lt: new Date(query.data.before) } } : {}),
    },
    orderBy: { updatedAt: 'desc' },
    take: PAGE_SIZE,
    select: {
      id: true,
      title: true,
      visibility: true,
      updatedAt: true,
      author: { select: { id: true, name: true } },
    },
  });
  const last = documents.at(-1);
  const nextBefore = documents.length === PAGE_SIZE && last ? last.updatedAt.toISOString() : null;
  return NextResponse.json({ documents, nextBefore });
}

export async function POST(request: Request) {
  const session = await auth();
  if (!session) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const parsed = createSchema.safeParse(await request.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: 'Title is required' }, { status: 400 });
  }

  const document = await prisma.document.create({
    data: {
      title: parsed.data.title,
      content: parsed.data.content,
      workspaceId: session.user.workspaceId,
      authorId: session.user.id,
    },
  });
  await recordAudit(session, 'document.create', document.id);
  return NextResponse.json(document, { status: 201 });
}
