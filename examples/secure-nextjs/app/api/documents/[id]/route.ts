import { NextResponse } from 'next/server';
import { recordAudit } from '@/lib/audit';
import { auth } from '@/lib/auth';
import { prisma } from '@/lib/db';

interface RouteContext {
  params: { id: string };
}

export async function GET(_request: Request, { params }: RouteContext) {
  const session = await auth();
  if (!session) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const document = await prisma.document.findFirst({
    where: { id: params.id, workspaceId: session.user.workspaceId },
    include: { author: { select: { id: true, name: true } } },
  });
  if (!document) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }
  return NextResponse.json(document);
}

export async function DELETE(_request: Request, { params }: RouteContext) {
  const session = await auth();
  if (!session) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  // Members delete their own documents; workspace admins can delete any document in the workspace.
  const { count } = await prisma.document.deleteMany({
    where: {
      id: params.id,
      workspaceId: session.user.workspaceId,
      ...(session.user.role === 'admin' ? {} : { authorId: session.user.id }),
    },
  });
  if (count === 0) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }

  await recordAudit(session, 'document.delete', params.id);
  return new NextResponse(null, { status: 204 });
}
