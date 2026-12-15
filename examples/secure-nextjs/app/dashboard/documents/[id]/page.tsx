import { notFound, redirect } from 'next/navigation';
import { DocumentEditor } from '@/components/DocumentEditor';
import { auth } from '@/lib/auth';
import { prisma } from '@/lib/db';

export default async function DocumentPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session) redirect('/login');

  const { id } = await params;
  const document = await prisma.document.findFirst({
    where: { id, workspaceId: session.user.workspaceId },
    select: { id: true, title: true, content: true, updatedAt: true },
  });
  if (!document) notFound();

  return (
    <main className="mx-auto max-w-3xl px-6 py-10">
      <DocumentEditor document={{ ...document, updatedAt: document.updatedAt.toISOString() }} />
    </main>
  );
}
