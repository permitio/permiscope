import Link from 'next/link';
import { redirect } from 'next/navigation';
import { createDocument } from '@/app/actions/documents';
import { auth } from '@/lib/auth';
import { prisma } from '@/lib/db';

export default async function DashboardPage() {
  const session = await auth();
  if (!session) redirect('/login');

  const documents = await prisma.document.findMany({
    where: { workspaceId: session.user.workspaceId },
    orderBy: { updatedAt: 'desc' },
    select: { id: true, title: true, updatedAt: true, author: { select: { name: true } } },
    take: 50,
  });

  return (
    <main className="mx-auto max-w-4xl px-6 py-10">
      <header className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold">Documents</h1>
        <span className="text-sm text-slate-500">{session.user.email}</span>
      </header>

      <form action={createDocument} className="mt-6 flex gap-2">
        <input name="title" required placeholder="Untitled document" className="flex-1 rounded border px-3 py-2" />
        <button type="submit" className="rounded bg-slate-900 px-4 py-2 text-white">
          New document
        </button>
      </form>

      <ul className="mt-8 divide-y rounded border bg-white">
        {documents.map((doc) => (
          <li key={doc.id} className="flex items-center justify-between px-4 py-3">
            <Link href={`/dashboard/documents/${doc.id}`} className="font-medium hover:underline">
              {doc.title}
            </Link>
            <span className="text-sm text-slate-500">
              {doc.author.name ?? 'Unknown'} · {doc.updatedAt.toLocaleDateString()}
            </span>
          </li>
        ))}
        {documents.length === 0 && <li className="px-4 py-6 text-center text-slate-500">No documents yet.</li>}
      </ul>
    </main>
  );
}
