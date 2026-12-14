'use server';

import { revalidatePath } from 'next/cache';
import { notFound, redirect } from 'next/navigation';
import { z } from 'zod';
import { recordAudit } from '@/lib/audit';
import { requireSession } from '@/lib/auth';
import { prisma } from '@/lib/db';

// Server actions are public POST endpoints: each one checks the session itself and scopes every
// query to the caller's workspace, whatever page rendered the form.

const documentSchema = z.object({
  title: z.string().trim().min(1).max(200),
  content: z.string().max(200_000),
});

const idSchema = z.string().cuid();

export async function createDocument(formData: FormData) {
  const session = await requireSession();
  const { title, content } = documentSchema.parse({
    title: formData.get('title'),
    content: formData.get('content') ?? '',
  });

  const document = await prisma.document.create({
    data: {
      title,
      content,
      workspaceId: session.user.workspaceId,
      authorId: session.user.id,
    },
  });
  await recordAudit(session, 'document.create', document.id);
  revalidatePath('/dashboard');
  redirect(`/dashboard/documents/${document.id}`);
}

export async function updateDocument(id: string, formData: FormData) {
  const session = await requireSession();
  const documentId = idSchema.parse(id);
  const { title, content } = documentSchema.parse({
    title: formData.get('title'),
    content: formData.get('content') ?? '',
  });

  const { count } = await prisma.document.updateMany({
    where: { id: documentId, workspaceId: session.user.workspaceId },
    data: { title, content },
  });
  if (count === 0) notFound();

  await recordAudit(session, 'document.update', documentId);
  revalidatePath(`/dashboard/documents/${documentId}`);
}

export async function deleteDocument(id: string) {
  const session = await requireSession();
  const documentId = idSchema.parse(id);

  const { count } = await prisma.document.deleteMany({
    where: {
      id: documentId,
      workspaceId: session.user.workspaceId,
      ...(session.user.role === 'admin' ? {} : { authorId: session.user.id }),
    },
  });
  if (count === 0) notFound();

  await recordAudit(session, 'document.delete', documentId);
  revalidatePath('/dashboard');
  redirect('/dashboard');
}
