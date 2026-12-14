'use server';

import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { z } from 'zod';
import { requireSession } from '@/lib/auth';
import { prisma } from '@/lib/db';

const documentSchema = z.object({
  title: z.string().trim().min(1).max(200),
  content: z.string().max(200_000),
});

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
  revalidatePath('/dashboard');
  redirect(`/dashboard/documents/${document.id}`);
}

export async function updateDocument(id: string, formData: FormData) {
  const { title, content } = documentSchema.parse({
    title: formData.get('title'),
    content: formData.get('content') ?? '',
  });

  await prisma.document.update({
    where: { id },
    data: { title, content },
  });
  revalidatePath(`/dashboard/documents/${id}`);
}

const shareSchema = z.object({
  email: z.string().email(),
  access: z.enum(['viewer', 'editor']),
});

export async function shareDocument(id: string, formData: FormData) {
  const session = await requireSession();
  const { email, access } = shareSchema.parse({
    email: formData.get('email'),
    access: formData.get('access'),
  });

  const document = await prisma.document.findFirst({
    where: { id, workspaceId: session.user.workspaceId },
    select: { id: true },
  });
  if (!document) throw new Error('Document not found');

  const invitee = await prisma.user.findFirst({
    where: { email: email.toLowerCase(), workspaceId: session.user.workspaceId },
  });
  if (!invitee) throw new Error('No such user in this workspace');

  await prisma.userRole.create({
    data: { userId: invitee.id, role: `document:${document.id}:${access}` },
  });
  revalidatePath(`/dashboard/documents/${id}`);
}

export async function deleteDocument(id: string) {
  await prisma.document.delete({ where: { id } });
  revalidatePath('/dashboard');
  redirect('/dashboard');
}
