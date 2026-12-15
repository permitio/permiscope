import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@/lib/auth', () => ({ auth: vi.fn(), requireSession: vi.fn(), SESSION_COOKIE: 'session' }));
vi.mock('@/lib/audit', () => ({ recordAudit: vi.fn() }));
vi.mock('@/lib/db', () => ({
  prisma: {
    document: {
      findFirst: vi.fn(),
      findMany: vi.fn(),
      create: vi.fn(),
      updateMany: vi.fn(),
      deleteMany: vi.fn(),
    },
    user: { update: vi.fn() },
  },
}));
vi.mock('next/headers', () => ({ cookies: async () => ({ delete: vi.fn() }) }));
vi.mock('next/cache', () => ({ revalidatePath: vi.fn() }));
vi.mock('next/navigation', () => ({
  notFound: vi.fn(() => {
    throw new Error('NEXT_NOT_FOUND');
  }),
  redirect: vi.fn(),
}));

import { deleteDocument, updateDocument } from '@/app/actions/documents';
import { POST as LOGOUT } from '@/app/api/auth/logout/route';
import { DELETE, GET } from '@/app/api/documents/[id]/route';
import { GET as LIST, POST } from '@/app/api/documents/route';
import { recordAudit } from '@/lib/audit';
import { auth, requireSession } from '@/lib/auth';
import { prisma } from '@/lib/db';

const ada = {
  user: { id: 'user_ada', email: 'ada@acme.test', name: 'Ada', role: 'member', workspaceId: 'ws_acme' },
};
const DOC_ID = 'clx0000000000000000000001';

function jsonRequest(url: string, body: unknown): Request {
  return new Request(url, { method: 'POST', body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } });
}

function form(fields: Record<string, string>): FormData {
  const data = new FormData();
  for (const [key, value] of Object.entries(fields)) data.set(key, value);
  return data;
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(auth).mockResolvedValue(ada);
  vi.mocked(requireSession).mockResolvedValue(ada);
});

describe('route handlers check the session themselves', () => {
  it('rejects a request without a session even if middleware was skipped', async () => {
    vi.mocked(auth).mockResolvedValue(null);
    const forged = new Request(`http://localhost/api/documents/${DOC_ID}`, {
      headers: { 'x-middleware-subrequest': 'middleware' },
    });

    expect((await GET(forged, { params: Promise.resolve({ id: DOC_ID }) })).status).toBe(401);
    expect((await DELETE(forged, { params: Promise.resolve({ id: DOC_ID }) })).status).toBe(401);
    expect((await LIST(new Request('http://localhost/api/documents'))).status).toBe(401);
    expect((await POST(jsonRequest('http://localhost/api/documents', { title: 'x' }))).status).toBe(401);
    expect(prisma.document.findFirst).not.toHaveBeenCalled();
    expect(prisma.document.deleteMany).not.toHaveBeenCalled();
  });
});

describe('signing out', () => {
  it('ends every session of the caller and needs one', async () => {
    expect((await LOGOUT()).status).toBe(200);
    expect(prisma.user.update).toHaveBeenCalledWith({
      where: { id: 'user_ada' },
      data: { tokenVersion: { increment: 1 } },
    });

    vi.mocked(prisma.user.update).mockClear();
    vi.mocked(auth).mockResolvedValue(null);
    expect((await LOGOUT()).status).toBe(401);
    expect(prisma.user.update).not.toHaveBeenCalled();
  });
});

describe('documents are scoped to the caller workspace', () => {
  it("returns 404 for another workspace's document", async () => {
    vi.mocked(prisma.document.findFirst).mockResolvedValue(null);

    const response = await GET(new Request(`http://localhost/api/documents/${DOC_ID}`), { params: Promise.resolve({ id: DOC_ID }) });

    expect(response.status).toBe(404);
    expect(prisma.document.findFirst).toHaveBeenCalledWith(
      expect.objectContaining({ where: { id: DOC_ID, workspaceId: 'ws_acme' } }),
    );
  });

  it("members cannot delete someone else's document", async () => {
    vi.mocked(prisma.document.deleteMany).mockResolvedValue({ count: 0 });

    const response = await DELETE(new Request(`http://localhost/api/documents/${DOC_ID}`), { params: Promise.resolve({ id: DOC_ID }) });

    expect(response.status).toBe(404);
    expect(prisma.document.deleteMany).toHaveBeenCalledWith({
      where: { id: DOC_ID, workspaceId: 'ws_acme', authorId: 'user_ada' },
    });
    expect(recordAudit).not.toHaveBeenCalled();
  });

  it('lists one page of the caller workspace only', async () => {
    vi.mocked(prisma.document.findMany).mockResolvedValue([]);

    await LIST(new Request('http://localhost/api/documents'));

    expect(prisma.document.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { workspaceId: 'ws_acme' }, take: 50 }),
    );
  });

  it('ignores workspaceId and authorId in the request body', async () => {
    vi.mocked(prisma.document.create).mockResolvedValue({ id: DOC_ID } as never);

    const response = await POST(
      jsonRequest('http://localhost/api/documents', { title: 'Plan', workspaceId: 'ws_other', authorId: 'user_eve' }),
    );

    expect(response.status).toBe(201);
    expect(prisma.document.create).toHaveBeenCalledWith({
      data: { title: 'Plan', content: '', workspaceId: 'ws_acme', authorId: 'user_ada' },
    });
    expect(recordAudit).toHaveBeenCalledWith(ada, 'document.create', DOC_ID);
  });
});

describe('server actions check the session themselves', () => {
  it('rejects unauthenticated calls before touching the database', async () => {
    vi.mocked(requireSession).mockRejectedValue(new Error('Unauthorized'));

    await expect(updateDocument(DOC_ID, form({ title: 'x', content: '' }))).rejects.toThrow('Unauthorized');
    await expect(deleteDocument(DOC_ID)).rejects.toThrow('Unauthorized');
    expect(prisma.document.updateMany).not.toHaveBeenCalled();
    expect(prisma.document.deleteMany).not.toHaveBeenCalled();
  });

  it("cannot update another workspace's document", async () => {
    vi.mocked(prisma.document.updateMany).mockResolvedValue({ count: 0 });

    await expect(updateDocument(DOC_ID, form({ title: 'x', content: '' }))).rejects.toThrow('NEXT_NOT_FOUND');
    expect(prisma.document.updateMany).toHaveBeenCalledWith({
      where: { id: DOC_ID, workspaceId: 'ws_acme' },
      data: { title: 'x', content: '' },
    });
    expect(recordAudit).not.toHaveBeenCalled();
  });
});
