'use client';

import { useTransition } from 'react';
import { deleteDocument, updateDocument } from '@/app/actions/documents';

interface EditableDocument {
  id: string;
  title: string;
  content: string;
  updatedAt: string;
}

export function DocumentEditor({ document }: { document: EditableDocument }) {
  const [isPending, startTransition] = useTransition();
  const save = updateDocument.bind(null, document.id);

  function onDelete() {
    if (!window.confirm(`Delete "${document.title}"? This cannot be undone.`)) return;
    startTransition(() => {
      void deleteDocument(document.id);
    });
  }

  return (
    <form action={save} className="space-y-4">
      <input
        name="title"
        defaultValue={document.title}
        required
        className="w-full border-b bg-transparent pb-2 text-3xl font-semibold outline-none"
      />
      <textarea
        name="content"
        defaultValue={document.content}
        rows={24}
        className="w-full resize-y rounded border bg-white p-4 font-mono text-sm"
      />
      <div className="flex items-center justify-between">
        <span className="text-xs text-slate-500">Last saved {new Date(document.updatedAt).toLocaleString()}</span>
        <div className="flex gap-2">
          <button type="button" onClick={onDelete} disabled={isPending} className="rounded border px-4 py-2 text-red-600">
            Delete
          </button>
          <button type="submit" disabled={isPending} className="rounded bg-slate-900 px-4 py-2 text-white">
            Save
          </button>
        </div>
      </div>
    </form>
  );
}
