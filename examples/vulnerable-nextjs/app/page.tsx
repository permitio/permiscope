import Link from 'next/link';
import { redirect } from 'next/navigation';
import { auth } from '@/lib/auth';

export default async function HomePage() {
  const session = await auth();
  if (session) redirect('/dashboard');

  return (
    <main className="mx-auto max-w-xl px-6 py-24 text-center">
      <h1 className="text-4xl font-semibold tracking-tight">Acme Docs</h1>
      <p className="mt-4 text-slate-600">Write, share, and keep your team&apos;s documents in one place.</p>
      <Link href="/login" className="mt-8 inline-block rounded-md bg-slate-900 px-5 py-2.5 text-white">
        Sign in
      </Link>
    </main>
  );
}
