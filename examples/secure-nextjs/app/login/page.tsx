'use client';

import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useState, type FormEvent } from 'react';

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError(null);
    const form = new FormData(event.currentTarget);
    const response = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: form.get('email'), password: form.get('password') }),
    });
    setPending(false);
    if (response.status === 429) {
      setError('Too many sign-in attempts. Try again in a minute.');
      return;
    }
    if (!response.ok) {
      setError('Invalid email or password');
      return;
    }
    const next = searchParams.get('next');
    router.push(next && next.startsWith('/dashboard') ? next : '/dashboard');
  }

  return (
    <form onSubmit={onSubmit} className="mt-8 space-y-4">
      <input name="email" type="email" required placeholder="you@company.com" className="w-full rounded border px-3 py-2" />
      <input name="password" type="password" required placeholder="Password" className="w-full rounded border px-3 py-2" />
      {error && <p className="text-sm text-red-600">{error}</p>}
      <button type="submit" disabled={pending} className="w-full rounded bg-slate-900 py-2 text-white">
        {pending ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  );
}

export default function LoginPage() {
  return (
    <main className="mx-auto max-w-sm px-6 py-24">
      <h1 className="text-2xl font-semibold">Sign in to Acme Docs</h1>
      <Suspense>
        <LoginForm />
      </Suspense>
    </main>
  );
}
