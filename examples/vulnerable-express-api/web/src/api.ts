export interface CurrentUser {
  id: string;
  email: string;
  name: string | null;
  role: string;
  orgId: string | null;
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const API_BASE = import.meta.env.VITE_API_URL ?? '';

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem('token');
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...authHeaders(), ...(init.headers ?? {}) },
  });
  if (!response.ok) {
    throw new ApiError(response.status, await response.text());
  }
  return response.status === 204 ? (undefined as T) : ((await response.json()) as T);
}

export async function login(email: string, password: string): Promise<CurrentUser> {
  const { token, user } = await request<{ token: string; user: CurrentUser }>('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, password }),
  });
  localStorage.setItem('token', token);
  localStorage.setItem('user', JSON.stringify(user));
  return user;
}

export function logout() {
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  return request<void>('/auth/logout', { method: 'POST' });
}

export function currentUser(): CurrentUser | null {
  const raw = localStorage.getItem('user');
  return raw ? (JSON.parse(raw) as CurrentUser) : null;
}

export function isAdmin(): boolean {
  return currentUser()?.role === 'admin';
}

export const api = {
  invoices: () => request<{ data: unknown[] }>('/api/invoices'),
  invoice: (id: string) => request<unknown>(`/api/invoices/${encodeURIComponent(id)}`),
  projects: () => request<{ data: unknown[] }>('/api/projects'),
  updateProfile: (changes: Partial<Pick<CurrentUser, 'name' | 'email'>>) =>
    request<CurrentUser>('/api/users/me', { method: 'PATCH', body: JSON.stringify(changes) }),
};
