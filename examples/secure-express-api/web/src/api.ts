export interface CurrentUser {
  id: string;
  email: string;
  name: string | null;
  orgId: string | null;
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const API_BASE = import.meta.env.VITE_API_URL ?? '';

// Authentication is the HttpOnly session cookie set by /auth/login; the browser never sees a token.
async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...(init.headers ?? {}) },
  });
  if (!response.ok) {
    throw new ApiError(response.status, await response.text());
  }
  return response.status === 204 ? (undefined as T) : ((await response.json()) as T);
}

export async function login(email: string, password: string): Promise<CurrentUser> {
  const { user } = await request<{ user: CurrentUser }>('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, password }),
  });
  return user;
}

export function logout() {
  return request<void>('/auth/logout', { method: 'POST' });
}

export function fetchCurrentUser(): Promise<CurrentUser> {
  return request<CurrentUser>('/api/users/me');
}

export const api = {
  invoices: (cursor?: string) =>
    request<{ data: unknown[]; nextCursor: string | null }>(
      `/api/invoices${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''}`,
    ),
  invoice: (id: string) => request<unknown>(`/api/invoices/${encodeURIComponent(id)}`),
  projects: () => request<{ data: unknown[] }>('/api/projects'),
  updateProfile: (changes: { name: string }) =>
    request<CurrentUser>('/api/users/me', { method: 'PATCH', body: JSON.stringify(changes) }),
};
