import type { AuthStatus, Session } from '../types';
import { fetchJson, request, type RequestOptions } from './client';

// Session & Authentication (shared across User & Admin consoles)
export const getSession = (options?: RequestOptions) =>
  fetchJson<Session>('/auth/session', options);

export const getAuthStatus = (options?: RequestOptions) =>
  fetchJson<AuthStatus>('/auth/status', options);

export const login = (password: string, options?: RequestOptions) =>
  fetchJson<Session>('/auth/local/login', {
    ...options,
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password }),
  });

export const logout = (csrf: string, options?: RequestOptions) =>
  request<null>('/auth/logout', {
    ...options,
    method: 'POST',
    headers: { 'X-CSRF-Token': csrf },
  });
