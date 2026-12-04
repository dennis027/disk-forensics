import { HttpInterceptorFn } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { environment } from '../../environments/environment';

const KEY = 'dfir-token';

/**
 * Bearer token for cross-site hosting (environment.authMode === 'token').
 * Kept in sessionStorage: it is gone when the tab closes, and other sites cannot read it.
 * In the default build the session cookie is used instead and this stays empty.
 */
@Injectable({ providedIn: 'root' })
export class TokenStore {
  get(): string | null { return environment.authMode === 'token' ? sessionStorage.getItem(KEY) : null; }
  set(token: string | null | undefined) {
    if (environment.authMode !== 'token') return;
    if (token) sessionStorage.setItem(KEY, token); else sessionStorage.removeItem(KEY);
  }
}

/** Adds "Authorization: Bearer …" to API requests, and only to them. */
export const bearerInterceptor: HttpInterceptorFn = (req, next) => {
  const token = inject(TokenStore).get();
  const api = `${environment.apiOrigin}/api/`;
  if (!token || !(req.url.startsWith(api) || req.url.startsWith('/api/'))) return next(req);
  return next(req.clone({ setHeaders: { Authorization: `Bearer ${token}` } }));
};
