import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';
import { Page } from './models';

export type Params = Record<string, string | number | boolean | null | undefined | (string | number)[]>;

function toParams(p?: Params): HttpParams {
  let hp = new HttpParams();
  for (const [k, v] of Object.entries(p ?? {})) {
    if (v === null || v === undefined || v === '') continue;
    hp = hp.set(k, Array.isArray(v) ? v.join(',') : String(v));
  }
  return hp;
}

/** Thin, typed wrapper over the REST API. Session cookie + CSRF header are handled by HttpClient. */
@Injectable({ providedIn: 'root' })
export class Api {
  private http = inject(HttpClient);
  readonly base = '/api';

  get<T>(path: string, params?: Params): Observable<T> {
    return this.http.get<T>(`${this.base}/${path}`, { params: toParams(params) });
  }
  page<T>(path: string, params?: Params): Observable<Page<T>> {
    return this.get<Page<T>>(path, params);
  }
  post<T>(path: string, body: unknown = {}, params?: Params): Observable<T> {
    return this.http.post<T>(`${this.base}/${path}`, body, { params: toParams(params) });
  }
  patch<T>(path: string, body: unknown): Observable<T> {
    return this.http.patch<T>(`${this.base}/${path}`, body);
  }
  delete<T>(path: string, body?: unknown): Observable<T> {
    return this.http.delete<T>(`${this.base}/${path}`, { body });
  }
  url(path: string, params?: Params): string {
    const q = toParams(params).toString();
    return `${this.base}/${path}${q ? '?' + q : ''}`;
  }
}

/** Extract a readable message from a DRF error response. */
export function errorText(err: any): string {
  const e = err?.error;
  if (!e) return err?.message ?? 'Request failed';
  if (typeof e === 'string') return e.slice(0, 300);
  if (e.detail) return String(e.detail);
  if (Array.isArray(e)) return e.join(' ');
  return Object.entries(e).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(' ') : typeof v === 'object' ? JSON.stringify(v) : v}`).join(' · ');
}
