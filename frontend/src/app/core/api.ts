import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, firstValueFrom } from 'rxjs';
import { environment } from '../../environments/environment';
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

/**
 * Thin, typed wrapper over the REST API. Auth is added by HttpClient: the session cookie and
 * CSRF header in the default build, or the bearer token when the API is on another site.
 */
@Injectable({ providedIn: 'root' })
export class Api {
  private http = inject(HttpClient);
  readonly base = `${environment.apiOrigin}/api`;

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

  /** WebSocket URL for a path such as `ws/cases/<id>/jobs/`, on the API's host. */
  ws(path: string): string {
    const origin = environment.apiOrigin || `${location.protocol}//${location.host}`;
    return `${origin.replace(/^http/, 'ws')}/${path}`;
  }

  /**
   * Download a file from the API. With a session cookie the browser can follow a plain link,
   * which streams large exports to disk. With a bearer token the request needs a header, so the
   * file is fetched and saved from memory.
   */
  async download(path: string, params?: Params): Promise<void> {
    const url = this.url(path, params);
    if (environment.authMode !== 'token') {
      const a = document.createElement('a');
      a.href = url;
      a.click();
      return;
    }
    const res = await firstValueFrom(this.http.get(url, { responseType: 'blob', observe: 'response' }));
    const cd = res.headers.get('Content-Disposition') ?? '';
    const name = decodeURIComponent(/filename\*=UTF-8''([^;]+)/i.exec(cd)?.[1] ?? /filename="?([^";]+)"?/i.exec(cd)?.[1] ?? 'download');
    const href = URL.createObjectURL(res.body as Blob);
    const a = document.createElement('a');
    a.href = href;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(href), 60_000);
  }
}

/** Extract a readable message from a DRF error response. */
export function errorText(err: any): string {
  const e = err?.error;
  if (!e) return err?.message ?? 'Request failed';
  if (typeof e === 'string') {
    // An HTML error page (proxy or server crash) is not a message: summarise it.
    if (/^\s*</.test(e)) return err?.status >= 500 ? `Server error (${err.status}). Try again in a moment.` : `Request failed (${err?.status ?? 'network'})`;
    return e.slice(0, 300);
  }
  if (e.detail) return String(e.detail);
  if (Array.isArray(e)) return e.join(' ');
  return Object.entries(e).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(' ') : typeof v === 'object' ? JSON.stringify(v) : v}`).join(' · ');
}
