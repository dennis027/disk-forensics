import { HttpClient } from '@angular/common/http';
import { Injectable, computed, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { environment } from '../../environments/environment';
import { Me } from './models';
import { TokenStore } from './token';

@Injectable({ providedIn: 'root' })
export class Auth {
  private http = inject(HttpClient);
  private router = inject(Router);
  private tokens = inject(TokenStore);
  private api = `${environment.apiOrigin}/api`;
  readonly me = signal<Me | null>(null);
  readonly checked = signal(false);
  readonly isAdmin = computed(() => ['SUPER_ADMIN', 'FORENSIC_ADMIN'].includes(this.me()?.role ?? ''));
  readonly isAuditor = computed(() => this.me()?.role === 'AUDITOR');
  readonly canOpenCases = computed(() => this.isAdmin() || this.me()?.role === 'LEAD');
  readonly canSeeAudit = computed(() => this.isAdmin() || this.isAuditor());

  async load(): Promise<Me | null> {
    try {
      if (environment.authMode === 'token' && !this.tokens.get()) throw new Error('not signed in');
      this.me.set(await firstValueFrom(this.http.get<Me>(`${this.api}/auth/me/`)));
    } catch {
      this.me.set(null);
    }
    this.checked.set(true);
    return this.me();
  }

  async login(username: string, password: string): Promise<void> {
    if (environment.authMode === 'session') await firstValueFrom(this.http.get(`${this.api}/auth/csrf/`));
    const res = await firstValueFrom(this.http.post<Me & { token?: string }>(`${this.api}/auth/login/`, { username, password }));
    this.tokens.set(res.token);
    delete res.token;
    this.me.set(res);
  }

  async logout(): Promise<void> {
    try { await firstValueFrom(this.http.post(`${this.api}/auth/logout/`, {})); } finally {
      this.tokens.set(null);
      this.me.set(null);
      this.router.navigate(['/login']);
    }
  }

  tz(): string {
    return this.me()?.display_timezone || 'UTC';
  }
}
