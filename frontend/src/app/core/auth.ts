import { HttpClient } from '@angular/common/http';
import { Injectable, computed, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Me } from './models';

@Injectable({ providedIn: 'root' })
export class Auth {
  private http = inject(HttpClient);
  private router = inject(Router);
  readonly me = signal<Me | null>(null);
  readonly checked = signal(false);
  readonly isAdmin = computed(() => ['SUPER_ADMIN', 'FORENSIC_ADMIN'].includes(this.me()?.role ?? ''));
  readonly isAuditor = computed(() => this.me()?.role === 'AUDITOR');
  readonly canOpenCases = computed(() => this.isAdmin() || this.me()?.role === 'LEAD');
  readonly canSeeAudit = computed(() => this.isAdmin() || this.isAuditor());

  async load(): Promise<Me | null> {
    try {
      this.me.set(await firstValueFrom(this.http.get<Me>('/api/auth/me/')));
    } catch {
      this.me.set(null);
    }
    this.checked.set(true);
    return this.me();
  }

  async login(username: string, password: string): Promise<void> {
    await firstValueFrom(this.http.get('/api/auth/csrf/'));
    this.me.set(await firstValueFrom(this.http.post<Me>('/api/auth/login/', { username, password })));
  }

  async logout(): Promise<void> {
    try { await firstValueFrom(this.http.post('/api/auth/logout/', {})); } finally {
      this.me.set(null);
      this.router.navigate(['/login']);
    }
  }

  tz(): string {
    return this.me()?.display_timezone || 'UTC';
  }
}
