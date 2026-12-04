import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { errorText } from '../core/api';
import { Auth } from '../core/auth';
import { Theme } from '../core/theme';
import { environment } from '../../environments/environment';
import { Icon } from '../shared/icon';

@Component({
  selector: 'app-login',
  imports: [FormsModule, Icon],
  template: `
  <div class="relative grid min-h-screen bg-ink-900 lg:grid-cols-2">
    <button class="topbar-btn absolute top-5 right-5 z-10" (click)="theme.toggle()" aria-label="Toggle theme">
      <app-icon [name]="theme.current() === 'dark' ? 'sun' : 'moon'" /></button>

    <div class="flex items-center justify-center p-6 sm:p-10">
      <form class="w-full max-w-[420px]" (ngSubmit)="submit()">
        <div class="mb-10 flex items-center gap-3">
          <span class="brand-mark"><app-icon name="logo" [size]="20" /></span>
          <span class="text-[19px] font-semibold tracking-tight text-slate-100">DFIR Platform</span>
        </div>
        <h1 class="text-3xl font-semibold tracking-tight text-slate-100">Sign in</h1>
        <p class="mt-2 mb-8 text-sm text-slate-400">Authorised investigators only. All access is audited.</p>
        @if (demo; as d) {
          <div class="mb-7 rounded-lg border border-sky-400/30 bg-sky-400/10 px-4 py-3.5 text-sm">
            <div class="mb-1 font-semibold text-slate-100">Try the demo</div>
            <p class="mb-3 text-slate-400">A shared analyst account on a synthetic case. Please don't enter anything personal.</p>
            <div class="mb-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-slate-300">
              <span class="text-slate-400">Username</span><span class="mono">{{ d.username }}</span>
              <span class="text-slate-400">Password</span><span class="mono">{{ d.password }}</span>
            </div>
            <button type="button" class="btn btn-soft h-9" [disabled]="busy()" (click)="useDemo()">Sign in as demo</button>
          </div>
        }

        <label class="label" for="u">Username</label>
        <input id="u" class="input mb-5 h-11" name="u" autocomplete="username" [(ngModel)]="username" required placeholder="Your username">
        <label class="label" for="p">Password</label>
        <input id="p" class="input mb-6 h-11" name="p" type="password" autocomplete="current-password" [(ngModel)]="password" required placeholder="Your password">
        @if (error()) {
          <div class="mb-5 flex items-start gap-2.5 rounded-lg border border-rose-400/40 bg-rose-950 px-3.5 py-3 text-sm text-rose-300">
            <app-icon name="alert" [size]="17" class="mt-px" />{{ error() }}</div>
        }
        <button class="btn btn-primary h-11 w-full" [disabled]="busy()">{{ busy() ? 'Signing in…' : 'Sign in' }}</button>
      </form>
    </div>

    <div class="relative hidden overflow-hidden lg:flex lg:items-center lg:justify-center" style="background: var(--brand-solid)">
      <div class="absolute -top-24 -right-24 h-96 w-96 rounded-full bg-white/10"></div>
      <div class="absolute -bottom-32 -left-20 h-[28rem] w-[28rem] rounded-full bg-white/5"></div>
      <div class="relative max-w-md px-10 text-white">
        <span class="mb-8 inline-flex h-14 w-14 items-center justify-center rounded-2xl bg-white/15"><app-icon name="shield-check" [size]="28" /></span>
        <h2 class="text-3xl leading-tight font-semibold tracking-tight">Disk forensics with a chain of custody you can defend.</h2>
        <ul class="mt-8 space-y-3.5 text-[15px] text-white/85">
          @for (f of features; track f) {<li class="flex items-center gap-3"><app-icon name="check" [size]="18" />{{ f }}</li>}
        </ul>
      </div>
    </div>
  </div>`,
})
export class Login {
  private auth = inject(Auth);
  theme = inject(Theme);
  features = ['Evidence hashed and re-verified before and after analysis', 'Append-only, hash-chained audit trail',
    'Static analysis only: evidence is never executed', 'Every finding reviewed by a second investigator'];
  private router = inject(Router);
  private route = inject(ActivatedRoute);
  username = '';
  password = '';
  busy = signal(false);
  error = signal('');
  demo = environment.demoLogin;

  useDemo() {
    if (!this.demo) return;
    this.username = this.demo.username;
    this.password = this.demo.password;
    this.submit();
  }

  async submit() {
    this.busy.set(true);
    this.error.set('');
    try {
      await this.auth.login(this.username, this.password);
      this.router.navigateByUrl(this.route.snapshot.queryParamMap.get('next') || '/cases');
    } catch (e: any) {
      this.error.set(e?.status === 429 ? 'Too many attempts. Wait a moment and try again.' : errorText(e));
    } finally {
      this.busy.set(false);
      this.password = '';
    }
  }
}
