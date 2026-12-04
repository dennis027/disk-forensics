import { Component, computed, inject, signal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { filter, firstValueFrom, map } from 'rxjs';
import { Api } from '../core/api';
import { Auth } from '../core/auth';
import { Case } from '../core/models';
import { Theme } from '../core/theme';
import { CASE_NAV, Workspace, caseNavLabel } from '../core/workspace';
import { Icon } from '../shared/icon';
import { Progress } from '../shared/ui';
import { Palette } from './palette';

type Menu = 'case' | 'jobs' | 'user' | null;
interface SideItem { path: string | string[]; label: string; icon: string; exact?: boolean; tour?: string; }
interface SideGroup { group: string; items: SideItem[]; }
const COLLAPSE_KEY = 'dfir-sidebar-collapsed';

const PAGE_TITLES: Record<string, string> = {
  cases: 'Cases', audit: 'Audit log', 'admin/yara': 'YARA rules', 'admin/users': 'Users', profile: 'My account',
};

@Component({
  selector: 'app-shell',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, Icon, Progress, Palette],
  template: `
  <div class="flex h-screen bg-ink-950">
    <!-- ───────── Sidebar ───────── -->
    @if (mobileOpen()) {<div class="fixed inset-0 z-40 lg:hidden" style="background: var(--overlay)" (click)="mobileOpen.set(false)"></div>}
    <aside class="sidebar fixed inset-y-0 left-0 z-50 flex w-[290px] shrink-0 flex-col overflow-y-auto border-r border-ink-700 bg-ink-900 px-5
                  transition-all duration-200 lg:static lg:translate-x-0"
           [class.sb-collapsed]="collapsed()" [class.-translate-x-full]="!mobileOpen()">
      <a routerLink="/cases" class="sb-center flex items-center gap-3 px-1 pt-7 pb-2" (click)="mobileOpen.set(false)">
        <span class="brand-mark"><app-icon name="logo" [size]="20" /></span>
        <span class="sb-label leading-tight">
          <span class="block text-[19px] font-semibold tracking-tight text-slate-100">DFIR Platform</span>
          <span class="block text-xs text-slate-400">Evidence &amp; analysis</span>
        </span>
      </a>

      <nav class="flex-1 pb-5" (click)="mobileOpen.set(false)">
        @for (g of groups(); track g.group) {
          <div class="sb-divider mx-2 my-3.5 h-px bg-ink-700"></div>
          <div class="nav-heading">{{ g.group }}</div>
          <ul class="flex flex-col gap-1">
            @for (i of g.items; track i.label) {
              <li><a class="nav-link"
                     [routerLink]="i.path" routerLinkActive="nav-on" [routerLinkActiveOptions]="{ exact: i.exact ?? false }"
                     [attr.data-tour]="i.tour" [title]="collapsed() ? i.label : ''">
                <app-icon [name]="i.icon" /><span class="sb-label">{{ i.label }}</span></a></li>
            }
          </ul>
        }
      </nav>

      @if (ws.case()) {
        <div class="sb-label mb-5 rounded-xl border border-ink-700 bg-ink-850 p-3 text-xs">
          <div class="mb-1.5 flex items-center justify-between font-medium text-slate-300">
            <span>Live jobs</span>
            <span class="flex items-center gap-1.5" [class]="ws.jobsConnected() ? 'text-emerald-400' : 'text-slate-500'">
              <span class="h-1.5 w-1.5 rounded-full" [class]="ws.jobsConnected() ? 'bg-emerald-400' : 'bg-slate-500'"></span>
              {{ ws.jobsConnected() ? 'Connected' : 'Offline' }}</span>
          </div>
          @for (j of ws.activeJobs().slice(0, 3); track j.id) {
            <div class="mt-2"><div class="mb-1 truncate text-slate-400" [title]="j.stage">{{ j.evidence_number }} · {{ j.stage || j.job_type }}</div>
              <app-progress [done]="j.progress_done" [total]="j.progress_total" /></div>
          } @empty {<div class="text-slate-500">No active jobs</div>}
        </div>
      }
    </aside>

    <!-- ───────── Content ───────── -->
    <div class="flex min-w-0 flex-1 flex-col">
      <header class="flex h-[72px] shrink-0 items-center gap-2.5 border-b border-ink-700 bg-ink-900 px-4 lg:gap-4 lg:px-6">
        <button class="topbar-btn lg:hidden" (click)="mobileOpen.set(true)" aria-label="Open menu"><app-icon name="menu" /></button>
        <button class="topbar-btn hidden lg:inline-flex" (click)="toggleCollapse()" [attr.aria-label]="collapsed() ? 'Expand sidebar' : 'Collapse sidebar'">
          <app-icon name="chevrons-left" [class.rotate-180]="collapsed()" /></button>
        <div class="hidden min-w-0 truncate text-lg font-semibold text-slate-200 lg:block">{{ title() }}</div>

        <button class="ml-auto flex h-11 w-11 shrink-0 items-center justify-center gap-2.5 rounded-lg border border-ink-700 bg-ink-850 text-sm text-slate-500
                       transition-colors hover:border-sky-700 hover:bg-ink-900 xl:mx-auto xl:w-auto xl:max-w-[420px] xl:flex-1 xl:justify-start xl:px-3.5"
                (click)="paletteOpen.set(true)" aria-label="Search">
          <app-icon name="search" /><span class="hidden flex-1 truncate text-left xl:inline">Search cases, pages…</span>
          <kbd class="hidden xl:inline">Ctrl K</kbd></button>

        <!-- case switcher -->
        <div class="relative">
          <button class="inline-flex h-11 max-w-[300px] items-center gap-2.5 rounded-lg border px-3.5 text-sm font-medium text-slate-200 transition-colors"
                  style="border-color: var(--brand-100); background: var(--brand-25)" (click)="toggle('case', $event)">
            <app-icon name="briefcase" class="text-sky-300" />
            <span class="hidden truncate sm:inline">{{ ws.case() ? ws.case()!.case_number + ' – ' + ws.case()!.title : 'Select a case' }}</span>
            <app-icon name="chevron-down" [size]="14" class="hidden text-slate-400 sm:inline-flex" />
          </button>
          @if (menu() === 'case') {
            <div class="menu right-0 w-[340px] max-w-[90vw]" (click)="$event.stopPropagation()">
              <div class="menu-head">Switch case</div>
              <div class="max-h-80 overflow-y-auto">
                @for (c of cases(); track c.id) {
                  <a class="menu-item min-h-[52px]" [class.bg-sky-50]="c.id === ws.case()?.id" [routerLink]="['/cases', c.id]" (click)="menu.set(null)">
                    <app-icon name="check" [size]="16" [class.invisible]="c.id !== ws.case()?.id" class="text-sky-300!" />
                    <span class="stack"><strong>{{ c.case_number }}</strong><small class="truncate">{{ c.title }}</small></span>
                  </a>
                } @empty {<div class="px-4 py-3 text-sm text-slate-500">{{ casesLoaded() ? 'You are not a member of any case.' : 'Loading…' }}</div>}
              </div>
              <div class="menu-sep"></div>
              <a class="menu-item" routerLink="/cases" (click)="menu.set(null)"><app-icon name="briefcase" />All cases</a>
            </div>
          }
        </div>

        <button class="topbar-btn" (click)="theme.toggle()" [attr.aria-label]="theme.current() === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'">
          <app-icon [name]="theme.current() === 'dark' ? 'sun' : 'moon'" /></button>

        <!-- jobs -->
        <div class="relative">
          <button class="topbar-btn" (click)="toggle('jobs', $event)" aria-label="Processing jobs">
            <app-icon name="bell" />
            @if (ws.activeJobs().length) {<span class="topbar-badge">{{ ws.activeJobs().length }}</span>}
          </button>
          @if (menu() === 'jobs') {
            <div class="menu right-0 w-80 max-w-[90vw]" (click)="$event.stopPropagation()">
              <div class="menu-head">Processing jobs</div>
              @if (!ws.case()) {<div class="px-4 py-3 text-sm text-slate-500">Open a case to follow its jobs.</div>}
              @else {
                @for (j of ws.activeJobs(); track j.id) {
                  <div class="px-4 py-2.5 text-sm">
                    <div class="mb-1.5 flex justify-between gap-2"><span class="truncate text-slate-200">{{ j.stage || j.job_type }}</span>
                      <span class="text-xs text-slate-500">{{ j.evidence_number }}</span></div>
                    <app-progress [done]="j.progress_done" [total]="j.progress_total" />
                  </div>
                } @empty {<div class="px-4 py-3 text-sm text-slate-500">No jobs running.</div>}
                <div class="menu-sep"></div>
                <a class="menu-item" [routerLink]="['/cases', ws.case()!.id, 'jobs']" (click)="menu.set(null)"><app-icon name="cpu" />All jobs</a>
              }
            </div>
          }
        </div>

        <!-- profile -->
        <div class="relative">
          <button class="inline-flex h-11 shrink-0 items-center gap-2.5 rounded-full border border-ink-700 bg-ink-900 pr-1.5 pl-1.5 text-sm font-medium text-slate-300
                         transition-colors hover:bg-ink-800 md:pr-3" (click)="toggle('user', $event)">
            <span class="inline-flex h-8 w-8 items-center justify-center rounded-full text-[13px] font-semibold text-white" style="background: var(--brand-solid)">{{ initial() }}</span>
            <span class="hidden max-w-[120px] truncate md:inline">{{ auth.me()?.username }}</span>
            <app-icon name="chevron-down" [size]="14" class="hidden text-slate-400 md:inline-flex" />
          </button>
          @if (menu() === 'user') {
            <div class="menu right-0 w-64" (click)="$event.stopPropagation()">
              <div class="px-4 pt-2 pb-3">
                <div class="font-medium text-slate-100">{{ auth.me()?.full_name || auth.me()?.username }}</div>
                <div class="text-xs text-slate-400">{{ role() }}</div>
                <div class="mt-1.5 flex items-center gap-1.5 text-xs text-slate-500" title="Times are displayed in this zone">
                  <app-icon name="globe" [size]="13" />{{ auth.tz() }}</div>
              </div>
              <div class="menu-sep"></div>
              <a class="menu-item" routerLink="/profile" (click)="menu.set(null)"><app-icon name="user" />My account</a>
              <button class="menu-item" (click)="theme.toggle()"><app-icon [name]="theme.current() === 'dark' ? 'sun' : 'moon'" />
                {{ theme.current() === 'dark' ? 'Light theme' : 'Dark theme' }}</button>
              <div class="menu-sep"></div>
              <button class="menu-item text-rose-400!" (click)="auth.logout()"><app-icon name="logout" class="text-rose-400!" />Sign out</button>
            </div>
          }
        </div>
      </header>

      <main class="min-h-0 flex-1 overflow-auto"><router-outlet /></main>
    </div>
  </div>
  @if (paletteOpen()) {<app-palette (closed)="paletteOpen.set(false)" />}`,
  host: {
    '(document:click)': 'menu.set(null)',
    '(document:keydown)': 'onKey($event)',
  },
})
export class Shell {
  auth = inject(Auth);
  theme = inject(Theme);
  ws = inject(Workspace);
  private api = inject(Api);
  private router = inject(Router);

  collapsed = signal(localStorage.getItem(COLLAPSE_KEY) === '1');
  mobileOpen = signal(false);
  paletteOpen = signal(false);
  menu = signal<Menu>(null);
  cases = signal<Case[]>([]);
  casesLoaded = signal(false);

  private url = toSignal(this.router.events.pipe(filter((e) => e instanceof NavigationEnd), map(() => this.router.url)),
    { initialValue: this.router.url });

  title = computed(() => {
    const path = this.url().split(/[?#]/)[0].replace(/^\/+/, '');
    const m = path.match(/^cases\/[^/]+\/([^/]+)(\/.+)?/);
    if (m) return m[1] === 'evidence' && m[2] ? 'Evidence item' : caseNavLabel(m[1]) ?? 'Case';
    return PAGE_TITLES[path] ?? '';
  });

  groups = computed(() => {
    const c = this.ws.case();
    const out: SideGroup[] = [];
    if (c) {
      for (const g of CASE_NAV) out.push({ group: g.group, items: g.items.map((i) => ({ ...i, path: ['/cases', c.id, i.path], tour: i.path })) });
    }
    const manage: SideItem[] = [{ path: '/cases', label: 'All cases', icon: 'briefcase', exact: true }];
    if (this.auth.canSeeAudit()) manage.push({ path: '/audit', label: 'Audit log', icon: 'history', exact: false });
    manage.push({ path: '/admin/yara', label: 'YARA rules', icon: 'shield-check', exact: false });
    if (this.auth.isAdmin()) manage.push({ path: '/admin/users', label: 'Users', icon: 'users', exact: false });
    manage.push({ path: '/profile', label: 'My account', icon: 'user', exact: false });
    out.push({ group: c ? 'Manage' : 'Overview', items: manage });
    return out;
  });

  initial = computed(() => (this.auth.me()?.full_name || this.auth.me()?.username || '?').trim().charAt(0).toUpperCase());
  role = computed(() => (this.auth.me()?.role ?? '').replace(/_/g, ' ').toLowerCase().replace(/^\w/, (s) => s.toUpperCase()));

  toggleCollapse() {
    this.collapsed.set(!this.collapsed());
    localStorage.setItem(COLLAPSE_KEY, this.collapsed() ? '1' : '0');
  }

  toggle(m: Exclude<Menu, null>, e: Event) {
    e.stopPropagation();
    this.menu.set(this.menu() === m ? null : m);
    if (m === 'case' && this.menu() === 'case') this.loadCases();
  }

  async loadCases() {
    try { this.cases.set((await firstValueFrom(this.api.page<Case>('cases/', { page_size: 50 }))).results); }
    finally { this.casesLoaded.set(true); }
  }

  onKey(e: KeyboardEvent) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); this.paletteOpen.set(true); }
    else if (e.key === 'Escape') { this.menu.set(null); this.mobileOpen.set(false); }
  }
}
