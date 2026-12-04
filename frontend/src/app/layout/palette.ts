import { Component, ElementRef, computed, inject, output, signal, viewChild } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { Auth } from '../core/auth';
import { Case } from '../core/models';
import { CASE_NAV, Workspace } from '../core/workspace';
import { Icon } from '../shared/icon';

interface Hit { label: string; sub: string; icon: string; link: any[]; group: string; }

/** Ctrl+K: jump to a page of the open case, a global page, or another case. */
@Component({
  selector: 'app-palette',
  imports: [FormsModule, Icon],
  template: `
  <div class="fixed inset-0 z-[60] flex items-start justify-center p-4 pt-[12vh]" style="background: var(--overlay)" (click)="closed.emit()">
    <div class="w-full max-w-xl overflow-hidden rounded-2xl border border-ink-700 bg-ink-900" style="box-shadow: var(--shadow-lg)"
         (click)="$event.stopPropagation()">
      <div class="flex items-center gap-3 border-b border-ink-700 px-4">
        <app-icon name="search" class="text-slate-400" />
        <input #q class="h-14 flex-1 bg-transparent text-[15px] text-slate-100 placeholder-slate-500 outline-none"
               placeholder="Search cases and pages…" [ngModel]="query()" (ngModelChange)="query.set($event); cursor.set(0)"
               (keydown)="key($event)" autocomplete="off" spellcheck="false">
        <kbd>Esc</kbd>
      </div>
      <div class="max-h-[50vh] overflow-y-auto py-2">
        @for (h of hits(); track $index; let i = $index) {
          @if (i === 0 || hits()[i - 1].group !== h.group) {<div class="menu-head">{{ h.group }}</div>}
          <button class="menu-item" [class.bg-ink-800]="i === cursor()" (mouseenter)="cursor.set(i)" (click)="go(h)">
            <app-icon [name]="h.icon" />
            <span class="stack"><strong>{{ h.label }}</strong>@if (h.sub) {<small>{{ h.sub }}</small>}</span>
          </button>
        } @empty {<div class="px-4 py-8 text-center text-sm text-slate-500">Nothing matches “{{ query() }}”.</div>}
      </div>
    </div>
  </div>`,
})
export class Palette {
  readonly closed = output<void>();
  private router = inject(Router);
  private api = inject(Api);
  private auth = inject(Auth);
  private ws = inject(Workspace);
  private input = viewChild.required<ElementRef<HTMLInputElement>>('q');
  query = signal('');
  cursor = signal(0);
  cases = signal<Case[]>([]);

  private all = computed<Hit[]>(() => {
    const out: Hit[] = [];
    const c = this.ws.case();
    if (c) for (const g of CASE_NAV) for (const i of g.items)
      out.push({ label: i.label, sub: `${c.case_number} · ${g.group}`, icon: i.icon, link: ['/cases', c.id, i.path], group: 'This case' });
    out.push({ label: 'All cases', sub: '', icon: 'briefcase', link: ['/cases'], group: 'Pages' });
    if (this.auth.canSeeAudit()) out.push({ label: 'Audit log', sub: '', icon: 'history', link: ['/audit'], group: 'Pages' });
    out.push({ label: 'YARA rules', sub: '', icon: 'shield-check', link: ['/admin/yara'], group: 'Pages' });
    if (this.auth.isAdmin()) out.push({ label: 'Users', sub: '', icon: 'users', link: ['/admin/users'], group: 'Pages' });
    out.push({ label: 'My account', sub: '', icon: 'user', link: ['/profile'], group: 'Pages' });
    for (const k of this.cases())
      out.push({ label: k.case_number, sub: k.title, icon: 'folder', link: ['/cases', k.id], group: 'Cases' });
    return out;
  });

  hits = computed(() => {
    const q = this.query().trim().toLowerCase();
    const list = q ? this.all().filter((h) => `${h.label} ${h.sub}`.toLowerCase().includes(q)) : this.all();
    return list.slice(0, 40);
  });

  constructor() {
    firstValueFrom(this.api.page<Case>('cases/', { page_size: 100 })).then((p) => this.cases.set(p.results)).catch(() => {});
    queueMicrotask(() => this.input().nativeElement.focus());
  }

  key(e: KeyboardEvent) {
    const n = this.hits().length;
    if (e.key === 'ArrowDown') { e.preventDefault(); this.cursor.set(n ? (this.cursor() + 1) % n : 0); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); this.cursor.set(n ? (this.cursor() - 1 + n) % n : 0); }
    else if (e.key === 'Enter') { const h = this.hits()[this.cursor()]; if (h) this.go(h); }
    else if (e.key === 'Escape') this.closed.emit();
  }

  go(h: Hit) {
    this.router.navigate(h.link);
    this.closed.emit();
  }
}
