import { Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { ts } from '../core/format';
import { Case } from '../core/models';
import { Toasts } from '../core/toast';
import { Icon } from '../shared/icon';
import { Avatar, Empty, Pill, Spinner, Stat } from '../shared/ui';

const FILTERS = [['', 'All'], ['OPEN', 'Open'], ['ON_HOLD', 'On hold'], ['CLOSED', 'Closed'], ['ARCHIVED', 'Archived']] as const;

@Component({
  selector: 'app-cases',
  imports: [FormsModule, RouterLink, Pill, Empty, Spinner, Stat, Avatar, Icon],
  template: `
  <div class="page">
    <div class="mb-5 flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
      <div><h1 class="page-title">Cases</h1>
        <p class="page-sub">Every investigation you are a member of, who leads it and how much evidence it holds.</p></div>
      @if (auth.canOpenCases()) {
        <button class="btn btn-primary" (click)="showNew.set(true)"><app-icon name="plus" [size]="17" />New case</button>}
    </div>

    <div class="stat-grid">
      <app-stat icon="briefcase" tone="brand" label="Cases" [value]="cases().length" />
      <app-stat icon="activity" tone="green" label="Open" [value]="countOf('OPEN')" />
      <app-stat icon="drive" tone="purple" label="Evidence items" [value]="evidenceTotal()" />
      <app-stat icon="clock" tone="pink" label="On hold or closed" [value]="countOf('ON_HOLD') + countOf('CLOSED')" />
    </div>

    <div class="panel overflow-hidden">
      <div class="toolbar">
        <div class="seg max-w-full overflow-x-auto">
          @for (f of filters; track f[0]) {
            <button [class.on]="status() === f[0]" (click)="status.set(f[0])">{{ f[1] }}
              <span class="count">{{ f[0] ? countOf(f[0]) : cases().length }}</span></button>
          }
        </div>
        <label class="search-box">
          <input class="input" placeholder="Search number, title or lead" [ngModel]="q()" (ngModelChange)="q.set($event)">
          <app-icon name="search" />
        </label>
      </div>
      @if (loading()) {<app-spinner />} @else {
        <div class="overflow-x-auto">
          <table class="tbl tbl-roomy">
            <thead><tr><th>Case</th><th>Lead investigator</th><th>Evidence</th><th>Opened</th><th>Status</th><th></th></tr></thead>
            <tbody>
              @for (c of shown(); track c.id) {
                <tr class="row" [routerLink]="['/cases', c.id]">
                  <td><div class="flex items-center gap-3">
                    <span class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-sky-100 text-sky-300"><app-icon name="folder" [size]="17" /></span>
                    <span class="stack"><strong>{{ c.title }}</strong><small class="font-mono">{{ c.case_number }}</small></span>
                    @if (c.is_demo) {<app-pill value="SYNTHETIC" text="Training" />}
                  </div></td>
                  <td><div class="flex items-center gap-2.5"><app-avatar [name]="c.lead_name" /><span>{{ c.lead_name || '—' }}</span></div></td>
                  <td><span class="stack"><strong>{{ c.evidence_count ?? 0 }} {{ c.evidence_count === 1 ? 'item' : 'items' }}</strong>
                    <small>{{ c.case_type || 'Unclassified' }}</small></span></td>
                  <td class="whitespace-nowrap">{{ fmt(c.opened_at) }}</td>
                  <td><app-pill [value]="c.status" /></td>
                  <td class="w-px text-right"><a class="btn btn-sm btn-soft" [routerLink]="['/cases', c.id]" (click)="$event.stopPropagation()">
                    <app-icon name="arrow-right" [size]="15" />Open</a></td>
                </tr>
              }
            </tbody>
          </table>
        </div>
        @if (!shown().length) {
          @if (cases().length) {<app-empty title="No matching cases" icon="search">Try another search or status.</app-empty>}
          @else {<app-empty title="No cases" icon="briefcase">You only see cases you are a member of. A lead investigator or administrator can open a case and add you to it.</app-empty>}
        }
      }
    </div>
  </div>

  @if (showNew()) {
    <div class="fixed inset-0 z-[60] flex items-center justify-center p-4" style="background: var(--overlay)" (click)="showNew.set(false)">
      <form class="w-full max-w-2xl rounded-2xl border border-ink-700 bg-ink-900" style="box-shadow: var(--shadow-lg)"
            (click)="$event.stopPropagation()" (ngSubmit)="create()">
        <div class="flex items-start justify-between border-b border-ink-700 px-6 py-5">
          <div><h2 class="text-lg font-semibold text-slate-100">Open a new case</h2>
            <p class="mt-0.5 text-sm text-slate-400">You can add evidence and team members once the case exists.</p></div>
          <button type="button" class="text-slate-400 hover:text-slate-100" (click)="showNew.set(false)" aria-label="Close"><app-icon name="x" /></button>
        </div>
        <div class="grid gap-4 p-6 sm:grid-cols-2">
          <div><label class="label">Case number *</label><input class="input" name="n" [(ngModel)]="form.case_number" required placeholder="e.g. IR-2026-014"></div>
          <div><label class="label">Title *</label><input class="input" name="t" [(ngModel)]="form.title" required></div>
          <div><label class="label">Case type</label><input class="input" name="ct" [(ngModel)]="form.case_type" placeholder="Insider / Malware / …"></div>
          <div><label class="label">Evidence source timezone</label><input class="input" name="tz" [(ngModel)]="form.source_timezone"
            title="Used to interpret local-time timestamps (FAT, EXIF)"></div>
          <div class="sm:col-span-2"><label class="label">Description</label><textarea class="input" rows="3" name="d" [(ngModel)]="form.description"></textarea></div>
        </div>
        <div class="flex justify-end gap-2.5 border-t border-ink-700 px-6 py-4">
          <button type="button" class="btn" (click)="showNew.set(false)">Cancel</button>
          <button class="btn btn-primary" [disabled]="busy()">Open case</button></div>
      </form>
    </div>
  }`,
})
export class Cases {
  private api = inject(Api);
  private router = inject(Router);
  private toasts = inject(Toasts);
  auth = inject(Auth);
  filters = FILTERS;
  cases = signal<Case[]>([]);
  loading = signal(true);
  showNew = signal(false);
  busy = signal(false);
  q = signal('');
  status = signal<string>('');
  form = { case_number: '', title: '', case_type: '', description: '', source_timezone: 'UTC' };

  evidenceTotal = computed(() => this.cases().reduce((n, c) => n + (c.evidence_count ?? 0), 0));
  shown = computed(() => {
    const q = this.q().trim().toLowerCase();
    return this.cases().filter((c) => (!this.status() || c.status === this.status())
      && (!q || `${c.case_number} ${c.title} ${c.lead_name ?? ''}`.toLowerCase().includes(q)));
  });

  constructor() { this.load(); }

  countOf(s: string) { return this.cases().filter((c) => c.status === s).length; }

  async load() {
    this.loading.set(true);
    try {
      const p = await firstValueFrom(this.api.page<Case>('cases/', { page_size: 500 }));
      this.cases.set(p.results);
    } catch (e) { this.toasts.err(errorText(e)); }
    finally { this.loading.set(false); }
  }

  async create() {
    this.busy.set(true);
    try {
      const c = await firstValueFrom(this.api.post<Case>('cases/', this.form));
      this.toasts.ok(`Case ${c.case_number} opened`);
      this.router.navigate(['/cases', c.id]);
    } catch (e) { this.toasts.err(errorText(e)); }
    finally { this.busy.set(false); }
  }

  fmt(v: string) { return ts(v, this.auth.tz()); }
}
