import { Component, computed, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { Auth } from '../core/auth';
import { CaseContext } from '../core/case-context';
import { ts } from '../core/format';
import { TimelineEvent } from '../core/models';
import { Chart, PALETTE, axisStyle } from '../shared/chart';
import { Empty, Pager, Pill, Spinner } from '../shared/ui';

const CATEGORIES = ['FILE', 'EXECUTION', 'USB', 'WEB', 'DOWNLOAD', 'PERSISTENCE', 'LOGON', 'DELETION', 'SYSTEM', 'EMAIL', 'OTHER'];

@Component({
  selector: 'app-timeline',
  imports: [FormsModule, RouterLink, Chart, Pill, Pager, Empty, Spinner],
  template: `
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex flex-wrap items-center gap-2 border-b border-ink-700 bg-ink-900 px-4 py-2">
      <h1 class="mr-2 text-xl font-semibold tracking-tight text-slate-100">Timeline</h1>
      <span class="text-xs text-slate-500">displayed in {{ auth.tz() }}; stored as UTC</span>
      <div class="ml-auto flex flex-wrap items-center gap-2">
        <input class="input w-56" placeholder="Description contains… (Enter)" [(ngModel)]="q" (keyup.enter)="reload()">
        <select class="input w-40" [(ngModel)]="evidence" (change)="reload()"><option value="">All evidence</option>
          @for (e of ctx.evidence(); track e.id) {<option [value]="e.id">{{ e.evidence_number }}</option>}</select>
        <label class="flex items-center gap-1 text-xs"><input type="checkbox" [(ngModel)]="hideSystem" (change)="reload()"> hide OS file churn</label>
        <input class="input w-44" type="datetime-local" [(ngModel)]="start" (change)="reload()" title="From (UTC)">
        <input class="input w-44" type="datetime-local" [(ngModel)]="end" (change)="reload()" title="To (UTC)">
        <button class="btn btn-sm" (click)="clearRange()">Clear range</button>
        <button class="btn btn-sm" (click)="exportCsv()">Export CSV</button>
      </div>
    </div>
    <div class="flex flex-wrap gap-1 border-b border-ink-700 px-4 py-1.5">
      @for (c of categories; track c; let i = $index) {
        <button class="chip cursor-pointer border" [style.border-color]="color(i)"
                [style.background]="cats().has(c) ? color(i) + '40' : 'transparent'" (click)="toggleCat(c)">{{ c }}</button>
      }
    </div>
    <div class="h-48 shrink-0 border-b border-ink-700"><app-chart class="h-full" [options]="histOptions()" (zoomed)="onZoom($event)" /></div>
    <div class="flex min-h-0 flex-1">
      <div class="flex min-w-0 flex-1 flex-col">
        <div class="min-h-0 flex-1 overflow-auto">
          @if (loading()) {<app-spinner />} @else {
            <table class="tbl"><thead><tr><th>Time</th><th>Kind</th><th>Category</th><th>Description</th><th>Source</th><th>Conf.</th></tr></thead>
              <tbody>@for (e of events(); track e.id) {
                <tr class="row" [class.sel]="sel()?.id === e.id" (click)="select(e)">
                  <td class="mono whitespace-nowrap">{{ fmt(e.ts) }}</td><td class="whitespace-nowrap text-xs text-slate-400">{{ e.ts_kind }}</td>
                  <td><span class="chip" [style.background]="catColor(e.category) + '33'" [style.color]="catColor(e.category)">{{ e.category }}</span></td>
                  <td class="max-w-2xl truncate" [title]="e.description">{{ e.description }}@if (e.caveats.length) {<span class="ml-1 text-amber-300" [title]="e.caveats.join('\\n')">⚠</span>}</td>
                  <td class="whitespace-nowrap text-xs text-slate-400">{{ e.evidence_number }} · {{ e.artifact_type || e.source_type }}</td>
                  <td><app-pill [value]="e.confidence" /></td></tr>
              }</tbody></table>
            @if (!events().length) {<app-empty title="No events in this view" />}
          }
        </div>
        <app-pager [count]="count()" [page]="page()" [pageSize]="200" (go)="page.set($event); load()" />
      </div>
      @if (sel(); as e) {
        <div class="w-[30rem] shrink-0 overflow-auto border-l border-ink-700 bg-ink-900 p-3">
          <div class="mb-2 flex"><div class="font-semibold text-slate-100">{{ e.description }}</div>
            <button class="ml-auto text-slate-400 hover:text-slate-100" (click)="sel.set(null)">✕</button></div>
          <dl class="kv mb-3">
            <dt>UTC</dt><dd class="mono">{{ e.ts }}</dd>
            <dt>Original value</dt><dd class="mono">{{ e.ts_original || '—' }}</dd>
            <dt>Source format</dt><dd>{{ e.ts_source_format }}</dd>
            <dt>Timestamp kind</dt><dd>{{ e.ts_kind }}</dd>
            <dt>Evidence</dt><dd>{{ e.evidence_number }}</dd>
            @if (e.path) {<dt>File</dt><dd class="mono"><a class="text-sky-300 hover:underline" [routerLink]="['../filesystem']" [queryParams]="{ entry: e.fs_entry }">{{ e.path }}</a></dd>}
            @if (e.artifact) {<dt>Artifact</dt><dd><a class="text-sky-300 hover:underline" [routerLink]="['../artifacts']" [queryParams]="{ artifact: e.artifact }">{{ e.artifact_type }} #{{ e.artifact }}</a></dd>}
            @if (e.user) {<dt>User</dt><dd>{{ e.user }}</dd>}
            <dt>Confidence</dt><dd><app-pill [value]="e.confidence" /></dd>
          </dl>
          @if (e.caveats.length) {<div class="mb-3 rounded border border-amber-600/50 bg-amber-950/30 p-2 text-xs text-amber-200">
            @for (c of e.caveats; track $index) {<div>• {{ c }}</div>}</div>}
          <div class="label">Related events (±30 min: same file, user or activity class)</div>
          @for (r of related(); track r.id) {
            <div class="cursor-pointer border-b border-ink-800 py-1 text-xs hover:bg-ink-800" (click)="select(r)">
              <span class="mono text-slate-400">{{ fmt(r.ts) }}</span> <span class="text-slate-500">{{ r.category }}</span> {{ r.description }}</div>
          } @empty {<div class="text-xs text-slate-500">None</div>}
        </div>
      }
    </div>
  </div>`,
  host: { class: 'block h-full' },
})
export class Timeline {
  readonly event = input<string>();
  private api = inject(Api);
  auth = inject(Auth);
  ctx = inject(CaseContext);
  categories = CATEGORIES;
  cats = signal<Set<string>>(new Set());
  events = signal<TimelineEvent[]>([]);
  hist = signal<any>(null);
  count = signal(0);
  page = signal(1);
  loading = signal(true);
  sel = signal<TimelineEvent | null>(null);
  related = signal<TimelineEvent[]>([]);
  q = '';
  evidence = '';
  hideSystem = true;
  start = '';
  end = '';

  histOptions = computed(() => {
    const h = this.hist();
    if (!h?.buckets?.length) return { title: { text: 'No events', left: 'center', top: 'middle', textStyle: { color: '#64748b', fontSize: 13 } } };
    const times = [...new Set<string>(h.buckets.map((b: any) => b.t))].sort();
    const series = CATEGORIES.filter((c) => h.buckets.some((b: any) => b.category === c)).map((c) => ({
      name: c, type: 'bar', stack: 'all', barMaxWidth: 18, itemStyle: { color: this.catColor(c) },
      data: times.map((t) => [t, h.buckets.find((b: any) => b.t === t && b.category === c)?.count ?? 0]),
    }));
    return {
      grid: { left: 50, right: 20, top: 12, bottom: 48 },
      tooltip: { trigger: 'axis' },
      xAxis: { type: 'time', ...axisStyle },
      yAxis: { type: 'value', ...axisStyle, minInterval: 1 },
      dataZoom: [{ type: 'slider', height: 16, bottom: 6, borderColor: '#283a5e', textStyle: { color: '#94a3b8' } }, { type: 'inside' }],
      series,
    };
  });

  constructor() {
    this.reload();
    effect(async () => {
      const id = this.event();
      if (id) this.select(await firstValueFrom(this.api.get<TimelineEvent>(`timeline/${id}/`, { case: this.ctx.id() })));
    });
  }

  params(): Record<string, any> {
    return {
      case: this.ctx.id(), q: this.q, evidence: this.evidence, hide_system: this.hideSystem,
      category__in: [...this.cats()], start: this.start ? this.start + 'Z' : '', end: this.end ? this.end + 'Z' : '',
    };
  }

  async reload() {
    this.page.set(1);
    this.hist.set(await firstValueFrom(this.api.get('timeline/histogram/', this.params())));
    this.load();
  }

  async load() {
    this.loading.set(true);
    const r = await firstValueFrom(this.api.page<TimelineEvent>('timeline/', { ...this.params(), page: this.page(), page_size: 200 }));
    this.events.set(r.results);
    this.count.set(r.count);
    this.loading.set(false);
  }

  async select(e: TimelineEvent) {
    this.sel.set(e);
    this.related.set(await firstValueFrom(this.api.get<TimelineEvent[]>(`timeline/${e.id}/related/`, { case: this.ctx.id() })));
  }

  toggleCat(c: string) {
    const s = new Set(this.cats());
    s.has(c) ? s.delete(c) : s.add(c);
    this.cats.set(s);
    this.reload();
  }

  onZoom(z: { start: number; end: number }) {
    if (!z.start || !z.end) return;
    this.start = new Date(z.start).toISOString().slice(0, 16);
    this.end = new Date(z.end).toISOString().slice(0, 16);
    this.page.set(1);
    this.load();
  }

  clearRange() { this.start = ''; this.end = ''; this.reload(); }
  exportCsv() { this.api.download('timeline/export/', { ...this.params(), format: 'csv' }).catch(() => {}); }
  color(i: number) { return PALETTE[i % PALETTE.length]; }
  catColor(c: string) { return PALETTE[Math.max(0, CATEGORIES.indexOf(c)) % PALETTE.length]; }
  fmt(v: string | null) { return ts(v, this.auth.tz()); }
}
