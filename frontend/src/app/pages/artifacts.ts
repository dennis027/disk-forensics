import { Component, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { CaseContext } from '../core/case-context';
import { titleCase, ts } from '../core/format';
import { Artifact } from '../core/models';
import { Toasts } from '../core/toast';
import { Empty, Pager, Pill, Spinner } from '../shared/ui';

@Component({
  selector: 'app-artifacts',
  imports: [FormsModule, RouterLink, Pill, Pager, Empty, Spinner],
  template: `
  <div class="flex h-full min-h-0">
    <div class="w-60 shrink-0 overflow-auto border-r border-ink-700 bg-ink-900 py-2 text-sm">
      <div class="px-3 pb-2 text-xs font-semibold uppercase tracking-wider text-slate-500">Artifact types</div>
      <div class="cursor-pointer px-3 py-1 hover:bg-ink-800" [class.bg-ink-700]="!type()" (click)="setType('')">All</div>
      @for (t of types(); track t.artifact_type) {
        <div class="flex cursor-pointer justify-between px-3 py-1 hover:bg-ink-800" [class.bg-ink-700]="type() === t.artifact_type" (click)="setType(t.artifact_type)">
          <span>{{ title(t.artifact_type) }}</span><span class="text-slate-500">{{ t.count }}</span></div>
      }
      <div class="mt-4 border-t border-ink-700 px-3 pt-3 text-xs font-semibold uppercase tracking-wider text-slate-500">Parsed sources</div>
      @for (s of sourceStatus(); track s.status) {
        <div class="flex justify-between px-3 py-0.5 text-xs"><app-pill [value]="s.status === 'OK' ? 'COMPLETE' : s.status === 'FAILED' ? 'FAILED' : 'INFO'" [text]="s.status" /><span>{{ s.n }}</span></div>
      }
      <button class="mx-3 mt-2 text-xs text-sky-300" (click)="showSources.set(!showSources())">{{ showSources() ? 'Hide' : 'Show' }} parser log</button>
    </div>
    <div class="flex min-w-0 flex-1 flex-col">
      <div class="flex items-center gap-2 border-b border-ink-700 bg-ink-900 px-4 py-2">
        <h1 class="mr-2 text-xl font-semibold tracking-tight text-slate-100">{{ type() ? title(type()) : 'All artifacts' }}</h1>
        <input class="input ml-auto w-72" placeholder="Search summaries… (Enter)" [(ngModel)]="q" (keyup.enter)="reload()">
        <select class="input w-44" [(ngModel)]="evidence" (change)="reload()"><option value="">All evidence</option>
          @for (e of ctx.evidence(); track e.id) {<option [value]="e.id">{{ e.evidence_number }}</option>}</select>
      </div>
      @if (showSources()) {
        <div class="max-h-64 overflow-auto border-b border-ink-700">
          <table class="tbl"><thead><tr><th>Source</th><th>Parser</th><th>Status</th><th>Records</th><th>Messages</th></tr></thead>
            <tbody>@for (s of sources(); track s.id) {
              <tr><td class="mono">{{ s.path }}</td><td class="text-xs">{{ s.parser }} {{ s.parser_version }}</td><td><app-pill [value]="s.status === 'OK' ? 'COMPLETE' : s.status" [text]="s.status" /></td>
                <td>{{ s.record_count }}</td><td class="text-xs text-slate-400">{{ (s.messages || []).join(' · ') }}</td></tr>
            }</tbody></table>
        </div>
      }
      <div class="min-h-0 flex-1 overflow-auto">
        @if (loading()) {<app-spinner />} @else {
          <table class="tbl"><thead><tr><th>Time ({{ auth.tz() }})</th><th>Type</th><th>Summary</th><th>User</th><th>Evidence</th></tr></thead>
            <tbody>@for (a of items(); track a.id) {
              <tr class="row" [class.sel]="sel()?.id === a.id" (click)="sel.set(a)">
                <td class="mono whitespace-nowrap">{{ fmt(a.primary_ts) }}</td><td class="text-xs whitespace-nowrap">{{ title(a.artifact_type) }}</td>
                <td class="max-w-xl truncate" [title]="a.summary">{{ a.summary }}</td><td class="whitespace-nowrap">{{ a.user || '' }}</td><td class="text-xs whitespace-nowrap text-slate-400">{{ a.evidence_number }}</td></tr>
            }</tbody></table>
          @if (!items().length) {<app-empty title="No artifacts">Artifacts are extracted from known locations: registry hives, event logs, prefetch, LNK files, browser databases, Recycle Bin and scheduled tasks.</app-empty>}
        }
      </div>
      <app-pager [count]="count()" [page]="page()" (go)="page.set($event); load()" />
    </div>
    @if (sel(); as a) {
      <div class="w-[32rem] shrink-0 overflow-auto border-l border-ink-700 bg-ink-900">
        <div class="flex border-b border-ink-700 p-3"><div><div class="text-xs uppercase text-slate-400">{{ title(a.artifact_type) }}</div>
          <div class="font-semibold text-slate-100">{{ a.summary }}</div></div>
          <button class="ml-auto text-slate-400 hover:text-slate-100" (click)="sel.set(null)">✕</button></div>
        <div class="p-3">
          <div class="label">Extracted values</div>
          <dl class="kv mb-3">@for (kv of entries(a.data); track kv[0]) {<dt>{{ kv[0] }}</dt><dd class="mono whitespace-pre-wrap">{{ kv[1] }}</dd>}</dl>
          <div class="label">Source</div>
          <dl class="kv mb-3"><dt>Evidence</dt><dd>{{ a.evidence_number }}</dd><dt>File</dt><dd class="mono">
            @if (a.fs_entry) {<a class="text-sky-300 hover:underline" [routerLink]="['../filesystem']" [queryParams]="{ entry: a.fs_entry }">{{ a.source_path }}</a>} @else {<span>{{ a.source_path }}</span>}</dd>
            <dt>Parser</dt><dd>{{ a.parser }} v{{ a.parser_version }} ({{ a.parse_status }})</dd>
            @for (kv of entries(a.locator); track kv[0]) {<dt>{{ kv[0] }}</dt><dd class="mono">{{ kv[1] }}</dd>}</dl>
          @if (ctx.canWrite()) {<button class="btn btn-sm" (click)="bookmark(a)">Bookmark</button>}
        </div>
      </div>
    }
  </div>`,
  host: { class: 'block h-full' },
})
export class Artifacts {
  readonly artifact = input<string>();
  readonly artifact_type = input<string>();
  private api = inject(Api);
  private toasts = inject(Toasts);
  auth = inject(Auth);
  ctx = inject(CaseContext);
  types = signal<{ artifact_type: string; count: number }[]>([]);
  sources = signal<any[]>([]);
  sourceStatus = signal<{ status: string; n: number }[]>([]);
  showSources = signal(false);
  type = signal('');
  items = signal<Artifact[]>([]);
  count = signal(0);
  page = signal(1);
  loading = signal(true);
  sel = signal<Artifact | null>(null);
  q = '';
  evidence = '';
  title = titleCase;

  constructor() {
    this.init();
    effect(async () => {
      const id = this.artifact();
      if (id) this.sel.set(await firstValueFrom(this.api.get<Artifact>(`artifacts/${id}/`, { case: this.ctx.id() })));
    });
  }

  async init() {
    if (this.artifact_type()) this.type.set(this.artifact_type()!);
    this.types.set(await firstValueFrom(this.api.get<any[]>('artifacts/types/', { case: this.ctx.id() })));
    const src = await firstValueFrom(this.api.page<any>('artifact-sources/', { case: this.ctx.id(), page_size: 1000 }));
    this.sources.set(src.results);
    const counts: Record<string, number> = {};
    for (const s of src.results) counts[s.status] = (counts[s.status] ?? 0) + 1;
    this.sourceStatus.set(Object.entries(counts).map(([status, n]) => ({ status, n })));
    this.load();
  }

  setType(t: string) { this.type.set(t); this.reload(); }
  reload() { this.page.set(1); this.load(); }

  async load() {
    this.loading.set(true);
    const r = await firstValueFrom(this.api.page<Artifact>('artifacts/', {
      case: this.ctx.id(), artifact_type: this.type(), search: this.q, evidence: this.evidence, page: this.page(), ordering: 'primary_ts' }));
    this.items.set(r.results);
    this.count.set(r.count);
    this.loading.set(false);
  }

  entries(o: Record<string, any> | null) {
    return Object.entries(o ?? {}).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && !v.length))
      .map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v, null, 1) : String(v)]);
  }

  async bookmark(a: Artifact) {
    try {
      await firstValueFrom(this.api.post('bookmarks/', { case: this.ctx.id(), label: a.summary.slice(0, 200), ref: { type: 'artifact', id: String(a.id) } }));
      this.toasts.ok('Bookmarked');
    } catch (e) { this.toasts.err(errorText(e)); }
  }

  fmt(v: string | null) { return ts(v, this.auth.tz()); }
}
