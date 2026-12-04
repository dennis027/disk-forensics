import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { Auth } from '../core/auth';
import { ts } from '../core/format';
import { Empty, Pager } from '../shared/ui';

@Component({
  selector: 'app-audit',
  imports: [FormsModule, Pager, Empty],
  template: `
  <div class="flex h-full flex-col p-6">
    <div class="mb-3 flex items-center gap-3">
      <h1 class="page-title">Audit log</h1>
      <input class="input ml-4 w-72" placeholder="Search action, user, object… (Enter)" [(ngModel)]="q" (keyup.enter)="page.set(1); load()">
      <button class="btn ml-auto" (click)="verify()">Verify hash chain</button>
    </div>
    @if (chain(); as c) {
      <div class="mb-3 rounded border px-3 py-2 text-sm" [class]="c.valid ? 'border-emerald-700 bg-emerald-950 text-emerald-200' : 'border-rose-600 bg-rose-950 text-rose-100'">
        @if (c.valid) {✓ Chain intact: {{ c.checked.toLocaleString() }} entries verified. Head <span class="mono">{{ c.head_hash }}</span>}
        @else {✗ Chain broken at entry #{{ c.broken_at_seq }}: {{ c.reason }}. Entries from that point may have been altered.}
      </div>
    }
    <div class="panel min-h-0 flex-1 overflow-auto"><table class="tbl">
      <thead><tr><th>#</th><th>Time ({{ auth.tz() }})</th><th>User</th><th>Action</th><th>Object</th><th>IP</th><th>Details</th><th>Entry hash</th></tr></thead>
      <tbody>@for (e of entries(); track e.seq) {
        <tr><td class="tabular-nums">{{ e.seq }}</td><td class="mono whitespace-nowrap">{{ fmt(e.timestamp) }}</td><td>{{ e.actor_name }}</td>
          <td class="mono">{{ e.action }}</td><td class="max-w-xs truncate text-xs" [title]="e.object_repr">{{ e.object_type }} {{ e.object_repr }}</td>
          <td class="mono text-xs">{{ e.ip_address || '' }}</td><td class="mono max-w-sm truncate text-[11px] text-slate-400" [title]="json(e.details)">{{ json(e.details) }}</td>
          <td class="mono text-[11px] text-slate-500" [title]="e.entry_hash">{{ e.entry_hash.slice(0, 12) }}…</td></tr>
      }</tbody></table>
      @if (!entries().length) {<app-empty title="No entries" />}
    </div>
    <app-pager [count]="count()" [page]="page()" (go)="page.set($event); load()" />
  </div>`,
  host: { class: 'block h-full' },
})
export class Audit {
  private api = inject(Api);
  auth = inject(Auth);
  entries = signal<any[]>([]);
  count = signal(0);
  page = signal(1);
  chain = signal<any>(null);
  q = '';

  constructor() { this.load(); }
  async load() {
    const r = await firstValueFrom(this.api.page<any>('audit/', { search: this.q, page: this.page() }));
    this.entries.set(r.results);
    this.count.set(r.count);
  }
  async verify() { this.chain.set(await firstValueFrom(this.api.get('audit/verify/'))); }
  json(d: any) { return JSON.stringify(d); }
  fmt(v: string) { return ts(v, this.auth.tz()); }
}
