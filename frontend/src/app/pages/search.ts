import { Component, effect, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { CaseContext } from '../core/case-context';
import { JobsSocket } from '../core/jobs-socket';
import { hex } from '../core/format';
import { Toasts } from '../core/toast';
import { Empty, Pager, Pill } from '../shared/ui';

@Component({
  selector: 'app-search',
  imports: [FormsModule, RouterLink, Pill, Pager, Empty],
  template: `
  <div class="flex h-full min-h-0">
    <div class="w-80 shrink-0 overflow-auto border-r border-ink-700 bg-ink-900 p-3">
      <h1 class="mb-3 text-xl font-semibold tracking-tight text-slate-100">Keyword search</h1>
      <form (ngSubmit)="run()">
        <label class="label">Evidence</label>
        <select class="input mb-2" name="ev" [(ngModel)]="form.evidence" required>
          @for (e of ctx.evidence(); track e.id) {<option [value]="e.id">{{ e.evidence_number }} {{ e.label }}</option>}</select>
        <label class="label">Mode</label>
        <select class="input mb-2" name="mode" [(ngModel)]="form.mode"><option value="TEXT">Text (case-insensitive)</option>
          <option value="REGEX">Regular expression (bytes)</option><option value="HEX">Hex bytes</option></select>
        <label class="label">Query</label>
        <input class="input mono mb-2" name="q" [(ngModel)]="form.query" required minlength="3" [placeholder]="form.mode === 'HEX' ? '4D 5A 90 00' : 'aurora'">
        @if (form.mode !== 'HEX') {
          <div class="mb-3 flex gap-3 text-xs"><label><input type="checkbox" name="a" [(ngModel)]="enc.ascii"> ASCII/UTF-8</label>
            <label><input type="checkbox" name="u" [(ngModel)]="enc.utf16"> UTF-16LE</label></div>
        }
        <button class="btn btn-primary w-full justify-center" [disabled]="!ctx.canWrite()">Search raw image</button>
        <p class="mt-2 text-xs text-slate-500">Scans every byte of the media, including unallocated space, slack and unpartitioned areas. Each hit is mapped to its volume and file where possible.</p>
      </form>
      <div class="mt-4 border-t border-ink-700 pt-3"><div class="label">Previous searches</div>
        @for (s of searches(); track s.id) {
          <div class="cursor-pointer rounded px-2 py-1 text-sm hover:bg-ink-800" [class.bg-ink-700]="cur()?.id === s.id" (click)="open(s)">
            <span class="mono">{{ s.query }}</span> <span class="text-xs text-slate-500">{{ s.mode }} · {{ ctx.evidenceLabel(s.evidence) }}</span>
            <div class="text-xs"><app-pill [value]="s.status === 'DONE' ? 'COMPLETE' : s.status" [text]="s.status" /> {{ s.hit_count }} hits{{ s.truncated ? ' (truncated)' : '' }}</div></div>
        }
      </div>
    </div>
    <div class="flex min-w-0 flex-1 flex-col">
      <div class="min-h-0 flex-1 overflow-auto">
        <table class="tbl"><thead><tr><th>Image offset</th><th>Encoding</th><th>Region</th><th>File</th><th>Context</th></tr></thead>
          <tbody>@for (h of hits(); track h.id) {
            <tr class="row" (click)="toHex(h)">
              <td class="mono">{{ hex(h.image_offset, 10) }}</td><td class="text-xs">{{ h.encoding }}</td><td class="text-xs">{{ h.region }}</td>
              <td class="mono max-w-xs truncate">@if (h.fs_entry) {<a class="text-sky-300" [routerLink]="['../filesystem']" [queryParams]="{ entry: h.fs_entry }" (click)="$event.stopPropagation()">{{ h.path }}</a>}</td>
              <td class="mono max-w-xl truncate text-slate-300">{{ h.preview }}</td></tr>
          }</tbody></table>
        @if (!hits().length) {<app-empty title="No hits to show" />}
      </div>
      <app-pager [count]="count()" [page]="page()" (go)="page.set($event); loadHits()" />
    </div>
  </div>`,
  host: { class: 'block h-full' },
})
export class Search {
  private api = inject(Api);
  private router = inject(Router);
  private toasts = inject(Toasts);
  private socket = inject(JobsSocket);
  ctx = inject(CaseContext);
  searches = signal<any[]>([]);
  cur = signal<any>(null);
  hits = signal<any[]>([]);
  count = signal(0);
  page = signal(1);
  form = { evidence: '', mode: 'TEXT', query: '' };
  enc = { ascii: true, utf16: true };
  hex = hex;

  constructor() {
    this.form.evidence = this.ctx.evidence()[0]?.id ?? '';
    this.loadSearches();
    effect(() => {
      const j = this.socket.lastUpdate();
      if (j?.job_type === 'SEARCH' && ['SUCCEEDED', 'FAILED'].includes(j.status)) this.loadSearches(true);
    });
  }

  async loadSearches(refreshCurrent = false) {
    const r = await firstValueFrom(this.api.page<any>('searches/', { case: this.ctx.id(), page_size: 50, ordering: '-created_at' }));
    this.searches.set(r.results);
    if (refreshCurrent && this.cur()) this.open(r.results.find((s: any) => s.id === this.cur().id) ?? this.cur());
  }

  async run() {
    const encodings = this.form.mode === 'HEX' ? [] : [...(this.enc.ascii ? ['ascii'] : []), ...(this.enc.utf16 ? ['utf-16le'] : [])];
    try {
      const s = await firstValueFrom(this.api.post<any>('searches/', { case: this.ctx.id(), ...this.form, encodings }));
      this.toasts.ok('Search queued');
      await this.loadSearches();
      this.open(s);
    } catch (e) { this.toasts.err(errorText(e)); }
  }

  open(s: any) { this.cur.set(s); this.page.set(1); this.loadHits(); }

  async loadHits() {
    const r = await firstValueFrom(this.api.page<any>(`searches/${this.cur().id}/hits/`, { case: this.ctx.id(), page: this.page() }));
    this.hits.set(r.results);
    this.count.set(r.count);
  }

  toHex(h: any) {
    this.router.navigate(['/cases', this.ctx.id(), 'hex'], { queryParams: { evidence: this.cur().evidence, offset: h.image_offset, len: h.length } });
  }
}
