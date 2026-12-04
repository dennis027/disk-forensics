import { Component, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { CaseContext } from '../core/case-context';
import { bytes, hex } from '../core/format';
import { HexChunk, Recovered } from '../core/models';
import { HexView } from '../shared/hex-view';
import { Empty, Pager, Pill, Spinner } from '../shared/ui';

@Component({
  selector: 'app-recovery',
  imports: [FormsModule, Pill, Pager, Empty, Spinner, HexView],
  template: `
  <div class="flex h-full min-h-0">
    <div class="flex min-w-0 flex-1 flex-col">
      <div class="flex flex-wrap items-center gap-2 border-b border-ink-700 bg-ink-900 px-4 py-2">
        <h1 class="mr-4 text-xl font-semibold tracking-tight text-slate-100">Recovery &amp; carving</h1>
        <select class="input w-40" [(ngModel)]="f.method" (change)="reload()"><option value="">All methods</option>
          <option value="FS_METADATA">From FS metadata</option><option value="CARVED">Carved</option></select>
        <select class="input w-36" [(ngModel)]="f.validation" (change)="reload()"><option value="">Any validation</option>
          <option value="VALID">Valid</option><option value="PARTIAL">Partial</option><option value="UNKNOWN">Unknown</option></select>
        <select class="input w-36" [(ngModel)]="f.confidence" (change)="reload()"><option value="">Any confidence</option>
          <option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option></select>
        <select class="input w-44" [(ngModel)]="f.evidence" (change)="reload()"><option value="">All evidence</option>
          @for (e of ctx.evidence(); track e.id) {<option [value]="e.id">{{ e.evidence_number }}</option>}</select>
      </div>
      <div class="min-h-0 flex-1 overflow-auto">
        @if (loading()) {<app-spinner />} @else {
        <table class="tbl">
          <thead><tr><th>Name / original path</th><th>Method</th><th>Type</th><th class="text-right">Size</th><th>Image offset</th>
            <th>Validation</th><th>Confidence</th><th>SHA-256</th></tr></thead>
          <tbody>@for (r of items(); track r.id) {
            <tr class="row" [class.sel]="sel()?.id === r.id" (click)="select(r)">
              <td class="max-w-sm truncate" [title]="r.original_path || r.name">{{ r.original_path || r.name }}</td>
              <td><app-pill [value]="r.method === 'CARVED' ? 'CARVED' : 'DELETED'" [text]="r.method === 'CARVED' ? 'carved' : 'FS metadata'" /></td>
              <td>{{ r.file_type || r.extension }}</td><td class="text-right tabular-nums">{{ bytes(r.length) }}</td>
              <td class="mono">{{ hex(r.image_offset, 10) }}</td><td><app-pill [value]="r.validation" /></td>
              <td><app-pill [value]="r.confidence" /></td><td class="mono text-slate-400">{{ r.sha256.slice(0, 16) }}…</td></tr>
          }</tbody>
        </table>
        @if (!items().length) {<app-empty title="Nothing recovered">Deleted files whose content is still present are recovered from file-system metadata. Carving scans unallocated space and unpartitioned gaps.</app-empty>}
        }
      </div>
      <app-pager [count]="count()" [page]="page()" (go)="page.set($event); load()" />
    </div>
    @if (sel(); as r) {
      <div class="w-[34rem] shrink-0 overflow-auto border-l border-ink-700 bg-ink-900">
        <div class="flex border-b border-ink-700 p-3"><div class="font-semibold text-slate-100">{{ r.name }}</div>
          <button class="ml-auto text-slate-400 hover:text-slate-100" (click)="sel.set(null)">✕</button></div>
        <dl class="kv p-3">
          <dt>Evidence</dt><dd>{{ r.evidence_number }}@if (r.volume_index !== null) {<span> · volume {{ r.volume_index }}</span>}</dd>
          <dt>Method</dt><dd>{{ r.method === 'CARVED' ? 'Carved from unallocated space by file structure' : 'Recovered through file-system metadata' }}</dd>
          @if (r.original_path) {<dt>Original path</dt><dd class="mono">{{ r.original_path }}</dd>}
          <dt>Image offset</dt><dd class="mono">{{ hex(r.image_offset, 10) }} ({{ r.image_offset }})</dd>
          <dt>Length</dt><dd>{{ r.length.toLocaleString() }} bytes · {{ r.complete ? 'complete' : 'incomplete' }}</dd>
          <dt>Header</dt><dd class="mono">{{ r.header_hex }}</dd>
          <dt>MD5</dt><dd class="mono">{{ r.md5 }}</dd><dt>SHA-256</dt><dd class="mono">{{ r.sha256 }}</dd>
          <dt>Validation</dt><dd><app-pill [value]="r.validation" /> <app-pill [value]="r.confidence" /></dd>
          <dt>Reasons</dt><dd>@for (x of r.reasons; track $index) {<div class="text-xs">• {{ x }}</div>}</dd>
        </dl>
        @if (['jpg', 'png', 'gif'].includes(r.extension) && r.validation === 'VALID') {
          <div class="px-3"><div class="label">Preview (validated image, served as inert data)</div>
            <img class="max-h-64 rounded border border-ink-700" [src]="api.url('recovered/' + r.id + '/preview/', { case: ctx.id() })" alt="preview"></div>
        }
        <div class="flex gap-2 p-3"><button class="btn btn-sm" (click)="api.download('recovered/' + r.id + '/download/', { case: ctx.id() })">Export (audited)</button></div>
        @if (chunk(); as c) {<app-hex-view class="block px-2 pb-2" [dataB64]="c.data_b64" [baseOffset]="0" maxHeight="20rem" />}
      </div>
    }
  </div>`,
  host: { class: 'block h-full' },
})
export class Recovery {
  readonly item = input<string>();
  api = inject(Api);
  ctx = inject(CaseContext);
  items = signal<Recovered[]>([]);
  count = signal(0);
  page = signal(1);
  loading = signal(true);
  sel = signal<Recovered | null>(null);
  chunk = signal<HexChunk | null>(null);
  f = { method: '', validation: '', confidence: '', evidence: '' };
  bytes = bytes;
  hex = hex;

  constructor() {
    this.load();
    effect(async () => {
      const id = this.item();
      if (id) this.select(await firstValueFrom(this.api.get<Recovered>(`recovered/${id}/`, { case: this.ctx.id() })));
    });
  }

  reload() { this.page.set(1); this.load(); }

  async load() {
    this.loading.set(true);
    const r = await firstValueFrom(this.api.page<Recovered>('recovered/', { case: this.ctx.id(), ...this.f, page: this.page() }));
    this.items.set(r.results);
    this.count.set(r.count);
    this.loading.set(false);
  }

  async select(r: Recovered) {
    this.sel.set(r);
    this.chunk.set(null);
    this.chunk.set(await firstValueFrom(this.api.get<HexChunk>(`recovered/${r.id}/content/`, { case: this.ctx.id(), length: 1024 })));
  }
}
