import { Component, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { CaseContext } from '../core/case-context';
import { bytes, num } from '../core/format';
import { Volume } from '../core/models';
import { Empty, Pill, Spinner } from '../shared/ui';

@Component({
  selector: 'app-volumes',
  imports: [RouterLink, Pill, Empty, Spinner],
  template: `
  <div class="page">
    <h1 class="mb-4 page-title">Volumes &amp; partitions</h1>
    @if (loading()) {<app-spinner />}
    @for (g of grouped(); track g.ev.id) {
      <div class="panel mb-5">
        <div class="panel-h"><span><span class="mono text-sky-300">{{ g.ev.evidence_number }}</span> {{ g.ev.label }}</span>
          <span class="text-xs font-normal text-slate-400">{{ bytes(g.ev.media_size) }} · scheme: {{ g.scheme }}</span></div>
        <!-- disk map -->
        <div class="flex h-8 overflow-hidden border-b border-ink-700">
          @for (v of g.vols; track v.id) {
            <div class="flex items-center justify-center truncate border-r border-ink-950 px-1 text-[11px]"
                 [style.width.%]="pct(v, g.ev.media_size)" [title]="v.description + ' ' + (v.fs_type || '')"
                 [class]="v.fs_type ? 'bg-sky-700/60 text-sky-50' : v.allocated ? 'bg-ink-600 text-slate-300' : 'bg-ink-800 text-slate-500'">
              {{ v.fs_type || (v.allocated ? v.description : 'unallocated') }}</div>
          }
        </div>
        <table class="tbl">
          <thead><tr><th>#</th><th>Start sector</th><th>Length</th><th>Description</th><th>File system</th><th>Label</th><th>Serial</th>
            <th>Unallocated</th><th>Deleted-file support</th><th>Status</th><th></th></tr></thead>
          <tbody>@for (v of g.vols; track v.id) {
            <tr [class.text-slate-500]="!v.fs_type">
              <td>{{ v.index }}</td><td class="mono">{{ num(v.start_sector) }}</td><td>{{ bytes(v.length_sectors * v.sector_size) }}</td>
              <td>{{ v.description }}</td><td class="font-semibold">{{ v.fs_type || '—' }}</td><td>{{ v.fs_label || '—' }}</td>
              <td class="mono">{{ v.fs_serial || '—' }}</td><td>{{ v.unallocated_bytes !== null ? bytes(v.unallocated_bytes) : '—' }}</td>
              <td class="text-xs">{{ v.deleted_content_support || '—' }}</td>
              <td>@if (v.status) {<app-pill [value]="v.status" />} @if (v.status_detail) {<div class="text-xs text-slate-500">{{ v.status_detail }}</div>}</td>
              <td class="whitespace-nowrap text-xs">
                @if (v.fs_type) {<a class="text-sky-300" [routerLink]="['../filesystem']" [queryParams]="{ volume: v.id }">Browse</a> · }
                <a class="text-sky-300" [routerLink]="['../hex']" [queryParams]="{ evidence: v.evidence, offset: v.offset }">Hex</a></td>
            </tr>}</tbody>
        </table>
      </div>
    }
    @if (!loading() && !grouped().length) {<app-empty title="No volumes yet">Partition analysis runs as the first stage of full analysis.</app-empty>}
  </div>`,
})
export class Volumes {
  private api = inject(Api);
  ctx = inject(CaseContext);
  vols = signal<Volume[]>([]);
  loading = signal(true);
  bytes = bytes;
  num = num;
  grouped = computed(() => this.ctx.evidence().map((ev) => {
    const vols = this.vols().filter((v) => v.evidence === ev.id).sort((a, b) => a.start_sector - b.start_sector);
    return { ev, vols, scheme: (vols[0] as any)?.vs_type || '—' };
  }).filter((g) => g.vols.length));

  constructor() { this.load(); }
  async load() {
    this.vols.set(await firstValueFrom(this.api.get<Volume[]>('volumes/', { case: this.ctx.id() })));
    this.loading.set(false);
  }
  pct(v: Volume, size: number | null) { return Math.max(1.5, (100 * v.length_sectors * v.sector_size) / (size || 1)); }
}
