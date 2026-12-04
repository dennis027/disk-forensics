import { Component, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { CaseContext } from '../core/case-context';
import { Empty, Pill, Spinner } from '../shared/ui';

const ROUTES: Record<string, [string, string]> = {
  artifact: ['artifacts', 'artifact'], fsentry: ['filesystem', 'entry'], suspiciousresult: ['suspicious', 'result'],
  volume: ['volumes', ''], recovereditem: ['recovery', 'item'], timelineevent: ['timeline', 'event'],
};
const KIND_LABEL: Record<string, string> = {
  LNK_TO_REMOVABLE_VOLUME: 'Shortcut → removable volume', USB_DEVICE_HISTORY: 'USB device history',
  DOWNLOAD_TO_FILE: 'Download → file on disk', SAME_FILE_ACROSS_EVIDENCE: 'Same file in several evidence items',
  RECYCLE_BIN: 'Recycle Bin',
};

@Component({
  selector: 'app-correlations',
  imports: [RouterLink, Pill, Empty, Spinner],
  template: `
  <div class="page">
    <h1 class="page-title">Correlations</h1>
    <p class="mb-4 mt-1 max-w-3xl text-sm text-slate-400">Each row is an exact match of values between artifacts and evidence items: serial numbers, paths or SHA-256.
      These are automated detections. Whether a match means what it appears to mean is for the analyst to decide.</p>
    @if (loading()) {<app-spinner />}
    @for (g of groups(); track g.kind) {
      <div class="panel mb-4"><div class="panel-h">{{ label(g.kind) }} <span class="text-xs font-normal text-slate-500">{{ g.items.length }}</span></div>
        @for (c of g.items; track $index) {
          <div class="flex gap-3 border-b border-ink-800 px-4 py-2 text-sm last:border-0">
            <app-pill [value]="c.strength" />
            <div class="min-w-0 flex-1"><div>{{ c.summary }}</div>
              <div class="mt-1 flex flex-wrap gap-2 text-xs">@for (r of c.refs; track $index) {
                <a class="text-sky-300 hover:underline" [routerLink]="['..', route(r)[0]]" [queryParams]="route(r)[1]">{{ r.type }} {{ String(r.id).slice(0, 8) }}</a>}</div>
            </div>
          </div>
        }
      </div>
    }
    @if (!loading() && !groups().length) {<app-empty title="No correlations">Correlations appear when several artifacts or evidence items share serials, paths or hashes.</app-empty>}
  </div>`,
})
export class Correlations {
  private api = inject(Api);
  ctx = inject(CaseContext);
  items = signal<any[]>([]);
  loading = signal(true);
  String = String;
  groups = computed(() => {
    const m = new Map<string, any[]>();
    for (const c of this.items()) m.set(c.kind, [...(m.get(c.kind) ?? []), c]);
    return [...m.entries()].map(([kind, items]) => ({ kind, items }));
  });

  constructor() { this.load(); }
  async load() {
    this.items.set(await firstValueFrom(this.api.get<any[]>('correlations/', { case: this.ctx.id() })));
    this.loading.set(false);
  }
  label(k: string) { return KIND_LABEL[k] ?? k; }
  route(r: any): [string, Record<string, string>] {
    const [page, param] = ROUTES[r.type] ?? ['overview', ''];
    return [page, param ? { [param]: String(r.id) } : {}];
  }
}
