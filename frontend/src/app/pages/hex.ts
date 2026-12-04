import { Component, computed, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { CaseContext } from '../core/case-context';
import { b64ToBytes, bytes, hex } from '../core/format';
import { HexChunk } from '../core/models';
import { Toasts } from '../core/toast';
import { HexView } from '../shared/hex-view';

const PAGE = 4096;

@Component({
  selector: 'app-hex',
  imports: [FormsModule, RouterLink, HexView],
  template: `
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex flex-wrap items-center gap-2 border-b border-ink-700 bg-ink-900 px-4 py-2">
      <h1 class="mr-2 text-xl font-semibold tracking-tight text-slate-100">Hex / sector viewer</h1>
      <select class="input w-56" [(ngModel)]="ev" (change)="go(0)">
        @for (e of ctx.evidence(); track e.id) {<option [value]="e.id">{{ e.evidence_number }} {{ e.label }}</option>}</select>
      <button class="btn btn-sm" (click)="go(off() - PAGE)" [disabled]="off() === 0">◀ Page</button>
      <button class="btn btn-sm" (click)="go(off() + PAGE)" [disabled]="chunk() && off() + PAGE >= (chunk()?.media_size ?? 0)">Page ▶</button>
      <input class="input mono w-44" [(ngModel)]="jump" (keyup.enter)="goExpr()" placeholder="offset: 0x1000 / 2048 / s:63">
      <button class="btn btn-sm" (click)="goExpr()">Go</button>
      <span class="ml-auto text-xs text-slate-400">Read-only view of the decoded media. Each page is read directly from the verified image.</span>
    </div>
    @if (chunk(); as c) {
      <div class="flex flex-wrap gap-x-6 gap-y-1 border-b border-ink-700 bg-ink-850 px-4 py-1.5 text-xs">
        <span>Offset <b class="mono">{{ hex(c.offset, 10) }}</b> ({{ c.offset.toLocaleString() }})</span>
        <span>Sector <b class="mono">{{ (c.offset / ss()).toFixed(0) }}</b></span>
        <span>Media size {{ bytes(c.media_size) }}</span>
        <span>Region <b>{{ c.region }}</b></span>
        @if (c.volume) {<span>Volume {{ c.volume.index }} ({{ c.volume.fs_type }})</span>}
        @if (c.fs_entry) {<span>File <a class="mono text-sky-300" [routerLink]="['../filesystem']" [queryParams]="{ entry: c.fs_entry.id }">{{ c.fs_entry.path }}</a></span>}
      </div>
      <div class="flex min-h-0 flex-1">
        <app-hex-view class="block min-w-0 flex-1 p-3" [dataB64]="c.data_b64" [baseOffset]="c.offset" [highlight]="highlight()"
                      [selected]="cursor()" maxHeight="calc(100vh - 12rem)" (picked)="cursor.set($event)" />
        <div class="w-72 shrink-0 border-l border-ink-700 p-3 text-xs">
          <div class="label">Data inspector @ {{ cursor() !== null ? hex(cursor(), 10) : '—' }}</div>
          <dl class="kv text-xs">@for (r of inspector(); track r[0]) {<dt>{{ r[0] }}</dt><dd class="mono">{{ r[1] }}</dd>}</dl>
        </div>
      </div>
    }
  </div>`,
  host: { class: 'block h-full' },
})
export class HexPage {
  readonly evidence = input<string>();
  readonly offset = input<string>();
  readonly len = input<string>();
  private api = inject(Api);
  private toasts = inject(Toasts);
  ctx = inject(CaseContext);
  PAGE = PAGE;
  ev = '';
  jump = '';
  off = signal(0);
  chunk = signal<HexChunk | null>(null);
  cursor = signal<number | null>(null);
  highlight = signal<[number, number] | null>(null);
  bytes = bytes;
  hex = hex;
  ss = computed(() => this.ctx.evidence().find((e) => e.id === this.ev)?.sector_size ?? 512);

  inspector = computed(() => {
    const c = this.chunk();
    const cur = this.cursor();
    if (!c || cur === null) return [];
    const data = b64ToBytes(c.data_b64);
    const i = cur - c.offset;
    const dv = new DataView(data.buffer);
    const rows: [string, string][] = [];
    const safe = (n: number, f: () => string) => { if (i + n <= data.length) rows.push([`${n * 8}-bit`, f()]); };
    rows.push(['uint8', String(data[i])]);
    safe(2, () => `${dv.getUint16(i, true)} LE / ${dv.getUint16(i, false)} BE`);
    safe(4, () => `${dv.getUint32(i, true)} LE / ${dv.getUint32(i, false)} BE`);
    if (i + 8 <= data.length) {
      const ft = dv.getBigUint64(i, true);
      rows.push(['uint64 LE', ft.toString()]);
      const ms = Number(ft / 10000n) - 11644473600000;
      if (ms > 0 && ms < 4102444800000) rows.push(['FILETIME', new Date(ms).toISOString()]);
    }
    if (i + 4 <= data.length) {
      const u = dv.getUint32(i, true);
      if (u > 315532800 && u < 4102444800) rows.push(['Unix time', new Date(u * 1000).toISOString()]);
    }
    return rows;
  });

  constructor() {
    effect(() => {
      this.ev = this.evidence() ?? this.ctx.evidence()[0]?.id ?? '';
      const o = Number(this.offset() ?? 0);
      const l = Number(this.len() ?? 0);
      if (this.offset()) { this.cursor.set(o); this.highlight.set(l ? [o, o + l] : null); }
      // Start a few lines before the target so its context is visible.
      if (this.ev) this.go(Math.max(0, Math.floor(o / 16) * 16 - 256));
    });
  }

  goExpr() {
    const s = this.jump.trim().toLowerCase();
    const n = s.startsWith('s:') ? Number(s.slice(2)) * this.ss() : s.startsWith('0x') ? parseInt(s, 16) : Number(s);
    if (!Number.isFinite(n) || n < 0) { this.toasts.err('Enter a decimal offset, 0x… hex, or s:<sector>'); return; }
    this.cursor.set(n);
    this.go(Math.floor(n / 16) * 16);
  }

  async go(o: number) {
    o = Math.max(0, o);
    try {
      const c = await firstValueFrom(this.api.get<HexChunk>(`evidence/${this.ev}/bytes/`, { case: this.ctx.id(), offset: o, length: PAGE }));
      this.off.set(o);
      this.chunk.set(c);
    } catch (e) { this.toasts.err(errorText(e)); }
  }
}
