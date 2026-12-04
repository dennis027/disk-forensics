import { Component, computed, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { CaseContext } from '../core/case-context';
import { bytes, hex, ts } from '../core/format';
import { FsEntry, HexChunk, Volume } from '../core/models';
import { Toasts } from '../core/toast';
import { HexView } from '../shared/hex-view';
import { Empty, Pager, Pill, Spinner } from '../shared/ui';

interface TreeNode { path: string; name: string; children: number; deleted: boolean; open: boolean; kids: TreeNode[] | null; depth: number; }

@Component({
  selector: 'app-explorer',
  imports: [FormsModule, Pill, Pager, Empty, Spinner, HexView],
  template: `
  <div class="flex h-full min-h-0">
    <!-- tree -->
    <div class="w-64 shrink-0 overflow-auto border-r border-ink-700 bg-ink-900 py-2 text-sm">
      <div class="px-3 pb-2"><select class="input" [ngModel]="volumeId()" (ngModelChange)="selectVolume($event)">
        @for (v of volumes(); track v.id) {<option [value]="v.id">{{ ctx.evidenceLabel(v.evidence) }} · vol {{ v.index }} {{ v.fs_type }} {{ v.fs_label }}</option>}
      </select></div>
      @for (n of flatTree(); track n.path) {
        <div class="flex cursor-pointer items-center gap-1 truncate py-0.5 pr-2 hover:bg-ink-800"
             [style.padding-left.rem]="0.5 + n.depth * 0.9" [class.bg-ink-700]="n.path === dir()" (click)="openDir(n)">
          <span class="w-3 text-slate-500" (click)="toggle(n, $event)">{{ n.children ? (n.open ? '▾' : '▸') : '' }}</span>
          <span [class.text-rose-300]="n.deleted" [class.line-through]="n.deleted">📁 {{ n.name || '/' }}</span>
        </div>
      }
    </div>
    <!-- listing -->
    <div class="flex min-w-0 flex-1 flex-col">
      <div class="flex flex-wrap items-center gap-2 border-b border-ink-700 bg-ink-900 px-3 py-2">
        <span class="mono truncate text-slate-300" [title]="dir()">{{ mode() === 'dir' ? dir() : 'Whole volume: ' + mode() }}</span>
        <div class="ml-auto flex items-center gap-1 text-xs">
          @for (m of modes; track m[0]) {<button class="btn btn-sm" [class.btn-primary]="mode() === m[0]" (click)="setMode(m[0])">{{ m[1] }}</button>}
          <input class="input ml-2 w-48" placeholder="Path contains… (Enter)" [(ngModel)]="q" (keyup.enter)="setMode(q ? 'search' : 'dir')">
        </div>
      </div>
      <div class="min-h-0 flex-1 overflow-auto">
        @if (loading()) {<app-spinner />} @else {
        <table class="tbl">
          <thead><tr><th>Name</th><th class="text-right">Size</th><th>Modified</th><th>Created</th><th>Type / signature</th><th>Flags</th></tr></thead>
          <tbody>@for (f of entries(); track f.id) {
            <tr class="row" [class.sel]="sel()?.id === f.id" (click)="select(f)" (dblclick)="f.entry_type === 'DIR' && openPath(f.path)">
              <td class="max-w-md truncate" [class.text-rose-300]="f.deleted" [title]="f.path">{{ f.entry_type === 'DIR' ? '📁' : '📄' }}
                {{ mode() === 'dir' ? f.name : f.path }}</td>
              <td class="text-right tabular-nums">{{ f.entry_type === 'DIR' ? '' : bytes(f.size) }}</td>
              <td class="mono whitespace-nowrap">{{ fmt(f.modified) }}</td><td class="mono whitespace-nowrap">{{ fmt(f.created) }}</td>
              <td class="text-xs">{{ f.signature || f.extension || '' }}@if (f.ext_mismatch) {<span class="ml-1 text-amber-300" title="Extension does not match content signature">⚠ mismatch</span>}</td>
              <td class="space-x-1 whitespace-nowrap">
                @if (f.deleted) {<app-pill value="DELETED" />} @if (f.hidden) {<app-pill value="HIDDEN" />}
                @if (f.streams.length) {<app-pill value="INFO" [text]="'ADS ' + f.streams.length" />}
                @if (f.anomalies.length) {<app-pill value="MEDIUM" text="anomaly" />}
                @if (f.deleted && f.recoverability) {<app-pill [value]="f.recoverability" />}
              </td>
            </tr>}</tbody>
        </table>
        @if (!entries().length) {<app-empty title="No entries" />}
        }
      </div>
      <app-pager [count]="count()" [page]="page()" (go)="page.set($event); load()" />
    </div>
    <!-- detail -->
    @if (detail(); as d) {
      <div class="w-[34rem] shrink-0 overflow-auto border-l border-ink-700 bg-ink-900">
        <div class="flex items-start gap-2 border-b border-ink-700 p-3">
          <div class="min-w-0"><div class="truncate font-semibold text-slate-100" [title]="d.path">{{ d.name }}</div>
            <div class="mono truncate text-slate-500">{{ d.path }}</div></div>
          <button class="ml-auto text-slate-400 hover:text-slate-100" (click)="sel.set(null); detail.set(null)">✕</button>
        </div>
        <div class="flex gap-1 border-b border-ink-700 px-2">
          @for (t of ['meta', 'hex', 'streams']; track t) {<button class="tab" [class.tab-on]="tab() === t" (click)="setTab(t)">{{ t === 'meta' ? 'Metadata' : t === 'hex' ? 'Hex' : 'Streams (' + d.streams.length + ')' }}</button>}
        </div>
        @if (tab() === 'meta') {
          <dl class="kv p-3">
            <dt>Evidence / volume</dt><dd>{{ d.evidence_number }} · {{ d.volume_label }}</dd>
            <dt>MFT / inode</dt><dd class="mono">{{ d.meta_addr }}@if (d.meta_seq) {<span>-{{ d.meta_seq }}</span>}</dd>
            <dt>Size</dt><dd>{{ bytes(d.size) }} ({{ d.size.toLocaleString() }} bytes)</dd>
            <dt>Status</dt><dd>{{ d.deleted ? 'Deleted' : 'Allocated' }}{{ d.orphan ? ' · orphan' : '' }}{{ d.hidden ? ' · hidden' : '' }}{{ d.system ? ' · system' : '' }}
              @if (d.deleted) {<span> · recoverability: {{ d.recoverability || 'unknown' }}</span>}</dd>
            <dt>Signature</dt><dd>{{ d.signature || '—' }} @if (d.ext_mismatch) {<span class="text-amber-300">(extension .{{ d.extension }} does not match)</span>}</dd>
            <dt>MD5</dt><dd class="mono">{{ d.md5 || '—' }}</dd><dt>SHA-1</dt><dd class="mono">{{ d.sha1 || '—' }}</dd>
            <dt>SHA-256</dt><dd class="mono">{{ d.sha256 || '—' }}</dd>
            <dt>First data offset</dt><dd class="mono">{{ d.first_offset !== null ? hex(d.first_offset, 10) + ' (' + d.first_offset + ')' : 'resident / none' }}</dd>
          </dl>
          <div class="px-3 pb-1 text-xs font-semibold uppercase tracking-wide text-slate-400">Timestamps ({{ auth.tz() }})</div>
          <table class="tbl mx-3 mb-2 w-[calc(100%-1.5rem)]"><thead><tr><th></th><th>{{ d.fn_created !== null ? '$STANDARD_INFORMATION' : 'File system' }}</th>
            @if (d.fn_created !== null) {<th>$FILE_NAME</th>}</tr></thead>
            <tbody>@for (t of macb; track t[0]) {
              <tr><td class="text-slate-400">{{ t[1] }}</td><td class="mono">{{ fmt(d[t[0]]) }}</td>
                @if (d.fn_created !== null) {<td class="mono" [class.text-amber-300]="differs(d, t[0])">{{ fmt(d['fn_' + t[0]]) }}</td>}</tr>
            }</tbody></table>
          @if (d.local_time) {<p class="px-3 text-xs text-amber-300">This file system stores local time. Times were interpreted in the case timezone ({{ ctx.case()?.source_timezone }}).</p>}
          @if (d.anomalies.length) {
            <div class="m-3 rounded border border-amber-600/60 bg-amber-950/40 p-2 text-xs text-amber-200">
              <div class="mb-1 font-semibold">Automated detections</div>
              @for (a of d.anomalies; track a) {<div>• {{ explain(a) }}</div>}</div>
          }
          <div class="flex flex-wrap gap-2 p-3">
            @if (d.entry_type === 'FILE') {<button class="btn btn-sm" (click)="download(d)" title="Exports are audited and recorded in chain of custody">Export file</button>}
            @if (d.first_offset !== null) {<button class="btn btn-sm" (click)="toHex(d)">Open at offset in hex viewer</button>}
            <button class="btn btn-sm" (click)="bookmark(d)">Bookmark</button>
          </div>
        }
        @if (tab() === 'hex') {
          @if (chunk(); as c) {
            <div class="flex items-center gap-2 border-b border-ink-700 p-2 text-xs">
              <button class="btn btn-sm" [disabled]="hexOff() === 0" (click)="loadHex(hexOff() - 4096)">◀</button>
              <span class="mono">{{ hex(hexOff(), 6) }} / {{ bytes(c.size) }}</span>
              <button class="btn btn-sm" [disabled]="hexOff() + 4096 >= (c.size ?? 0)" (click)="loadHex(hexOff() + 4096)">▶</button>
              @if (stream()) {<span class="text-amber-300">stream: {{ stream() }}</span>}
            </div>
            <app-hex-view class="block p-2" [dataB64]="c.data_b64" [baseOffset]="c.offset" maxHeight="calc(100vh - 14rem)" />
          } @else {<app-spinner />}
        }
        @if (tab() === 'streams') {
          <table class="tbl"><tbody>@for (s of d.streams; track s.name) {
            <tr><td class="mono">{{ s.name || '(default)' }}</td><td>{{ bytes(s.size) }}</td>
              <td><button class="btn btn-sm" (click)="stream.set(s.name); setTab('hex')">Hex</button>
                <button class="btn btn-sm ml-1" (click)="download(d, s.name)">Export</button></td></tr>
          } @empty {<tr><td class="text-slate-500">No alternate data streams.</td></tr>}</tbody></table>
        }
      </div>
    }
  </div>`,
  host: { class: 'block h-full' },
})
export class Explorer {
  readonly volume = input<string>();
  readonly entry = input<string>();
  private api = inject(Api);
  private router = inject(Router);
  private toasts = inject(Toasts);
  auth = inject(Auth);
  ctx = inject(CaseContext);
  volumes = signal<Volume[]>([]);
  volumeId = signal<string>('');
  tree = signal<TreeNode[]>([]);
  dir = signal('/');
  mode = signal<string>('dir');
  q = '';
  entries = signal<FsEntry[]>([]);
  count = signal(0);
  page = signal(1);
  loading = signal(false);
  sel = signal<FsEntry | null>(null);
  detail = signal<any>(null);
  tab = signal('meta');
  chunk = signal<HexChunk | null>(null);
  hexOff = signal(0);
  stream = signal<string | null>(null);
  modes = [['dir', 'Folder'], ['deleted', 'Deleted'], ['anomalous', 'Anomalies'], ['streams', 'ADS'], ['mismatch', 'Ext. mismatch']];
  macb: [string, string][] = [['modified', 'Modified'], ['accessed', 'Accessed'], ['changed', 'MFT changed'], ['created', 'Created']];
  bytes = bytes;
  hex = hex;

  flatTree = computed(() => {
    const out: TreeNode[] = [];
    const walk = (nodes: TreeNode[]) => { for (const n of nodes) { out.push(n); if (n.open && n.kids) walk(n.kids); } };
    walk(this.tree());
    return out;
  });

  constructor() {
    this.init();
    effect(() => { const id = this.entry(); if (id) this.loadDetail(Number(id)); });
  }

  async init() {
    const vols = (await firstValueFrom(this.api.get<Volume[]>('volumes/', { case: this.ctx.id() }))).filter((v) => v.fs_type);
    this.volumes.set(vols);
    const want = this.volume() ?? vols[0]?.id;
    if (want) this.selectVolume(want);
  }

  async selectVolume(id: string) {
    this.volumeId.set(id);
    this.tree.set([{ path: '/', name: '', children: 1, deleted: false, open: true, kids: await this.kids('/', 1), depth: 0 }]);
    this.openPath('/');
  }

  async kids(parent: string, depth: number): Promise<TreeNode[]> {
    const rows = await firstValueFrom(this.api.get<any[]>('fs-entries/tree/', { case: this.ctx.id(), volume: this.volumeId(), parent_path: parent }));
    return rows.map((r) => ({ path: r.path, name: r.name, children: r.children, deleted: r.deleted, open: false, kids: null, depth }));
  }

  async toggle(n: TreeNode, ev?: Event) {
    ev?.stopPropagation();
    if (!n.children) return;
    if (!n.kids) n.kids = await this.kids(n.path, n.depth + 1);
    n.open = !n.open;
    this.tree.set([...this.tree()]);
  }

  openDir(n: TreeNode) { if (!n.open) this.toggle(n); this.openPath(n.path); }
  openPath(p: string) { this.dir.set(p); this.mode.set('dir'); this.page.set(1); this.load(); }
  setMode(m: string) { this.mode.set(m); this.page.set(1); this.load(); }

  async load() {
    this.loading.set(true);
    const p: Record<string, any> = { case: this.ctx.id(), volume: this.volumeId(), page: this.page(), page_size: 200 };
    const m = this.mode();
    if (m === 'dir') p['parent_path'] = this.dir();
    if (m === 'deleted') { p['deleted'] = true; p['entry_type'] = 'FILE'; }
    if (m === 'anomalous') p['anomalous'] = true;
    if (m === 'streams') p['has_streams'] = true;
    if (m === 'mismatch') p['ext_mismatch'] = true;
    if (m === 'search') p['q'] = this.q;
    try {
      const r = await firstValueFrom(this.api.page<FsEntry>('fs-entries/', p));
      this.entries.set(r.results);
      this.count.set(r.count);
    } finally { this.loading.set(false); }
  }

  select(f: FsEntry) { this.sel.set(f); this.loadDetail(f.id); }

  async loadDetail(id: number) {
    this.detail.set(await firstValueFrom(this.api.get<any>(`fs-entries/${id}/`, { case: this.ctx.id() })));
    this.stream.set(null);
    this.chunk.set(null);
    if (this.tab() === 'hex') this.loadHex(0);
  }

  setTab(t: string) { this.tab.set(t); if (t === 'hex') this.loadHex(0); }

  async loadHex(off: number) {
    const d = this.detail();
    if (!d) return;
    this.hexOff.set(Math.max(0, off));
    try {
      this.chunk.set(await firstValueFrom(this.api.get<HexChunk>(`fs-entries/${d.id}/content/`,
        { case: this.ctx.id(), offset: this.hexOff(), length: 4096, stream: this.stream() })));
    } catch (e) { this.toasts.err(errorText(e)); }
  }

  differs(d: any, k: string) { return d['fn_' + k] && d[k] && d['fn_' + k] !== d[k]; }

  explain(a: string): string {
    const map: Record<string, string> = {
      SI_CREATED_BEFORE_FN_CREATED: '$SI creation time is earlier than $FN creation time, which is consistent with timestamp manipulation ("timestomping"). There are benign causes too, e.g. some archive or copy tools.',
      SI_ZERO_SUBSECONDS: '$SI timestamps have zero sub-second precision, which is typical of times set through an API rather than by the file system.',
    };
    return map[a] ?? a.replace(/_/g, ' ').toLowerCase();
  }

  download(d: any, stream?: string) {
    this.api.download(`fs-entries/${d.id}/download/`, { case: this.ctx.id(), stream }).catch((e) => this.toasts.err(errorText(e)));
  }

  toHex(d: any) { this.router.navigate(['/cases', this.ctx.id(), 'hex'], { queryParams: { evidence: d.evidence, offset: d.first_offset } }); }

  async bookmark(d: any) {
    try {
      await firstValueFrom(this.api.post('bookmarks/', { case: this.ctx.id(), label: d.path, ref: { type: 'fsentry', id: String(d.id) } }));
      this.toasts.ok('Bookmarked');
    } catch (e) { this.toasts.err(errorText(e)); }
  }

  fmt(v: string | null) { return ts(v, this.auth.tz()); }
}
