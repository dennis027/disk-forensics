import { HttpClient, HttpEventType } from '@angular/common/http';
import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { CaseContext } from '../core/case-context';
import { bytes, shortHash } from '../core/format';
import { Toasts } from '../core/toast';
import { Icon } from '../shared/icon';
import { Empty, Pill, Progress, Stat } from '../shared/ui';

@Component({
  selector: 'app-evidence',
  imports: [FormsModule, RouterLink, Pill, Empty, Progress, Stat, Icon],
  template: `
  <div class="page">
    <div class="mb-5 flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
      <div><h1 class="page-title">Evidence</h1>
        <p class="page-sub">Disk images in this case. Each is hashed at ingest and re-verified before and after analysis.</p></div>
      @if (ctx.canManage()) {<button class="btn btn-primary" (click)="toggleAdd()"><app-icon name="plus" [size]="17" />Add evidence</button>}
    </div>

    <div class="stat-grid">
      <app-stat icon="drive" tone="brand" label="Evidence items" [value]="ctx.evidence().length" />
      <app-stat icon="shield-check" tone="green" label="Integrity verified" [value]="count('integrity_status', 'VERIFIED')" />
      <app-stat icon="cpu" tone="purple" label="Analysis complete" [value]="count('analysis_status', 'COMPLETE') + count('analysis_status', 'COMPLETE_WITH_WARNINGS')" />
      <app-stat icon="alert" tone="pink" label="Hash mismatches" [value]="count('integrity_status', 'MISMATCH')" />
    </div>

    @if (adding()) {
      <form class="panel mb-5 p-6" (ngSubmit)="submit()">
        <div class="mb-5 flex gap-1 border-b border-ink-700">
          <button type="button" class="tab" [class.tab-on]="mode() === 'import'" (click)="mode.set('import')">From import folder</button>
          <button type="button" class="tab" [class.tab-on]="mode() === 'upload'" (click)="mode.set('upload')">Upload</button>
        </div>
        @if (mode() === 'import') {
          <label class="label">Image file(s) in the server's read-only import folder</label>
          <select class="input mb-1" name="imp" multiple size="5" [(ngModel)]="importPaths">
            @for (s of sources(); track s.path) {<option [value]="s.path">{{ s.path }} ({{ bytes(s.size) }})</option>}
          </select>
          <p class="mb-3 text-xs text-slate-500">Large images: copy them into <span class="mono">./import</span> on the server. Pick the first
            segment (.E01 / .001); remaining segments are found automatically.</p>
        } @else {
          <label class="label">Image file(s): E01/Ex01, RAW, DD, IMG, AFF4</label>
          <input type="file" class="input mb-3" multiple (change)="files = $any($event.target).files" accept=".e01,.E01,.ex01,.raw,.dd,.img,.bin,.001,.aff4">
          @if (uploadPct() !== null) {<app-progress class="mb-3 block" [done]="uploadPct()!" [total]="100" />}
        }
        <div class="grid gap-4 md:grid-cols-3">
          <div><label class="label">Label *</label><input class="input" name="label" [(ngModel)]="meta.label" required placeholder="Suspect laptop SSD"></div>
          <div><label class="label">Evidence number</label><input class="input" name="num" [(ngModel)]="meta.evidence_number" placeholder="auto"></div>
          <div><label class="label">Kind</label><select class="input" name="kind" [(ngModel)]="meta.kind">
            <option value="DISK_IMAGE">Disk image</option><option value="REMOVABLE_IMAGE">Removable media</option>
            <option value="PARTITION_IMAGE">Partition image</option></select></div>
          <div><label class="label">Source make / model</label><div class="flex gap-1">
            <input class="input" name="mk" [(ngModel)]="meta.source_make" placeholder="make"><input class="input" name="md" [(ngModel)]="meta.source_model" placeholder="model"></div></div>
          <div><label class="label">Source serial</label><input class="input" name="ser" [(ngModel)]="meta.source_serial"></div>
          <div><label class="label">Acquired by</label><input class="input" name="by" [(ngModel)]="meta.acquired_by"></div>
          <div><label class="label">Acquired at (UTC)</label><input class="input" type="datetime-local" name="at" [(ngModel)]="meta.acquired_at"></div>
          <div><label class="label">Acquisition tool</label><input class="input" name="tool" [(ngModel)]="meta.acquisition_tool" placeholder="FTK Imager 4.7 / ewfacquire"></div>
          <div><label class="label">Method</label><input class="input" name="meth" [(ngModel)]="meta.acquisition_method" placeholder="Tableau T35u write-blocker"></div>
          <div class="md:col-span-3"><label class="label">Declared hashes (from the acquisition log; verified at ingest)</label>
            <div class="grid grid-cols-3 gap-1">
              <input class="input mono" name="md5" [(ngModel)]="meta.declared_md5" placeholder="MD5">
              <input class="input mono" name="sha1" [(ngModel)]="meta.declared_sha1" placeholder="SHA-1">
              <input class="input mono" name="sha256" [(ngModel)]="meta.declared_sha256" placeholder="SHA-256"></div></div>
          <div class="md:col-span-3"><label class="label">Notes</label><textarea class="input" rows="2" name="notes" [(ngModel)]="meta.acquisition_notes"></textarea></div>
        </div>
        <div class="mt-5 flex flex-wrap items-center justify-between gap-3">
          <label class="flex items-center gap-2 text-sm"><input type="checkbox" name="an" [(ngModel)]="analyze"> Start full analysis after ingest</label>
          <div class="flex gap-2"><button type="button" class="btn" (click)="adding.set(false)">Cancel</button>
            <button class="btn btn-primary" [disabled]="busy()">Register &amp; ingest</button></div>
        </div>
      </form>
    }

    <div class="panel overflow-hidden">
      <div class="overflow-x-auto">
      <table class="tbl tbl-roomy">
        <thead><tr><th>Item</th><th>Format</th><th>Media size</th><th>Media SHA-256</th><th>Integrity</th><th>Analysis</th><th></th></tr></thead>
        <tbody>
          @for (e of ctx.evidence(); track e.id) {
            <tr class="row" [routerLink]="[e.id]">
              <td><div class="flex items-center gap-3">
                <span class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-sky-100 text-sky-300"><app-icon name="drive" [size]="17" /></span>
                <span class="stack"><strong>{{ e.label }}</strong><small class="font-mono">{{ e.evidence_number }}</small></span>
                @if (e.is_synthetic) {<app-pill value="SYNTHETIC" />}</div></td>
              <td>{{ e.fmt || '—' }}</td><td class="whitespace-nowrap">{{ bytes(e.media_size) }}</td>
              <td class="mono" [title]="e.latest_media_sha256 ?? ''">{{ short(e.latest_media_sha256) }}</td>
              <td><app-pill [value]="e.integrity_status" /></td><td><app-pill [value]="e.analysis_status" /></td>
              <td class="w-px text-right"><a class="btn btn-sm btn-soft" [routerLink]="[e.id]" (click)="$event.stopPropagation()">
                <app-icon name="eye" [size]="15" />Details</a></td>
            </tr>
          }
        </tbody>
      </table>
      </div>
      @if (!ctx.evidence().length) {<app-empty title="No evidence registered" icon="drive">Evidence is copied into a read-only store, hashed (MD5, SHA-1 and SHA-256) and checked against the declared hashes before any analysis starts.</app-empty>}
    </div>
  </div>`,
})
export class EvidenceList {
  private api = inject(Api);
  private http = inject(HttpClient);
  private toasts = inject(Toasts);
  ctx = inject(CaseContext);
  adding = signal(false);
  mode = signal<'import' | 'upload'>('import');
  sources = signal<{ path: string; size: number }[]>([]);
  busy = signal(false);
  uploadPct = signal<number | null>(null);
  importPaths: string[] = [];
  files: FileList | null = null;
  analyze = true;
  meta: Record<string, string> = { label: '', evidence_number: '', kind: 'DISK_IMAGE', source_make: '', source_model: '',
    source_serial: '', acquired_by: '', acquired_at: '', acquisition_tool: '', acquisition_method: '', declared_md5: '',
    declared_sha1: '', declared_sha256: '', acquisition_notes: '' };
  bytes = bytes;
  short = shortHash;

  count(field: 'integrity_status' | 'analysis_status', v: string) { return this.ctx.evidence().filter((e) => e[field] === v).length; }

  async toggleAdd() {
    this.adding.set(!this.adding());
    if (this.adding()) this.sources.set(await firstValueFrom(this.api.get<any[]>('import-sources/')));
  }

  async submit() {
    this.busy.set(true);
    const meta: Record<string, string> = { ...this.meta, acquired_at: this.meta['acquired_at'] ? this.meta['acquired_at'] + 'Z' : '' };
    for (const k of Object.keys(meta)) if (!meta[k]) delete meta[k];
    try {
      if (this.mode() === 'import') {
        await firstValueFrom(this.api.post('evidence/', { ...meta, case: this.ctx.id(), import_paths: this.importPaths, analyze: this.analyze }));
      } else {
        const fd = new FormData();
        fd.append('case', this.ctx.id());
        fd.append('analyze', String(this.analyze));
        for (const [k, v] of Object.entries(meta)) fd.append(k, v);
        for (const f of Array.from(this.files ?? [])) fd.append('files', f, f.name);
        await new Promise<void>((resolve, reject) => {
          this.http.post(this.api.url('evidence/'), fd, { reportProgress: true, observe: 'events' }).subscribe({
            next: (ev) => { if (ev.type === HttpEventType.UploadProgress && ev.total) this.uploadPct.set(Math.round((100 * ev.loaded) / ev.total)); },
            error: reject, complete: resolve,
          });
        });
      }
      this.toasts.ok('Evidence registered. Ingest and hashing have started.');
      this.adding.set(false);
      await this.ctx.reloadEvidence();
    } catch (e) { this.toasts.err(errorText(e)); }
    finally { this.busy.set(false); this.uploadPct.set(null); }
  }
}
