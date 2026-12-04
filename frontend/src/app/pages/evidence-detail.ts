import { Component, computed, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { CaseContext } from '../core/case-context';
import { JobsSocket } from '../core/jobs-socket';
import { bytes, shortHash, ts } from '../core/format';
import { CustodyEvent, Evidence, HashRecord, Job } from '../core/models';
import { Toasts } from '../core/toast';
import { Pill, Progress, Spinner } from '../shared/ui';

@Component({
  selector: 'app-evidence-detail',
  imports: [FormsModule, RouterLink, Pill, Progress, Spinner],
  template: `
  @if (!ev()) {<app-spinner />} @else {
  @let e = ev()!;
  <div class="page">
    <div class="mb-4 flex items-start gap-3">
      <div>
        <a routerLink=".." class="text-xs text-slate-500 hover:text-slate-300">← Evidence</a>
        <h1 class="page-title"><span class="mono text-base text-sky-300">{{ e.evidence_number }}</span> {{ e.label }}</h1>
        <div class="mt-1 flex gap-1.5"><app-pill [value]="e.integrity_status" /><app-pill [value]="e.analysis_status" />
          @if (e.is_synthetic) {<app-pill value="SYNTHETIC" />}</div>
      </div>
      <div class="ml-auto flex gap-2">
        @if (ctx.canWrite()) {
          <button class="btn" (click)="verify()" [disabled]="!e.segments.length">Verify integrity now</button>
          <select class="input w-56" [(ngModel)]="stage"><option value="">Full analysis</option>
            @for (s of stages; track s[0]) {<option [value]="s[0]">Re-run: {{ s[1] }}</option>}</select>
          <button class="btn btn-primary" (click)="analyze()" [disabled]="!e.segments.length">Run</button>
        }
      </div>
    </div>
    @if (e.integrity_status === 'MISMATCH') {
      <div class="mb-4 rounded border border-rose-600 bg-rose-950 p-3 text-sm text-rose-100"><b>Integrity failure.</b> A computed hash does not match its
        reference. Do not rely on results from this item until the discrepancy is explained. See the hash records below.</div>
    }
    <div class="grid gap-4 xl:grid-cols-2">
      <div class="panel"><div class="panel-h">Acquisition &amp; container</div>
        <dl class="kv p-4">
          <dt>Format</dt><dd>{{ e.fmt || '—' }} · {{ e.kind.replace('_', ' ') }}</dd>
          <dt>Original file</dt><dd class="mono">{{ e.original_filename || '—' }}</dd>
          <dt>Container size</dt><dd>{{ bytes(e.container_size) }} in {{ e.segments.length }} segment(s)</dd>
          <dt>Media size</dt><dd>{{ bytes(e.media_size) }} ({{ e.media_size?.toLocaleString() }} bytes, {{ e.sector_size }}-byte sectors)</dd>
          <dt>Source device</dt><dd>{{ e.source_make }} {{ e.source_model }} <span class="mono">{{ e.source_serial }}</span></dd>
          <dt>Acquired</dt><dd>{{ fmt(e.acquired_at) }} by {{ e.acquired_by || '—' }}</dd>
          <dt>Tool / method</dt><dd>{{ e.acquisition_tool || '—' }} · {{ e.acquisition_method || '—' }}</dd>
          <dt>Registered</dt><dd>{{ fmt(e.created_at) }} by {{ e.registered_by_name }}</dd>
          @for (kv of containerMeta(); track kv[0]) {<dt>EWF: {{ kv[0] }}</dt><dd>{{ kv[1] }}</dd>}
          @if (e.description) {<dt>Description</dt><dd class="whitespace-pre-line">{{ e.description }}</dd>}
        </dl>
      </div>
      <div class="panel"><div class="panel-h">Integrity: hash records</div>
        <div class="overflow-x-auto"><table class="tbl">
          <thead><tr><th>Phase</th><th>Scope</th><th>SHA-256 / MD5</th><th>Compared with</th><th>Result</th><th>When</th></tr></thead>
          <tbody>@for (h of hashes(); track h.id) {
            <tr><td class="text-xs">{{ h.phase.replace('_', ' ') }}</td><td class="text-xs">{{ h.scope }}</td>
              <td class="mono"><div [title]="h.sha256">{{ h.sha256 }}</div><div class="text-slate-500">{{ h.md5 }}</div></td>
              <td class="text-xs text-slate-400">{{ h.reference || '—' }}</td>
              <td>@if (h.matches_reference === true) {<app-pill value="VERIFIED" text="match" />} @else if (h.matches_reference === false) {<app-pill value="MISMATCH" />} @else {<span class="text-slate-500">—</span>}</td>
              <td class="mono whitespace-nowrap">{{ fmt(h.created_at) }}</td></tr>
          } @empty {<tr><td colspan="6" class="py-4 text-center text-slate-500">Not hashed yet.</td></tr>}</tbody>
        </table></div>
        <div class="px-4 py-2 text-xs text-slate-500">CONTAINER = the stored file(s) as received; MEDIA = the decoded disk content (what E01 stored hashes refer to).</div>
      </div>
    </div>

    <div class="mt-4 panel"><div class="panel-h">Processing jobs</div>
      <table class="tbl"><thead><tr><th>Job</th><th>Status</th><th class="w-64">Progress</th><th>Started</th><th>Finished</th><th>Notes</th></tr></thead>
        <tbody>@for (j of jobList(); track j.id) {
          <tr><td>{{ j.parent ? '↳ ' : '' }}{{ j.stage || j.job_type }}</td><td><app-pill [value]="j.status" /></td>
            <td>@if (j.status === 'RUNNING') {<app-progress [done]="j.progress_done" [total]="j.progress_total" />}</td>
            <td class="mono">{{ fmt(j.started_at) }}</td><td class="mono">{{ fmt(j.finished_at) }}</td>
            <td class="text-xs">@if (j.error) {<span class="text-rose-300">{{ j.error }}</span>}
              @for (w of j.warnings.slice(0, 3); track $index) {<div class="text-amber-300">{{ w }}</div>}</td></tr>
        }</tbody></table>
    </div>

    <div class="mt-4 panel">
      <div class="panel-h">Chain of custody
        <span class="text-xs font-normal" [class]="chain()?.valid ? 'text-emerald-400' : 'text-rose-400'">
          {{ chain() ? (chain().valid ? '✓ hash chain intact' : '✗ chain broken at #' + chain().broken_at_seq) : '' }}</span></div>
      <table class="tbl"><thead><tr><th>#</th><th>Action</th><th>When (occurred)</th><th>From → To</th><th>Purpose / notes</th><th>Recorded by</th><th>Entry hash</th></tr></thead>
        <tbody>@for (c of custody(); track c.id) {
          <tr><td>{{ c.seq }}</td><td class="text-xs font-semibold">{{ c.action }}</td><td class="mono whitespace-nowrap">{{ fmt(c.occurred_at) }}</td>
            <td class="text-xs">{{ c.from_party || '—' }} → {{ c.to_party || '—' }}@if (c.location) {<div class="text-slate-500">{{ c.location }}</div>}</td>
            <td class="text-xs">{{ c.purpose }}<div class="text-slate-500">{{ c.notes }}</div></td><td class="text-xs">{{ c.recorded_by_name || 'system' }}</td>
            <td class="mono text-slate-500" [title]="c.entry_hash">{{ short(c.entry_hash) }}</td></tr>
        }</tbody></table>
      @if (ctx.canManage()) {
        <form class="grid grid-cols-6 gap-2 border-t border-ink-700 p-3" (ngSubmit)="addCustody()">
          <select class="input" name="a" [(ngModel)]="cform.action"><option value="TRANSFERRED">Transferred</option><option value="CHECKED_OUT">Checked out</option>
            <option value="RETURNED">Returned</option><option value="SEALED">Sealed</option><option value="RELEASED">Released</option></select>
          <input class="input" name="f" placeholder="From" [(ngModel)]="cform.from_party"><input class="input" name="t" placeholder="To" [(ngModel)]="cform.to_party">
          <input class="input" name="l" placeholder="Location" [(ngModel)]="cform.location"><input class="input" name="p" placeholder="Purpose / notes" [(ngModel)]="cform.purpose">
          <button class="btn">Record event</button>
        </form>
      }
    </div>
  </div>
  }`,
})
export class EvidenceDetail {
  readonly evidenceId = input.required<string>();
  private api = inject(Api);
  private toasts = inject(Toasts);
  private auth = inject(Auth);
  private socket = inject(JobsSocket);
  ctx = inject(CaseContext);
  ev = signal<Evidence | null>(null);
  hashes = signal<HashRecord[]>([]);
  custody = signal<CustodyEvent[]>([]);
  chain = signal<any>(null);
  jobs = signal<Job[]>([]);
  stage = '';
  cform: Record<string, string> = { action: 'TRANSFERRED', from_party: '', to_party: '', location: '', purpose: '' };
  stages = [['VOLUMES', 'Partition analysis'], ['FILESYSTEMS', 'File-system enumeration'], ['FILE_HASHES', 'File hashing'],
    ['RECOVER_DELETED', 'Deleted-file recovery'], ['CARVE', 'Carving'], ['ARTIFACTS', 'Artifacts'], ['SUSPICIOUS', 'Suspicious files'],
    ['TIMELINE', 'Timeline']];
  bytes = bytes;
  short = shortHash;

  containerMeta = computed(() => Object.entries(this.ev()?.container_metadata ?? {}).filter(([, v]) => v && typeof v !== 'object').slice(0, 10));
  jobList = computed(() => {
    const live = this.socket.jobs();
    return this.jobs().map((j) => live.get(j.id) ?? j);
  });

  constructor() {
    effect(() => { this.evidenceId(); this.load(); });
    effect(() => {
      const j = this.socket.lastUpdate();
      if (j && j.evidence === this.evidenceId() && ['SUCCEEDED', 'FAILED'].includes(j.status)) this.load();
    });
  }

  async load() {
    const id = this.evidenceId();
    const [ev, hashes, cust, jobs] = await Promise.all([
      firstValueFrom(this.api.get<Evidence>(`evidence/${id}/`)),
      firstValueFrom(this.api.get<HashRecord[]>(`evidence/${id}/hashes/`)),
      firstValueFrom(this.api.get<any>(`evidence/${id}/custody/`)),
      firstValueFrom(this.api.page<Job>('jobs/', { case: this.ctx.id(), evidence: id, page_size: 100, ordering: 'created_at' })),
    ]);
    this.ev.set(ev); this.hashes.set(hashes); this.custody.set(cust.events); this.chain.set(cust.chain); this.jobs.set(jobs.results);
  }

  async verify() {
    try { await firstValueFrom(this.api.post(`evidence/${this.evidenceId()}/verify/`)); this.toasts.ok('Verification queued'); this.load(); }
    catch (e) { this.toasts.err(errorText(e)); }
  }

  async analyze() {
    try {
      await firstValueFrom(this.api.post(`evidence/${this.evidenceId()}/analyze/`, this.stage ? { stage: this.stage } : {}));
      this.toasts.ok('Analysis queued'); this.load();
    } catch (e) { this.toasts.err(errorText(e)); }
  }

  async addCustody() {
    try {
      await firstValueFrom(this.api.post(`evidence/${this.evidenceId()}/custody/`, this.cform));
      this.cform = { action: 'TRANSFERRED', from_party: '', to_party: '', location: '', purpose: '' };
      this.load();
    } catch (e) { this.toasts.err(errorText(e)); }
  }

  fmt(v: string | null) { return ts(v, this.auth.tz()); }
}
