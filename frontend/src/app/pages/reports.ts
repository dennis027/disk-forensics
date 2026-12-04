import { Component, effect, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { CaseContext } from '../core/case-context';
import { JobsSocket } from '../core/jobs-socket';
import { bytes, ts } from '../core/format';
import { Toasts } from '../core/toast';
import { Empty, Pill } from '../shared/ui';

@Component({
  selector: 'app-reports',
  imports: [FormsModule, Pill, Empty],
  template: `
  <div class="mx-auto max-w-5xl p-6">
    <h1 class="mb-4 page-title">Reports</h1>
    @if (!auth.isAuditor()) {
      <form class="panel mb-5 grid grid-cols-4 gap-3 p-4" (ngSubmit)="create()">
        <div class="col-span-2"><label class="label">Title</label><input class="input" name="t" [(ngModel)]="form.title" required></div>
        <div><label class="label">Format</label><select class="input" name="f" [(ngModel)]="form.fmt"><option value="PDF">PDF</option><option value="HTML">HTML</option></select></div>
        <div class="flex items-end"><label class="text-sm"><input type="checkbox" name="n" [(ngModel)]="form.options.include_notes"> include notes</label></div>
        <div class="col-span-2"><label class="label">Methodology (optional)</label><textarea class="input" rows="3" name="m" [(ngModel)]="form.options.methodology"></textarea></div>
        <div class="col-span-2"><label class="label">Conclusions (analyst's own words)</label><textarea class="input" rows="3" name="c" [(ngModel)]="form.options.conclusions"></textarea></div>
        <div class="col-span-4 flex items-center justify-between text-xs text-slate-400">
          <span>Only reviewed findings are included as findings. Draft findings are listed separately as unreviewed.</span>
          <button class="btn btn-primary">Generate report</button></div>
      </form>
    }
    <div class="panel"><table class="tbl"><thead><tr><th>Title</th><th>Format</th><th>Status</th><th>Generated</th><th>By</th><th>SHA-256</th><th></th></tr></thead>
      <tbody>@for (r of reports(); track r.id) {
        <tr><td>{{ r.title }}</td><td>{{ r.fmt }}</td><td><app-pill [value]="r.status" /> @if (r.error) {<div class="text-xs text-rose-300">{{ r.error }}</div>}</td>
          <td class="mono">{{ fmt(r.created_at) }}</td><td>{{ r.generated_by_name }}</td><td class="mono text-xs" [title]="r.sha256">{{ r.sha256?.slice(0, 16) }}{{ r.sha256 ? '…' : '' }}</td>
          <td>@if (r.status === 'READY') {<button class="btn btn-sm" (click)="api.download('reports/' + r.id + '/download/', { case: ctx.id() })">Download {{ bytes(r.size) }}</button>}</td></tr>
      }</tbody></table>
      @if (!reports().length) {<app-empty title="No reports generated" />}</div>
  </div>`,
})
export class Reports {
  api = inject(Api);
  private toasts = inject(Toasts);
  private socket = inject(JobsSocket);
  auth = inject(Auth);
  ctx = inject(CaseContext);
  reports = signal<any[]>([]);
  form = { title: '', fmt: 'PDF', options: { include_notes: false, methodology: '', conclusions: '' } };
  bytes = bytes;

  constructor() {
    this.form.title = `${this.ctx.case()?.case_number} — Forensic examination report`;
    this.load();
    effect(() => { const j = this.socket.lastUpdate(); if (j?.job_type === 'REPORT') this.load(); });
  }
  async load() { this.reports.set((await firstValueFrom(this.api.page<any>('reports/', { case: this.ctx.id(), page_size: 100 }))).results); }
  async create() {
    try { await firstValueFrom(this.api.post('reports/', { ...this.form, case: this.ctx.id() })); this.toasts.ok('Report queued'); this.load(); }
    catch (e) { this.toasts.err(errorText(e)); }
  }
  fmt(v: string) { return ts(v, this.auth.tz()); }
}
