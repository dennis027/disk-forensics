import { Component, computed, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { Auth } from '../core/auth';
import { CaseContext } from '../core/case-context';
import { JobsSocket } from '../core/jobs-socket';
import { ts } from '../core/format';
import { Job } from '../core/models';
import { Empty, Pill, Progress } from '../shared/ui';

@Component({
  selector: 'app-jobs',
  imports: [Pill, Progress, Empty],
  template: `
  <div class="page">
    <div class="mb-4 flex items-center"><h1 class="page-title">Processing jobs</h1>
      <button class="btn btn-sm ml-auto" (click)="load()">Refresh</button></div>
    <div class="panel"><table class="tbl">
      <thead><tr><th>Job</th><th>Evidence</th><th>Status</th><th class="w-56">Progress</th><th>Started</th><th>Finished</th><th>Tool versions / errors</th></tr></thead>
      <tbody>@for (j of merged(); track j.id) {
        <tr><td>{{ j.parent ? '↳ ' : '' }}{{ j.stage || j.job_type }}<div class="text-xs text-slate-500">{{ j.job_type }}</div></td>
          <td class="text-xs">{{ j.evidence_number || '—' }}</td><td><app-pill [value]="j.status" /></td>
          <td>@if (j.status === 'RUNNING') {<app-progress [done]="j.progress_done" [total]="j.progress_total" />
            <div class="text-[11px] text-slate-500">{{ j.progress_done.toLocaleString() }} / {{ j.progress_total?.toLocaleString() ?? '?' }} {{ j.progress_unit }}</div>}</td>
          <td class="mono">{{ fmt(j.started_at) }}</td><td class="mono">{{ fmt(j.finished_at) }}</td>
          <td class="text-xs">@if (j.error) {<div class="text-rose-300">{{ j.error }}</div>}
            @for (w of j.warnings.slice(0, 2); track $index) {<div class="text-amber-300">{{ w }}</div>}
            @if (!j.parent && j.tool_versions) {<div class="text-slate-500">{{ versions(j) }}</div>}</td></tr>
      }</tbody></table>
      @if (!jobs().length) {<app-empty title="No jobs" />}</div>
  </div>`,
})
export class Jobs {
  private api = inject(Api);
  private auth = inject(Auth);
  private socket = inject(JobsSocket);
  ctx = inject(CaseContext);
  jobs = signal<Job[]>([]);
  merged = computed(() => { const live = this.socket.jobs(); return this.jobs().map((j) => live.get(j.id) ?? j); });

  constructor() { this.load(); }
  async load() { this.jobs.set((await firstValueFrom(this.api.page<Job>('jobs/', { case: this.ctx.id(), page_size: 300, ordering: '-created_at' }))).results); }
  versions(j: Job) { return Object.entries(j.tool_versions ?? {}).map(([k, v]) => `${k} ${v}`).join(' · '); }
  fmt(v: string | null) { return ts(v, this.auth.tz()); }
}
