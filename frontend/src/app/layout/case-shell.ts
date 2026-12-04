import { Component, DestroyRef, computed, effect, inject, input, signal } from '@angular/core';
import { CaseContext } from '../core/case-context';
import { JobsSocket } from '../core/jobs-socket';
import { Workspace } from '../core/workspace';
import { Icon } from '../shared/icon';
import { RouterOutlet } from '@angular/router';
import { Tour } from './tour';

@Component({
  selector: 'app-case-shell',
  imports: [RouterOutlet, Icon, Tour],
  providers: [CaseContext, JobsSocket],
  template: `
  @if (ctx.synthetic() || ws.tourOpen()) {
    <div class="flex shrink-0 flex-col gap-3 px-4 pt-4 md:px-6 md:pt-6">
      @if (ctx.synthetic()) {
        <div class="tip tip-warn">
          <app-icon name="alert" class="text-amber-500" />
          <span class="min-w-0 flex-1"><strong class="font-semibold text-amber-300">Synthetic training evidence.</strong>
            Fictional people, organisations and devices. Not real casework.</span>
          @if (ctx.case()?.is_demo && !ws.tourOpen()) {
            <button class="shrink-0 font-medium text-amber-300 hover:underline" (click)="ws.tourOpen.set(true)">Guided tour</button>}
        </div>
      }
      @if (ws.tourOpen() && ctx.case()) {<app-tour (closed)="ws.tourOpen.set(false)" />}
    </div>
  }
  <div class="min-h-0 flex-1 overflow-auto">
    @if (ctx.case()) {<router-outlet />} @else if (error()) {
      <div class="page"><div class="panel p-8 text-center text-slate-400">{{ error() }}</div></div>}
  </div>`,
  host: { class: 'flex h-full flex-col' },
})
export class CaseShell {
  readonly caseId = input.required<string>();
  ctx = inject(CaseContext);
  jobs = inject(JobsSocket);
  ws = inject(Workspace);
  error = signal('');
  running = computed(() => [...this.jobs.jobs().values()].filter((j) => ['QUEUED', 'RUNNING'].includes(j.status) && !j.parent));

  constructor() {
    effect(() => {
      const id = this.caseId();
      this.error.set('');
      this.ctx.load(id).then(() => {
        this.jobs.connect(id);
        if (this.ctx.case()?.is_demo && !localStorage.getItem(`tour-seen-${id}`)) {
          this.ws.tourOpen.set(true);
          localStorage.setItem(`tour-seen-${id}`, '1');
        }
      }).catch(() => { this.ctx.case.set(null); this.error.set('Case not found, or you are not a member of it.'); });
    });
    // The app frame (sidebar, case switcher, jobs bell) reads the open case from the workspace.
    effect(() => {
      this.ws.case.set(this.ctx.case());
      this.ws.synthetic.set(this.ctx.synthetic());
      this.ws.activeJobs.set(this.running());
      this.ws.jobsConnected.set(this.jobs.connected());
    });
    // Evidence status changes when ingest/analysis jobs finish.
    effect(() => {
      const j = this.jobs.lastUpdate();
      if (j && ['SUCCEEDED', 'FAILED'].includes(j.status) && !j.parent) this.ctx.reloadEvidence();
    });
    inject(DestroyRef).onDestroy(() => this.ws.clear());
  }
}
