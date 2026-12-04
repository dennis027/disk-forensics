import { Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { CaseContext } from '../core/case-context';
import { ts } from '../core/format';
import { Finding } from '../core/models';
import { Toasts } from '../core/toast';
import { Empty, Pill, RefLink } from '../shared/ui';

const NATURES = [
  ['OBSERVED_FACT', 'Observed fact', 'Something directly present in the evidence. Must cite at least one source.'],
  ['AUTOMATED_DETECTION', 'Automated detection', 'Produced by a parser, rule or heuristic. Must cite the detection.'],
  ['ANALYST_INTERPRETATION', 'Analyst interpretation', 'Your reasoning or opinion. Reported separately and labelled as interpretation.'],
];

@Component({
  selector: 'app-findings',
  imports: [FormsModule, Pill, Empty, RefLink],
  template: `
  <div class="page">
    <div class="mb-4 flex items-center gap-3">
      <h1 class="page-title">Findings</h1>
      <div class="ml-4 flex gap-1">@for (n of natureFilter; track n[0]) {
        <button class="btn btn-sm" [class.btn-primary]="filter() === n[0]" (click)="filter.set(n[0])">{{ n[1] }}</button>}</div>
      @if (ctx.canWrite()) {<button class="btn btn-primary ml-auto" (click)="openForm()">New finding</button>}
    </div>
    @if (editing()) {
      <form class="panel mb-5 p-4" (ngSubmit)="save()">
        <div class="mb-3 grid grid-cols-3 gap-2">
          @for (n of natures; track n[0]) {
            <label class="cursor-pointer rounded border p-2 text-sm" [class]="form.nature === n[0] ? 'border-sky-500 bg-sky-950/40' : 'border-ink-600'">
              <input type="radio" name="nature" class="mr-1" [value]="n[0]" [(ngModel)]="form.nature">{{ n[1] }}
              <div class="mt-1 text-xs text-slate-400">{{ n[2] }}</div></label>
          }
        </div>
        <div class="grid grid-cols-4 gap-3">
          <div class="col-span-2"><label class="label">Title</label><input class="input" name="t" [(ngModel)]="form.title" required></div>
          <div><label class="label">Severity</label><select class="input" name="sev" [(ngModel)]="form.severity">
            @for (s of ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']; track s) {<option [value]="s">{{ s }}</option>}</select></div>
          <div><label class="label">Category</label><input class="input" name="cat" [(ngModel)]="form.category" placeholder="USB / Execution / …"></div>
          <div class="col-span-4"><label class="label">Narrative</label><textarea class="input" rows="4" name="n" [(ngModel)]="form.narrative" required></textarea></div>
          <div class="col-span-4"><label class="label">Evidence references</label>
            <div class="mb-1 text-xs text-slate-400">Pick from your bookmarks. Bookmark items from the explorer, artifacts, timeline and other views.</div>
            <div class="flex max-h-40 flex-col gap-1 overflow-auto rounded border border-ink-700 p-2">
              @for (b of bookmarks(); track b.id) {
                <label class="text-sm"><input type="checkbox" class="mr-1" [checked]="picked().has(b.id)" (change)="togglePick(b.id)">
                  <span class="text-xs text-slate-500">{{ b.target?.type }}</span> {{ b.target?.label || b.label }}</label>
              } @empty {<span class="text-xs text-slate-500">No bookmarks yet.</span>}
            </div></div>
        </div>
        <div class="mt-3 flex justify-end gap-2"><button type="button" class="btn" (click)="editing.set(false)">Cancel</button><button class="btn btn-primary">Save</button></div>
      </form>
    }
    @for (f of shown(); track f.id) {
      <div class="panel mb-3">
        <div class="flex flex-wrap items-center gap-2 border-b border-ink-700 px-4 py-2">
          <app-pill [value]="f.nature" /><app-pill [value]="f.severity" /><span class="font-semibold text-slate-100">{{ f.title }}</span>
          @if (f.category) {<span class="text-xs text-slate-500">{{ f.category }}</span>}
          <span class="ml-auto"><app-pill [value]="f.status" /></span>
        </div>
        <div class="px-4 py-3 text-sm"><p class="whitespace-pre-line">{{ f.narrative }}</p>
          @if (f.references?.length) {
            <div class="mt-2 text-xs"><div class="label">Sources</div>
              @for (r of f.references; track r.id) {<div><app-ref [target]="r.target" /> @if (r.target?.locator?.sha256) {<span class="mono text-slate-500">sha256 {{ r.target.locator.sha256.slice(0, 16) }}…</span>}</div>}</div>
          }
        </div>
        <div class="flex items-center gap-3 border-t border-ink-800 px-4 py-1.5 text-xs text-slate-500">
          <span>by {{ f.author_name }} · {{ fmt(f.created_at) }}</span>
          @if (f.reviewer_name) {<span>reviewed by {{ f.reviewer_name }} · {{ fmt(f.reviewed_at) }}</span>}
          @if (ctx.canManage() && f.status === 'DRAFT' && f.author !== auth.me()?.id) {<button class="btn btn-sm ml-auto" (click)="review(f)">Mark reviewed</button>}
        </div>
      </div>
    }
    @if (!shown().length) {<app-empty title="No findings">Findings are reported by type: observed facts, automated detections and analyst interpretations. Facts and detections must cite evidence. Another case member must review each finding before reporting.</app-empty>}
  </div>`,
})
export class Findings {
  private api = inject(Api);
  private toasts = inject(Toasts);
  auth = inject(Auth);
  ctx = inject(CaseContext);
  natures = NATURES;
  natureFilter = [['', 'All'], ...NATURES.map((n) => [n[0], n[1]])];
  findings = signal<Finding[]>([]);
  bookmarks = signal<any[]>([]);
  picked = signal<Set<string>>(new Set());
  filter = signal('');
  editing = signal(false);
  form = { nature: 'OBSERVED_FACT', title: '', severity: 'MEDIUM', category: '', narrative: '' };
  shown = computed(() => this.findings().filter((f) => !this.filter() || f.nature === this.filter()));

  constructor() { this.load(); }

  async load() {
    this.findings.set((await firstValueFrom(this.api.page<Finding>('findings/', { case: this.ctx.id(), page_size: 500 }))).results);
  }

  async openForm() {
    this.editing.set(true);
    this.bookmarks.set((await firstValueFrom(this.api.page<any>('bookmarks/', { case: this.ctx.id(), page_size: 500 }))).results);
  }

  togglePick(id: string) { const s = new Set(this.picked()); s.has(id) ? s.delete(id) : s.add(id); this.picked.set(s); }

  async save() {
    const refs = this.bookmarks().filter((b) => this.picked().has(b.id) && b.target?.type).map((b) => ({ type: b.target.type, id: b.target.id }));
    try {
      await firstValueFrom(this.api.post('findings/', { ...this.form, case: this.ctx.id(), add_references: refs }));
      this.editing.set(false);
      this.form = { nature: 'OBSERVED_FACT', title: '', severity: 'MEDIUM', category: '', narrative: '' };
      this.picked.set(new Set());
      this.load();
    } catch (e) { this.toasts.err(errorText(e)); }
  }

  async review(f: Finding) {
    try { await firstValueFrom(this.api.post(`findings/${f.id}/review/`)); this.load(); } catch (e) { this.toasts.err(errorText(e)); }
  }

  fmt(v: string | null) { return ts(v, this.auth.tz()); }
}
