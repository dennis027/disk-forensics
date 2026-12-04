import { JsonPipe } from '@angular/common';
import { Component, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { CaseContext } from '../core/case-context';
import { Suspicious } from '../core/models';
import { Toasts } from '../core/toast';
import { Empty, Pill, Spinner } from '../shared/ui';

@Component({
  selector: 'app-suspicious',
  imports: [FormsModule, RouterLink, JsonPipe, Pill, Empty, Spinner],
  template: `
  <div class="flex h-full min-h-0">
    <div class="flex min-w-0 flex-1 flex-col">
      <div class="flex items-center gap-2 border-b border-ink-700 bg-ink-900 px-4 py-2">
        <h1 class="mr-2 text-xl font-semibold tracking-tight text-slate-100">Suspicious files</h1>
        <select class="input ml-auto w-44" [(ngModel)]="assessment" (change)="load()"><option value="">Any assessment</option>
          <option value="SUSPICIOUS">Suspicious</option><option value="LOW_SUSPICION">Low suspicion</option><option value="NO_INDICATORS">No indicators</option></select>
        <select class="input w-48" [(ngModel)]="verdict" (change)="load()"><option value="">Any analyst verdict</option>
          <option value="UNREVIEWED">Unreviewed</option><option value="BENIGN">Benign</option><option value="SUSPICIOUS">Suspicious</option>
          <option value="CONFIRMED_MALICIOUS">Confirmed malicious</option></select>
      </div>
      <div class="border-b border-ink-700 bg-ink-850 px-4 py-2 text-xs text-slate-400">Static analysis only: PE structure, strings, IOCs,
        entropy, YARA and context (location, persistence, download origin). Evidence is never executed. A score ranks files for attention.
        It is not a verdict. Only an analyst can confirm a file as malicious.</div>
      <div class="min-h-0 flex-1 overflow-auto">
        @if (loading()) {<app-spinner />} @else {
          <table class="tbl"><thead><tr><th class="text-right">Score</th><th>Assessment</th><th>Path</th><th>Evidence</th><th>Analyst verdict</th></tr></thead>
            <tbody>@for (s of items(); track s.id) {
              <tr class="row" [class.sel]="sel()?.id === s.id" (click)="select(s)">
                <td class="text-right font-semibold tabular-nums">{{ s.score }}</td><td><app-pill [value]="s.assessment" /></td>
                <td class="mono max-w-xl truncate" [title]="s.path">{{ s.path }}</td><td class="text-xs whitespace-nowrap">{{ s.evidence_number }}</td>
                <td class="text-xs">{{ s.analyst_verdict.replace('_', ' ') }}</td></tr>
            }</tbody></table>
          @if (!items().length) {<app-empty title="No files analysed">Executables, scripts, files in suspicious locations, persistence targets and downloads are analysed automatically.</app-empty>}
        }
      </div>
    </div>
    @if (sel(); as s) {
      <div class="w-[38rem] shrink-0 overflow-auto border-l border-ink-700 bg-ink-900">
        <div class="flex border-b border-ink-700 p-3"><div class="min-w-0"><div class="mono truncate text-slate-100">{{ s.path }}</div>
          <div class="mono text-xs text-slate-500">SHA-256 {{ s.sha256 }}</div></div>
          <button class="ml-auto text-slate-400 hover:text-slate-100" (click)="sel.set(null)">✕</button></div>
        <div class="flex items-center gap-3 p-3"><div class="text-3xl font-semibold tabular-nums">{{ s.score }}</div><app-pill [value]="s.assessment" />
          @if (s.fs_entry) {<a class="ml-auto text-xs text-sky-300" [routerLink]="['../filesystem']" [queryParams]="{ entry: s.fs_entry }">Open in file system →</a>}</div>
        <div class="px-3 text-xs text-slate-500">{{ s.result?.disclaimer }}</div>
        <div class="p-3"><div class="label">Indicators (each adds to the score by severity)</div>
          <table class="tbl"><tbody>@for (c of s.result?.checks ?? []; track $index) {
            <tr><td class="w-20"><app-pill [value]="c.severity.toUpperCase()" [text]="c.severity" /></td>
              <td><div class="text-sm">{{ c.title }}</div><div class="text-xs text-slate-400">{{ c.explanation }}</div>
                @if (evidenceText(c.evidence); as ev) {<div class="mono mt-0.5 text-[11px] text-slate-500">{{ ev }}</div>}</td></tr>
          } @empty {<tr><td class="text-slate-500">No indicators.</td></tr>}</tbody></table>
        </div>
        @if (s.result?.pe; as pe) {
          <div class="p-3"><div class="label">PE header (parsed, never executed)</div>
            <dl class="kv"><dt>Machine</dt><dd>{{ pe.machine }}</dd><dt>Compile time (header)</dt><dd class="mono">{{ pe.compile_time || '—' }}</dd>
              <dt>Subsystem</dt><dd>{{ pe.subsystem }}</dd><dt>DLL</dt><dd>{{ pe.is_dll ? 'yes' : 'no' }}</dd>
              <dt>Authenticode</dt><dd>{{ pe.signed ? 'signature directory present' : 'unsigned' }}</dd><dt>Imphash</dt><dd class="mono">{{ pe.imphash || '—' }}</dd></dl>
            <table class="tbl mt-2"><thead><tr><th>Section</th><th>Raw size</th><th>Entropy</th><th>Flags</th></tr></thead>
              <tbody>@for (sec of pe.sections || []; track $index) {<tr><td class="mono">{{ sec.name }}</td><td>{{ sec.raw_size }}</td>
                <td [class.text-amber-300]="sec.entropy > 7.2">{{ sec.entropy }}</td>
                <td class="text-xs">{{ sec.executable ? 'X' : '' }}{{ sec.writable ? 'W' : '' }}</td></tr>}</tbody></table>
          </div>
        }
        @if (s.result?.iocs; as iocs) {
          <div class="p-3"><div class="label">Extracted IOCs (from static strings; may be benign)</div>
            @for (kv of iocEntries(iocs); track kv[0]) {<div class="text-xs"><span class="text-slate-400">{{ kv[0] }}:</span> <span class="mono">{{ kv[1] }}</span></div>}</div>
        }
        @if (s.result?.yara_matches?.length) {
          <div class="p-3"><div class="label">YARA matches</div>
            @for (y of s.result.yara_matches; track $index) {<div class="text-xs"><span class="font-semibold text-violet-300">{{ y.rule }}</span>
              <span class="text-slate-500">{{ y.namespace }}</span> {{ y.meta?.description }}</div>}</div>
        }
        @if (s.result?.strings_sample?.length) {
          <details class="p-3"><summary class="label cursor-pointer">Strings sample ({{ s.result.strings_sample.length }})</summary>
            <div class="mono max-h-64 overflow-auto text-[11px] text-slate-400">@for (x of s.result.strings_sample; track $index) {<div>{{ x.offset }}: {{ x.value }}</div>}</div></details>
        }
        @if (s.reputation) {<div class="p-3"><div class="label">Reputation (hash lookup)</div><pre class="mono whitespace-pre-wrap text-slate-300">{{ s.reputation | json }}</pre></div>}
        @if (ctx.canWrite()) {
          <form class="m-3 rounded border border-ink-700 p-3" (ngSubmit)="saveVerdict()">
            <div class="label">Analyst verdict</div>
            <div class="mb-2 flex gap-2"><select class="input" name="v" [(ngModel)]="vform.verdict">
              <option value="UNREVIEWED">Unreviewed</option><option value="BENIGN">Benign</option><option value="SUSPICIOUS">Suspicious</option>
              <option value="CONFIRMED_MALICIOUS">Confirmed malicious</option></select>
              <button type="button" class="btn" (click)="reputation()" title="Sends only the SHA-256 hash, never the file">Hash reputation lookup</button></div>
            <textarea class="input mb-2" rows="3" name="n" [(ngModel)]="vform.note" placeholder="Justification (required to confirm malicious)"></textarea>
            <button class="btn btn-primary btn-sm">Save verdict</button>
            @if (s.verdict_by_name) {<span class="ml-2 text-xs text-slate-500">last set by {{ s.verdict_by_name }}</span>}
          </form>
        }
      </div>
    }
  </div>`,
  host: { class: 'block h-full' },
})
export class SuspiciousPage {
  readonly result = input<string>();
  private api = inject(Api);
  private toasts = inject(Toasts);
  ctx = inject(CaseContext);
  items = signal<Suspicious[]>([]);
  loading = signal(true);
  sel = signal<Suspicious | null>(null);
  assessment = '';
  verdict = '';
  vform = { verdict: 'UNREVIEWED', note: '' };

  constructor() {
    this.load();
    effect(async () => {
      const id = this.result();
      if (id) this.select(await firstValueFrom(this.api.get<Suspicious>(`suspicious/${id}/`, { case: this.ctx.id() })));
    });
  }

  async load() {
    this.loading.set(true);
    const r = await firstValueFrom(this.api.page<Suspicious>('suspicious/', { case: this.ctx.id(), assessment: this.assessment, analyst_verdict: this.verdict, page_size: 500 }));
    this.items.set(r.results);
    this.loading.set(false);
  }

  select(s: Suspicious) { this.sel.set(s); this.vform = { verdict: s.analyst_verdict, note: s.verdict_note }; }

  iocEntries(iocs: Record<string, any>) {
    return Object.entries(iocs).filter(([, v]) => Array.isArray(v) && v.length)
      .map(([k, v]) => [k, (v as any[]).slice(0, 20).map((x) => (typeof x === 'object' ? x.value : x)).join(', ')]);
  }

  evidenceText(ev: Record<string, any> | null) {
    if (!ev || !Object.keys(ev).length) return '';
    return Object.entries(ev).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' · ').slice(0, 400);
  }

  async saveVerdict() {
    try {
      const s = await firstValueFrom(this.api.post<Suspicious>(`suspicious/${this.sel()!.id}/verdict/`, this.vform));
      this.sel.set(s);
      this.items.update((l) => l.map((x) => (x.id === s.id ? s : x)));
      this.toasts.ok('Verdict recorded (audited)');
    } catch (e) { this.toasts.err(errorText(e)); }
  }

  async reputation() {
    try {
      await firstValueFrom(this.api.post(`suspicious/${this.sel()!.id}/reputation/`));
      this.toasts.ok('Lookup queued');
    } catch (e) { this.toasts.err(errorText(e)); }
  }
}
