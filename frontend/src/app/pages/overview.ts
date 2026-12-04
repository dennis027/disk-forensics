import { Component, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { CaseContext } from '../core/case-context';
import { bytes, num, titleCase } from '../core/format';
import { Chart, PALETTE, axisStyle } from '../shared/chart';
import { Icon } from '../shared/icon';
import { Pill, Spinner, Stat } from '../shared/ui';

@Component({
  selector: 'app-overview',
  imports: [RouterLink, Pill, Spinner, Chart, Stat, Icon],
  template: `
  <div class="page">
    @if (ctx.case(); as c) {
      <div class="mb-5 flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
        <div class="min-w-0">
          <div class="mb-1.5 flex flex-wrap items-center gap-2"><span class="mono text-sky-300">{{ c.case_number }}</span><app-pill [value]="c.status" />
            @if (ctx.synthetic()) {<app-pill value="SYNTHETIC" />}</div>
          <h1 class="page-title">{{ c.title }}</h1>
          @if (c.description) {<p class="page-sub max-w-3xl whitespace-pre-line">{{ c.description }}</p>}
        </div>
        <div class="flex shrink-0 items-center gap-2.5">
          <span class="inline-flex h-10 items-center gap-2 rounded-lg border border-ink-700 bg-ink-900 px-3.5 text-sm text-slate-400"
                title="Local-time timestamps (FAT, EXIF) are interpreted in this zone">
            <app-icon name="globe" [size]="16" />{{ c.source_timezone }}</span>
          <a class="btn btn-primary" routerLink="../evidence"><app-icon name="drive" [size]="17" />Evidence</a>
        </div>
      </div>
    }
    @if (!d()) {<app-spinner />} @else {
      <div class="mb-5 grid grid-cols-2 gap-4 md:grid-cols-3 2xl:grid-cols-6">
        @for (k of kpis(); track k.label) {
          <app-stat [icon]="k.icon" [tone]="k.tone" [label]="k.label" [value]="k.value" [link]="k.link" [hint]="k.title ?? ''" />
        }
      </div>
      <div class="panel mb-5 overflow-hidden">
        <div class="panel-h">Evidence <a routerLink="../evidence" class="text-sm font-medium text-sky-300 hover:text-sky-200">Manage →</a></div>
        <div class="overflow-x-auto">
        <table class="tbl tbl-roomy"><thead><tr><th>Item</th><th>Format</th><th>Size</th><th>Integrity</th><th>Analysis</th></tr></thead>
          <tbody>@for (e of d().evidence; track e.id) {
            <tr class="row" [routerLink]="['../evidence', e.id]">
              <td><div class="flex items-center gap-3">
                <span class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-sky-100 text-sky-300"><app-icon name="drive" [size]="17" /></span>
                <span class="stack"><strong>{{ e.label }}</strong><small class="font-mono">{{ e.evidence_number }}</small></span>
                @if (e.is_synthetic) {<app-pill value="SYNTHETIC" />}</div></td>
              <td>{{ e.fmt || '—' }}</td><td class="whitespace-nowrap">{{ bytes(e.media_size) }}</td>
              <td><app-pill [value]="e.integrity_status" /></td><td><app-pill [value]="e.analysis_status" /></td></tr>
          } @empty {<tr><td colspan="5" class="py-8 text-center text-slate-500">No evidence yet. <a routerLink="../evidence" class="text-sky-300">Add evidence</a></td></tr>}</tbody></table>
        </div>
      </div>
      <div class="grid gap-5 lg:grid-cols-3">
        <div class="panel"><div class="panel-h">Artifacts by type</div><app-chart class="h-72 px-2" [options]="artifactChart()" /></div>
        <div class="panel"><div class="panel-h">Timeline events by category</div><app-chart class="h-72 px-2" [options]="categoryChart()" /></div>
        <div class="panel"><div class="panel-h">File types (by signature)</div><app-chart class="h-72 px-2" [options]="typeChart()" /></div>
      </div>
      <div class="panel mt-5 overflow-hidden">
        <div class="panel-h">Highest-scoring suspicious files <a routerLink="../suspicious" class="text-sm font-medium text-sky-300 hover:text-sky-200">All →</a></div>
        <div class="overflow-x-auto">
        <table class="tbl"><thead><tr><th class="w-20 text-right">Score</th><th>Assessment</th><th>Path</th><th>Evidence</th></tr></thead><tbody>
          @for (s of d().top_suspicious; track s.id) {
            <tr class="row" [routerLink]="['../suspicious']" [queryParams]="{ result: s.id }">
              <td class="text-right text-base font-semibold text-slate-100 tabular-nums">{{ s.score }}</td><td><app-pill [value]="s.assessment" /></td>
              <td class="mono">{{ s.path }}</td><td class="whitespace-nowrap text-slate-500">{{ s.evidence_number }}</td></tr>
          } @empty {<tr><td colspan="4" class="py-6 text-center text-slate-500">No files were flagged.</td></tr>}
        </tbody></table>
        </div>
        <div class="border-t border-ink-700 px-5 py-3 text-xs text-slate-500">Scores are heuristic. They show which files deserve attention, not that a file is malicious.</div>
      </div>
    }
  </div>`,
})
export class Overview {
  private api = inject(Api);
  ctx = inject(CaseContext);
  d = signal<any>(null);
  bytes = bytes;

  kpis = computed(() => {
    const d = this.d();
    if (!d) return [];
    const sus = Object.fromEntries((d.suspicious as any[]).map((s) => [s.assessment, s.n]));
    const rec = (d.recovered as any[]).reduce((a, r) => a + r.n, 0);
    const failed = (d.artifact_parse_status as any[]).find((s) => s.status === 'FAILED')?.n ?? 0;
    return [
      { label: 'Files', value: num(d.files), link: '../filesystem', icon: 'file', tone: 'brand' as const },
      { label: 'Deleted files', value: num(d.deleted), link: '../filesystem', icon: 'trash', tone: 'pink' as const },
      { label: 'Recovered', value: num(rec), link: '../recovery', icon: 'restore', tone: 'purple' as const, title: 'recovered and carved files' },
      { label: 'Timeline events', value: num(d.timeline_events), link: '../timeline', icon: 'clock', tone: 'cyan' as const },
      { label: 'Suspicious', value: num(sus['SUSPICIOUS'] ?? 0), link: '../suspicious', icon: 'shield-alert', tone: 'red' as const },
      { label: 'Anomalies', value: `${num(d.anomalies)} / ${num(d.ext_mismatches)}`, link: '../filesystem', icon: 'alert', tone: 'amber' as const,
        title: 'timestamp anomalies / extension mismatches' },
      ...(failed ? [{ label: 'Parser failures', value: num(failed), link: '../artifacts', icon: 'alert', tone: 'amber' as const }] : []),
    ] as { label: string; value: string; link: string; icon: string; tone: 'brand' | 'pink' | 'purple' | 'cyan' | 'red' | 'amber'; title?: string }[];
  });

  artifactChart = computed(() => this.bar((this.d()?.artifacts ?? []).map((a: any) => [titleCase(a.artifact_type), a.n])));
  categoryChart = computed(() => this.pie((this.d()?.timeline_by_category ?? []).map((a: any) => ({ name: a.category, value: a.n }))));
  typeChart = computed(() => this.bar((this.d()?.file_types ?? []).map((a: any) => [a.signature, a.n])));

  constructor() { this.load(); }

  async load() {
    this.d.set(await firstValueFrom(this.api.get('dashboard/', { case: this.ctx.id() })));
  }

  private bar(rows: [string, number][]) {
    rows = rows.slice(0, 12).reverse();
    return {
      grid: { left: 140, right: 20, top: 10, bottom: 24 },
      tooltip: { trigger: 'axis' },
      xAxis: { type: 'value', ...axisStyle },
      yAxis: { type: 'category', data: rows.map((r) => r[0]), ...axisStyle, axisLabel: { color: '#94a3b8', width: 130, overflow: 'truncate' } },
      series: [{ type: 'bar', data: rows.map((r) => r[1]), itemStyle: { color: PALETTE[0], borderRadius: [0, 3, 3, 0] } }],
    };
  }

  private pie(data: { name: string; value: number }[]) {
    return {
      tooltip: { trigger: 'item' },
      legend: { orient: 'vertical', right: 0, top: 'middle', textStyle: { color: '#94a3b8' } },
      series: [{ type: 'pie', radius: ['45%', '72%'], center: ['35%', '50%'], data, label: { show: false },
                 itemStyle: { borderColor: '#0b1220', borderWidth: 2 } }],
    };
  }
}
