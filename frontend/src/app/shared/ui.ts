import { Component, computed, input, output } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Icon } from './icon';

const OK = 'chip-success', BAD = 'chip-error', WARN = 'chip-warning', INFO = 'chip-brand', MUTED = 'chip-muted', AUTO = 'chip-violet';
const TONES: Record<string, string> = {
  // integrity / job status
  VERIFIED: OK, MISMATCH: 'chip-error-strong', ERROR: BAD, FAILED: BAD, PENDING: MUTED, UNVERIFIED: WARN, QUEUED: MUTED,
  RUNNING: INFO, COMPLETE: OK, SUCCEEDED: OK, COMPLETE_WITH_WARNINGS: WARN, NOT_STARTED: MUTED,
  // suspicion / severity
  SUSPICIOUS: BAD, LOW_SUSPICION: WARN, NO_INDICATORS: MUTED, CRITICAL: 'chip-error-strong', HIGH: BAD,
  MEDIUM: WARN, LOW: INFO, INFO: MUTED,
  // finding nature
  OBSERVED_FACT: OK, AUTOMATED_DETECTION: AUTO, ANALYST_INTERPRETATION: INFO,
  // recovery
  VALID: OK, PARTIAL: WARN, INVALID: BAD, RECOVERABLE: OK, RESIDENT: OK, PARTIALLY_OVERWRITTEN: WARN, OVERWRITTEN: BAD,
  STRONG: OK, WEAK: WARN, DRAFT: MUTED, REVIEWED: OK, READY: OK,
  OPEN: INFO, ON_HOLD: WARN, CLOSED: MUTED, ARCHIVED: MUTED, SYNTHETIC: 'chip-synthetic',
  DELETED: BAD, CARVED: AUTO, HIDDEN: MUTED,
};

/** Status chip. Values arrive as API enums (COMPLETE_WITH_WARNINGS) and are shown in sentence case. */
@Component({
  selector: 'app-pill',
  template: `<span class="chip" [class]="tone()">{{ label() }}</span>`,
})
export class Pill {
  readonly value = input.required<string | null | undefined>();
  readonly text = input<string | null>(null);
  readonly tone = computed(() => TONES[this.value() ?? ''] ?? MUTED);
  readonly label = computed(() => {
    if (this.text()) return this.text() as string;
    const v = (this.value() ?? '—').replace(/_/g, ' ');
    // Keep acronyms (SHA, PE, USB) and mixed case as they are; only reformat ALL-CAPS enum words.
    return v === v.toUpperCase() && v.length > 3 ? v.charAt(0) + v.slice(1).toLowerCase() : v;
  });
}

/** Summary card: coloured icon tile, label, big number. */
@Component({
  selector: 'app-stat',
  imports: [RouterLink, Icon],
  template: `
    @if (link()) {
      <a class="stat h-full" [routerLink]="link()" [title]="hint()">
        <span class="stat-icon" [class]="'tone-' + tone()"><app-icon [name]="icon()" [size]="20" /></span>
        <span class="min-w-0"><span class="stat-label truncate">{{ label() }}</span>
          <span class="stat-value">{{ value() }}</span>@if (extra()) {<span class="stat-extra">{{ extra() }}</span>}</span>
      </a>
    } @else {
      <div class="stat h-full" [title]="hint()">
        <span class="stat-icon" [class]="'tone-' + tone()"><app-icon [name]="icon()" [size]="20" /></span>
        <span class="min-w-0"><span class="stat-label truncate">{{ label() }}</span>
          <span class="stat-value">{{ value() }}</span>@if (extra()) {<span class="stat-extra">{{ extra() }}</span>}</span>
      </div>
    }`,
  host: { class: 'block' },
})
export class Stat {
  readonly icon = input('activity');
  readonly tone = input<'brand' | 'green' | 'purple' | 'pink' | 'amber' | 'red' | 'cyan' | 'navy'>('brand');
  readonly label = input.required<string>();
  readonly value = input.required<string | number>();
  readonly extra = input<string | null>(null);
  readonly hint = input('');
  readonly link = input<any>(null);
}

/** Initials in a tinted circle, for people and cases in list rows. */
@Component({
  selector: 'app-avatar',
  template: `<span class="avatar">{{ initials() }}</span>`,
  host: { class: 'inline-flex' },
})
export class Avatar {
  readonly name = input<string | null | undefined>('');
  readonly initials = computed(() => {
    const parts = (this.name() ?? '').replace(/[^\p{L}\p{N} ]/gu, ' ').trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return '?';
    return (parts.length === 1 ? parts[0].slice(0, 2) : parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  });
}

@Component({
  selector: 'app-pager',
  template: `
    @if (count() > pageSize()) {
      <div class="flex items-center justify-between gap-2 border-t border-ink-700 px-5 py-3 text-sm text-slate-400">
        <span>{{ (page() - 1) * pageSize() + 1 }}–{{ min(page() * pageSize(), count()) }} of {{ count().toLocaleString() }}</span>
        <div class="flex gap-2">
          <button class="btn btn-sm" [disabled]="page() <= 1" (click)="go.emit(page() - 1)">Previous</button>
          <button class="btn btn-sm" [disabled]="page() * pageSize() >= count()" (click)="go.emit(page() + 1)">Next</button>
        </div>
      </div>
    }`,
})
export class Pager {
  readonly count = input(0);
  readonly page = input(1);
  readonly pageSize = input(100);
  readonly go = output<number>();
  min = Math.min;
}

@Component({
  selector: 'app-empty',
  imports: [Icon],
  template: `<div class="flex flex-col items-center justify-center gap-2 px-6 py-14 text-center text-sm text-slate-400">
    <span class="mb-1 inline-flex h-12 w-12 items-center justify-center rounded-full bg-ink-800 text-slate-400"><app-icon [name]="icon()" [size]="22" /></span>
    <div class="text-base font-medium text-slate-200">{{ title() }}</div><div class="max-w-lg"><ng-content /></div></div>`,
})
export class Empty {
  readonly title = input('Nothing here yet');
  readonly icon = input('folder');
}

@Component({
  selector: 'app-spinner',
  template: `<div class="flex items-center gap-2.5 p-6 text-sm text-slate-400">
    <span class="inline-block h-4 w-4 animate-spin rounded-full border-2 border-sky-500 border-t-transparent"></span>{{ text() }}</div>`,
})
export class Spinner {
  readonly text = input('Loading…');
}

/** Link to any referenced evidence object using the route the API provides. */
@Component({
  selector: 'app-ref',
  imports: [RouterLink],
  template: `@if (target()?.route) {
      <a class="text-sky-300 hover:underline" [routerLink]="path()" [queryParams]="query()">{{ target()?.label }}</a>
      @if (target()?.evidence) {<span class="ml-1 text-xs text-slate-500">({{ target()?.evidence }})</span>}
    } @else {<span class="text-slate-500">{{ target()?.label ?? '(unavailable)' }}</span>}`,
})
export class RefLink {
  readonly target = input<any>();
  readonly path = computed(() => (this.target()?.route ?? '').split('?')[0]);
  readonly query = computed(() => Object.fromEntries(new URLSearchParams((this.target()?.route ?? '').split('?')[1] ?? '')));
}

@Component({
  selector: 'app-progress',
  template: `<div class="h-1.5 w-full overflow-hidden rounded-full bg-ink-700">
    <div class="h-full rounded-full bg-sky-500 transition-all" [class.animate-pulse]="pct() === null"
         [style.width.%]="pct() ?? 100"></div></div>`,
})
export class Progress {
  readonly done = input(0);
  readonly total = input<number | null>(null);
  readonly pct = computed(() => (this.total() ? Math.min(100, (100 * this.done()) / (this.total() as number)) : null));
}
