import { Component, computed, inject, output, signal } from '@angular/core';
import { Router } from '@angular/router';
import { CaseContext } from '../core/case-context';
import { caseNavLabel } from '../core/workspace';
import { Icon } from '../shared/icon';

interface Step { route: string; title: string; body: string; }

/** Guided walk through the demo case. It explains where to look, not what to conclude. */
const STEPS: Step[] = [
  { route: 'overview', title: 'Welcome to DFIR-2026-001',
    body: 'This is a training case. Both evidence items are synthetic disk images that were built for this exercise. Everything you will see was extracted by the platform from those images just now; none of it is pre-loaded. Read the briefing under Notes first.' },
  { route: 'evidence', title: '1 · Integrity first',
    body: 'Open each evidence item. You will see the hash recorded at ingest, the hash embedded in the E01 container, and the pre- and post-analysis verifications. All of them must match before you rely on anything. The chain-of-custody log is append-only and hash-chained.' },
  { route: 'volumes', title: '2 · Partitions and file systems',
    body: 'The workstation has a GPT disk with one NTFS volume. The USB stick has an MBR disk with FAT32. Note each volume serial number: Windows records these serials in shortcuts and the registry.' },
  { route: 'artifacts', title: '3 · USB device history',
    body: 'Filter by USB_DEVICE, USB_VOLUME and MOUNTED_DEVICE. SYSTEM and SOFTWARE record a SanDisk device, its serial number, its first and last connection times, and the volume label and serial that were seen. Compare these with the USB evidence item.' },
  { route: 'correlations', title: '4 · Linking the evidence',
    body: 'Correlations matches values across artifacts and evidence items: shortcuts pointing at the removable volume\'s serial, identical SHA-256 hashes on both images, and a download traced to a file on disk. Each line is a value match. Interpreting it is your job.' },
  { route: 'suspicious', title: '5 · Suspicious executable',
    body: 'One executable scores high. Look at why: its location, its persistence entries, and strings, entropy and YARA hits. Also check the file-system timestamps. $STANDARD_INFORMATION and $FILE_NAME disagree. The demo binary is inert, and the platform never executes evidence.' },
  { route: 'recovery', title: '6 · Deleted and carved data',
    body: 'Deleted files are recovered from file-system metadata where the content is still present. Carving finds files in unallocated space by their structure. Each recovered item records its offset, how it was validated, and a confidence level.' },
  { route: 'timeline', title: '7 · Timeline',
    body: 'All timestamps are normalised to UTC, and each keeps its original value and format. FAT timestamps on the USB stick are local time and were converted using the case timezone (Europe/Oslo). The caveats column says so. Zoom into 10 and 11 March 2026.' },
  { route: 'findings', title: '8 · Write it up',
    body: 'Record findings and keep their types apart. Observed facts and automated detections must cite evidence. Interpretations are your opinion and are labelled that way. Another investigator must review each finding before it goes into a report.' },
  { route: 'reports', title: '9 · Report',
    body: 'Generate a PDF or HTML report. It includes integrity records, methodology, tool versions, limitations, and your findings grouped by type. The report itself is hashed and audited.' },
];

@Component({
  selector: 'app-tour',
  imports: [Icon],
  template: `
  <div class="tip items-start">
    <app-icon name="bulb" class="mt-0.5 text-sky-300" />
    <div class="min-w-0 flex-1">
      <div class="flex flex-wrap items-center gap-x-2.5 gap-y-1">
        <span class="tip-step">Step {{ i() + 1 }} of {{ steps.length }}</span>
        <strong class="font-semibold text-slate-100">{{ steps[i()].title }}</strong>
      </div>
      <p class="mt-1.5 max-w-4xl leading-relaxed">{{ steps[i()].body }}</p>
    </div>
    <div class="flex shrink-0 items-center gap-1">
      @if (i() > 0) {<button class="btn btn-sm btn-ghost" (click)="go(i() - 1)"><app-icon name="arrow-left" [size]="15" />Back</button>}
      @if (i() < steps.length - 1) {
        <button class="inline-flex items-center gap-1 px-2 text-sm font-medium whitespace-nowrap text-sky-300 hover:text-sky-200" (click)="go(i() + 1)">
          Next: {{ nextLabel() }}<app-icon name="arrow-right" [size]="15" /></button>
      } @else {<button class="btn btn-sm btn-primary" (click)="closed.emit()">Finish</button>}
      <button class="inline-flex h-7 w-7 items-center justify-center rounded-md text-slate-500 hover:bg-sky-100 hover:text-slate-300"
              (click)="closed.emit()" aria-label="Close tour"><app-icon name="x" [size]="16" /></button>
    </div>
  </div>`,
})
export class Tour {
  readonly closed = output<void>();
  private router = inject(Router);
  private ctx = inject(CaseContext);
  steps = STEPS;
  i = signal(0);
  nextLabel = computed(() => caseNavLabel(this.steps[this.i() + 1]?.route ?? '') ?? '');

  constructor() { this.go(0); }

  go(n: number) {
    this.i.set(n);
    this.router.navigate(['/cases', this.ctx.id(), this.steps[n].route]);
  }
}
