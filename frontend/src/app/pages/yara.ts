import { Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { Toasts } from '../core/toast';
import { Pill } from '../shared/ui';

@Component({
  selector: 'app-yara',
  imports: [FormsModule, Pill],
  template: `
  <div class="flex h-full min-h-0">
    <div class="w-80 shrink-0 overflow-auto border-r border-ink-700 bg-ink-900 p-3">
      <div class="mb-3 flex items-center"><h1 class="text-xl font-semibold tracking-tight text-slate-100">YARA rule sets</h1>
        @if (canEdit()) {<button class="btn btn-sm ml-auto" (click)="newSet()">New</button>}</div>
      @for (r of sets(); track r.id) {
        <div class="mb-1 cursor-pointer rounded px-2 py-1.5 hover:bg-ink-800" [class.bg-ink-700]="cur()?.id === r.id" (click)="open(r)">
          <div class="text-sm">{{ r.name }}</div>
          <div class="flex gap-1 text-xs text-slate-500">v{{ r.version }} @if (r.builtin) {<app-pill value="INFO" text="built-in" />}
            <app-pill [value]="r.enabled ? 'COMPLETE' : 'CLOSED'" [text]="r.enabled ? 'enabled' : 'disabled'" /></div></div>
      }
      <p class="mt-4 text-xs text-slate-500">Enabled rule sets run during suspicious-file analysis. Changes are versioned and audited, and analyses record the rule hash they used.</p>
    </div>
    @if (cur(); as r) {
      <div class="flex min-w-0 flex-1 flex-col p-4">
        <div class="mb-2 grid grid-cols-3 gap-2">
          <input class="input" [(ngModel)]="r.name" placeholder="Name" [disabled]="!canEdit()">
          <input class="input col-span-2" [(ngModel)]="r.description" placeholder="Description" [disabled]="!canEdit()">
        </div>
        <textarea class="input mono min-h-0 flex-1 text-xs" spellcheck="false" [(ngModel)]="r.source" [disabled]="!canEdit()"></textarea>
        <div class="mt-2 flex items-center gap-2">
          <label class="text-sm"><input type="checkbox" [(ngModel)]="r.enabled" [disabled]="!canEdit()"> enabled</label>
          <span class="mono text-xs text-slate-500">{{ r.sha256 ? 'sha256 ' + r.sha256.slice(0, 16) + '…' : '' }}</span>
          <span class="ml-auto text-sm" [class]="test()?.compiled ? 'text-emerald-300' : 'text-rose-300'">{{ test() ? (test().compiled ? '✓ compiles' : test().error) : '' }}</span>
          <button class="btn" (click)="compile()">Test compile</button>
          @if (canEdit()) {<button class="btn btn-primary" (click)="save()">Save</button>}
        </div>
      </div>
    }
  </div>`,
  host: { class: 'block h-full' },
})
export class Yara {
  private api = inject(Api);
  private toasts = inject(Toasts);
  private auth = inject(Auth);
  sets = signal<any[]>([]);
  cur = signal<any>(null);
  test = signal<any>(null);
  canEdit = computed(() => this.auth.isAdmin() || this.auth.me()?.role === 'LEAD');

  constructor() { this.load(); }
  async load() {
    const r = await firstValueFrom(this.api.get<any>('yara-rules/', { page_size: 200 }));
    this.sets.set(r.results ?? r);
    if (!this.cur() && this.sets().length) this.open(this.sets()[0]);
  }
  open(r: any) { this.cur.set({ ...r }); this.test.set(null); }
  newSet() { this.cur.set({ name: 'New rule set', description: '', enabled: true, source: 'rule example_rule\n{\n  strings:\n    $a = "example" ascii wide\n  condition:\n    $a\n}\n' }); }
  async compile() { this.test.set(await firstValueFrom(this.api.post('yara-rules/test/', { source: this.cur().source }))); }
  async save() {
    const r = this.cur();
    try {
      const saved = await firstValueFrom(r.id ? this.api.patch<any>(`yara-rules/${r.id}/`, r) : this.api.post<any>('yara-rules/', r));
      this.cur.set(saved);
      this.toasts.ok('Rule set saved');
      this.load();
    } catch (e) { this.toasts.err(errorText(e)); }
  }
}
