import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { CaseContext } from '../core/case-context';
import { ts } from '../core/format';
import { Toasts } from '../core/toast';
import { Empty, RefLink } from '../shared/ui';

@Component({
  selector: 'app-notes',
  imports: [FormsModule, Empty, RefLink],
  template: `
  <div class="mx-auto max-w-4xl p-6">
    <h1 class="mb-4 page-title">Notes &amp; bookmarks</h1>
    @if (ctx.canWrite()) {
      <form class="panel mb-5 p-3" (ngSubmit)="add()">
        <textarea class="input mb-2" rows="3" name="b" [(ngModel)]="body" placeholder="Case note (timestamped, attributed; edits keep a revision history)"></textarea>
        <div class="flex justify-end"><button class="btn btn-primary btn-sm" [disabled]="!body.trim()">Add note</button></div>
      </form>
    }
    @for (n of notes(); track n.id) {
      <div class="panel mb-3 p-3">
        <div class="mb-1 flex text-xs text-slate-500"><span>{{ n.author_name }} · {{ fmt(n.created_at) }}</span>
          @if (n.revisions?.length) {<span class="ml-2">(edited {{ n.revisions.length }}×)</span>}</div>
        @if (n.target) {<div class="mb-1 text-xs">About: <app-ref [target]="n.target" /></div>}
        <div class="whitespace-pre-line text-sm">{{ n.body }}</div>
      </div>
    } @empty {<app-empty title="No notes yet" />}
    <h2 class="mb-2 mt-8 text-lg font-semibold text-slate-100">Bookmarks</h2>
    <div class="panel">@for (b of bookmarks(); track b.id) {
      <div class="flex gap-3 border-b border-ink-800 px-3 py-2 text-sm last:border-0"><span class="w-24 text-xs text-slate-500">{{ b.target?.type }}</span>
        <app-ref [target]="b.target" /><span class="ml-auto text-xs text-slate-500">{{ fmt(b.created_at) }}</span></div>
    } @empty {<app-empty title="No bookmarks">Bookmark files, artifacts and events while you work. Findings cite bookmarks as their evidence.</app-empty>}</div>
  </div>`,
})
export class Notes {
  private api = inject(Api);
  private toasts = inject(Toasts);
  private auth = inject(Auth);
  ctx = inject(CaseContext);
  notes = signal<any[]>([]);
  bookmarks = signal<any[]>([]);
  body = '';

  constructor() { this.load(); }
  async load() {
    const [n, b] = await Promise.all([
      firstValueFrom(this.api.page<any>('notes/', { case: this.ctx.id(), page_size: 500 })),
      firstValueFrom(this.api.page<any>('bookmarks/', { case: this.ctx.id(), page_size: 500 })),
    ]);
    this.notes.set(n.results);
    this.bookmarks.set(b.results);
  }
  async add() {
    try { await firstValueFrom(this.api.post('notes/', { case: this.ctx.id(), body: this.body })); this.body = ''; this.load(); }
    catch (e) { this.toasts.err(errorText(e)); }
  }
  fmt(v: string) { return ts(v, this.auth.tz()); }
}
