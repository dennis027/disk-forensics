import { Component, inject } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { Toasts } from './core/toast';
import { Icon } from './shared/icon';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, Icon],
  template: `
    <router-outlet />
    <div class="pointer-events-none fixed right-4 bottom-4 z-[70] flex w-96 max-w-[calc(100vw-2rem)] flex-col gap-2">
      @for (t of toasts.items(); track t.id) {
        <div class="pointer-events-auto flex cursor-pointer items-start gap-3 rounded-xl border border-ink-700 bg-ink-900 px-4 py-3 text-sm text-slate-200"
             style="box-shadow: var(--shadow-lg)" (click)="toasts.dismiss(t.id)">
          <span class="mt-px inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full"
                [class]="t.kind === 'err' ? 'bg-rose-950 text-rose-400' : t.kind === 'ok' ? 'bg-emerald-950 text-emerald-400' : 'bg-sky-100 text-sky-300'">
            <app-icon [name]="t.kind === 'err' ? 'alert' : t.kind === 'ok' ? 'check' : 'bulb'" [size]="14" /></span>
          <span class="min-w-0 flex-1 pt-0.5">{{ t.text }}</span>
        </div>
      }
    </div>`,
})
export class App {
  toasts = inject(Toasts);
}
