import { Injectable, signal } from '@angular/core';

export interface Toast { id: number; kind: 'ok' | 'err' | 'info'; text: string; }

@Injectable({ providedIn: 'root' })
export class Toasts {
  readonly items = signal<Toast[]>([]);
  private n = 0;
  show(text: string, kind: Toast['kind'] = 'info', ms = 5000) {
    const t = { id: ++this.n, kind, text };
    this.items.update((l) => [...l, t]);
    setTimeout(() => this.dismiss(t.id), ms);
  }
  ok(t: string) { this.show(t, 'ok'); }
  err(t: string) { this.show(t, 'err', 9000); }
  dismiss(id: number) { this.items.update((l) => l.filter((x) => x.id !== id)); }
}
