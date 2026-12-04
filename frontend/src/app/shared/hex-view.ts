import { Component, computed, input, output } from '@angular/core';
import { b64ToBytes } from '../core/format';

interface Row { off: number; hex: { v: string; i: number }[]; ascii: { v: string; i: number }[]; }

/** Classic offset | hex | ASCII dump with selection and highlighted ranges. Read-only by construction. */
@Component({
  selector: 'app-hex-view',
  template: `
    <div class="overflow-auto font-mono text-[12px] leading-5" [style.max-height]="maxHeight()">
      <table class="border-collapse">
        <thead class="sticky top-0 bg-ink-850 text-slate-500">
          <tr><th class="pr-4 text-left font-normal">Offset</th>
            <th class="pr-4 text-left font-normal">@for (c of cols; track c) {<span class="inline-block w-[1.6rem]">{{ c }}</span>}</th>
            <th class="text-left font-normal">ASCII</th></tr>
        </thead>
        <tbody>
          @for (r of rows(); track r.off) {
            <tr>
              <td class="pr-4 text-sky-400/80 select-none">{{ fmtOff(r.off) }}</td>
              <td class="pr-4 whitespace-nowrap">
                @for (b of r.hex; track b.i) {
                  <span class="inline-block w-[1.6rem] cursor-pointer rounded-sm"
                        [class.bg-amber-500/30]="hl(b.i)" [class.bg-sky-600]="b.i === selected()"
                        [class.text-slate-500]="b.v === '00'" (click)="pick(b.i)">{{ b.v }}</span>
                }
              </td>
              <td class="whitespace-pre text-slate-300">@for (a of r.ascii; track a.i) {<span
                  class="cursor-pointer" [class.bg-amber-500/30]="hl(a.i)" [class.bg-sky-600]="a.i === selected()"
                  [class.text-slate-600]="a.v === '.'" (click)="pick(a.i)">{{ a.v }}</span>}</td>
            </tr>
          }
        </tbody>
      </table>
    </div>`,
})
export class HexView {
  readonly dataB64 = input.required<string>();
  readonly baseOffset = input(0);
  readonly highlight = input<[number, number] | null>(null);  // absolute [start, end)
  readonly selected = input<number | null>(null);
  readonly maxHeight = input('32rem');
  readonly picked = output<number>();
  readonly cols = Array.from({ length: 16 }, (_, i) => i.toString(16).toUpperCase().padStart(2, '0'));

  readonly rows = computed<Row[]>(() => {
    const data = b64ToBytes(this.dataB64());
    const base = this.baseOffset();
    const out: Row[] = [];
    for (let i = 0; i < data.length; i += 16) {
      const hex = [], ascii = [];
      for (let j = i; j < Math.min(i + 16, data.length); j++) {
        const b = data[j];
        hex.push({ v: b.toString(16).toUpperCase().padStart(2, '0'), i: base + j });
        ascii.push({ v: b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.', i: base + j });
      }
      out.push({ off: base + i, hex, ascii });
    }
    return out;
  });

  fmtOff(o: number) { return o.toString(16).toUpperCase().padStart(10, '0'); }
  hl(i: number) { const h = this.highlight(); return !!h && i >= h[0] && i < h[1]; }
  pick(i: number) { this.picked.emit(i); }
}
