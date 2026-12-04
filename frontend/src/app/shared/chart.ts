import { AfterViewInit, Component, ElementRef, OnDestroy, effect, inject, input, output, viewChild } from '@angular/core';
import { BarChart, LineChart, PieChart } from 'echarts/charts';
import { DataZoomComponent, GridComponent, LegendComponent, TooltipComponent } from 'echarts/components';
import * as echarts from 'echarts/core';
import { CanvasRenderer } from 'echarts/renderers';
import { Theme, token } from '../core/theme';

echarts.use([BarChart, LineChart, PieChart, GridComponent, TooltipComponent, LegendComponent, DataZoomComponent, CanvasRenderer]);

/** One categorical palette for all charts (KodiDesk tones), readable on light and dark. */
export const PALETTE = ['#465fff', '#7e33e0', '#12b76a', '#f79009', '#fb2e86', '#f04438', '#06aed4', '#84cc16', '#f97316', '#98a2b3'];

/*
 * Pages write chart options with these placeholder colours (the original dark palette). The canvas cannot read CSS
 * variables, so they are swapped for the current theme's token values each time a chart is drawn.
 */
const ROLE: Record<string, string> = {
  '#283a5e': '--gray-200', // axis lines, borders
  '#131d33': '--gray-100', // split lines
  '#94a3b8': '--gray-500', // axis labels, legends
  '#64748b': '--gray-400', // muted text
  '#cbd5e1': '--gray-700', // body text
  '#e2e8f0': '--gray-800', // tooltip text
  '#0b1220': '--surface',  // tooltip / slice borders
};

function themed(o: any, colours: Record<string, string>): any {
  if (typeof o === 'string') return colours[o.toLowerCase()] ?? o;
  if (Array.isArray(o)) return o.map((v) => themed(v, colours));
  if (o && typeof o === 'object' && Object.getPrototypeOf(o) === Object.prototype) {
    const out: any = {};
    for (const [k, v] of Object.entries(o)) out[k] = themed(v, colours);
    return out;
  }
  return o;
}

function base() {
  return {
    backgroundColor: 'transparent',
    color: PALETTE,
    textStyle: { color: '#cbd5e1', fontFamily: '"Outfit Variable", Outfit, system-ui, sans-serif' },
    tooltip: { backgroundColor: '#0b1220', borderColor: '#283a5e', textStyle: { color: '#e2e8f0' } },
  };
}

@Component({
  selector: 'app-chart',
  template: `<div #el class="h-full w-full"></div>`,
  host: { class: 'block' },
})
export class Chart implements AfterViewInit, OnDestroy {
  readonly options = input.required<echarts.EChartsCoreOption>();
  readonly chartClick = output<any>();
  readonly zoomed = output<{ start: number; end: number }>();
  private el = viewChild.required<ElementRef<HTMLDivElement>>('el');
  private chart?: echarts.ECharts;
  private ro?: ResizeObserver;

  private theme = inject(Theme);

  constructor() {
    effect(() => {
      this.theme.current(); // redraw on theme change
      this.draw(this.options());
    });
  }

  private draw(o: echarts.EChartsCoreOption) {
    if (!this.chart) return;
    const colours = Object.fromEntries(Object.entries(ROLE).map(([hex, name]) => [hex, token(name) || hex]));
    this.chart.setOption(themed({ ...base(), ...o }, colours), true);
  }

  ngAfterViewInit() {
    this.chart = echarts.init(this.el().nativeElement, undefined, { renderer: 'canvas' });
    this.draw(this.options());
    this.chart.on('click', (p) => this.chartClick.emit(p));
    this.chart.on('datazoom', () => {
      const dz = (this.chart?.getOption() as any)?.dataZoom?.[0];
      if (dz) this.zoomed.emit({ start: dz.startValue, end: dz.endValue });
    });
    this.ro = new ResizeObserver(() => this.chart?.resize());
    this.ro.observe(this.el().nativeElement);
  }

  ngOnDestroy() {
    this.ro?.disconnect();
    this.chart?.dispose();
  }
}

export const axisStyle = {
  axisLine: { lineStyle: { color: '#283a5e' } },
  axisLabel: { color: '#94a3b8' },
  splitLine: { lineStyle: { color: '#131d33' } },
};
