import { Injectable, OnDestroy, signal } from '@angular/core';
import { Job } from './models';

/** Live job progress for one case over WebSocket, with reconnect. State of record is always the REST API. */
@Injectable()
export class JobsSocket implements OnDestroy {
  readonly jobs = signal<Map<string, Job>>(new Map());
  readonly connected = signal(false);
  readonly lastUpdate = signal<Job | null>(null);
  private ws?: WebSocket;
  private caseId?: string;
  private retry = 0;
  private timer?: ReturnType<typeof setTimeout>;
  private closed = false;

  connect(caseId: string) {
    if (this.caseId === caseId && this.ws) return;
    this.disconnect();
    this.closed = false;
    this.caseId = caseId;
    this.open();
  }

  private open() {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    this.ws = new WebSocket(`${proto}://${location.host}/ws/cases/${this.caseId}/jobs/`);
    this.ws.onopen = () => { this.connected.set(true); this.retry = 0; };
    this.ws.onmessage = (m) => {
      const msg = JSON.parse(m.data);
      if (msg.type === 'job') {
        const map = new Map(this.jobs());
        map.set(msg.job.id, msg.job);
        this.jobs.set(map);
        this.lastUpdate.set(msg.job);
      }
    };
    this.ws.onclose = (e) => {
      this.connected.set(false);
      if (this.closed || e.code === 4403) return;
      this.timer = setTimeout(() => this.open(), Math.min(30000, 1000 * 2 ** this.retry++));
    };
  }

  disconnect() {
    this.closed = true;
    clearTimeout(this.timer);
    this.ws?.close();
    this.ws = undefined;
    this.jobs.set(new Map());
  }

  ngOnDestroy() { this.disconnect(); }
}
