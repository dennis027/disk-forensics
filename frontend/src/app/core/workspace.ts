import { Injectable, signal } from '@angular/core';
import { Case, Job } from './models';

export interface NavItem { path: string; label: string; icon: string; }
export interface NavGroup { group: string; items: NavItem[]; }

/** Pages inside a case, relative to /cases/:id. */
export const CASE_NAV: NavGroup[] = [
  { group: 'Case', items: [
    { path: 'overview', label: 'Overview', icon: 'dashboard' },
    { path: 'evidence', label: 'Evidence', icon: 'drive' },
    { path: 'jobs', label: 'Processing jobs', icon: 'cpu' },
    { path: 'team', label: 'Team', icon: 'users' },
  ] },
  { group: 'Analysis', items: [
    { path: 'volumes', label: 'Volumes', icon: 'layers' },
    { path: 'filesystem', label: 'File system', icon: 'tree' },
    { path: 'recovery', label: 'Recovery & carving', icon: 'restore' },
    { path: 'artifacts', label: 'Artifacts', icon: 'box' },
    { path: 'timeline', label: 'Timeline', icon: 'clock' },
    { path: 'suspicious', label: 'Suspicious files', icon: 'shield-alert' },
    { path: 'correlations', label: 'Correlations', icon: 'link' },
    { path: 'search', label: 'Keyword search', icon: 'search' },
    { path: 'hex', label: 'Hex / sector viewer', icon: 'binary' },
  ] },
  { group: 'Reporting', items: [
    { path: 'findings', label: 'Findings', icon: 'flag' },
    { path: 'notes', label: 'Notes', icon: 'pen' },
    { path: 'reports', label: 'Reports', icon: 'file-text' },
  ] },
];

export function caseNavLabel(path: string): string | undefined {
  for (const g of CASE_NAV) for (const i of g.items) if (i.path === path) return i.label;
  return undefined;
}

/**
 * What the app frame (sidebar, top bar) needs to know about the case that is open.
 * The case shell owns the case and its job socket and mirrors them here.
 */
@Injectable({ providedIn: 'root' })
export class Workspace {
  readonly case = signal<Case | null>(null);
  readonly synthetic = signal(false);
  readonly activeJobs = signal<Job[]>([]);
  readonly jobsConnected = signal(false);
  readonly tourOpen = signal(false);

  clear() {
    this.case.set(null);
    this.synthetic.set(false);
    this.activeJobs.set([]);
    this.jobsConnected.set(false);
    this.tourOpen.set(false);
  }
}
