import { Routes } from '@angular/router';
import { adminGuard, auditGuard, authGuard } from './core/guards';

export const routes: Routes = [
  { path: 'login', loadComponent: () => import('./pages/login').then((m) => m.Login) },
  {
    path: '', canActivate: [authGuard], loadComponent: () => import('./layout/shell').then((m) => m.Shell),
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'cases' },
      { path: 'cases', loadComponent: () => import('./pages/cases').then((m) => m.Cases) },
      {
        path: 'cases/:caseId', loadComponent: () => import('./layout/case-shell').then((m) => m.CaseShell),
        children: [
          { path: '', pathMatch: 'full', redirectTo: 'overview' },
          { path: 'overview', loadComponent: () => import('./pages/overview').then((m) => m.Overview) },
          { path: 'evidence', loadComponent: () => import('./pages/evidence').then((m) => m.EvidenceList) },
          { path: 'evidence/:evidenceId', loadComponent: () => import('./pages/evidence-detail').then((m) => m.EvidenceDetail) },
          { path: 'volumes', loadComponent: () => import('./pages/volumes').then((m) => m.Volumes) },
          { path: 'filesystem', loadComponent: () => import('./pages/explorer').then((m) => m.Explorer) },
          { path: 'recovery', loadComponent: () => import('./pages/recovery').then((m) => m.Recovery) },
          { path: 'artifacts', loadComponent: () => import('./pages/artifacts').then((m) => m.Artifacts) },
          { path: 'timeline', loadComponent: () => import('./pages/timeline').then((m) => m.Timeline) },
          { path: 'suspicious', loadComponent: () => import('./pages/suspicious').then((m) => m.SuspiciousPage) },
          { path: 'correlations', loadComponent: () => import('./pages/correlations').then((m) => m.Correlations) },
          { path: 'search', loadComponent: () => import('./pages/search').then((m) => m.Search) },
          { path: 'hex', loadComponent: () => import('./pages/hex').then((m) => m.HexPage) },
          { path: 'findings', loadComponent: () => import('./pages/findings').then((m) => m.Findings) },
          { path: 'notes', loadComponent: () => import('./pages/notes').then((m) => m.Notes) },
          { path: 'reports', loadComponent: () => import('./pages/reports').then((m) => m.Reports) },
          { path: 'jobs', loadComponent: () => import('./pages/jobs').then((m) => m.Jobs) },
          { path: 'team', loadComponent: () => import('./pages/team').then((m) => m.Team) },
        ],
      },
      { path: 'audit', canActivate: [auditGuard], loadComponent: () => import('./pages/audit').then((m) => m.Audit) },
      { path: 'admin/users', canActivate: [adminGuard], loadComponent: () => import('./pages/users').then((m) => m.Users) },
      { path: 'admin/yara', loadComponent: () => import('./pages/yara').then((m) => m.Yara) },
      { path: 'profile', loadComponent: () => import('./pages/profile').then((m) => m.Profile) },
    ],
  },
  { path: '**', redirectTo: '' },
];
