import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { ts } from '../core/format';
import { Toasts } from '../core/toast';
import { Pill } from '../shared/ui';

const ROLES = [['SUPER_ADMIN', 'Super Administrator'], ['FORENSIC_ADMIN', 'Forensic Administrator'], ['LEAD', 'Lead Investigator'],
  ['ANALYST', 'Forensic Analyst'], ['AUDITOR', 'Auditor']];

@Component({
  selector: 'app-users',
  imports: [FormsModule, Pill],
  template: `
  <div class="mx-auto max-w-6xl p-6">
    <div class="mb-4 flex"><h1 class="page-title">Users</h1>
      <button class="btn btn-primary ml-auto" (click)="edit({ role: 'ANALYST', is_active: true, display_timezone: 'UTC' })">New user</button></div>
    @if (form(); as f) {
      <form class="panel mb-4 grid grid-cols-4 gap-3 p-4" (ngSubmit)="save()">
        <div><label class="label">Username</label><input class="input" name="u" [(ngModel)]="f.username" [disabled]="!!f.id" required></div>
        <div><label class="label">Full name</label><input class="input" name="n" [(ngModel)]="f.full_name"></div>
        <div><label class="label">Email</label><input class="input" name="e" type="email" [(ngModel)]="f.email"></div>
        <div><label class="label">Role</label><select class="input" name="r" [(ngModel)]="f.role">@for (r of roles; track r[0]) {<option [value]="r[0]">{{ r[1] }}</option>}</select></div>
        <div><label class="label">Badge / examiner ID</label><input class="input" name="b" [(ngModel)]="f.badge_number"></div>
        <div><label class="label">Organisation</label><input class="input" name="o" [(ngModel)]="f.organization"></div>
        <div><label class="label">{{ f.id ? 'New password (optional)' : 'Initial password' }}</label><input class="input" name="p" type="password" autocomplete="new-password" [(ngModel)]="f.password"></div>
        <div class="flex items-end gap-3"><label class="text-sm"><input type="checkbox" name="a" [(ngModel)]="f.is_active"> active</label>
          <button type="button" class="btn ml-auto" (click)="form.set(null)">Cancel</button><button class="btn btn-primary">Save</button></div>
      </form>
    }
    <div class="panel"><table class="tbl"><thead><tr><th>Username</th><th>Name</th><th>Role</th><th>Status</th><th>Last login</th><th></th></tr></thead>
      <tbody>@for (u of users(); track u.id) {
        <tr><td class="mono">{{ u.username }}</td><td>{{ u.full_name }}</td><td>{{ roleName(u.role) }}</td>
          <td><app-pill [value]="u.is_active ? 'COMPLETE' : 'CLOSED'" [text]="u.is_active ? 'active' : 'deactivated'" /></td>
          <td class="mono">{{ fmt(u.last_login) }}</td>
          <td class="text-right"><button class="btn btn-sm" (click)="edit(u)">Edit</button>
            @if (u.is_active && u.id !== auth.me()?.id) {<button class="btn btn-sm ml-1" (click)="deactivate(u)">Deactivate</button>}</td></tr>
      }</tbody></table></div>
    <p class="mt-2 text-xs text-slate-500">Accounts are never deleted: the audit trail keeps every actor. Deactivated users cannot sign in.</p>
  </div>`,
})
export class Users {
  private api = inject(Api);
  private toasts = inject(Toasts);
  auth = inject(Auth);
  users = signal<any[]>([]);
  form = signal<any>(null);
  roles = ROLES;

  constructor() { this.load(); }
  async load() { this.users.set((await firstValueFrom(this.api.page<any>('users/', { page_size: 500 }))).results); }
  edit(u: any) { this.form.set({ ...u, password: '' }); }
  async save() {
    const f = { ...this.form() };
    if (!f.password) delete f.password;
    try {
      await firstValueFrom(f.id ? this.api.patch(`users/${f.id}/`, f) : this.api.post('users/', f));
      this.form.set(null);
      this.load();
      this.toasts.ok('Saved');
    } catch (e) { this.toasts.err(errorText(e)); }
  }
  async deactivate(u: any) {
    if (!confirm(`Deactivate ${u.username}?`)) return;
    await firstValueFrom(this.api.delete(`users/${u.id}/`));
    this.load();
  }
  roleName(r: string) { return ROLES.find((x) => x[0] === r)?.[1] ?? r; }
  fmt(v: string | null) { return ts(v, this.auth.tz()); }
}
