import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { CaseContext } from '../core/case-context';
import { Toasts } from '../core/toast';

@Component({
  selector: 'app-team',
  imports: [FormsModule],
  template: `
  <div class="mx-auto max-w-3xl p-6">
    <h1 class="mb-4 page-title">Case team</h1>
    <div class="panel"><table class="tbl"><thead><tr><th>User</th><th>Case role</th><th></th></tr></thead>
      <tbody>@for (m of members(); track m.id) {
        <tr><td>{{ m.full_name || m.username }} <span class="text-xs text-slate-500">{{ m.username }}</span></td><td>{{ m.case_role }}</td>
          <td class="text-right">@if (ctx.canManage() && m.case_role !== 'LEAD') {<button class="btn btn-sm" (click)="remove(m.user)">Remove</button>}</td></tr>
      }</tbody></table></div>
    @if (ctx.canManage()) {
      <form class="panel mt-4 flex gap-2 p-3" (ngSubmit)="add()">
        <select class="input" name="u" [(ngModel)]="user" required>
          @for (u of directory(); track u.id) {<option [value]="u.id">{{ u.full_name || u.username }} ({{ u.role }})</option>}</select>
        <select class="input w-48" name="r" [(ngModel)]="role"><option value="ANALYST">Analyst</option><option value="REVIEWER">Reviewer (read-only)</option>
          <option value="LEAD">Lead</option></select>
        <button class="btn btn-primary">Add</button>
      </form>
      <p class="mt-2 text-xs text-slate-500">Only members can see this case; to anyone else it does not exist. Auditors are always added read-only.</p>
    }
  </div>`,
})
export class Team {
  private api = inject(Api);
  private toasts = inject(Toasts);
  ctx = inject(CaseContext);
  members = signal<any[]>([]);
  directory = signal<any[]>([]);
  user = '';
  role = 'ANALYST';

  constructor() { this.load(); }
  async load() {
    const [m, d] = await Promise.all([firstValueFrom(this.api.get<any[]>(`cases/${this.ctx.id()}/members/`)),
                                      firstValueFrom(this.api.get<any[]>('users/directory/'))]);
    this.members.set(m);
    this.directory.set(d);
  }
  async add() {
    try { await firstValueFrom(this.api.post(`cases/${this.ctx.id()}/members/`, { user: this.user, case_role: this.role })); this.load(); }
    catch (e) { this.toasts.err(errorText(e)); }
  }
  async remove(user: number) {
    try { await firstValueFrom(this.api.delete(`cases/${this.ctx.id()}/members/`, { user })); this.load(); }
    catch (e) { this.toasts.err(errorText(e)); }
  }
}
