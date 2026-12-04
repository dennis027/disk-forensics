import { Injectable, signal } from '@angular/core';

export type ThemeName = 'light' | 'dark';
const KEY = 'dfir-theme';

/** Light / dark theme. Sets data-theme on <html>; styles.css switches the design tokens on it. */
@Injectable({ providedIn: 'root' })
export class Theme {
  readonly current = signal<ThemeName>(initialTheme());

  constructor() { apply(this.current()); }

  toggle() { this.set(this.current() === 'dark' ? 'light' : 'dark'); }

  set(t: ThemeName) {
    this.current.set(t);
    localStorage.setItem(KEY, t);
    apply(t);
  }
}

export function initialTheme(): ThemeName {
  const saved = localStorage.getItem(KEY);
  if (saved === 'light' || saved === 'dark') return saved;
  return matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

/** Called before bootstrap too, so the first paint is already in the right theme (the CSP forbids an inline script). */
export function apply(t: ThemeName) {
  document.documentElement.dataset['theme'] = t;
}

/** Reads a design token (e.g. --gray-500) as the canvas-based charts need a literal colour. */
export function token(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
