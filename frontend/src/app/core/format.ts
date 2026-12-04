/** Display helpers. Stored times are UTC; display converts to the user's chosen zone and says which. */

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return '—';
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${i ? v.toFixed(v < 10 ? 2 : 1) : v} ${u[i]}`;
}

export function num(n: number | null | undefined): string {
  return n === null || n === undefined ? '—' : n.toLocaleString('en-US');
}

const fmtCache = new Map<string, Intl.DateTimeFormat>();
export function ts(iso: string | null | undefined, tz = 'UTC', withZone = false): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  let f = fmtCache.get(tz);
  if (!f) {
    f = new Intl.DateTimeFormat('sv-SE', {
      timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
      second: '2-digit', hourCycle: 'h23',
    });
    fmtCache.set(tz, f);
  }
  return f.format(d) + (withZone ? ` ${tz === 'UTC' ? 'UTC' : tz}` : '');
}

export function hex(n: number | null | undefined, pad = 8): string {
  return n === null || n === undefined ? '—' : '0x' + n.toString(16).toUpperCase().padStart(pad, '0');
}

export function shortHash(h: string | null | undefined, n = 12): string {
  return h ? h.slice(0, n) + '…' : '—';
}

export function b64ToBytes(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function titleCase(s: string | null | undefined): string {
  return (s ?? '').replace(/_/g, ' ').toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase());
}
