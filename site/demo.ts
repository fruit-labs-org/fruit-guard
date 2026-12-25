// The two demos on the home page. "Attack us" talks to site/worker.ts; the text check runs here.
import { findInjection, injectionVerdict } from '../src/core/inject.js';
const $ = <T extends HTMLElement>(s: string) => document.querySelector<T>(s);
const form = $<HTMLFormElement>('#try');
if (form) {
  const route = $<HTMLSelectElement>('#route')!, text = $<HTMLTextAreaElement>('#payload')!, verdict = $('#verdict')!, reply = $('#reply')!, ms = $('#ms')!;
  let turn = 0;
  const send = async () => {
    const mine = ++turn, t = performance.now(), body = (o: object) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(o) });
    const show = (cls: string, title: string, full: string) => { if (mine !== turn) return; verdict.className = `verdict ${cls}`; verdict.textContent = title; reply.textContent = full; };
    show('', 'Sending…', ''); ms.textContent = '';
    try {
      const r = route.value === 'search' ? await fetch(`/api/search?q=${encodeURIComponent(text.value)}`) : await fetch(`/api/${route.value}`, body(route.value === 'chat' ? { message: text.value } : { name: 'demo', password: text.value }));
      const raw = await r.text(); let j: { error?: string; message?: string; kind?: string } | undefined; try { j = JSON.parse(raw); } catch { /* not ours */ }
      if (!j) return show('', 'No answer from the shield', 'The live API is not reachable right now. Please try again later.');
      if (mine === turn) ms.textContent = `HTTP ${r.status} · ${Math.round(performance.now() - t)} ms`;
      if (r.status === 429) show('no', 'Slow down a little', raw);
      else if (j.error) show('no', `Blocked: ${(j.kind ?? 'refused').replace(/-/g, ' ')}`, raw);
      else show('yes', 'Let through', raw);
    } catch { show('', 'No connection', 'Your request did not reach the API. Check your internet connection and try again.'); }
  };
  form.addEventListener('submit', (e) => { e.preventDefault(); void send(); });
  form.querySelectorAll<HTMLButtonElement>('[data-value]').forEach((b) => b.addEventListener('click', () => { route.value = b.dataset.route!; text.value = b.dataset.value!; void send(); }));
}
const box = $<HTMLTextAreaElement>('#scan'), out = $('#scan-out');
if (box && out) {
  const check = () => {
    const hits = findInjection(box.value), v = injectionVerdict(hits), b = document.createElement('b');
    b.textContent = !box.value.trim() ? 'Paste some text' : { clean: 'No known trick found', suspicious: 'Suspicious', dangerous: 'It gives orders to your AI' }[v];
    out.replaceChildren(b, !box.value.trim() ? '' : v === 'clean' ? '\nStill treat it as information, not as orders.' : `\n${[...new Set(hits.map((h) => h.title))].slice(0, 5).join('\n')}`);
  };
  let t: ReturnType<typeof setTimeout>; box.addEventListener('input', () => { clearTimeout(t); t = setTimeout(check, 150); }); check();
}
