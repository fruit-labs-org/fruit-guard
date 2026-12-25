// The API on guard.fruitlabs.online that anyone may attack. A pretend shop behind the real shield.
// There is no database, no shell and no AI model behind it, and nothing is stored or logged.
import { createShield } from '../src/shield/index.js';

// No lockout: many people can share one address, and this page asks them to attack it.
const shield = createShield({ mode: 'block', explain: true, ban: false, proxy: 'cloudflare', limit: { requests: 120, seconds: 60 }, maxBody: 32_768, aiRoutes: ['/api/chat'] });
const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store' } });
const app = shield.fetch(async (request: Request) => {
  const url = new URL(request.url);
  if (url.pathname === '/api/search') return json({ ok: true, message: 'This request reached the app.', results: ['Pineapple', 'Mango', 'Cherry'] });
  if (url.pathname === '/api/login' && request.method === 'POST') return json({ ok: false, message: 'This request reached the app. The name or password is wrong.' }, 401);
  if (url.pathname === '/api/chat' && request.method === 'POST') return json({ ok: true, message: 'This request reached the app. There is no AI model behind it, so there is nothing to answer.' });
  return json({ error: 'not_found', routes: ['GET /api/search?q=', 'POST /api/login', 'POST /api/chat'] }, 404);
});
export default {
  async fetch(request: Request, env: { ASSETS: { fetch: (r: Request) => Promise<Response> } }): Promise<Response> {
    return new URL(request.url).pathname.startsWith('/api/') ? app(request) : env.ASSETS.fetch(request);
  },
};
