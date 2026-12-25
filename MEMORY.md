# Project memory
_Last updated: 2026-12-25 by Claude_

## State
v0.1.0 built and tested, website and main-site section built. See "Next steps" for what is live.

## Next steps
1. User: `npm login`, then `npm publish --access public` in this folder. Publish BEFORE the sites go public: they tell people to run `npx fruit-guard`, and until then anyone could take the free name.
2. Create the GitHub repo, push, deploy this site (`npm run site && npx wrangler@4 deploy`), then deploy fruit-labs-online.
3. Windows is not tested yet (the ROG is switched off since 2026-12-24).

## Decisions
- 2026-12-25: Never claim unhackable. The note in blocked answers only asks an AI to stop; the block is code. The note mentions lockout and reporting only when those are on.
- 2026-12-25: GoTestWAF split in half; tuned on half A only, 89.8% on the unseen half B is the number we publish.
- 2026-12-25: Icon is a pineapple as a shield, colour mango (#F5B400) with dark text #2B1B00.
- 2026-12-25: The demo API has no lockout (shared addresses) and stores nothing.

## Log
- 2026-12-25: 4K trailer finished in ~/Movies/my-works/fruit-guard-trailer. Everything written. Clean install from the tarball checked on macOS (Node 24) and Linux (Node 20, Docker).
- 2026-12-25: LIVE. npm 0.1.0 (fresh install checked), repo public, guard.fruitlabs.online (version dacc289a), fruitlabs.online with the Guard section (version 81daa6d9).
- 2026-12-25: User approved posting the trailer: YouTube (Fruit Labs channel), Instagram (fruitlabs.online, over adb), LinkedIn (own profile). NOTHING POSTED YET. Texts are in share-kit `info/texts.json` and `captions.json` under `Fruit_Guard`. YouTube: Studio upload window opened, no file picker appeared (tab was probably not in front: run `front_tab.sh studio.youtube.com` first). Phone: adb TLS says certificate unknown, so it must be paired again. Instagram: run `reel.sh` with `ACC=fruitlabs.online`; the caption says "Link in bio", so check the bio link. LinkedIn last, it needs the YouTube link in `status.json`.
