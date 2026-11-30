# Demo video

`record.mjs` records the web app scanning two made-up projects: `acme-shop`, which leaks (RLS off on two tables, sensitive columns, listable buckets, no e-mail confirmation), then `acme-notes`, which is locked down. Every request to `*.supabase.co` is answered by the script from its fixtures, so no real project, key or network is used. Edit the fixtures at the top of the script to change what the reports show.

Needs Google Chrome (Playwright drives it through `playwright-core`, no browser download) and `ffmpeg` on the `PATH`. Frames come from the DevTools screencast at 2x and are joined by ffmpeg, so Playwright's own ffmpeg is not needed.

From the repo root:

```sh
pnpm install
pnpm --filter @supabase-scanner/web dev --port 5173 --strictPort   # in another terminal
node apps/web/demo/record.mjs
```

Output in `apps/web/demo/out/` (git-ignored):

- `scan-demo.mp4`: 1280x800, H.264, about 30 s.
- `poster.png`: 1920x1200 still of the first report's top.

Options: `DEMO_APP_URL` (default `http://localhost:5173/app.html`), `DEMO_THEME=light` (default dark).

Used by the project card on chungxon.dev (its `docs/MEDIA.md` has the copy step).
