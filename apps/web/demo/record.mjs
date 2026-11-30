// Records the web app scanning two made-up projects: a leaky one, then a
// locked-down one. Every request to *.supabase.co is answered here from the
// fixtures below, so no real project, key or network is involved.
//
// Usage (see README.md): start `pnpm --filter @supabase-scanner/web dev`,
// then `node apps/web/demo/record.mjs`. Needs Google Chrome and ffmpeg.
// Writes demo/out/scan-demo.mp4 and poster.png (a still of the first report).

import { chromium } from "playwright-core";
import { execFileSync } from "node:child_process";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const APP = process.env.DEMO_APP_URL ?? "http://localhost:5173/app.html";
const OUT = fileURLToPath(new URL("./out/", import.meta.url));
const SIZE = { width: 960, height: 600 };
// Output size: the 2x frames scaled down, 16:10 like the other window videos.
const VIDEO = { width: 1280, height: 800 };
const KEY = "sb_publishable_demo_x7Kq2LmP9vRt";

const json = (status, body, headers = {}) => ({ status, body, headers });
const count = (n) => json(206, [], { "Content-Range": `*/${n}` });
const files = (n, name) => Array.from({ length: n }, (_, i) => ({ name: name(i + 1) }));

// A shop that left RLS off on two tables, opened storage and skips e-mail
// confirmation. The OpenAPI spec is open, so the column check runs too.
const leaky = {
  "GET /rest/v1/": json(200, {
    swagger: "2.0",
    definitions: {
      profiles: { properties: { id: {}, full_name: {}, email: {}, phone: {}, avatar_url: {} } },
      orders: { properties: { id: {}, user_id: {}, total: {}, shipping_address: {} } },
      messages: { properties: { id: {}, sender_id: {}, body: {} } },
    },
  }),
  "GET /rest/v1/profiles": count(1284),
  "GET /rest/v1/orders": count(5310),
  "GET /rest/v1/messages": count(0),
  "GET /storage/v1/bucket": json(200, [
    { name: "avatars", public: true },
    { name: "invoices", public: false },
  ]),
  "POST /storage/v1/object/list/avatars": json(200, files(100, (i) => `user-${i}.png`)),
  "POST /storage/v1/object/list/invoices": json(
    200,
    files(37, (i) => `INV-2026-${String(i).padStart(4, "0")}.pdf`),
  ),
  "GET /auth/v1/settings": json(200, {
    external: { email: true, google: true, github: true },
    disable_signup: false,
    mailer_autoconfirm: true,
    phone_autoconfirm: false,
  }),
};

// The same kind of app done right: spec closed, RLS on, no bucket listing.
const lockedDown = {
  "GET /rest/v1/": json(401, { code: "42501", message: "permission denied for schema public" }),
  "GET /rest/v1/profiles": count(0),
  "GET /rest/v1/notes": count(0),
  "GET /rest/v1/orders": json(401, { code: "42501", message: "permission denied for table orders" }),
  "GET /storage/v1/bucket": json(200, []),
  "GET /auth/v1/settings": json(200, {
    external: { email: true, google: true },
    disable_signup: false,
    mailer_autoconfirm: false,
    phone_autoconfirm: false,
  }),
};

const PROJECTS = {
  "acme-shop.supabase.co": { routes: leaky, delay: 220 },
  "acme-notes.supabase.co": { routes: lockedDown, delay: 25 },
};

const CORS = {
  "Access-Control-Allow-Origin": "*",
  // Listed, not "*": the wildcard does not cover Authorization.
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, prefer, accept, range",
  "Access-Control-Allow-Methods": "GET, POST, HEAD, OPTIONS",
  "Access-Control-Expose-Headers": "Content-Range",
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function answer(route) {
  const req = route.request();
  const url = new URL(req.url());
  if (req.method() === "OPTIONS") return route.fulfill({ status: 204, headers: CORS });
  const project = PROJECTS[url.hostname];
  const hit = project?.routes[`${req.method()} ${url.pathname}`];
  // Admin endpoints and unknown tables answer the way hosted Supabase does.
  const res =
    hit ??
    (url.pathname.startsWith("/auth/v1/admin")
      ? json(401, { msg: "This endpoint requires a valid Bearer token" })
      : url.pathname.startsWith("/rest/v1/")
        ? json(404, { code: "PGRST205", hint: null, message: "Could not find the table" })
        : json(404, { message: "Not found" }));
  await sleep(project ? project.delay * (0.6 + Math.random() * 0.8) : 0);
  await route.fulfill({
    status: res.status,
    headers: { ...CORS, "Content-Type": "application/json", ...res.headers },
    body: JSON.stringify(res.body),
  });
}

/** A caption pill at the bottom of the page. */
async function caption(page, text) {
  await page.evaluate((text) => {
    let el = document.getElementById("demo-caption");
    if (!el) {
      el = document.createElement("div");
      el.id = "demo-caption";
      el.style.cssText =
        "position:fixed;left:50%;bottom:20px;transform:translateX(-50%);z-index:9999;" +
        "padding:10px 18px;border-radius:999px;background:rgba(17,17,17,.88);color:#fff;" +
        "font:600 15px/1.2 system-ui,sans-serif;box-shadow:0 6px 24px rgba(0,0,0,.35);" +
        "transition:opacity .3s";
      document.body.append(el);
    }
    el.textContent = text;
  }, text);
}

/** Scrolls smoothly to y over ms. */
async function glide(page, y, ms) {
  await page.evaluate(
    ([y, ms]) =>
      new Promise((done) => {
        const from = window.scrollY;
        const start = performance.now();
        const step = (now) => {
          const t = Math.min(1, (now - start) / ms);
          const ease = t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
          window.scrollTo(0, from + (y - from) * ease);
          if (t < 1) requestAnimationFrame(step);
          else done();
        };
        requestAnimationFrame(step);
      }),
    [y, ms],
  );
}

/** Types the URL (and the key once), runs the scan and scrolls through the
 *  report. With `poster`, saves a still of the report's top there. */
async function scan(page, url, label, poster) {
  await caption(page, label);
  await glide(page, 0, 600);
  const urlField = page.locator('input[inputmode="url"]');
  await urlField.fill("");
  await urlField.pressSequentially(url, { delay: 45 });
  const keyField = page.locator('input[type="password"]');
  if ((await keyField.inputValue()) === "") await keyField.pressSequentially(KEY, { delay: 25 });
  const attest = page.getByRole("checkbox");
  if (!(await attest.isChecked())) await attest.check();
  await sleep(400);
  await page.getByRole("button", { name: "Run scan" }).click();
  await page.locator(".report").waitFor();
  await sleep(500);
  const top = await page.locator(".report").evaluate((el) => el.getBoundingClientRect().top + window.scrollY - 24);
  await glide(page, top, 1200);
  if (poster) await page.screenshot({ path: poster });
  await sleep(1800);
  const end = await page.evaluate(() => document.querySelector(".limits")?.getBoundingClientRect().top + window.scrollY - 360);
  if (end > top) {
    await glide(page, end, Math.min(6000, (end - top) * 7));
    await sleep(1200);
  }
}

await rm(OUT, { recursive: true, force: true });
await mkdir(`${OUT}frames`, { recursive: true });

// Frames come from the DevTools screencast at 2x and are joined by the system
// ffmpeg, so Playwright's own ffmpeg download is not needed and text stays sharp.
const frames = [];
let endAt = 0;
const browser = await chromium.launch({ channel: "chrome" });
try {
  const context = await browser.newContext({
    viewport: SIZE,
    deviceScaleFactor: 2,
    colorScheme: process.env.DEMO_THEME === "light" ? "light" : "dark",
  });
  // Nothing leaves the machine: Supabase gets the fixtures, any other
  // non-local request is dropped.
  await context.route(
    (url) =>
      !/^(https?:\/\/(localhost|127\.0\.0\.1)[:/]|data:|blob:)/.test(url.href) &&
      !url.hostname.endsWith(".supabase.co"),
    (route) => route.abort(),
  );
  await context.route("https://*.supabase.co/**", answer);
  const page = await context.newPage();
  await page.goto(APP);
  await page.waitForLoadState("networkidle");

  const cdp = await context.newCDPSession(page);
  cdp.on("Page.screencastFrame", ({ data, metadata, sessionId }) => {
    frames.push({ data, at: metadata.timestamp });
    cdp.send("Page.screencastFrameAck", { sessionId }).catch(() => {});
  });
  await cdp.send("Page.startScreencast", {
    format: "jpeg",
    quality: 92,
    maxWidth: SIZE.width * 2,
    maxHeight: SIZE.height * 2,
  });
  await sleep(800);

  await scan(page, "https://acme-shop.supabase.co", "A leaky project (made-up data)", `${OUT}poster.png`);
  await scan(page, "https://acme-notes.supabase.co", "A locked-down project (made-up data)");
  await sleep(1000);

  await cdp.send("Page.stopScreencast");
  endAt = Date.now() / 1000;
} finally {
  await browser.close();
}
if (frames.length === 0) throw new Error("The screencast sent no frames: nothing to encode.");

// The screencast sends a frame only when the page changes: each frame lasts
// until the next one.
let list = "";
for (const [i, frame] of frames.entries()) {
  const name = `${String(i).padStart(5, "0")}.jpg`;
  await writeFile(`${OUT}frames/${name}`, Buffer.from(frame.data, "base64"));
  const next = frames[i + 1]?.at ?? endAt;
  list += `file 'frames/${name}'\nduration ${Math.max(0.001, next - frame.at).toFixed(3)}\n`;
}
list += `file 'frames/${String(frames.length - 1).padStart(5, "0")}.jpg'\n`;
await writeFile(`${OUT}frames.txt`, list);

execFileSync(
  "ffmpeg",
  [
    "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", "frames.txt",
    "-vf", `fps=30,scale=${VIDEO.width}:${VIDEO.height}:flags=lanczos,format=yuv420p`,
    "-c:v", "libx264", "-crf", "28", "-preset", "slow", "-movflags", "+faststart",
    "scan-demo.mp4",
  ],
  { cwd: OUT, stdio: "inherit" },
);
await rm(`${OUT}frames`, { recursive: true });
console.log(`Wrote ${OUT}scan-demo.mp4 from ${frames.length} frames`);
