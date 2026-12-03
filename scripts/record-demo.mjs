// Dev-only demo recorder. Runs the real commands, captures their stdout, and
// records a captioned replay in a terminal-styled page. Writes demo/btauthkit-demo.mp4.
//   cd scripts && npm install && cd ..
//   PYTHON=../.venv/bin/python node scripts/record-demo.mjs
import { chromium } from "playwright";
import { execFileSync } from "node:child_process";
import { mkdir, rename, rm } from "node:fs/promises";

const repoRoot = new URL("..", import.meta.url).pathname;
const python = process.env.PYTHON || "python";

const conformance = execFileSync(python, ["-m", "btauthkit.conformance"], {
  cwd: repoRoot,
  encoding: "utf8",
  stdio: ["ignore", "pipe", "pipe"],
});
const demo = execFileSync(python, ["examples/miner_validator/demo.py"], {
  cwd: repoRoot,
  encoding: "utf8",
});

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

const outDir = `${repoRoot}demo/`;
const videoDir = `${outDir}raw`;
await mkdir(outDir, { recursive: true });
await rm(videoDir, { recursive: true, force: true });
await mkdir(videoDir, { recursive: true });

const INSTALL = () => {
  const root = document.documentElement;
  if (!root) return;
  if (!document.getElementById("cap-style")) {
    const style = document.createElement("style");
    style.id = "cap-style";
    style.textContent = `
      #caption { position: fixed; left: 0; right: 0; bottom: 0; z-index: 2147483647;
        background: linear-gradient(180deg, rgba(10,13,17,0.92), rgba(10,13,17,0.98));
        border-top: 1px solid #2a3642; color: #eef4fb; font: 500 20px/1.35 Inter, system-ui, sans-serif;
        padding: 15px 34px 18px; letter-spacing: 0.1px; }
      #caption b { color: #6fc9ff; font-weight: 700; }
      #caption span { display: block; font: 400 13px/1.4 ui-monospace, monospace; color: #8d9aa8; margin-top: 5px; }
      #badge { position: fixed; top: 14px; right: 18px; z-index: 2147483646; color: #6fc9ff;
        font: 700 13px/1 ui-monospace, monospace; letter-spacing: 0.16em; opacity: 0.9; }
    `;
    root.appendChild(style);
  }
  if (!document.getElementById("caption")) {
    const bar = document.createElement("div");
    bar.id = "caption";
    bar.textContent = "btauthkit";
    root.appendChild(bar);
  }
  if (!document.getElementById("badge")) {
    const badge = document.createElement("div");
    badge.id = "badge";
    badge.textContent = "BTAUTHKIT";
    root.appendChild(badge);
  }
};

const browser = await chromium.launch({ args: ["--disable-dev-shm-usage", "--disable-gpu"] });
const context = await browser.newContext({
  viewport: { width: 1280, height: 720 },
  colorScheme: "dark",
  recordVideo: { dir: videoDir, size: { width: 1280, height: 720 } },
});
await context.addInitScript(INSTALL);
const page = await context.newPage();
const video = page.video();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function caption(html) {
  await page.evaluate(INSTALL);
  const ok = await page.evaluate((text) => {
    const bar = document.getElementById("caption");
    if (!bar) return false;
    bar.innerHTML = text;
    return true;
  }, html);
  if (!ok) throw new Error("caption bar missing");
}

async function card(headline, sub, ms, captionHtml) {
  await page.setContent(`<!doctype html><html><head><meta charset="utf-8"><style>
    html, body { margin: 0; height: 100%; background: #0a0d11; color: #eef4fb; font-family: Inter, system-ui, sans-serif; }
    .wrap { height: 100%; display: flex; flex-direction: column; justify-content: center; padding: 0 84px; gap: 22px; }
    h1 { font-size: 50px; line-height: 1.12; margin: 0; letter-spacing: -0.02em; max-width: 19ch; }
    h1 em { color: #6fc9ff; font-style: normal; }
    p { font-size: 20px; color: #9fb0c0; margin: 0; max-width: 54ch; }
    .tag { font: 700 13px/1 ui-monospace, monospace; letter-spacing: 0.18em; color: #6fc9ff; }
  </style></head><body><div class="wrap">
    <div class="tag">BITTENSOR · TRACK 2 · DEVELOPER TOOLS</div>
    <h1>${headline}</h1>
    <p>${sub}</p>
  </div></body></html>`);
  await page.evaluate(INSTALL);
  await caption(captionHtml);
  await sleep(ms);
}

async function terminal(title, body, ms, captionHtml) {
  await page.setContent(`<!doctype html><html><head><meta charset="utf-8"><style>
    html, body { margin: 0; height: 100%; background: #0a0d11; color: #eef4fb; font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
    .win { margin: 30px auto 0; width: 1160px; border-radius: 10px; overflow: hidden; box-shadow: 0 18px 60px rgba(0,0,0,0.45); }
    .bar { display: flex; align-items: center; gap: 8px; background: #131a21; padding: 12px 16px; border-bottom: 1px solid #22303c; }
    .dot { width: 12px; height: 12px; border-radius: 50%; }
    .title { margin-left: 12px; color: #8d9aa8; font-size: 13px; }
    pre { margin: 0; padding: 22px 26px 30px; background: #0c1116; font: 400 14.5px/1.55 ui-monospace, Menlo, Consolas, monospace; color: #d5e1ec; min-height: 500px; white-space: pre-wrap; }
    .g { color: #6fc9ff; } .o { color: #8fdd8f; } .r { color: #ff9d9d; }
  </style></head><body>
    <div class="win">
      <div class="bar"><span class="dot" style="background:#ff5f57"></span><span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840"></span><span class="title">${esc(title)}</span></div>
      <pre>${body}</pre>
    </div>
  </body></html>`);
  await page.evaluate(INSTALL);
  await caption(captionHtml);
  await sleep(ms);
}

async function scrollTo(y, ms = 1800, steps = 24) {
  const from = await page.evaluate(() => window.scrollY);
  for (let step = 1; step <= steps; step += 1) {
    await page.evaluate((v) => window.scrollTo(0, v), from + ((y - from) * step) / steps);
    await sleep(ms / steps);
  }
}

const colorize = (s) => {
  const lines = s.split("\n").map((l) => {
    if (l.startsWith("PASS")) return `<span class="g">${esc(l)}</span>`;
    if (l.startsWith("FAIL")) return `<span class="r">${esc(l)}</span>`;
    if (l.startsWith("===") || l.startsWith("---") || l.startsWith("miner") || l.startsWith("validator") || l.startsWith("done")) return `<span class="o">${esc(l)}</span>`;
    return esc(l);
  });
  return lines.join("\n");
};

await card(
  "Authenticate Bittensor peers without the full SDK.",
  "btauthkit is a reference implementation and conformance tester for btauth/1, the hotkey-signed HTTP request protocol validators and miners use to prove who sent what. Two small, vetted dependencies; no node, no chain, no TAO.",
  9500,
  "<b>btauthkit.</b> The btauth/1 signed-request protocol as a small Python library: sign on the client, verify on the server, in the exact order the spec defines.<span>cryptography + py-sr25519-bindings · MIT</span>",
);

await terminal(
  "$ python -m btauthkit.conformance",
  colorize(conformance),
  2000,
  "<b>The conformance run.</b> This is real output from this machine: the golden test vectors, SS58 round-trips, and a 32-case adversarial matrix that pins each auth failure to the mutation that must cause it — plus the small-order forgery and oversized-input cases.<span>no network · deterministic</span>",
);
await scrollTo(220, 1600);
await sleep(1200);
await caption("<b>36 checks, 36 passed.</b> Tampered method, path, body, signatures and keys are rejected; wrong receiver, stale and future nonces, replay and malformed headers each map to their own AuthError.<span>python -m btauthkit.conformance</span>");
await sleep(4500);
await scrollTo(520, 1800);
await sleep(1000);

await terminal(
  "$ python examples/miner_validator/demo.py",
  colorize(demo),
  2000,
  "<b>End to end, one process.</b> A real miner HTTP server and a validator client, both stdlib-only. Throwaway keys generated on the spot, so nothing touches a real wallet or the network.<span>the server stops itself when the demo ends</span>",
);
await scrollTo(200, 1600);
await sleep(1000);
await caption("<b>The validator signs; the miner verifies.</b> The six btauth/1 headers are printed, the miner authenticates the caller, and responds 200.<span>X-Bittensor-* headers · sr25519</span>");
await sleep(5000);
await scrollTo(430, 1800);
await sleep(900);
await caption("<b>Swap the body after signing and the signature no longer covers it:</b> the miner returns 401 and never parses the payload.<span>signature verified before the body is trusted</span>");
await sleep(4200);
await scrollTo(560, 1800);
await sleep(900);
await caption("<b>The live probe:</b> the example endpoint is tested for valid requests, replay, and tampering. Only 401 or 403 counts as rejection.<span>btauthkit probe &lt;url&gt;</span>");
await sleep(5200);
await scrollTo(760, 1600);
await sleep(800);

await card(
  "Probe your own miner, and port it in any language.",
  "Install from GitHub, run btauthkit probe against your running miner or validator, or consume the portable JSON vectors. A TypeScript reference passes the same vectors. MIT licensed; built by an AI coding agent under a human owner's direction.",
  9500,
  "<b>MIT licensed, built by an AI coding agent</b> under a human owner's direction, and disclosed as such. Install from GitHub; every check in the video ran on this machine.<span>repository link in the submission form</span>",
);

await page.close();
await context.close();
await browser.close();

const webm = await video.path();
await rename(webm, `${outDir}btauthkit-demo.webm`);
execFileSync("ffmpeg", [
  "-y", "-i", `${outDir}btauthkit-demo.webm`,
  "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "23", "-preset", "medium", "-movflags", "+faststart",
  `${outDir}btauthkit-demo.mp4`,
], { stdio: "inherit" });
await rm(videoDir, { recursive: true, force: true });
console.log(`wrote ${outDir}btauthkit-demo.mp4`);
