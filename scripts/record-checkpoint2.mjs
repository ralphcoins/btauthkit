// Dev-only recorder for the checkpoint #2 walkthrough. Runs the real commands,
// captures their stdout, and records a captioned replay in a terminal-styled
// page. Writes demo/btauthkit-checkpoint2.mp4.
//   cd scripts && npm install && cd ..
//   PYTHON=.venv/bin/python node scripts/record-checkpoint2.mjs
import { chromium } from "playwright";
import { execFileSync } from "node:child_process";
import { mkdir, rename, rm } from "node:fs/promises";

const repoRoot = new URL("..", import.meta.url).pathname;
const python = process.env.PYTHON || "python";

const call = (args) =>
  execFileSync(python, args, { cwd: repoRoot, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

const demo = call(["examples/testnet_flow/demo.py"]);
const tests = call(["-m", "unittest", "discover", "-s", "tests"]);
const conformance = call(["-m", "btauthkit.conformance"]);

const tail = (text, n) => text.trimEnd().split("\n").slice(-n);
const blockLine = /^\s*block:\s+(\d+)/m.exec(demo);
const neuronLine = /^\s*metagraph:\s+(.+)$/m.exec(demo);
const crossLine = /^\s*cross-check:\s+(.+)$/m.exec(demo);
const summaryLine = demo.split("\n").find((line) => line.startsWith("SUMMARY checkpoint2")) || "";
const summary = Object.fromEntries(
  summaryLine
    .replace("SUMMARY checkpoint2 ", "")
    .split(" ")
    .filter((part) => part.includes("="))
    .map((part) => {
      const index = part.indexOf("=");
      return [part.slice(0, index), part.slice(index + 1)];
    }),
);

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

const outDir = `${repoRoot}demo/`;
const videoDir = `${outDir}raw-cp2`;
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
        border-top: 1px solid #2a3642; color: #eef4fb; font: 500 19px/1.35 Inter, system-ui, sans-serif;
        padding: 13px 34px 16px; letter-spacing: 0.1px; }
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
    badge.textContent = "BTAUTHKIT · CHECKPOINT 2";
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

const CARD_STYLE = `
  html, body { margin: 0; height: 100%; background: #0a0d11; color: #eef4fb; font-family: Inter, system-ui, sans-serif; }
  .wrap { height: 100%; display: flex; flex-direction: column; justify-content: center; padding: 0 84px; gap: 22px; }
  h1 { font-size: 46px; line-height: 1.12; margin: 0; letter-spacing: -0.02em; max-width: 21ch; }
  p { font-size: 19px; color: #9fb0c0; margin: 0; max-width: 58ch; }
  ul { margin: 0; padding-left: 22px; color: #9fb0c0; font-size: 18px; line-height: 1.5; max-width: 62ch; }
  li b { color: #eef4fb; font-weight: 600; }
  li.fixture b { color: #ffcf8b; }
  .tag { font: 700 13px/1 ui-monospace, monospace; letter-spacing: 0.18em; color: #6fc9ff; }
`;

async function card(headline, body, ms, captionHtml) {
  await page.setContent(`<!doctype html><html><head><meta charset="utf-8"><style>${CARD_STYLE}</style></head>
    <body><div class="wrap"><div class="tag">BITTENSOR · TRACK 2 · btauthkit CHECKPOINT 2</div>${headline}${body}</div></body></html>`);
  await page.evaluate(INSTALL);
  await caption(captionHtml);
  await sleep(ms);
}

// Every line of captured stdout becomes its own element, so a scene can scroll
// to a known line index instead of guessing at a pixel offset.
async function terminal(title, lines, ms, captionHtml) {
  const body = lines.map((line) => `<div class="ln">${line === "" ? "&nbsp;" : line}</div>`).join("");
  await page.setContent(`<!doctype html><html><head><meta charset="utf-8"><style>
    html, body { margin: 0; height: 100%; background: #0a0d11; color: #eef4fb; font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
    .win { margin: 26px auto 0; width: 1180px; border-radius: 10px; overflow: hidden; box-shadow: 0 18px 60px rgba(0,0,0,0.45); }
    .bar { display: flex; align-items: center; gap: 8px; background: #131a21; padding: 11px 16px; border-bottom: 1px solid #22303c; }
    .dot { width: 12px; height: 12px; border-radius: 50%; }
    .title { margin-left: 12px; color: #8d9aa8; font-size: 13px; }
    pre { margin: 0; padding: 18px 24px 28px; background: #0c1116; font: 400 13.2px/1.5 ui-monospace, Menlo, Consolas, monospace; color: #d5e1ec; white-space: pre-wrap; }
    .ln { min-height: 19.8px; }
    .g { color: #6fc9ff; } .o { color: #8fdd8f; } .r { color: #ff9d9d; } .y { color: #ffcf8b; }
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

async function scrollToLine(index, ms = 1500, steps = 24) {
  const target = await page.evaluate((i) => {
    const lines = document.querySelectorAll(".ln");
    if (!lines.length) return 0;
    const el = lines[Math.min(i, lines.length - 1)];
    return Math.max(0, el.offsetTop - 92);
  }, index);
  const from = await page.evaluate(() => window.scrollY);
  for (let step = 1; step <= steps; step += 1) {
    await page.evaluate((v) => window.scrollTo(0, v), from + ((target - from) * step) / steps);
    await sleep(ms / steps);
  }
}

const colorize = (text) =>
  text.split("\n").map((line) => {
    if (line.startsWith("PASS")) return `<span class="g">${esc(line)}</span>`;
    if (line.startsWith("FAIL")) return `<span class="r">${esc(line)}</span>`;
    if (line.startsWith("TEST FIXTURE")) return `<span class="y">${esc(line)}</span>`;
    if (line.startsWith("SUMMARY")) return `<span class="o">${esc(line)}</span>`;
    if (line.startsWith("===") || line.startsWith("---")) return `<span class="g">${esc(line)}</span>`;
    return esc(line);
  });

const demoLines = colorize(demo).filter((_, index, all) => index < all.length - 1 || all[index] !== "");
const testLines = [
  "$ python -m unittest discover -s tests",
  ...colorize(tail(tests, 4).join("\n")),
  "",
  "$ python -m btauthkit.conformance",
  ...colorize(tail(conformance, 2).join("\n")),
];

const summaryCaption = [
  `subnet ${summary.subnet || "test:1"}`,
  `${summary.neurons || "?"} neurons`,
  `${summary.real_decisions || "?"} real neuron decisions`,
  `policy ${summary.policy_cases || "?"}`,
  `probe ${summary.probe_cases || "?"}`,
  `exit=${summary.exit || "?"}`,
].join(" · ");

await card(
  "<h1>A real subnet decides who your miner serves.</h1>",
  `<p>Checkpoint #2: the btauth/1 handshake in front of a policy that reads a real
   Bittensor testnet metagraph. Every key, stake and permit below comes from a
   captured testnet block. No wallet, no funds, no transaction.</p>`,
  7500,
  "<b>Authentication tells you who is calling.</b> Policy tells you whether to serve them. This is the second one, built on real chain state.<span>testnet · read-only · no funds</span>",
);

await terminal(
  "$ python examples/testnet_flow/demo.py",
  demoLines,
  2100,
  `<b>Real chain state, decoded without the SDK.</b> btauthkit fetched this metagraph from the public testnet RPC at capture time, decoded the SCALE payload itself and refuses the result unless the parse consumes every byte. This run loads that committed capture.<span>block ${blockLine ? blockLine[1] : "?"} · ${esc(neuronLine ? neuronLine[1] : "")}</span>`,
);
await sleep(2400);
await caption(
  `<b>Then it checks itself against the chain:</b> at capture time two uids were re-read from a separate neuron RPC at the same block hash and compared field by field — hotkey, coldkey, permit, emission, last update, axon endpoint. Those payloads are in the file, so the check reruns offline, and a mismatch aborts the run.<span>${esc(crossLine ? crossLine[1] : "")}</span>`,
);
await sleep(5400);

await scrollToLine(10, 1400);
await sleep(500);
await caption(
  "<b>Three real neurons, three different answers.</b> A permitted validator above the 100 TAO floor is served; a neuron with no validator permit is not; a permitted neuron below the floor is not.<span>allowed · no_validator_permit · stake_below_floor</span>",
);
await sleep(5600);

await scrollToLine(17, 1400);
await sleep(500);
await caption(
  "<b>The same policy, now behind HTTP.</b> The gateway verifies the signed request first, then asks the metagraph. A hotkey that is not on netuid 1 gets 403 not_registered — the signature was fine, the caller was not.<span>verify(policy=...) → NotAuthorized → 403</span>",
);
await sleep(5800);

await scrollToLine(23, 1200);
await sleep(400);
await caption(
  "<b>The one admitted hotkey is a fixture, and says so.</b> It exists only in the policy's allow_hotkeys test overlay, is printed as such, and is never read from the chain. A production gateway leaves it empty.<span>allow_hotkeys · test overlay, not chain state</span>",
);
await sleep(5400);

await scrollToLine(30, 1300);
await sleep(400);
await caption(
  "<b>Tampered requests fail before policy is reached.</b> Swapping the body after signing is a 401, and the probe's adversarial matrix runs against this same gateway: 17 rows, 17 as expected.<span>btauthkit probe · 401/403 only</span>",
);
await sleep(6000);

await scrollToLine(52, 1200);
await sleep(300);
await caption(
  `<b>One machine-readable line, and a nonzero exit if anything misbehaves.</b> ${esc(summaryCaption)}<span>the server stops itself; nothing is left running</span>`,
);
await sleep(5600);

await terminal(
  "$ python -m unittest discover -s tests   ·   python -m btauthkit.conformance",
  testLines,
  1700,
  "<b>All of it is covered offline.</b> The decoder, the policy branches, the gateway status codes and the demo itself run in the suite; the protocol conformance checks are unchanged.<span>no network needed for the tests</span>",
);
await sleep(6000);

await card(
  "<h1>What is real, and what is a fixture.</h1>",
  `<ul>
     <li><b>Real:</b> the testnet metagraph at block ${blockLine ? blockLine[1] : "?"} — hotkeys, coldkeys, stake, validator permits and axon endpoints, decoded from the RPC payload and re-checked against two independent neuron calls at the same block.</li>
     <li class="fixture"><b>Fixture:</b> the single allow_hotkeys entry that lets the demo show an accepted request. It is labelled in the output and is not chain state.</li>
     <li><b>Not touched:</b> no wallet, no funds, no extrinsics, no mainnet write.</li>
   </ul>`,
  9500,
  "<b>The honest split.</b> Chain data is real and reproducible from the committed snapshot; the one overlay hotkey is a test fixture, named as one wherever it appears.<span>data/testnet-netuid-1.json</span>",
);

await card(
  "<h1>Reproduce it in one command.</h1>",
  `<p><b style="color:#6fc9ff">python examples/testnet_flow/demo.py</b><br/>
   Reads the committed testnet snapshot, decides real neurons, serves the gateway,
   runs the policy cases and the adversarial matrix, prints a summary line and exits.</p>
   <p>Python, standard library plus two signature backends. MIT licensed.</p>`,
  8000,
  "<b>btauthkit</b> — the btauth/1 signed-request protocol, a metagraph policy, and the conformance tooling to prove both.<span>MIT · repository link in the submission form</span>",
);

await page.close();
await context.close();
await browser.close();

const webm = await video.path();
await rename(webm, `${outDir}btauthkit-checkpoint2.webm`);
execFileSync("ffmpeg", [
  "-y", "-hide_banner", "-i", `${outDir}btauthkit-checkpoint2.webm`,
  "-an",
  "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "23", "-preset", "veryfast", "-movflags", "+faststart",
  `${outDir}btauthkit-checkpoint2.mp4`,
], { stdio: ["ignore", "inherit", "inherit"] });
await rm(videoDir, { recursive: true, force: true });
console.log(`wrote ${outDir}btauthkit-checkpoint2.mp4`);
