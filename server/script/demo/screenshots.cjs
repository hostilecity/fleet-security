// The README's screenshots, taken from a running demo (bin/demo). Run with bin/demo-screenshots, which finds Playwright.
//
// Each shot is a page of the demo at the size of a laptop's window, at twice the pixels. A page is opened by its address, or, for a
// host, by its link on the fleet page, so nothing here depends on an id.
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright");

const base = process.env.DEMO_URL || "http://localhost:3100";
const [output, ...options] = process.argv.slice(2);
const themes = options.includes("--dark") ? ["light", "dark"] : ["light"];
const shots = [
  { name: "overview", path: "/" },
  { name: "fleet", path: "/hosts" },
  { name: "risk", path: "/risk" },
  { name: "compliance", path: "/compliance" },
  { name: "host", host: "Shop worker 1" },
  { name: "vulnerabilities", host: "Shop worker 1", tab: "/vulnerabilities" },
  { name: "tasks", path: "/tasks" },
];

(async () => {
  fs.mkdirSync(output, { recursive: true });
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || undefined });
  try {
    for (const theme of themes) {
      const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, colorScheme: theme, reducedMotion: "reduce", timezoneId: "UTC" });
      const page = await context.newPage();
      await page.goto(`${base}/sign_in`);
      await page.getByRole("button", { name: "Open the demo" }).click();
      await page.waitForURL(`${base}/`);
      for (const shot of shots) {
        await open(page, shot);
        await page.evaluate(() => document.fonts.ready);
        const file = path.join(output, `${shot.name}${theme === "dark" ? "-dark" : ""}.png`);
        await page.screenshot({ path: file });
        console.log(file);
      }
      await context.close();
    }
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(`${error.message}\nIs the demo running at ${base}? Start it with bin/demo, or set DEMO_URL.`);
  process.exit(1);
});

async function open(page, shot) {
  let address = shot.path;
  if (shot.host) {
    await page.goto(`${base}/hosts?q=${encodeURIComponent(shot.host)}`);
    address = (await page.getByRole("link", { name: shot.host, exact: true }).first().getAttribute("href")) + (shot.tab || "");
  }
  const answer = await page.goto(base + address);
  if (!answer.ok()) throw new Error(`${address} answered ${answer.status()}.`);
}
