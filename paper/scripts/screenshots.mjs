// Capture dashboard screenshots for the paper.
// Usage (backend + Vite running):  node paper/scripts/screenshots.mjs http://localhost:5180
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");
const puppeteer = createRequire(path.join(root, "frontend", "package.json"))("puppeteer-core");
const BASE = process.argv[2] ?? "http://localhost:5180";
const OUT = path.join(root, "paper", "figures");
const exe = ["C:/Program Files/Google/Chrome/Application/chrome.exe", "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Microsoft/Edge/Application/msedge.exe"].find((p) => fs.existsSync(p));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const browser = await puppeteer.launch({ executablePath: exe, headless: "new", args: ["--no-sandbox"],
  defaultViewport: { width: 1440, height: 900, deviceScaleFactor: 2 } });
const page = await browser.newPage();
const nav = async (l) => { await page.evaluate((l) => [...document.querySelectorAll(".nav")].find((x) => x.textContent === l).click(), l); await sleep(900); };
const setInput = (label, value) => page.evaluate((label, value) => {
  const el = [...document.querySelectorAll("label.f")].find((l) => l.textContent.trim().startsWith(label))?.querySelector("input,select");
  const proto = el.tagName === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, "value").set.call(el, String(value));
  el.dispatchEvent(new Event(el.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
}, label, value);
const clickBtn = (l) => page.evaluate((l) => [...document.querySelectorAll("button")].find((x) => x.textContent.trim().startsWith(l)).click(), l);
const shot = async (name) => { await page.evaluate(() => document.activeElement?.blur()); await sleep(400); await page.screenshot({ path: path.join(OUT, name) }); console.log("wrote", name); };
const scrollMainTo = (sel) => page.evaluate((sel) => { const el = [...document.querySelectorAll(".card")].find((c) => c.textContent.includes(sel)); el?.scrollIntoView({ block: "start" }); }, sel);

try {
  await page.goto(BASE + "/#overview", { waitUntil: "networkidle0" });
  await page.waitForSelector(".side .nav");
  await page.mouse.move(1400, 880); // keep the sidebar rail collapsed

  // 1. attack simulator: student device, 2,000 trials, seed 42
  await nav("Attack Simulator");
  await setInput("Scenario", "sc-student-device"); await setInput("Trials", 2000); await setInput("Random seed", 42);
  await clickBtn("Run simulation");
  await page.waitForFunction(() => document.querySelectorAll(".stat").length >= 6, { timeout: 30000 });
  await sleep(2500);
  await page.mouse.move(1400, 880);
  await shot("shot_simulator.png");

  // 2. explorer with the propagation overlay of that run
  const runs = await (await fetch(BASE + "/api/simulations")).json();
  await nav("Network Explorer"); await sleep(800);
  await page.evaluate((id) => { const s = [...document.querySelectorAll("select")].find((x) => [...x.options].some((o) => o.value === id)); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(s, id); s.dispatchEvent(new Event("change", { bubbles: true })); }, runs[0].simulation_id);
  await sleep(2500); await page.mouse.move(1400, 880);
  await shot("shot_explorer.png");

  // 3. mitigation comparison
  await nav("Mitigation & Risk");
  await setInput("Scenario", "sc-student-device"); await setInput("Trials", 2000);
  await clickBtn("Run comparison");
  await page.waitForFunction(() => document.querySelector("main")?.innerText.toLowerCase().includes("strategy table"), { timeout: 60000 });
  await sleep(2000); await page.mouse.move(1400, 880);
  await shot("shot_mitigation.png");
} finally {
  await browser.close();
}
