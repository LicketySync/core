// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Pictures of every view, wide and narrow, light and dark, from the stand-in.
// Usage: STAND_IN=... node ui/tests/shots.mjs DIRECTORY (see browser.mjs)
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { chrome, sleep, standIn } from "./chrome.mjs";

const into = process.argv[2];
mkdirSync(into, { recursive: true });
const looks = [
  ["wide-light", 1280, 900, false],
  ["wide-dark", 1280, 900, true],
  ["narrow-light", 390, 844, false],
  ["narrow-dark", 390, 844, true],
];
const browser = await chrome();

async function picture(page, name, whole = true) {
  for (const [look, width, height, dark] of looks) {
    await page.size(width, height, dark);
    await page.shot(join(into, `${name}-${look}.png`), whole);
  }
}

async function open(page, view) {
  await page.run(`location.hash = ${JSON.stringify(view)}`);
  await sleep(500);
}

let service = await standIn();
let page = await browser.tab(service.link);
await page.until(`document.querySelector(".folders")`, "the folders");
await sleep(500);
await picture(page, "01-folders");
const folders = await page.run(`
  return [...document.querySelectorAll(".folder")].map((f) => ({
    view: f.querySelector("h2 a").getAttribute("href"),
    state: f.querySelector(".state").innerText }))`);
const syncing = folders.find((f) => f.state.startsWith("Syncing")) ?? folders[0];
await open(page, syncing.view);
await picture(page, "02-folder");
await open(page, `${syncing.view}/share`);
await picture(page, "03-share");
await page.run(`[...document.querySelectorAll(".tier")]
  .find((t) => t.innerText.includes("Read key")).click()`);
await page.click("QR code");
await page.click("Show the QR code");
await page.until(`document.querySelector(".qr")`, "the code");
await picture(page, "04-share-qr");
await page.click("Key");
await page.click("Show the key");
await page.until(`document.querySelector(".key-text")?.innerText`, "the key");
await picture(page, "15-share-key");
await open(page, "#/add");
await picture(page, "05-add");
await page.click("Choose…");
await page.until(`document.querySelector(".entry")`, "places");
await page.run(`document.querySelector(".entry").click()`);
await sleep(400);
await picture(page, "06-choose", false);
await open(page, "#/join");
await picture(page, "07-join");
await open(page, "#/issues");
await picture(page, "08-issues");
await page.click("Show the files");
await page.until(`document.querySelector(".taken > li")`, "the files");
await page.run(`window.scrollTo(0, 0)`);
await picture(page, "19-large-change", false);
await page.click("Delete the kept files");
await page.until(`document.querySelector("dialog[open]")`, "the question");
await picture(page, "16-question", false);
await page.click("Cancel");
await open(page, "#/settings");
await page.run(`[...document.querySelectorAll(".setting")][0]
  .querySelectorAll(".choice-option input")[1].click()`);
await picture(page, "09-settings");
await picture(page, "10-settings-top", false);
await page.fill("Keep replaced and deleted files for", "many");
await page.says("Type a whole number");
await picture(page, "14-wrong-number", false);
await open(page, "#/about");
await picture(page, "18-about");
await page.close();
await service.stop();

service = await standIn("--locked");
page = await browser.tab(service.link);
await page.says("Your folder keys are locked");
await picture(page, "17-locked");
await page.close();
await service.stop();

service = await standIn("--fresh");
page = await browser.tab(service.link);
await page.says("Welcome to LicketySync");
await picture(page, "12-setup");
await page.click("Not now");
await page.says("No folders yet");
await picture(page, "11-first-run");
await page.close();
page = await browser.tab(new URL("/", service.link).href);
await page.says("Open LicketySync from the menu");
await picture(page, "13-closed");
await service.stop();
await browser.close();
