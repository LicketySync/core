// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// What only a real browser shows (local-api.md 10): the page against the
// stand-in service, in Chrome.
//   ui/build.sh
//   cargo build -p licketysync-daemon --features stand-in --example stand_in
//   STAND_IN=target/debug/examples/stand_in node --test ui/tests/browser.mjs
// CHROME is the browser's program, if it is not google-chrome.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, renameSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { chrome, sleep, standIn } from "./chrome.mjs";

let browser;
before(async () => { browser = await chrome(); });
after(() => browser.close());

// Which button of each setting is chosen: the default, or a level after it.
const chosen = (page) => page.run(`return [...document.querySelectorAll(".setting")]
  .map((s) => [...s.querySelectorAll("input")].findIndex((i) => i.checked))`);

// What reaches past the right edge of a window 360 pixels wide.
const tooWide = (page) => page.run(`return [...document.querySelectorAll("main *")]
  .filter((e) => e.checkVisibility() && e.getBoundingClientRect().right > 361)
  .map((e) => e.className || e.tagName).slice(0, 5)`);

async function signedIn(t, ...options) {
  const service = await standIn(...options);
  t.after(service.stop);
  const page = await browser.tab(service.link);
  await page.until(`document.querySelector(".folder, .empty, .setup-answers")`, "the folders");
  return { service, page };
}

test("signing in leaves no code in the address or in a request", async (t) => {
  const { service, page } = await signedIn(t);
  const code = service.link.split("#code=")[1];
  const seen = await page.run(`return {
    address: location.href, length: history.length, kept: Object.keys(sessionStorage),
    local: localStorage.length, cookie: document.cookie, title: document.title }`);
  assert.ok(!seen.address.includes(code));
  assert.deepEqual(seen.kept, ["session"]);
  assert.equal(seen.local, 0);
  assert.equal(seen.cookie, "");
  const host = new URL(service.link).host;
  for (const request of page.requests) {
    assert.equal(new URL(request.url).host, host, "nothing from elsewhere");
    assert.ok(!request.url.includes(code));
    assert.ok(!request.headers.Referer);
  }
  // The same link again is a used one.
  const again = await browser.tab(service.link);
  await again.says("This link was used already");
  // Nothing broke the policy or failed; only the used code was refused.
  assert.deepEqual(page.problems, []);
});

test("a reload keeps the session, and its token goes out only after a proof", async (t) => {
  const { service, page } = await signedIn(t);
  page.requests.length = 0;
  await page.call("Page.reload");
  await page.until(`document.querySelector(".folders")`, "the folders");
  const calls = page.requests.filter((r) => r.url.includes("/api/"));
  assert.ok(calls[0].url.endsWith("/api/v1/session/proof"));
  assert.ok(!calls[0].headers.Authorization);
  assert.ok(calls[1].url.includes("/api/v1/events?challenge="));
});

test("a broken stream hides the page and keeps what is half filled in", async (t) => {
  const { service, page } = await signedIn(t);
  await page.click("Add folder");
  await page.until(`document.querySelector("form")`, "the form");
  await page.fill("Which folder?", "/home/robin/Recipes");
  page.requests.length = 0;
  // The service stands still, as seen from a computer that slept.
  service.signal("SIGSTOP");
  await page.until(`document.body.innerText.includes("Checking the connection")`, "the check", 90_000);
  assert.equal(await page.run(`return document.querySelector(".frame").checkVisibility()`), false);
  service.signal("SIGCONT");
  await page.until(`document.querySelector(".frame").checkVisibility()`, "the page again");
  const text = await page.run(`return document.querySelector("form input").value`);
  assert.equal(text, "/home/robin/Recipes");
  for (const request of page.requests.filter((r) => r.url.endsWith("/session/proof"))) {
    assert.ok(!request.headers.Authorization);
  }
});

test("a service that stops leaves nothing of it on the page", async (t) => {
  const { service, page } = await signedIn(t);
  await page.until(`document.querySelector(".folders")`, "the folders");
  page.requests.length = 0;
  await service.stop();
  await page.until(`document.body.innerText.includes("This page is closed")`, "the end", 20_000);
  assert.equal(await page.run(`return sessionStorage.length`), 0);
  assert.equal(await page.run(`return document.querySelector(".frame")`), null);
  for (const request of page.requests) {
    assert.ok(!request.headers.Authorization, `${request.url} after the end`);
  }
});

test("a duplicated tab takes the session over", async (t) => {
  const { service, page } = await signedIn(t);
  const kept = await page.run(`return sessionStorage.getItem("session")`);
  const other = await browser.tab(new URL("/assets/favicon.svg", service.link).href);
  await other.until(`location.pathname === "/assets/favicon.svg"`);
  await other.run(`sessionStorage.setItem("session", ${JSON.stringify(kept)})`);
  await other.go(new URL("/", service.link).href);
  await other.until(`document.querySelector(".folders")`, "the folders");
  await page.says("open in another tab");
  assert.equal(await page.run(`return sessionStorage.length`), 0);
});

// The setup's last question, if there is one, and its last screen.
async function endSetup(page) {
  await page.until(`document.title.startsWith("Setup") && /One more thing|All set/
    .test(document.querySelector("#heading")?.innerText)`, "the setup's end");
  if (await page.run(`return document.body.innerText.includes("One more thing")`)) {
    await page.click("No, I open it myself");
  }
  await page.says("LicketySync keeps working when you close this page.");
  await page.click("Go to your folders");
  await page.says("No folders yet");
}

test("the setup's last question decides whether it starts at sign-in", async (t) => {
  const { service, page } = await signedIn(t, "--fresh");
  const sent = () => page.requests.filter((r) =>
    r.method === "POST" && r.url.endsWith("/service/sign-in-start"));
  await page.click("Yes, use the recommended settings");
  await page.says("Start LicketySync when you sign in?");
  assert.equal(sent().length, 0, "nothing before the answer");
  // Yes is the chosen one.
  const chosen = await page.run(`return document.querySelector(".button-primary").innerText`);
  assert.equal(chosen, "Yes, start it for me");
  await page.click(chosen);
  await page.says("LicketySync keeps working when you close this page.");
  assert.deepEqual(sent().map((r) => JSON.parse(r.postData)), [{ on: true }]);
  assert.ok(!(await page.run(`return document.body.innerText`)).includes("only when you open it"));
  await page.click("Go to your folders");
  await page.says("No folders yet");

  // The settings have the switch, which acts at once.
  await page.click("Settings");
  await page.click("Do not start it when I sign in");
  await page.until(`document.querySelector("#settings-start + p")?.innerText === "Off"`, "off");
  assert.deepEqual(JSON.parse(sent()[1].postData), { on: false });
  // And hear of a change made elsewhere.
  const other = await browser.tab(await service.newLink());
  await other.until(`document.querySelector(".empty")`, "the folders");
  await other.click("Settings");
  await other.click("Start LicketySync when I sign in");
  await page.until(`document.querySelector("#settings-start + p")?.innerText === "On"`, "on");
  assert.deepEqual(page.problems, []);
});

// Regression: the page said that the setup was answered, and led away from its
// last question, until the system had said how the start is.
test("the setup's question stays until the last one takes its place", async (t) => {
  const { page } = await signedIn(t, "--fresh");
  await page.until(`document.querySelector("#heading")?.innerText === "Welcome to LicketySync"`);
  await page.run(`
    const send = window.fetch;
    window.fetch = async (...request) => {
      const answer = await send(...request);
      if (answer.url.endsWith("/service/sign-in-start")) await new Promise((r) => window.go = r);
      return answer;
    };`);
  await page.click("Yes, use the recommended settings");
  await page.until(`window.go`, "the look at the start");
  // News of the answer comes meanwhile.
  await page.until(`performance.getEntriesByType("resource")
    .filter((r) => r.name.endsWith("/settings")).length > 2`, "the settings again");
  await page.call("Runtime.evaluate", {
    expression: "new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))",
    awaitPromise: true,
  });
  assert.equal(await page.run(`return document.querySelector("#heading").innerText`),
    "Welcome to LicketySync");
  await page.run(`window.go()`);
  await page.says("Start LicketySync when you sign in?");
});

test("without a start at sign-in the setup says what that means", async (t) => {
  const { page } = await signedIn(t, "--fresh");
  await page.click("Yes, use the recommended settings");
  await page.click("No, I open it myself");
  await page.says("it starts again only when you open it");
  assert.ok(page.requests.every((r) =>
    !(r.method === "POST" && r.url.endsWith("/service/sign-in-start"))));
});

test("the setup is answered with one click, and nothing before it", async (t) => {
  const { service, page } = await signedIn(t, "--fresh");
  // A new device starts with it, once.
  await page.says("Welcome to LicketySync");
  await page.click("Not now");
  await page.says("No folders yet");
  // Nor does it take the place of another view.
  await page.click("Issues");
  await page.call("Page.reload");
  await page.until(`document.querySelector("#heading")?.innerText === "Issues"`, "the issues");
  await page.click("Answer it");
  await page.says("Welcome to LicketySync");
  assert.ok(page.requests.every((r) => r.method !== "PATCH"));
  await page.click("Yes, use the recommended settings");
  await endSetup(page);
  const answer = page.requests.find((r) => r.method === "PATCH");
  const { connectivity } = JSON.parse(answer.postData);
  assert.ok(connectivity.length > 0);
  assert.ok(connectivity.every((change) => change.state === "default"));
  assert.deepEqual(page.problems, []);
});

test("settings wait for Apply, and Discard sends nothing", async (t) => {
  const { service, page } = await signedIn(t);
  await page.click("Settings");
  await page.until(`document.querySelector("form, .settings")`, "the settings");
  await page.fill("This device's name", "Attic");
  await page.says("1 change not applied yet.");
  await page.click("Discard");
  await page.until(`!document.body.innerText.includes("not applied yet")`);
  assert.ok(page.requests.every((r) => r.method !== "PATCH"));
  await page.fill("This device's name", "Attic");
  await page.click("Apply");
  await page.says("Applied.");
  const answer = page.requests.find((r) => r.method === "PATCH");
  const { revision, ...rest } = JSON.parse(answer.postData);
  assert.equal(typeof revision, "number");
  assert.deepEqual(rest, { device_name: "Attic" });
});

test("a key is on the page only while it is asked for", async (t) => {
  const { service, page } = await signedIn(t);
  await page.run(`document.querySelector(".folder a[href$='/share']").click()`);
  await page.until(`document.querySelector(".tier")`, "the keys");
  await page.run(`[...document.querySelectorAll(".tier")]
    .find((t) => t.innerText.includes("Read key")).click()`);
  const asked = () => page.requests.filter((r) => r.url.endsWith("/show-key"));
  assert.equal(asked().length, 0, "never ahead of the click");
  // The key as text comes first.
  await page.click("Show the key");
  await page.until(`document.querySelector(".key-text")?.innerText`, "the key");
  assert.equal(asked().length, 1);
  // The keyboard goes to the key, and back to the button.
  await page.until(`document.activeElement.className === "key-shown"`, "the key's focus");
  await page.click("Hide it now");
  await page.until(`document.activeElement.innerText === "Show the key"`, "the button's focus");
  await page.click("Show the key");
  await page.until(`document.querySelector(".key-text")?.innerText`, "the key");
  await page.click("QR code");
  await page.until(`!document.querySelector(".key-text")`, "no key");
});

// From the next page load on, `change` gets each answer of the service whose
// address ends with `path`, and its address, and gives what the page sees in its place.
async function answers(page, path, change) {
  await page.call("Page.addScriptToEvaluateOnNewDocument", { source: `{
    const send = window.fetch;
    window.fetch = async (...request) => {
      const answer = await send(...request);
      if (!new URL(answer.url).pathname.endsWith(${JSON.stringify(path)})) return answer;
      const seen = (${change})(await answer.json(), new URL(answer.url));
      return new Response(JSON.stringify(seen), { status: answer.status });
    };
  }` });
  await page.call("Page.reload");
  await page.until(`document.querySelector("h1")`, "a view");
}

// Requests to an address that ends with `path` stay without an answer;
// window.held has their signals.
const hold = (page, path) => page.run(`
  const send = window.fetch;
  window.held = [];
  window.fetch = (to, options) => {
    if (!String(to).endsWith(${JSON.stringify(path)})) return send(to, options);
    window.held.push(options.signal);
    return new Promise((_, failed) =>
      options.signal.addEventListener("abort", () => failed(options.signal.reason)));
  };`);

test("a new link in an open tab signs in again and leaves no code", async (t) => {
  const { service, page } = await signedIn(t);
  await page.run(`window.same = true; location.hash = "#/settings"`);
  await page.until(`document.querySelector(".settings")`, "the settings");
  const old = await page.run(`return sessionStorage.getItem("session")`);
  const link = await service.newLink();
  await page.run(`location.hash = ${JSON.stringify(new URL(link).hash)}`);
  await page.until(`document.querySelector(".folders") && sessionStorage.getItem("session")`);
  assert.notEqual(await page.run(`return sessionStorage.getItem("session")`), old);
  assert.ok(!(await page.run(`return location.href`)).includes("code"));
  // On a page that is closed, too, while another tab keeps the service open.
  const closed = await browser.tab(new URL("/", service.link).href);
  await closed.says("Open LicketySync from the menu");
  const next = await service.newLink();
  await closed.run(`location.hash = ${JSON.stringify(new URL(next).hash)}`);
  await closed.until(`document.querySelector(".folders")`, "the folders");
  assert.ok(!(await closed.run(`return location.href`)).includes("code"));
});

test("a page whose program does not load leaves no code in the address", async (t) => {
  const service = await standIn();
  t.after(service.stop);
  const page = await browser.tab();
  await page.call("Network.setBlockedURLs", { urls: ["*ui_bg.wasm"] });
  await page.go(service.link);
  await page.says("This page has stopped working");
  assert.ok(!(await page.run(`return location.href`)).includes("code"));
});

test("a page that stops takes a key off the page with everything else", async (t) => {
  const { service, page } = await signedIn(t);
  await page.run(`document.querySelector(".folder a[href$='/share']").click()`);
  await page.until(`document.querySelector(".tier")`, "the keys");
  await page.run(`[...document.querySelectorAll(".tier")]
    .find((t) => t.innerText.includes("Read key")).click()`);
  await page.click("Show the key");
  await page.until(`document.querySelector(".key-text")?.innerText`, "the key");
  // Without random numbers the page cannot check the service, and stops.
  await page.run(`crypto.getRandomValues = () => { throw new Error("none"); }`);
  await service.stop();
  await page.says("This page has stopped working");
  assert.deepEqual(await page.run(`return [...document.body.children].map((e) => e.id)`), ["stopped"]);
});

test("a request ends with the view that asked for a key, and with the session", async (t) => {
  const { service, page } = await signedIn(t);
  await page.run(`document.querySelector(".folder a[href$='/share']").click()`);
  await page.until(`document.querySelector(".tier")`, "the keys");
  await hold(page, "/show-key");
  await page.click("Show the key");
  await page.until(`window.held.length === 1`, "the request");
  assert.equal(await page.run(`return window.held[0].aborted`), false);
  await page.run(`location.hash = "#/issues"`);
  await page.until(`window.held[0].aborted`, "the request's end");
  await hold(page, "/checks");
  await page.click("Check now");
  await page.until(`window.held.length === 1`, "the request");
  await page.click("Settings");
  await page.click("Sign out");
  await page.says("You are signed out");
  assert.ok(await page.run(`return window.held[0].aborted`));
});

test("a change taken back while Apply is under way stays staged", async (t) => {
  const { page } = await signedIn(t);
  await page.click("Settings");
  await page.until(`document.querySelector(".settings")`, "the settings");
  const pick = (option) => page.run(`[...document.querySelectorAll(".setting")]
    .find((s) => s.querySelector("h3").innerText === "Connect through home routers")
    .querySelectorAll(".choice-option input")[${option}].click()`);
  const picked = () => page.run(`return [...[...document.querySelectorAll(".setting")]
    .find((s) => s.querySelector("h3").innerText === "Connect through home routers")
    .querySelectorAll(".choice-option input")].findIndex((i) => i.checked)`);
  const before = await picked();
  await page.run(`
    const send = window.fetch;
    window.fetch = async (to, options) => {
      const answer = await send(to, options);
      if (options?.method === "PATCH") await new Promise((go) => { window.letGo = go; });
      return answer;
    };`);
  await pick(before === 1 ? 2 : 1);
  await page.fill("This device's name", "Attic");
  await page.click("Apply");
  await page.until(`window.letGo`, "the held answer");
  await pick(before);
  await page.fill("This device's name", "Kitchen laptop");
  await page.run(`window.letGo()`);
  await page.says("Applied.");
  await page.says("2 changes not applied yet.");
  assert.equal(await picked(), before);
  await page.click("Discard");
  assert.notEqual(await picked(), before);
});

test("Enter that ends a word of an input method chooses nothing", async (t) => {
  const { page } = await signedIn(t);
  await page.click("Add folder");
  await page.click("Choose…");
  await page.until(`document.querySelector(".entry")`, "places");
  await page.run(`document.querySelector(".entry").click()`);
  await page.until(`document.querySelector("dialog .field input")`, "the name field");
  const enter = (composing) => page.run(`
    const field = document.querySelector("dialog .field input");
    const event = new KeyboardEvent("keydown",
      { key: "Enter", isComposing: ${composing}, bubbles: true, cancelable: true });
    field.dispatchEvent(event);
    return event.defaultPrevented`);
  assert.equal(await enter(true), false);
  assert.equal(await enter(false), true);
});

test("a number that does not fit holds back Apply and says why", async (t) => {
  const { service, page } = await signedIn(t);
  await page.click("Settings");
  await page.until(`document.querySelector(".settings")`, "the settings");
  await page.fill("This device's name", "Attic");
  const days = "Keep replaced and deleted files for";
  await page.says("an accidental mass deletion cannot be undone");
  await page.fill(days, "12");
  await page.says("2 changes not applied yet.");
  for (const wrong of ["", "ten", "3651", "-1"]) {
    await page.fill(days, wrong);
    await page.says("Type a whole number from 0 to 3,650.");
    await page.says("1 change not applied yet.");
    await page.run(`[...document.querySelectorAll("button")]
      .find((b) => b.innerText === "Apply").click()`);
  }
  assert.ok(page.requests.every((r) => r.method !== "PATCH"));
  await page.fill(days, "3650");
  await page.click("Apply");
  await page.says("Applied.");
  const [answer] = page.requests.filter((r) => r.method === "PATCH");
  assert.equal(JSON.parse(answer.postData).archive_days, 3650);
});

test("one button stages the recommended connections, and Apply sends them", async (t) => {
  const { service, page } = await signedIn(t);
  await page.click("Settings");
  await page.until(`document.querySelector(".settings")`, "the settings");
  await page.run(`for (const s of document.querySelectorAll(".setting"))
    s.querySelectorAll("input")[1].click()`);
  await page.click("Apply");
  await page.says("Applied.");
  await page.until(`!document.querySelector(".apply")`);
  const count = await page.run(`return document.querySelectorAll(".setting").length`);
  await page.click("Back to the recommended settings");
  await page.says(`${count} changes not applied yet.`);
  await page.click("Apply");
  await page.until(`!document.querySelector(".apply")`);
  const sent = page.requests.filter((r) => r.method === "PATCH").at(-1);
  const { connectivity } = JSON.parse(sent.postData);
  assert.equal(connectivity.length, count);
  assert.ok(connectivity.every((change) => change.state === "default"));
});

test("a question names the action, and goes with its view", async (t) => {
  const { service, page } = await signedIn(t);
  await page.run(`location.hash = "#/issues"`);
  await page.until(`document.querySelector(".issue")`, "the issues");
  const ask = async () => {
    await page.click("Delete the kept files");
    await page.until(`document.querySelector("dialog[open]")`, "the question");
  };
  await ask();
  assert.deepEqual(await page.run(`
    const dialog = document.querySelector("dialog");
    return [dialog.querySelector("h2").innerText,
      ...[...dialog.querySelectorAll("button")].map((b) => b.innerText)]`),
    ["Delete the kept files for good?", "Cancel", "Delete them"]);
  await page.run(`location.hash = "#/"`);
  await page.until(`document.querySelector(".folders")`, "the folders");
  assert.equal(await page.run(`return document.querySelector("dialog")`), null);
  await page.run(`location.hash = "#/issues"`);
  await ask();
  await page.click("Delete them");
  await page.says("Deleted.");
  await page.until(`document.querySelectorAll(".change").length === 1`, "the other change alone");
});

test("a file name in an issue cannot turn the words around it", async (t) => {
  const { service, page } = await signedIn(t);
  await answers(page, "/issues", `(list) => {
    const issue = list.items.find((i) => i.path && i.message.includes(i.path));
    const path = "a\\u202egpj.exe\\u2069\\u202e";
    issue.message = issue.message.replace(issue.path, () => path);
    issue.path = path;
    return list;
  }`);
  await page.run(`location.hash = "#/issues"`);
  await page.until(`document.querySelector(".issue h2 bdi")`, "the name on its own");
  const [name, all] = await page.run(`return [
    document.querySelector(".issue h2 bdi").textContent, document.body.innerText]`);
  assert.equal(name, "a\ufffdgpj.exe\ufffd\ufffd");
  assert.ok(!/[\u202a-\u202e\u2066-\u2069]/.test(all));
});

test("the files of a large change are shown, and put back", async (t) => {
  const { page } = await signedIn(t);
  const badge = () => page.run(`return Number(document.querySelector(".menu .badge").innerText)`);
  await page.run(`location.hash = "#/issues"`);
  await page.says("1,204 files were deleted on other devices.");
  await page.says("This device keeps none of these files");
  const before = await badge();
  // The newest first, and only what the change offers.
  const buttons = (change) => page.run(`return [...document.querySelectorAll(".change")[${change}]
    .querySelectorAll(".form-actions button")].map((b) => b.innerText)`);
  assert.deepEqual(await buttons(0), ["Put them back", "Show the files", "Delete the kept files"]);
  assert.deepEqual(await buttons(1), ["Put them back", "Show the files"]);
  const first = (words) => page.run(`[...document.querySelectorAll(".change")[0]
    .querySelectorAll("button")].find((b) => b.innerText === ${JSON.stringify(words)}).click()`);
  await first("Show the files");
  await page.until(`document.querySelectorAll(".taken > li").length === 20`, "the first 20 files");
  await page.says("1,184 more files not shown.");
  await first("Show more");
  await page.until(`document.querySelectorAll(".taken > li").length === 40`, "20 more");
  // One file by itself.
  const row = (name) => `[...document.querySelectorAll(".taken > li")]
    .find((li) => li.querySelector(".path").innerText.endsWith(${JSON.stringify(name)}))`;
  await page.run(`${row("note 3.txt")}.querySelector("button").click()`);
  await page.says("1 file was put back.");
  // All of them, which keeps the keyboard's place while the files come back.
  await page.run(`window.pressed = [...document.querySelectorAll(".change button")]
    .find((b) => b.innerText === "Put them back"); window.pressed.focus()`);
  await first("Put them back");
  await page.says("1,202 files were put back, 1 file changed again since and was left alone, 1 file could not be put back");
  assert.ok(await page.run(`return document.activeElement === window.pressed`));
  // One that is spoiled again can be put back again.
  await page.until(`${row("note 4.txt")}?.innerText.includes("Put back again")`, "a way to do it again");
  // What needs the person comes first in the list, with the reason.
  await page.until(`${row("budget.ods")}?.innerText.includes("Changed again since")`, "its state");
  await page.until(`${row("letters.odt")}?.innerText.includes("Something else is in its place")`, "its state");
  await page.says("their newer versions are replaced");
  await page.run(`${row("budget.ods")}.querySelector("button").click()`);
  await page.says("1,203 files were put back, 1 file could not be put back");
  // Seen: it stays listed and is counted no more.
  await page.click("Got it");
  await page.says("This asks nothing of you.");
  assert.equal(await badge(), before - 1);
  assert.equal(await page.run(`return document.querySelectorAll(".change").length`), 2);
});

test("a path that a large change took cannot turn the words around it", async (t) => {
  const { page } = await signedIn(t);
  await answers(page, "/taken", `(list) => {
    list.items[0].path = "a\\u202egnp.exe";
    return list;
  }`);
  await page.run(`location.hash = "#/issues"`);
  await page.click("Show the files");
  await page.until(`document.querySelector(".taken bdi")`, "the files");
  assert.equal(await page.run(`return document.querySelector(".taken bdi").textContent`),
    "a\ufffdgnp.exe");
});

test("a large change of a sealed folder offers no list of files", async (t) => {
  const { page } = await signedIn(t);
  // As a service would answer that has 25 in the folder of a friend's backup.
  const sealed = await page.run(`return Number([...document.querySelectorAll(".folder h2 a")]
    .find((a) => a.innerText === "Sam's backup").hash.split("/")[2])`);
  await answers(page, "/issues", `(list) => {
    for (const issue of list.items.filter((i) => i.changes)) {
      issue.ref = ${sealed};
      issue.count = 25;
      for (const change of issue.changes) change.actions = ["delete-kept"];
    }
    return list;
  }`);
  await page.run(`location.hash = "#/issues"`);
  await page.says("23 older large changes are not shown, with numbers below 1.");
  assert.ok(!(await page.run(`return document.body.innerText`)).includes("issues files"));
  await page.until(`document.querySelector(".change button")`, "the buttons");
  assert.deepEqual(await page.run(`return [...new Set([...document.querySelectorAll(".change button")]
    .map((b) => b.innerText))]`), ["Delete the kept files"]);
});

test("a folder can be told to only list large changes", async (t) => {
  const { page } = await signedIn(t);
  await page.run(`[...document.querySelectorAll(".folder h2 a")]
    .find((a) => a.innerText === "Documents").click()`);
  await page.says("Tell me when many files are deleted or changed at once");
  await page.run(`[...document.querySelectorAll(".tick")]
    .find((l) => l.innerText.startsWith("Tell me when")).querySelector("input").click()`);
  await page.click("Apply");
  await page.says("Applied.");
  await page.run(`location.hash = "#/issues"`);
  await page.says("This asks nothing of you.");
});

test("a conflict says what happens to the versions left out", async (t) => {
  const { page } = await signedIn(t);
  await page.run(`location.hash = "#/issues"`);
  await page.says("go to the archive, so you can still get them back");
  const folder = await page.run(`return document.querySelector(".kept")
    .closest(".issue").querySelector("a").hash.split("/")[2]`);
  await answers(page, `/folders/${folder}`, `(detail) => detail.archive_days
    ? { ...detail, archive_days: { ...detail.archive_days, value: 0 } } : detail`);
  await page.says("are deleted and cannot be brought back");
  assert.ok(!(await page.run(`return document.body.innerText`)).includes("go to the archive"));
});

test("a device without keys shows no ID", async (t) => {
  const { page } = await signedIn(t);
  await page.run(`location.hash = "#/settings"`);
  await page.click("Show advanced details");
  await page.click("Apply");
  await page.says("Applied.");
  await page.click("About LicketySync");
  await page.says("Device ID");
  await answers(page, "/service", `({ device_id, ...service }) => service`);
  // Once the page knows both the service and the settings.
  await page.says("Just a demo.");
  await page.click("Settings");
  await page.until(`[...document.querySelectorAll("label")]
    .find((l) => l.innerText.trim() === "Show advanced details")?.control.checked`, "the choice");
  await page.click("About LicketySync");
  await page.says("licketysync.com");
  assert.ok(!(await page.run(`return document.body.innerText`)).includes("Device ID"));
});

// The words of a test version, which end with 1.0.
const version = /^version = "(.*)"$/m
  .exec(readFileSync(new URL("../Cargo.toml", import.meta.url), "utf8"))[1];
const warned = (page) => page.run(`return document.querySelector("main").innerText
  .includes("This is an early test version. Use it only for folders that are backed up.")`);
const isTest = version.startsWith("0.") || version.includes("-");

test("a test version says so in the setup and on the About page, which leads nowhere else", async (t) => {
  const { page } = await signedIn(t, "--fresh");
  await page.says("Welcome to LicketySync");
  // Before the buttons that answer.
  assert.equal(await warned(page), isTest);
  assert.ok(!isTest || await page.run(`return document.querySelector("main .note-sun")
    .compareDocumentPosition(document.querySelector(".setup-answers"))
      & Node.DOCUMENT_POSITION_FOLLOWING`));
  await page.click("Settings");
  await page.click("About LicketySync");
  await page.until(`document.title === "About – LicketySync"`, "the title");
  await page.says("No files sync in this version yet.");
  await page.says(version);
  assert.equal(await warned(page), isTest);
  assert.deepEqual(await page.run(`return [...document.querySelectorAll("a")]
    .map((a) => a.getAttribute("href")).filter((to) => !to.startsWith("#"))`), []);
  assert.equal(await page.run(`return document.querySelector(".menu [aria-current]").innerText`),
    "Settings");
  assert.deepEqual(page.problems, []);
});

test("folder keys that are locked are said on every view", async (t) => {
  const { page } = await signedIn(t, "--locked");
  for (const view of ["#/", "#/settings", "#/issues"]) {
    await page.run(`location.hash = ${JSON.stringify(view)}`);
    await page.says("Your folder keys are locked");
    await page.says("licketysync unlock");
  }
  assert.equal(await page.run(`return document.querySelector("[type=password]")`), null);
  await answers(page, "/service", `(service) => ({ ...service, key_store_lock: "keyring" })`);
  await page.says("this computer's keyring");
  assert.ok(!(await page.run(`return document.querySelector(".note-keys").innerText`))
    .includes("passphrase"));
});

test("a folder's changes are still there after a look elsewhere", async (t) => {
  const { service, page } = await signedIn(t);
  const folder = await page.run(`
    return document.querySelector(".folder h2 a").getAttribute("href")`);
  const open = async (view) => {
    await page.run(`location.hash = ${JSON.stringify(view)}`);
    await page.until(`document.querySelector("#heading")`, "a view");
  };
  await open(folder);
  await page.says("This folder’s settings");
  await page.fill("Name", "Holidays");
  await page.says("1 change not applied yet.");
  await open("#/");
  await page.until(`document.querySelector(".folders")`, "the folders");
  await open(folder);
  await page.says("1 change not applied yet.");
  await page.click("Apply");
  await page.says("Applied.");
  await page.until(`!document.querySelector(".apply")`);
});

test("a folder of every kind of key offers to tell of large changes", async (t) => {
  const { service, page } = await signedIn(t);
  const folders = await page.run(`return [...document.querySelectorAll(".folder h2 a")]
    .map((a) => a.getAttribute("href"))`);
  const seen = new Set();
  for (const folder of folders) {
    await page.run(`location.hash = ${JSON.stringify(folder)}`);
    await page.until(`document.querySelector(".about") && location.hash === ${JSON.stringify(folder)}`);
    await page.says("This folder’s settings");
    await new Promise((done) => setTimeout(done, 200));
    const [text, writes] = await page.run(`return [
      document.querySelector("main").innerText,
      document.querySelector(".about").innerText.includes("write key")]`);
    assert.ok(text.includes("Tell me when many files are deleted or changed at once"));
    seen.add(writes);
  }
  assert.equal(seen.size, 2, "a folder of each kind");
});

test("the chooser offers no place that cannot be a folder", async (t) => {
  const { service, page } = await signedIn(t);
  await page.click("Add folder");
  await page.click("Choose…");
  await page.until(`document.querySelector(".entry")`, "places");
  assert.equal(await page.run(`return document.querySelectorAll("form form, form dialog form").length`), 0);
  const use = `[...document.querySelectorAll("dialog button")]
    .find((b) => b.innerText === "Use this place")`;
  // The person's own directory is one a browser cannot choose.
  await page.run(`[...document.querySelectorAll(".entry")]
    .find((e) => e.querySelector(".fine") && !e.ariaDisabled).click()`);
  await page.until(`${use}.ariaDisabled === "true" && document.querySelector(".chooser-here bdi")`);
  await page.run(`${use}.click()`);
  assert.ok(await page.run(`return document.querySelector("dialog[open]") !== null`));
  // Enter in the name field uses the new folder, and does not send the form.
  await page.fill("Or make a new folder here", "Fresh");
  await page.run(`const field = [...document.querySelectorAll("dialog input")].at(-1);
    field.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }))`);
  await page.until(`!document.querySelector("dialog")`, "the place");
  assert.ok((await page.run(`return document.querySelector("form input").value`)).endsWith("/Fresh"));
  assert.ok(page.requests.every((r) => !(r.method === "POST" && r.url.endsWith("/folders"))));
});

test("a list of places that cannot be read is not an empty one", async (t) => {
  const { service, page } = await signedIn(t);
  await page.click("Add folder");
  await page.run(`const send = window.fetch;
    window.fetch = (to, options) => String(to).endsWith("/directories")
      ? Promise.resolve(new Response("{}", { status: 500 })) : send(to, options);`);
  await page.click("Choose…");
  await page.until(`document.querySelector("dialog .note-bad")`, "why");
  assert.ok(!(await page.run(`return document.body.innerText`)).includes("No folders in here"));
});

test("Check now works with the real service and says what it leaves out", async (t) => {
  const { page } = await signedIn(t, "--real");
  await page.run(`location.hash = "#/issues"`);
  await page.click("Check now");
  await page.says("Checked. LicketySync cannot check your folders for problems yet");
});

test("the same words said twice stay as long as the second time asks", async (t) => {
  const { service, page } = await signedIn(t);
  await page.run(`location.hash = "#/issues"`);
  const said = `document.querySelector(".notice p")`;
  await page.click("Check now");
  await page.until(said, "Checked.");
  await new Promise((done) => setTimeout(done, 3000));
  await page.click("Check now");
  await new Promise((done) => setTimeout(done, 3000));
  assert.ok(await page.run(`return Boolean(${said})`));
});

test("the setup says what strangers see, and leaves other changes staged", async (t) => {
  const { service, page } = await signedIn(t, "--fresh");
  await page.click("Settings");
  await page.until(`document.querySelector(".settings")`, "the settings");
  await page.fill("This device's name", "Attic");
  await page.says("1 change not applied yet.");
  await page.run(`location.hash = "#/setup"`);
  await page.says("strangers’ computers on the internet see this device’s internet address");
  await page.click("Yes, use the recommended settings");
  await endSetup(page);
  await page.click("Settings");
  await page.says("1 change not applied yet.");
});

test("the key a person brings moves the keyboard on", async (t) => {
  const { service, page } = await signedIn(t);
  await page.run(`document.querySelector(".folder a[href$='/share']").click()`);
  await page.until(`document.querySelector(".tier")`, "the keys");
  await page.run(`[...document.querySelectorAll(".tier")]
    .find((t) => t.innerText.includes("Read key")).click()`);
  await page.click("Show the key");
  await page.until(`document.querySelector(".key-text")?.innerText`, "the key");
  const key = await page.run(`return document.querySelector(".key-text").innerText`);
  await page.run(`location.hash = "#/join"`);
  await page.until(`document.querySelector("textarea")`, "the field");
  await page.fill("Link or key", key);
  await page.click("Continue");
  await page.until(`document.activeElement.id === "join-known"`, "the key's note");
  await page.click("Use another");
  await page.until(`document.activeElement.id === "join-key"`, "the field");
});

test("a folder's picture is grey when paused, red when it stopped, yellow otherwise", async (t) => {
  const { page } = await signedIn(t);
  for (const dark of [false, true]) {
    await page.size(1280, 900, dark);
    const seen = await page.run(`return Object.fromEntries(
      [...document.querySelectorAll(".folder")].map((f) => [f.querySelector("h2 a").innerText,
        getComputedStyle(f.querySelector(".zippy-front")).fill]))`);
    const [yellow, grey, red] = ["rgb(255, 201, 74)", "rgb(201, 196, 207)", "rgb(255, 146, 131)"];
    assert.deepEqual(seen, {
      Photos: yellow, "Holiday videos": yellow, "Sam's backup": yellow,
      Documents: yellow, Music: red, Recipes: grey,
    });
  }
});

test("nothing is wider than a small phone", async (t) => {
  const { service, page } = await signedIn(t);
  await page.size(360, 740);
  const folder = await page.run(`
    return document.querySelector(".folder h2 a").getAttribute("href")`);
  for (const view of ["#/", "#/add", "#/join", "#/issues", "#/settings", "#/about", folder, `${folder}/share`]) {
    await page.run(`location.hash = ${JSON.stringify(view)}`);
    await page.until(`document.querySelector("#heading")`, "a view");
    await new Promise((done) => setTimeout(done, 300));
    if (view === "#/add") {
      await page.click("Choose…");
      await page.until(`document.querySelector(".entry")`, "places");
    }
    assert.deepEqual(await tooWide(page), [], view);
  }
});

test("a folder's state stays beside its icon on a small phone", async (t) => {
  const { page } = await signedIn(t);
  await page.size(360, 740);
  const seen = await page.run(`return [...document.querySelectorAll(".state")].map((state) => {
    const [icon, words] = [...state.children].map((e) => e.getBoundingClientRect());
    const line = parseFloat(getComputedStyle(state).lineHeight);
    return { beside: words.left >= icon.right && words.top < icon.bottom,
      long: words.height > 1.5 * line };
  })`);
  assert.ok(seen.some((state) => state.long), "one needs a second line");
  assert.ok(seen.every((state) => state.beside));
});

test("a long list of waiting files is cut, by the service and on the page", async (t) => {
  const { page } = await signedIn(t);
  page.requests.length = 0;
  await page.run(`[...document.querySelectorAll(".folder h2 a")]
    .find((a) => a.innerText === "Holiday videos").click()`);
  await page.until(`document.querySelector(".waiting li")`, "the waiting files");
  const [rows, first, text] = await page.run(`
    const rows = [...document.querySelectorAll(".waiting li")];
    return [rows.length, rows[0].innerText, document.querySelector(".waiting").parentElement.innerText]`);
  assert.equal(rows, 20);
  assert.match(first, /On its way/);
  assert.match(text, /1,4\d\d more files not shown\./);
  assert.match(text, /summit\.mp4/, "what is stuck comes before the queue");
  const asked = page.requests.filter((r) => r.url.includes("/waiting"));
  assert.ok(asked.length > 0 && asked.every((r) => r.url.endsWith("/waiting?top=20")));
  await page.click("Show more");
  await page.until(`document.querySelectorAll(".waiting li").length === 40`, "20 more");
});

test("a waiting file names three devices, and how many more", async (t) => {
  const { page } = await signedIn(t);
  await answers(page, "/waiting", `(list) => {
    list.items[0].peers = ["Ann", "Ben", "Cat", "Dan", "Eve"]
      .map((name) => ({ device: name, name }));
    return list;
  }`);
  await page.until(`document.querySelector(".folder h2 a")`, "the folders");
  await page.run(`[...document.querySelectorAll(".folder h2 a")]
    .find((a) => a.innerText === "Holiday videos").click()`);
  await page.says("Ann, Ben, Cat and 2 more");
});

test("a long list of issues comes in parts, and keeps what was ticked", async (t) => {
  const { page } = await signedIn(t);
  // As a service with 130 conflicts would answer.
  await answers(page, "/issues", `(list, address) => {
    const conflict = list.items.find((i) => i.code === "conflict");
    const top = Number(address.searchParams.get("top"));
    const items = Array.from({ length: Math.min(top, 130) },
      (_, i) => ({ ...conflict, id: 100 + i }));
    return { items, count: 130 - (window.dealtWith ?? 0) };
  }`);
  await page.run(`location.hash = "#/issues"`);
  await page.until(`document.querySelectorAll(".issue").length === 20`, "the first 20");
  await page.says("110 more issues not shown.");
  assert.equal(await page.run(`return document.querySelector(".menu .badge").innerText`), "99+");
  await page.run(`document.querySelector(".issue input").click()`);
  await page.click("Show more");
  await page.until(`document.querySelectorAll(".issue").length === 40`, "20 more");
  await page.says("90 more issues not shown.");
  const ticked = () => page.run(`return document.querySelector(".issue input").checked`);
  assert.equal(await ticked(), true);
  // Another issue is dealt with meanwhile.
  await page.run(`window.dealtWith = 1`);
  await page.click("Check now");
  await page.says("89 more issues not shown.");
  assert.equal(await ticked(), true);
  // Once it was left, it is a short list again.
  await page.click("Folders");
  await page.until(`document.querySelector(".folders")`, "the folders");
  await page.run(`location.hash = "#/issues"`);
  await page.until(`document.querySelectorAll(".issue").length === 20`, "the first 20 again");
});

test("on a phone the menu stays at the bottom and covers nothing at the end", async (t) => {
  const { page } = await signedIn(t);
  await page.size(390, 844);
  const folder = await page.run(`
    return document.querySelector(".folder h2 a").getAttribute("href")`);
  for (const view of ["#/", "#/issues", "#/settings", folder, `${folder}/share`]) {
    await page.run(`location.hash = ${JSON.stringify(view)}`);
    await page.until(`document.querySelector("#heading")`, "a view");
    await new Promise((done) => setTimeout(done, 300));
    const seen = await page.run(`
      const menu = document.querySelector(".menu");
      const places = [];
      const end = document.documentElement.scrollHeight;
      for (const to of [0, end / 3, end / 2, end]) {
        scrollTo(0, to);
        await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
        const { top, bottom } = menu.getBoundingClientRect();
        places.push([Math.round(top), Math.round(bottom)]);
      }
      const last = Math.max(...[...document.querySelectorAll("main *")]
        .filter((e) => e.checkVisibility()).map((e) => e.getBoundingClientRect().bottom));
      return { places, last, top: menu.getBoundingClientRect().top, height: innerHeight }`);
    for (const place of seen.places) assert.deepEqual(place, seen.places[0], view);
    assert.equal(seen.places[0][1], seen.height, view);
    assert.ok(seen.last <= seen.top, `${view}: ${seen.last} is under the menu at ${seen.top}`);
  }
});

test("a real folder is made, shared, unlinked and joined with its key", async (t) => {
  const { service, page } = await signedIn(t, "--real");
  const photos = join(service.home, "Photos");
  mkdirSync(photos);
  writeFileSync(join(photos, "a.txt"), "a");
  await page.click("Yes, use the recommended settings");
  await endSetup(page);
  const add = async (view, path) => {
    await page.run(`location.hash = "${view}"`);
    if (view === "#/join") {
      await page.until(`document.querySelector("textarea")`, "the field");
      await page.fill("Link or key", key);
      await page.click("Continue");
    }
    await page.until(`document.querySelector("input[type=text]")`, "the place");
    await page.fill(view === "#/join" ? "Where should it go on this device?" : "Which folder?", path);
    await page.click(view === "#/join" ? "Join" : "Add folder");
  };
  let key;
  // The file already there is confirmed first.
  await add("#/add", photos);
  await page.says("There is 1 file in this directory already.");
  await page.run(`document.querySelector("dialog .button-primary").click()`);
  await page.until(`document.querySelector(".tier")`, "the keys");
  const tier = (name) => page.run(`[...document.querySelectorAll(".tier")]
    .find((t) => t.innerText.includes("${name}")).click()`);
  // No prompt here, and a browser takes no passphrase.
  await tier("Write key");
  await page.click("Show the key");
  await page.says("licketysync key show");
  await tier("Read key");
  await page.click("Show the key");
  await page.until(`document.querySelector(".key-text")?.innerText`, "the key");
  key = await page.run(`return document.querySelector(".key-text").innerText`);
  // On its own page, where nothing is an error though nothing syncs yet.
  await page.click("Back to the folder");
  await page.says("Waiting for another device");
  await page.says(photos);
  const says = await page.run(`return document.body.innerText`);
  assert.ok(!says.includes("Keep replaced") && !says.includes("Ask me before"));
  await page.click("Unlink folder");
  await page.until(`document.querySelector("dialog[open]")`, "the question");
  await page.run(`[...document.querySelectorAll("dialog button")].at(-1).click()`);
  await page.says("No folders yet");
  await add("#/join", join(service.home, "New"));
  await page.says("Waiting for another device");
  await page.says("Can read");
  // Answers such as "confirm first" are failed requests to the browser alone.
  assert.deepEqual(page.problems.filter((p) => !p.startsWith("Failed to load resource")), []);
});

test("the setup stands where a folder would be added, and then makes way", async (t) => {
  const { service, page } = await signedIn(t, "--real");
  for (const view of ["#/join", "#/add"]) {
    await page.run(`location.hash = "${view}"`);
    await page.says("Welcome to LicketySync");
    assert.equal(await page.run(`return document.querySelector("form")`), null);
    await page.until(`document.title.startsWith("Setup")`, "the title");
  }
  await page.click("Yes, use the recommended settings");
  await page.click("Go on to your folder");
  await page.until(`document.querySelector("form")`, "the form");
  await page.says("Which folder?");
  await page.until(`document.activeElement.id === "heading"`, "the keyboard at the form");
});

test("the real service keeps what is chosen, and shows no setting that does nothing", async (t) => {
  const { service, page } = await signedIn(t, "--real");
  await page.click("No, let me choose");
  await page.says("2 changes not applied yet.");
  // Nothing is connected before the answer.
  assert.ok(!(await page.run(`return document.body.innerText`)).includes("interrupts syncing"));
  assert.ok(!(await page.run(`return document.body.innerText`)).includes("Keep replaced"));
  assert.ok(page.requests.every((r) => r.method !== "PATCH"));
  await page.run(`document.querySelectorAll(".setting")[1].querySelectorAll("input")[1].click()`);
  await page.fill("This device's name", "Attic");
  await page.click("Apply");
  await endSetup(page);
  const other = await browser.tab(await service.newLink());
  await other.until(`document.querySelector(".empty")`, "the folders");
  await other.click("Settings");
  await other.until(`document.querySelector(".setting")`, "the settings");
  assert.deepEqual(await chosen(other), [0, 1]);
  assert.equal(await other.run(`return document.querySelector("input[type=text]").value`), "Attic");
  await other.click("Back to the recommended settings");
  await other.says("1 change not applied yet.");
  await other.says("interrupts syncing");
  // The first page follows, with the settings on show.
  await page.click("Settings");
  await page.until(`document.querySelector(".setting")`, "the settings");
  assert.deepEqual(await chosen(page), [0, 1]);
  await other.click("Apply");
  await other.says("Applied.");
  for (const tab of [page, other]) {
    await tab.until(`[...document.querySelectorAll(".setting")]
      .every((s) => s.querySelector("input").checked)`, "the recommended choices");
    assert.deepEqual(await chosen(tab), [0, 0]);
  }
  assert.deepEqual(page.problems, []);
});

// The settings file of the real service (settings-file.md), and a person's
// next change on the page, before which the service reads the file.
const settingsFile = (service) => join(service.data, "settings.ini");
async function answered(t) {
  const { service, page } = await signedIn(t, "--real");
  await page.click("Yes, use the recommended settings");
  await endSetup(page);
  return { service, page, file: settingsFile(service) };
}
async function changeName(page, name) {
  await page.click("Settings");
  await page.until(`document.querySelector(".setting")`, "the settings");
  await page.fill("This device's name", name);
  await page.click("Apply");
}
// Whether each group of fields is locked: the device's, and each connection's.
const locks = (page) => page.run(`return [...document.querySelectorAll(".fields, .setting fieldset")]
  .map((fields) => fields.disabled)`);

test("a wrong settings file is shown with its line, and can be put back", async (t) => {
  const { page, file } = await answered(t);
  const good = readFileSync(file, "utf8");
  const wrong = good.replace(/^direct-connections = .*$/m, "direct-connections = offf");
  assert.notEqual(wrong, good);
  writeFileSync(file, wrong);
  await changeName(page, "Attic");
  await page.says("The line says: direct-connections = offf");
  await page.says("Until this is fixed");
  await page.says(`The file: ${file}`);
  assert.deepEqual(await locks(page), [true, true, true]);
  // On the other views too, with the way there, and on a small phone.
  await page.size(360, 740);
  await page.click("Folders");
  await page.click("See what to do");
  await page.until(`document.querySelector(".setting")`, "the settings");
  assert.deepEqual(await tooWide(page), []);
  await page.click("Check again");
  await page.says("The settings file is still not right.");
  assert.equal(readFileSync(file, "utf8"), wrong, "the service leaves it as it is");
  await page.click("Put the last good settings back");
  await page.until(`!document.querySelector(".note-bad")`, "no problem any more");
  assert.deepEqual(await locks(page), [false, false, false]);
  assert.equal(readFileSync(file, "utf8"), good);
  assert.equal(readFileSync(`${file}.wrong`, "utf8"), wrong);
});

test("what was changed in the settings file is shown until it was seen", async (t) => {
  const { service, page, file } = await answered(t);
  const edited = readFileSync(file, "utf8").replace(/^direct-connections = .*$/m, "direct-connections = off");
  writeFileSync(file, edited);
  await changeName(page, "Attic");
  await page.says("was Recommended, now Off");
  // The person's own change is kept, not applied.
  await page.says("Your changes are still here.");
  await page.says("1 change not applied yet.");
  assert.equal(readFileSync(file, "utf8"), edited);
  assert.deepEqual(await chosen(page), [0, 1]);
  await page.click("Folders");
  await page.click("See what changed");
  await page.click("OK, I have seen it");
  await page.until(`!document.body.innerText.includes("was Recommended")`, "the list gone");
  await page.click("Apply");
  await page.says("Applied.");
  assert.match(readFileSync(file, "utf8"), /^device-name = Attic$/m);
  const other = await browser.tab(await service.newLink());
  await other.until(`document.querySelector(".empty")`, "the folders");
  await other.click("Settings");
  await other.until(`document.querySelector(".setting")`, "the settings");
  assert.equal(await other.run(`return document.querySelector(".note-sun")`), null);
});

test("a settings file that another program keeps is only read", async (t) => {
  const { service, page, file } = await answered(t);
  const kept = join(service.home, "kept.ini");
  renameSync(file, kept);
  symlinkSync(kept, file);
  const text = readFileSync(kept, "utf8");
  await changeName(page, "Attic");
  await page.says(`Your settings are managed in ${file}`);
  assert.deepEqual(await locks(page), [true, true, true]);
  assert.equal(readFileSync(kept, "utf8"), text);
  writeFileSync(kept, text.replace(/^lan-discovery = .*$/m, "lan-discovery = off"));
  await page.click("Check again");
  await page.says("was Recommended, now Off");
  assert.deepEqual(await chosen(page), [1, 0]);
});

test("the setup waits for a wrong settings file, and confirms a right one", async (t) => {
  const { service, page } = await signedIn(t, "--real");
  const file = settingsFile(service);
  assert.ok(!existsSync(file));
  const wrong = "lan-discovery = maybe\n";
  writeFileSync(file, wrong, { mode: 0o600 });
  await page.click("Yes, use the recommended settings");
  await page.says("First, your settings file needs a look.");
  assert.equal(await warned(page), isTest);
  await page.click("Set this file aside");
  await page.until(`document.querySelector(".setup-answers")`, "the question again");
  assert.ok(!existsSync(file));
  assert.equal(readFileSync(`${file}.wrong`, "utf8"), wrong);
  writeFileSync(file, "lan-discovery = on\ndirect-connections = off\n", { mode: 0o600 });
  await page.click("Yes, use the recommended settings");
  await page.says("Your settings file says");
  await page.click("Use these settings");
  await endSetup(page);
  await page.click("Settings");
  await page.until(`document.querySelector(".setting")`, "the settings");
  assert.deepEqual(await chosen(page), [2, 1], "on, and off");
});

test("the setup confirms a settings file that another program keeps only as it is", async (t) => {
  const { service, page } = await signedIn(t, "--real");
  const kept = join(service.home, "kept.ini");
  writeFileSync(kept, "lan-discovery = on\n", { mode: 0o600 });
  symlinkSync(kept, settingsFile(service));
  await page.click("Yes, use the recommended settings");
  await page.says("Your settings file has no line that counts for these");
  assert.equal(await warned(page), isTest);
  await page.says("direct-connections = default");
  const says = await page.run(`return document.body.innerText`);
  assert.ok(!says.includes("Yes, use the recommended") && !says.includes("Use these settings"));
  const text = "lan-discovery = on\ndirect-connections = off\n";
  writeFileSync(kept, text);
  await page.click("Check again");
  await page.click("Use these settings");
  await endSetup(page);
  assert.equal(readFileSync(kept, "utf8"), text);
  await page.click("Settings");
  await page.until(`document.querySelector(".setting")`, "the settings");
  assert.deepEqual(await chosen(page), [2, 1], "on, and off");
});

test("an update offers a restart, after which a new link opens the page", async (t) => {
  const { service, page } = await signedIn(t);
  assert.ok(!(await page.run(`return document.body.innerText`)).includes("An update is ready"));
  await answers(page, "/service", `(service) => ({ ...service, update: "ready" })`);
  await page.says("An update is ready");
  assert.ok(!(await page.run(`return document.querySelector(".note-update").innerText`))
    .includes("unlock"));
  await page.click("Restart LicketySync");
  await page.says("LicketySync starts again");
  assert.ok(!(await page.run(`return document.body.innerText`)).includes("unlock"));
  assert.equal(await page.run(`return sessionStorage.length`), 0);
  // The same process answers again.
  let link;
  for (const end = Date.now() + 10_000; !link; await sleep(50)) {
    link = await service.newLink().catch((error) => {
      if (Date.now() > end) throw error;
    });
  }
  await page.go("about:blank");
  await page.go(link);
  await page.until(`document.querySelector(".folders")`, "the folders");
});

test("a restart says beforehand and afterwards that a passphrase is needed", async (t) => {
  const { page } = await signedIn(t);
  await answers(page, "/service", `(service) => ({
    ...service, update: "ready", key_store: "open", key_store_lock: "passphrase" })`);
  await page.says("Afterwards your folder keys are locked");
  await page.click("Restart LicketySync");
  await page.says("Your folder keys are locked now");
  await page.says("licketysync unlock");
});

test("an update that a restart does not start has no button", async (t) => {
  for (const [update, says] of [["reopen", "Stop LicketySync and open it again"], ["failed", "Install it again"]]) {
    const { page } = await signedIn(t);
    await answers(page, "/service", `(service) => ({ ...service, update: "${update}" })`);
    await page.says(says);
    assert.ok(!(await page.run(`return document.querySelector(".note-update").innerText`))
      .includes("Restart LicketySync"));
  }
});
