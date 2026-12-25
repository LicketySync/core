// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Drives a headless Chrome over its DevTools protocol, with nothing but Node:
// no package. For browser.mjs and shots.mjs.
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

export async function chrome() {
  const profile = mkdtempSync(join(tmpdir(), "licketysync-chrome-"));
  const browser = spawn(process.env.CHROME ?? "google-chrome", [
    "--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
    "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
    "--disable-component-update", "--disable-sync", "--hide-scrollbars", "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  const address = await new Promise((found, failed) => {
    let text = "";
    browser.stderr.on("data", (data) => {
      text += data;
      const match = text.match(/ws:\/\/\S+/);
      if (match) found(match[0]);
    });
    browser.on("exit", () => failed(new Error(`Chrome stopped: ${text}`)));
  });
  const socket = new WebSocket(address);
  await new Promise((open) => socket.addEventListener("open", open));
  const waiting = new Map();
  const heard = [];
  let next = 1;
  socket.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) {
      const { done, failed } = waiting.get(message.id);
      waiting.delete(message.id);
      if (message.error) failed(new Error(message.error.message));
      else done(message.result);
    } else {
      for (const hear of heard) hear(message);
    }
  });
  const send = (method, params = {}, sessionId) => new Promise((done, failed) => {
    waiting.set(next, { done, failed });
    socket.send(JSON.stringify({ id: next++, method, params, sessionId }));
  });

  async function tab(url) {
    const { targetId } = await send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
    const call = (method, params) => send(method, params, sessionId);
    const problems = [];
    const requests = [];
    heard.push((message) => {
      if (message.sessionId !== sessionId) return;
      const { method, params } = message;
      if (method === "Log.entryAdded" && params.entry.level === "error") {
        problems.push(params.entry.text);
      } else if (method === "Runtime.exceptionThrown") {
        problems.push(params.exceptionDetails.exception?.description ?? params.exceptionDetails.text);
      } else if (method === "Runtime.consoleAPICalled" && params.type === "error") {
        problems.push(params.args.map((a) => a.value).join(" "));
      } else if (method === "Network.requestWillBeSent") {
        requests.push(params.request);
      }
    });
    for (const domain of ["Page", "Runtime", "Log", "Network"]) await call(`${domain}.enable`);
    const page = {
      problems,
      requests,
      call,
      async run(code) {
        const { result, exceptionDetails } = await call("Runtime.evaluate", {
          expression: `(async () => { ${code} })()`, awaitPromise: true, returnByValue: true,
        });
        if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? "?");
        return result.value;
      },
      go: (to) => call("Page.navigate", { url: to }),
      async until(code, what = code, time = 10_000) {
        for (const end = Date.now() + time; Date.now() < end; await sleep(50)) {
          if (await page.run(`return Boolean(${code})`).catch(() => false)) return;
        }
        const text = await page.run("return document.body.innerText").catch(() => "");
        throw new Error(`waited in vain for: ${what}\nThe page says:\n${text}\n${problems.join("\n")}`);
      },
      says: (text) => page.until(`document.body.innerText.includes(${JSON.stringify(text)})`, text),
      // Clicks the first link, button, label or summary that says exactly this.
      async click(text) {
        const find = `[...document.querySelectorAll("a, button, label, summary")]
          .find((e) => e.checkVisibility() && e.innerText.trim().replace(/\\s+/g, " ") === ${JSON.stringify(text)})`;
        await page.until(find, `something to click that says “${text}”`);
        await page.run(`${find}.click()`);
      },
      // Types into the field with this label.
      async fill(label, text) {
        await page.run(`
          const name = [...document.querySelectorAll("label")]
            .find((l) => l.innerText.trim() === ${JSON.stringify(label)});
          const field = document.getElementById(name.htmlFor);
          field.value = ${JSON.stringify(text)};
          field.dispatchEvent(new Event("input", { bubbles: true }));`);
      },
      async size(width, height, dark = false) {
        await call("Emulation.setDeviceMetricsOverride", {
          width, height, deviceScaleFactor: 1, mobile: width < 700,
        });
        await call("Emulation.setEmulatedMedia", {
          features: [
            { name: "prefers-color-scheme", value: dark ? "dark" : "light" },
            { name: "prefers-reduced-motion", value: "reduce" },
          ],
        });
      },
      async shot(file, whole = false) {
        await sleep(250);
        if (whole) {
          // As a window that is tall enough, so that what is fixed to its
          // bottom is at the page's.
          const [width, height] = await page.run(`
            return [innerWidth, document.documentElement.scrollHeight]`);
          await call("Emulation.setDeviceMetricsOverride", {
            width, height, deviceScaleFactor: 1, mobile: width < 700,
          });
          await sleep(150);
        }
        const { data } = await call("Page.captureScreenshot", { format: "png" });
        writeFileSync(file, Buffer.from(data, "base64"));
      },
      close: () => send("Target.closeTarget", { targetId }),
    };
    if (url) await page.go(url);
    return page;
  }

  return {
    tab,
    async close() {
      const gone = new Promise((done) => browser.on("exit", done));
      await send("Browser.close").catch(() => {});
      await gone;
      rmSync(profile, { recursive: true, force: true });
    },
  };
}

// Starts the stand-in service (STAND_IN is its program) with this page, and
// gives its sign-in link.
export async function standIn(...options) {
  const data = mkdtempSync(join(tmpdir(), "licketysync-stand-in-"));
  // Where `--real` has folders, apart from the service's own directory.
  const home = mkdtempSync(join(tmpdir(), "licketysync-home-"));
  const page = new URL("../dist", import.meta.url).pathname;
  const service = spawn(process.env.STAND_IN, ["--data-dir", data, "--page", page, ...options], {
    stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, HOME: home, XDG_CONFIG_HOME: "" },
  });
  let text = "";
  const link = await new Promise((found, failed) => {
    service.stdout.on("data", (chunk) => {
      text += chunk;
      const match = text.match(/http:\/\/\S+#code=[\w-]+/);
      if (match) found(match[0]);
    });
    service.on("exit", () => failed(new Error(`The stand-in stopped: ${text}`)));
  });
  return {
    link, home, data,
    // Another link, as `licketysync open` would get one.
    async newLink() {
      const place = (name) => text.match(new RegExp(`^${name}: +(.+)$`, "m"))[1];
      const answer = await new Promise((done, failed) => {
        const asked = request({
          socketPath: place("socket"), path: "/api/v1/sign-in-codes", method: "POST",
          headers: {
            host: "licketysync", "content-type": "application/json",
            authorization: `Bearer ${readFileSync(place("token"), "utf8").trim()}`,
          },
        }, (response) => {
          let body = "";
          response.on("data", (chunk) => { body += chunk; });
          response.on("end", () => done(JSON.parse(body)));
        });
        asked.on("error", failed);
        asked.end("{}");
      });
      return `http://${answer.address}:${answer.port}/#code=${answer.code}`;
    },
    signal: (name) => service.kill(name),
    async stop() {
      if (service.exitCode !== null || service.signalCode !== null) return;
      const gone = new Promise((done) => service.on("exit", done));
      service.kill("SIGCONT");
      service.kill();
      await gone;
      for (const made of [data, home]) rmSync(made, { recursive: true, force: true });
    },
  };
}
