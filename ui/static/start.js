// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Starts the page, which is WebAssembly. The policy the service sends allows
// no script inside the page itself.
import init from "./ui.js";

const stopped = document.getElementById("stopped");

// A page that has stopped cannot take the sign-in code of a new link that is
// opened in this tab; a page that starts again can.
addEventListener("hashchange", (event) => {
  if (!stopped.hidden) {
    event.stopImmediatePropagation();
    location.reload();
  }
});

init({ module_or_path: new URL("ui_bg.wasm", import.meta.url) }).catch(() => {
  // The program did not start, or it stopped before it took the code out of
  // the address.
  if (location.hash.startsWith("#code=")) history.replaceState(null, "", "/");
  stopped.hidden = false;
});
