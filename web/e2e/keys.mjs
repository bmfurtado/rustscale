// Drives the Keys page in Chromium. Started by the `console` tests of
// rustscale-server, on a server whose policy defines tag:web.
//
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_OUT    the file that holds the keys made, as JSON
//   CONSOLE_STEP   what to do there:
//     make    make a reusable auth key for tag:web and an access token
//     revoke  revoke both, and see the token refused from then on
//
// and what browser.mjs asks for.

import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { inBrowser, need, picture, signIn } from "./browser.mjs";

const step = need("CONSOLE_STEP");
const out = need("CONSOLE_OUT");

/** The key the page shows, once it is there. */
const shown = async (page, what) => {
  const box = page.getByRole("status").filter({ hasText: what });
  const key = await box.locator("code").textContent();
  await picture(page, "keys");
  await box.getByRole("button", { name: "Done" }).click();
  await box.waitFor({ state: "detached" });
  return key;
};

/**
 * What the API answers a request with the token. The browser sends the
 * session's cookie along, which must count for nothing next to it.
 */
const callWith = (page, token) =>
  page.evaluate(async (bearer) => {
    const headers = { authorization: `Bearer ${bearer}` };
    return (await fetch("/api/v2/tailnet/-/devices", { headers })).status;
  }, token);

const steps = {
  async make(page) {
    await page.getByText("No auth keys.").waitFor();
    await page.getByRole("button", { name: "Create auth key" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Description").fill("web servers");
    await dialog.getByLabel("Tags").fill("nope");
    await dialog.getByLabel("Reusable").check();
    await dialog.getByRole("button", { name: "Create key" }).click();
    // Only tags the policy defines can be given.
    await dialog.getByRole("alert").getByText("tag:nope").waitFor();
    await dialog.getByLabel("Tags").fill("web");
    await dialog.getByRole("button", { name: "Create key" }).click();
    const auth = await shown(page, "The auth key is ready.");
    assert.match(auth, /^rskey-auth-/);
    const row = page.getByRole("row").filter({ hasText: "web servers" });
    await row.getByText("Reusable").waitFor();
    await row.getByText("tag:web").waitFor();

    await page.getByRole("button", { name: "Create access token" }).click();
    await dialog.getByLabel("Description").fill("scripts");
    await dialog.getByLabel("Expires after").fill("7");
    await dialog.getByRole("button", { name: "Create token" }).click();
    const api = await shown(page, "The access token is ready.");
    assert.equal(await callWith(page, api), 200);
    await page.getByRole("row").filter({ hasText: "scripts" }).getByText("You").waitFor();
    writeFileSync(out, JSON.stringify({ auth, api }));
  },

  async revoke(page) {
    const { api } = JSON.parse(readFileSync(out, "utf8"));
    assert.equal(await callWith(page, api), 200);
    for (const name of ["web servers", "scripts"]) {
      const row = page.getByRole("row").filter({ hasText: name });
      await row.getByRole("button", { name: "Revoke" }).click();
      await page.getByRole("dialog").getByRole("button", { name: "Revoke" }).click();
      // A revoked auth key can be seen for a while, a token cannot.
      if (name === "web servers") {
        await row.getByText("No longer valid").waitFor();
        await row.getByRole("button", { name: "Revoke" }).waitFor({ state: "detached" });
      } else {
        await row.waitFor({ state: "detached" });
      }
    }
    assert.equal(await callWith(page, api), 401);
  },
};

// Expected: the refusals of a tag nobody defined and of a revoked token.
await inBrowser(/400|401/, async (page) => {
  page.setDefaultTimeout(15_000);
  await signIn(page, need("CONSOLE_LOGIN"));
  await page.getByRole("link", { name: "Keys" }).click();
  await page.getByRole("heading", { name: "Keys", level: 1 }).waitFor();
  await steps[step](page);
});
console.log(`keys, ${step}: ok`);
