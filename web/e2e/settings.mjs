// Drives the Settings page in Chromium. Started by the `console` tests of
// rustscale-server.
//
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_STEP   what to do there:
//     on     turn device approval on
//     look   see that it is on, and be offered no change
//     off    turn it off
//
// and what browser.mjs asks for.

import assert from "node:assert/strict";
import { inBrowser, need, picture, signIn } from "./browser.mjs";

const step = need("CONSOLE_STEP");

const button = (within, name) => within.getByRole("button", { name, exact: true });

const steps = {
  async on(page) {
    await button(page, "Turn on device approval").click();
    await button(page.getByRole("dialog"), "Turn on").click();
    await button(page, "Turn off device approval").waitFor();
    await picture(page, "settings");
  },

  async look(page) {
    const approval = page.getByRole("definition").filter({ hasText: "until an administrator" });
    await approval.getByText("On", { exact: true }).waitFor();
    assert.deepEqual(await page.getByRole("button").allTextContents(), ["Sign out"]);
  },

  async off(page) {
    await button(page, "Turn off device approval").click();
    await button(page.getByRole("dialog"), "Turn off").click();
    await button(page, "Turn on device approval").waitFor();
  },
};

await inBrowser(/^$/, async (page) => {
  page.setDefaultTimeout(15_000);
  await signIn(page, need("CONSOLE_LOGIN"));
  await page.getByRole("link", { name: "Settings" }).click();
  await page.getByRole("heading", { name: "Settings", level: 1 }).waitFor();
  await steps[step](page);
});
console.log(`settings, ${step}: ok`);
