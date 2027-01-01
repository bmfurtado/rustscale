// Drives the Users page in Chromium. Started by the `console` tests of
// rustscale-server, on a server with the users olga (Owner), erin
// (Admin), ann (Auditor) and ivan (Member).
//
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_STEP   what to do there:
//     look    as ann: see everyone and be offered no change
//     admin   as erin: make ivan an IT admin, and be offered no Owners
//     owner   as olga: make erin an Owner
//
// and what browser.mjs asks for.

import assert from "node:assert/strict";
import { inBrowser, need, picture, signIn } from "./browser.mjs";

const step = need("CONSOLE_STEP");
const login = need("CONSOLE_LOGIN");

const rowOf = (page, name) => page.getByRole("row").filter({ hasText: `${name}@local` });
const button = (page, name) => rowOf(page, name).getByRole("button", { name: "Change role" });

/** The names of the users whose role the page offers to change. */
const changeable = async (page) => {
  const names = [];
  for (const name of ["ann", "erin", "ivan", "olga"]) {
    await rowOf(page, name).waitFor();
    if (await button(page, name).count()) {
      names.push(name);
    }
  }
  return names;
};

const steps = {
  async look(page) {
    assert.deepEqual(await changeable(page), []);
    await rowOf(page, "ann").getByText("(you)").waitFor();
    await rowOf(page, "olga").getByText("Owner").waitFor();
    // She is here herself, which is a time; ivan never was.
    await rowOf(page, "ann").getByRole("time").waitFor();
    await rowOf(page, "ivan").getByText("Never").waitFor();
    await page.getByRole("searchbox").fill("member");
    await page.getByRole("status").getByText("1 of 4 users").waitFor();
    await rowOf(page, "ivan").waitFor();
    assert.equal(await rowOf(page, "olga").count(), 0);
  },

  async admin(page) {
    assert.deepEqual(await changeable(page), ["ann", "ivan"]);
    await picture(page, "users");
    await button(page, "ivan").click();
    const dialog = page.getByRole("dialog");
    assert.equal(await dialog.getByRole("radio", { name: "Member" }).isChecked(), true);
    assert.equal(await dialog.getByRole("radio").count(), 6);
    assert.equal(await dialog.getByRole("radio", { name: /^Owner/ }).count(), 0);
    await dialog.getByRole("radio", { name: "IT admin" }).check();
    await picture(page, "users-role");
    await dialog.getByRole("button", { name: "Change role" }).click();
    await dialog.waitFor({ state: "detached" });
    await rowOf(page, "ivan").getByText("IT admin").waitFor();
  },

  async owner(page) {
    assert.deepEqual(await changeable(page), ["ann", "erin", "ivan"]);
    await button(page, "erin").click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("radio", { name: /^Owner/ }).check();
    await dialog.getByRole("button", { name: "Change role" }).click();
    await dialog.waitFor({ state: "detached" });
    await rowOf(page, "erin").getByText("Owner").waitFor();
    // An Owner changes other Owners too.
    assert.deepEqual(await changeable(page), ["ann", "erin", "ivan"]);
  },
};

await inBrowser(/^$/, async (page) => {
  page.setDefaultTimeout(15_000);
  await signIn(page, login);
  await page.getByRole("link", { name: "Users" }).click();
  await page.getByRole("heading", { name: "Users", level: 1 }).waitFor();
  await steps[step](page);
});
console.log(`users, ${step}: ok`);
