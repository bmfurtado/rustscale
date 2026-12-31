// Drives the DNS page in Chromium. Started by the `console` tests of
// rustscale-server.
//
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_STEP   what to do there:
//     set    give all names a nameserver and the names under corp.test
//            another, which machines without their own use
//     look   see them, and be offered no change
//     clear  turn MagicDNS off and take corp.test away
//   GLOBAL, CORP   the two nameservers' addresses
//
// and what browser.mjs asks for. The server's configuration file has the
// search domain fixed.test and an extra record for wiki.test.

import assert from "node:assert/strict";
import { inBrowser, need, picture, signIn } from "./browser.mjs";

const step = need("CONSOLE_STEP");
const everything = need("GLOBAL");
const corp = need("CORP");

const button = (within, name) => within.getByRole("button", { name, exact: true });
const section = (page, name) => page.getByRole("region", { name, exact: true });

const steps = {
  async set(page) {
    const dialog = page.getByRole("dialog");
    const typed = dialog.getByLabel("Nameservers");
    const nameservers = section(page, "Nameservers");

    // What the server refuses is said, and what was typed is still there.
    await button(nameservers, "Edit nameservers").click();
    await typed.fill("dns.example.test");
    await button(dialog, "Save").click();
    await dialog.getByRole("alert").getByText("dns.example.test").waitFor();
    await typed.fill(everything);
    await button(dialog, "Save").click();
    await nameservers.getByRole("listitem").getByText(everything, { exact: true }).waitFor();
    await dialog.waitFor({ state: "detached" });

    const split = section(page, "Split DNS");
    await button(split, "Add domain").click();
    await dialog.getByLabel("Domain").fill("corp.test");
    await typed.fill(everything);
    await button(dialog, "Add").click();
    const row = split.getByRole("row").filter({ hasText: "corp.test" });
    await row.waitFor();
    await button(row, "Edit").click();
    assert.equal(await typed.inputValue(), everything);
    await typed.fill(corp);
    await button(dialog, "Save").click();
    await row.getByText(corp, { exact: true }).waitFor();

    await button(nameservers, "Stop replacing").click();
    await button(dialog, "Stop replacing").click();
    await button(nameservers, "Replace machines' own").click();
    await button(dialog, "Replace").click();
    await button(nameservers, "Stop replacing").waitFor();
    await dialog.waitFor({ state: "detached" });
    // That is sent with all the other settings, which stay.
    await row.getByText(corp, { exact: true }).waitFor();

    const fixed = section(page, "Search domains");
    await fixed.getByText("fixed.test").waitFor();
    await fixed.getByText("Set in the server's configuration file.").waitFor();
    assert.equal(await fixed.getByRole("button").count(), 0);
    await section(page, "Extra records").getByRole("cell", { name: "wiki.test" }).waitFor();
    await picture(page, "dns");
  },

  async look(page) {
    await section(page, "Split DNS").getByText(corp, { exact: true }).waitFor();
    assert.deepEqual(await page.getByRole("button").allTextContents(), ["Sign out"]);
  },

  async clear(page) {
    const dialog = page.getByRole("dialog");
    const magic = section(page, "MagicDNS");
    await button(magic, "Turn off MagicDNS").click();
    await button(dialog, "Turn off").click();
    await button(magic, "Turn on MagicDNS").waitFor();
    await dialog.waitFor({ state: "detached" });
    const split = section(page, "Split DNS");
    await button(split, "Remove").click();
    await button(dialog, "Remove").click();
    await split.getByText("None.", { exact: true }).waitFor();
  },
};

// The nameserver that is refused.
const refused = /the server responded with a status of 400/;
await inBrowser(step === "set" ? refused : /^$/, async (page) => {
  page.setDefaultTimeout(15_000);
  await signIn(page, need("CONSOLE_LOGIN"));
  await page.getByRole("link", { name: "DNS" }).click();
  await page.getByRole("heading", { name: "DNS", level: 1 }).waitFor();
  await steps[step](page);
});
console.log(`dns, ${step}: ok`);
