// Drives the DNS page in Chromium. Started by the `console` tests of
// rustscale-server.
//
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_STEP   what to do there:
//     set    give all names a nameserver and the names under corp.test
//            another, which machines without their own use
//     look   see them, and be offered no change
//     clear  turn MagicDNS off and take corp.test away
//     zones  make the zones lisbon and porto, place the machine `laptop` in
//            lisbon, and take porto away but not lisbon
//     place  as an IT admin, be offered no way to place `laptop`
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
    await dialog.getByRole("checkbox", { name: corp, exact: true }).check();
    await picture(page, "dns-edit");
    await button(dialog, "Save").click();
    await row.getByText(corp, { exact: true }).waitFor();
    await row.getByText("also with an exit node").waitFor();

    await button(nameservers, "Stop replacing").click();
    await button(dialog, "Stop replacing").click();
    await nameservers.getByText("none while it uses an exit node").waitFor();
    await dialog.waitFor({ state: "detached" });
    await button(nameservers, "Edit nameservers").click();
    await dialog.getByText("A tick counts only once these replace").waitFor();
    await button(dialog, "Cancel").click();
    await button(nameservers, "Replace machines' own").click();
    await button(dialog, "Replace").click();
    await button(nameservers, "Stop replacing").waitFor();
    await dialog.waitFor({ state: "detached" });
    // That is sent with all the other settings, which stay.
    await row.getByText("also with an exit node").waitFor();
    assert.equal(await nameservers.getByText("also with an exit node").count(), 0);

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

  async zones(page) {
    const dialog = page.getByRole("dialog");
    const zones = section(page, "DNS zones");
    await zones.getByText("None.", { exact: true }).waitFor();
    await button(zones, "Add zone").click();
    // A name that cannot be one is refused, and can be corrected.
    await dialog.getByLabel("Name").fill("Lis bon");
    await button(dialog, "Add zone").click();
    await dialog.getByRole("alert").getByText("cannot be a DNS zone").waitFor();
    await dialog.getByLabel("Name").fill("lisbon");
    await button(dialog, "Add zone").click();
    const row = (zone) => zones.getByRole("row").filter({ hasText: zone });
    await row("lisbon").waitFor();
    await button(zones, "Add zone").click();
    await dialog.getByLabel("Name").fill("porto");
    await button(dialog, "Add zone").click();
    await row("porto").waitFor();
    await dialog.waitFor({ state: "detached" });
    await picture(page, "dns-zones");

    await page.getByRole("link", { name: "Machines" }).click();
    await page.getByRole("link", { name: "laptop", exact: true }).click();
    await button(page, "Change DNS zone").click();
    await dialog.getByLabel("DNS zone").selectOption("lisbon");
    await button(dialog, "Save zone").click();
    await page.getByRole("heading", { name: "laptop.lisbon", level: 1 }).waitFor();
    await dialog.waitFor({ state: "detached" });
    await picture(page, "machine-in-zone");

    await page.getByRole("link", { name: "Keys" }).click();
    await button(page, "Create auth key").click();
    await dialog.getByLabel("Description").fill("for porto");
    await dialog.getByLabel("DNS zone").selectOption("porto");
    await button(dialog, "Create key").click();
    const key = page.getByRole("row").filter({ hasText: "for porto" });
    await key.getByText("DNS zone porto").waitFor();
    await button(key, "Revoke").click();
    await button(dialog, "Revoke").click();
    await key.getByText("No longer valid").waitFor();

    await page.getByRole("link", { name: "DNS" }).click();
    await button(row("lisbon"), "Remove").click();
    await button(dialog, "Remove").click();
    await dialog.getByRole("alert").getByText("move them out first").waitFor();
    await button(dialog, "Cancel").click();
    await button(row("porto"), "Remove").click();
    await button(dialog, "Remove").click();
    await row("porto").waitFor({ state: "detached" });
    await row("lisbon").waitFor();
  },

  async place(page) {
    await page.getByRole("link", { name: "Keys" }).click();
    await button(page, "Create auth key").click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Tags").waitFor();
    await button(dialog, "Cancel").click();
    await page.getByRole("link", { name: "Machines" }).click();
    await page.getByRole("link", { name: "laptop.lisbon", exact: true }).click();
    await button(page, "Rename").waitFor();
    await page.getByText("lisbon", { exact: true }).waitFor();
    assert.equal(await button(page, "Change DNS zone").count(), 0);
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

// The nameserver or the zone that is refused, and the zone in use.
const refused = {
  set: /the server responded with a status of 400/,
  zones: /the server responded with a status of 4(00|09)/,
};
await inBrowser(refused[step] ?? /^$/, async (page) => {
  page.setDefaultTimeout(15_000);
  await signIn(page, need("CONSOLE_LOGIN"));
  await page.getByRole("link", { name: "DNS" }).click();
  await page.getByRole("heading", { name: "DNS", level: 1 }).waitFor();
  await steps[step](page);
});
console.log(`dns, ${step}: ok`);
