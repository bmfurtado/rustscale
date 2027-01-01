// Drives the Machines pages in Chromium. Started by the `console` tests
// of rustscale-server, which have two machines in the tailnet: `gateway`,
// which offers the route 10.33.0.0/16, and `newcomer`, which waits for
// approval.
//
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_STEP   what to do there:
//     look    see both machines and be offered no change
//     manage  approve `newcomer`; name `gateway` office-router, enable its
//             route and disable its key expiry
//     remove  remove office-router
//     cut-off  have `newcomer` update its client, tag it tag:edge and
//             withdraw its approval
//     expire  expire the key of `newcomer`
//
// and what browser.mjs asks for.

import assert from "node:assert/strict";
import { base, inBrowser, need, picture, signIn } from "./browser.mjs";

const step = need("CONSOLE_STEP");

const openMachine = async (page, name) => {
  await page.getByRole("link", { name: "Machines" }).first().click();
  await page.getByRole("link", { name, exact: true }).click();
  await page.getByRole("heading", { name, level: 1 }).waitFor();
};

/** Press `button` on the page, then `confirm` in the dialog it opens. */
const doIt = async (page, button, confirm, fill = async () => {}) => {
  await page.getByRole("button", { name: button, exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.waitFor();
  await fill(dialog);
  await dialog.getByRole("button", { name: confirm, exact: true }).click();
};

/** Wait until the page says that something was done. */
const said = (page, text) => page.getByRole("status").getByText(text, { exact: true }).waitFor();

const steps = {
  async look(page) {
    await page.getByRole("link", { name: "Machines" }).click();
    const rows = page.locator("tbody tr");
    await rows.nth(1).waitFor();
    assert.equal(await rows.count(), 2);
    await rows.filter({ hasText: "newcomer" }).getByText("Needs approval").waitFor();
    await rows.filter({ hasText: "gateway" }).getByText("Routes to review").waitFor();
    await rows.filter({ hasText: "gateway" }).getByText("Connected").waitFor();
    await page.getByRole("searchbox").fill("alice gate");
    await page.getByText("1 of 2 machines").waitFor();
    assert.equal(await rows.count(), 1);
    await openMachine(page, "gateway");
    await page.getByText("10.33.0.0/16").waitFor();
    await page.locator("dt", { hasText: "Last seen" }).locator("+ dd", { hasText: "Now" }).waitFor();
    // Signing out is all there is to press.
    assert.deepEqual(await page.getByRole("button").allTextContents(), ["Sign out"]);
  },

  async manage(page) {
    await page.getByRole("link", { name: "Machines" }).click();
    await page.getByRole("link", { name: "newcomer", exact: true }).waitFor();
    await picture(page, "machines");
    await openMachine(page, "newcomer");
    await doIt(page, "Approve", "Approve");
    await said(page, "Approved.");
    assert.equal(await page.getByText("Needs approval").count(), 0);

    await openMachine(page, "gateway");
    await doIt(page, "Rename", "Save name", async (dialog) => {
      // A refusal is shown where the name can be corrected.
      await dialog.getByRole("textbox").fill("newcomer");
      await dialog.getByRole("button", { name: "Save name" }).click();
      await dialog.getByRole("alert").waitFor();
      await dialog.getByRole("textbox").fill("office-router");
    });
    await page.getByRole("heading", { name: "office-router", level: 1 }).waitFor();
    await doIt(page, "Edit routes", "Save routes", (dialog) =>
      dialog.getByLabel("10.33.0.0/16").check(),
    );
    await said(page, "Routes saved.");
    assert.equal(await page.getByText("Not enabled").count(), 0);
    await doIt(page, "Disable key expiry", "Disable key expiry");
    await page.getByRole("button", { name: "Enable key expiry" }).waitFor();
    await picture(page, "machine");

    // The machine has not allowed remote updates, and the page says so.
    await doIt(page, "Update client", "Update client");
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("alert").getByText("does not allow remote updates").waitFor();
    await picture(page, "machine-dialog");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await dialog.waitFor({ state: "detached" });
  },

  async remove(page) {
    await openMachine(page, "office-router");
    await doIt(page, "Remove machine", "Remove machine");
    await page.waitForURL(`${base}/admin/machines`);
    await page.getByText("1 machine", { exact: true }).waitFor();
    assert.equal(await page.getByRole("link", { name: "office-router" }).count(), 0);
  },

  async "cut-off"(page) {
    await openMachine(page, "newcomer");
    await doIt(page, "Update client", "Update client");
    // The machine has just allowed updates. Until the server has heard,
    // it refuses, and the dialog stays open to try again.
    const dialog = page.getByRole("dialog");
    const started = page.getByRole("status").getByText("The update has started.");
    const refused = dialog.getByRole("alert");
    for (let tries = 0; tries < 20; tries += 1) {
      await started.or(refused).first().waitFor();
      if (await started.isVisible()) {
        break;
      }
      await page.waitForTimeout(500);
      await dialog.getByRole("button", { name: "Update client" }).click();
    }
    await started.waitFor();
    await doIt(page, "Edit tags", "Save tags", (tags) => tags.getByRole("textbox").fill("edge"));
    await said(page, "Tags saved.");
    await page.getByText("None: the machine is tagged").waitFor();
    await doIt(page, "Withdraw approval", "Withdraw approval");
    await page.getByText("Needs approval").waitFor();
  },

  async expire(page) {
    await openMachine(page, "newcomer");
    await doIt(page, "Expire key now", "Expire key");
    await page.getByText("Expired", { exact: true }).waitFor();
  },
};

// Expected: the refusals of a name that is taken and of the update.
await inBrowser(/409/, async (page) => {
  page.setDefaultTimeout(15_000);
  await signIn(page, need("CONSOLE_LOGIN"));
  await steps[step](page);
});
console.log(`machines, ${step}: ok`);
