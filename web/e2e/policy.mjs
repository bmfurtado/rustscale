// Drives the policy page in Chromium. Started by the `console` tests of
// rustscale-server, on a server whose policy file was never set.
//
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_STEP   what to do there:
//     read   see the file and be offered no change
//     write  be refused a file with a mistake and one that changed
//            meanwhile, and save one that lets no machine reach another
//
// and what browser.mjs asks for.

import assert from "node:assert/strict";
import { base, inBrowser, need, picture, signIn } from "./browser.mjs";

const step = need("CONSOLE_STEP");
const ACL = `${base}/api/v2/tailnet/-/acl`;

const POLICY = `{
	// Written in the console.
	"tagOwners": {"tag:web": ["autogroup:admin"]},
	"acls": [],
}
`;

const open = async (page) => {
  await page.getByRole("link", { name: "Access policy" }).click();
  const editor = page.getByRole("textbox", { name: "Policy file" });
  await editor.getByText("No policy file is set.").waitFor();
  return editor;
};

const press = (within, name) => within.getByRole("button", { name, exact: true }).click();

/**
 * Put `text` in the place of what the editor holds. Cleared first, by
 * the editor: text typed over a selection is given the style of what it
 * replaces by Chromium itself, inline, and the page's security policy
 * refuses that with an error.
 */
const write = async (editor, text) => {
  await editor.press("ControlOrMeta+a");
  await editor.press("Delete");
  await editor.page().keyboard.insertText(text);
};

/** Hold back the requests for `url` until the answer is called for. */
const hold = async (page, url) => {
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  await page.route(url, async (route) => {
    await held;
    await route.continue();
  });
  return async () => {
    const answer = page.waitForResponse(url);
    release();
    await (await answer).finished();
    await page.unroute(url);
  };
};

/** Save the file, and leave the dialog open if it is refused. */
const save = async (page) => {
  await press(page, "Save");
  const dialog = page.getByRole("dialog");
  await press(dialog, "Save policy");
  return dialog;
};

const steps = {
  async read(page) {
    const editor = await open(page);
    await page.getByText("Your role lets you read it").waitFor();
    await editor.click();
    await page.keyboard.type("nothing of this is taken");
    assert.equal(await editor.getByText("nothing of this").count(), 0);
    assert.deepEqual(await page.getByRole("button").allTextContents(), ["Sign out"]);
  },

  async write(page) {
    const editor = await open(page);
    // The editor's own styles are in force: without them, refused by the
    // page's security policy, the line numbers are below one another
    // above the text instead of beside it.
    const gutter = await page.locator(".cm-gutters").boundingBox();
    const content = await page.locator(".cm-content").boundingBox();
    assert.ok(gutter.x + gutter.width <= content.x + 1, JSON.stringify({ gutter, content }));

    await write(editor, '{"acls": [{"action": "accept", "src": ["group:nobody"], "dst": ["*:*"]}]}');
    await press(page, "Check");
    await page.getByRole("alert").getByText("group:nobody").waitFor();
    const refused = await save(page);
    await refused.getByRole("alert").getByText("group:nobody").waitFor();
    await press(refused, "Cancel");

    // A look at another page and back loses nothing that was typed.
    await write(editor, POLICY);
    await page.getByRole("link", { name: "Machines" }).click();
    await page.getByRole("heading", { name: "Machines" }).waitFor();
    // From there too the browser asks before it closes the console.
    const closes = await page.evaluate(() =>
      window.dispatchEvent(new Event("beforeunload", { cancelable: true })),
    );
    assert.equal(closes, false);
    await page.getByRole("link", { name: "Access policy" }).click();
    await editor.getByText("Written in the console.").waitFor();
    await page.getByText("Not saved yet").waitFor();
    await press(page, "Check");
    await page.getByText("The file is valid and its tests pass.").waitFor();
    await picture(page, "policy");

    // The server would take a list of tests for one to run against the
    // file in force, and say nothing about what is in the editor.
    for (const list of ['// mine\n[{"src": "x@local", "accept": ["100.64.0.1:22"]}]', "[]"]) {
      await write(editor, list);
      await press(page, "Check");
      await page.getByRole("alert").getByText("list of tests").waitFor();
    }

    // Nor is anything lost that is typed while the file is read again.
    await press(page, "Discard changes");
    await press(page.getByRole("dialog"), "Discard changes");
    await editor.getByText("No policy file is set.").waitFor();
    await page.getByRole("link", { name: "Machines" }).click();
    const readAgain = await hold(page, ACL);
    await page.getByRole("link", { name: "Access policy" }).click();
    await write(editor, POLICY);
    await readAgain();
    await page.getByRole("heading", { name: "Access policy" }).click();
    await page.getByText("Not saved yet").waitFor();
    await editor.getByText("Written in the console.").waitFor();

    // What is typed during a check was not checked.
    const checked = await hold(page, `${ACL}/validate`);
    await press(page, "Check");
    await editor.press("End");
    await page.keyboard.type(" // more");
    await checked();
    await page.getByRole("button", { name: "Check", exact: true, disabled: false }).waitFor();
    assert.equal(await page.getByText("The file is valid").count(), 0);

    // Someone else saves the file first, as another tab would.
    const status = await page.evaluate(async (path) => {
      const session = await (await fetch("/admin/api/session")).json();
      const headers = { "x-rustscale-csrf": session.csrf };
      const body = '{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]} // theirs';
      return (await fetch(path, { method: "POST", headers, body })).status;
    }, ACL);
    assert.equal(status, 200);
    const late = await save(page);
    await late.getByText("Someone else has saved the policy file").waitFor();
    await press(late, "Cancel");
    await press(page, "Discard changes");
    await press(page.getByRole("dialog"), "Discard changes");
    await editor.getByText("theirs").waitFor();

    await write(editor, POLICY);
    await save(page);
    await page.getByText("Saved. The policy is in force.").waitFor();
    assert.equal(await page.getByText("Not saved yet").count(), 0);
    await page.reload();
    await editor.getByText("Written in the console.").waitFor();
  },
};

// Expected: the refusals of a file with a mistake and of one that has
// changed.
await inBrowser(/400|412/, async (page) => {
  page.setDefaultTimeout(15_000);
  await signIn(page, need("CONSOLE_LOGIN"));
  await steps[step](page);
});
console.log(`policy, ${step}: ok`);
