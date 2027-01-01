// Drives the policy page in Chromium. Started by the `console` tests of
// rustscale-server, on a server whose policy file was never set.
//
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_STEP   what to do there:
//     read   be told that the editor cannot be loaded, and then see the
//            file and be offered no change
//     write  be refused a file with a mistake and one that changed
//            meanwhile, and save one that lets no machine reach another
//     again  sign in again when the session ends under unsaved changes,
//            and save them; CONSOLE_LINKS has two more links for the same
//            user and one for somebody else, with spaces between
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
    // The editor is a file of its own, which an upgraded server no longer
    // has for a console opened before. The rest goes on working.
    const file = "**/assets/editor-*.js";
    await page.route(file, (route) => route.fulfill({ status: 404 }));
    await page.getByRole("link", { name: "Access policy" }).click();
    const sorry = page.getByRole("heading", { name: "This page could not be shown" });
    await sorry.waitFor();
    await picture(page, "page-failed");
    await page.getByRole("link", { name: "Machines" }).click();
    await page.getByRole("heading", { name: "Machines" }).waitFor();
    await page.getByRole("link", { name: "Access policy" }).click();
    await sorry.waitFor();
    await page.unroute(file);
    await press(page, "Load again");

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

    // A file that starts with many comments is checked as fast as others.
    await write(editor, "/* note */\n".repeat(200) + POLICY);
    await press(page, "Check");
    await page.getByText("The file is valid and its tests pass.").waitFor();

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

  async again(page, context) {
    const [second, third, others] = need("CONSOLE_LINKS").split(" ");
    await page.getByRole("link", { name: "Access policy" }).click();
    const editor = page.getByRole("textbox", { name: "Policy file" });
    await editor.getByText("Written in the console.").waitFor();
    const mine = (mark) => POLICY.replace("Written", `${mark}, written`);

    /** Sign in with `link` in another tab, as a person would. */
    const elsewhere = async (link) => {
      const tab = await context.newPage();
      await tab.goto(link);
      await tab.getByRole("button", { name: "Sign in" }).click();
      await tab.getByRole("heading", { name: "Overview" }).waitFor();
      await tab.close();
    };
    /** End the session, behind the page's back. */
    const end = async () => {
      const status = await page.evaluate(async () => {
        const session = await (await fetch("/admin/api/session")).json();
        const headers = { "x-rustscale-csrf": session.csrf };
        return (await fetch("/admin/logout", { method: "POST", headers })).status;
      });
      assert.ok(status < 300, `signing out answered ${status}`);
    };
    const ended = page.getByRole("heading", { name: "Your session has ended" });

    // The session ends, and saving is what finds out.
    await write(editor, mine("First"));
    await end();
    await save(page);
    await ended.waitFor();
    assert.equal(await page.getByText("First, written").count(), 0);
    await picture(page, "session-ended");
    const link = page.getByRole("link", { name: "Sign in in a new tab" });
    assert.equal(await link.getAttribute("target"), "_blank");
    await press(page, "Continue");
    await page.getByRole("alert").getByText("Nobody is signed in").waitFor();
    await elsewhere(second);
    await press(page, "Continue");
    await editor.getByText("First, written").waitFor();
    await page.getByText("Not saved yet").waitFor();
    await save(page);
    await page.getByText("Saved. The policy is in force.").waitFor();

    // The person signs in again in another tab before this one finds
    // out: coming back to it is enough.
    await write(editor, mine("Second"));
    await end();
    await elsewhere(third);
    const seen = page.waitForResponse(`${base}/admin/api/session`);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await (await seen).finished();
    await editor.getByText("Second, written").waitFor();
    await save(page);
    await page.getByText("Saved. The policy is in force.").waitFor();

    // Somebody else who signs in is not shown what the first one typed.
    await write(editor, mine("Third"));
    await end();
    await press(page, "Check");
    await ended.waitFor();
    await elsewhere(others);
    await press(page, "Continue");
    await editor.getByText("Second, written").waitFor();
    assert.equal(await page.getByText("Not saved yet").count(), 0);
  },
};

// Expected: what each step has the server refuse, and React's word on the
// page that could not be shown.
const expected = {
  read: /404|assets\/editor-/,
  write: /400|412/,
  again: /401/,
};
await inBrowser(expected[step], async (page, context) => {
  page.setDefaultTimeout(15_000);
  await signIn(page, need("CONSOLE_LOGIN"));
  await steps[step](page, context);
});
console.log(`policy, ${step}: ok`);
