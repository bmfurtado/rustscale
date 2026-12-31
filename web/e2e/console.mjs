// Drives the console in Chromium against a running rustscale, the way a
// person would. Started by the `console` tests of rustscale-server, which
// run the server and say what to expect:
//
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_ROLE   that user's role as the console shows it, e.g. "Network admin"
//
// and what browser.mjs asks for. Exits 0 when everything it looked for
// was there.

import assert from "node:assert/strict";
import { base, inBrowser, need, picture, signIn } from "./browser.mjs";

const login = need("CONSOLE_LOGIN");
const role = need("CONSOLE_ROLE");

// Expected: asking who is signed in while nobody is.
await inBrowser(/401/, async (page, context) => {
  // Nobody is signed in: the console says so and offers the way in.
  await page.goto(`${base}/admin`);
  await page.getByRole("heading", { name: "Admin console" }).waitFor();
  const way = page.getByRole("link", { name: "Sign in" });
  assert.equal(await way.getAttribute("href"), "/admin/login");
  // Clients send people here whose device waits for approval.
  await page.getByText("rustscale nodes approve").waitFor();
  await picture(page, "signed-out");

  // The link shows who it signs in, and its button does it.
  await signIn(page, login);
  await page.locator("dd", { hasText: login }).first().waitFor();
  await page.getByText(role, { exact: true }).first().waitFor();
  await picture(page, "overview");

  // The session cookie is out of reach of scripts and of other sites.
  const cookies = await context.cookies(base);
  assert.equal(cookies.length, 1, JSON.stringify(cookies));
  const [cookie] = cookies;
  const secure = base.startsWith("https://");
  assert.equal(cookie.name, secure ? "__Host-rs_session" : "rs_session");
  assert.equal(cookie.httpOnly, true);
  assert.equal(cookie.sameSite, "Strict");
  assert.equal(cookie.secure, secure);
  assert.equal(await page.evaluate(() => document.cookie), "");

  // The console's pages are addresses: one it does not have says so,
  // and a reload keeps the person signed in.
  await page.goto(`${base}/admin/no-such-page`);
  await page.getByRole("heading", { name: "Page not found" }).waitFor();
  await page.getByRole("link", { name: "Back to the overview" }).click();
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  assert.equal(page.url(), `${base}/admin`);
  await page.reload();
  await page.getByRole("heading", { name: "Overview" }).waitFor();

  // Signing out is a request that changes something: the browser must
  // send what the server asks of such a request.
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByRole("heading", { name: "Admin console" }).waitFor();
  assert.deepEqual(await context.cookies(base), []);
  await page.reload();
  await page.getByRole("heading", { name: "Admin console" }).waitFor();
});
console.log("console: ok");
