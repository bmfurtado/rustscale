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

/**
 * An open page refreshes itself without passing for a person, and a
 * person at it is told of although they ask the server for nothing.
 */
const useIsTold = async (page) => {
  await page.clock.install();
  await page.goto(`${base}/admin/machines`);
  await page.getByRole("heading", { name: "Machines" }).waitFor();
  await page.waitForLoadState("networkidle");
  const asked = [];
  page.on("request", (request) => {
    const background = "x-rustscale-background" in request.headers();
    asked.push(`${new URL(request.url()).pathname} ${background ? "by itself" : "for a person"}`);
  });
  const passes = async (ms) => {
    asked.length = 0;
    await page.clock.runFor(ms);
    await page.waitForLoadState("networkidle");
  };
  const refresh = "/api/v2/tailnet/-/devices by itself";
  const report = "/admin/api/session for a person";

  await page.mouse.move(100, 100);
  await passes(61_000);
  assert.deepEqual(asked, [refresh, refresh, refresh, refresh]);
  // The pointer is where it was: the page alone may have moved.
  await page.mouse.move(100, 100);
  assert.ok(!asked.includes(report), asked.join("\n"));

  for (const input of [() => page.mouse.move(120, 100), () => page.keyboard.press("Shift")]) {
    asked.length = 0;
    const told = page.waitForRequest(`${base}/admin/api/session`);
    await input();
    await input();
    await told;
    assert.deepEqual(asked, [report]);
    await passes(61_000);
    assert.ok(!asked.includes(report), asked.join("\n"));
  }
};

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

  await useIsTold(page);

  // Signing out is a request that changes something: the browser must
  // send what the server asks of such a request.
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByRole("heading", { name: "Admin console" }).waitFor();
  assert.deepEqual(await context.cookies(base), []);
  await page.reload();
  await page.getByRole("heading", { name: "Admin console" }).waitFor();
});
console.log("console: ok");
