// Drives the console in Chromium against a running rustscale, the way a
// person would. Started by the `console` tests of rustscale-server, which
// run the server and say what to expect:
//
//   CONSOLE_URL    the server's address, e.g. https://host.docker.internal:4321
//   CONSOLE_LINK   a sign-in link from `rustscale web login`
//   CONSOLE_LOGIN  the login name of the user the link signs in
//   CONSOLE_ROLE   that user's role as the console shows it, e.g. "Network admin"
//   CONSOLE_CHROMIUM  optional path of the Chromium to run
//   CONSOLE_SHOTS     optional directory to leave pictures of the pages in
//
// Exits 0 when everything it looked for was there.

import assert from "node:assert/strict";
import { chromium } from "playwright";

const need = (name) => {
  const value = process.env[name];
  assert.ok(value, `${name} is not set`);
  return value;
};
const base = need("CONSOLE_URL");
const link = need("CONSOLE_LINK");
const login = need("CONSOLE_LOGIN");
const role = need("CONSOLE_ROLE");
const host = new URL(base).hostname;
const shots = process.env.CONSOLE_SHOTS;
const picture = async (page, name) => {
  if (shots) {
    await page.screenshot({ path: `${shots}/${name}.png` });
  }
};

const browser = await chromium.launch({
  executablePath: process.env.CONSOLE_CHROMIUM || undefined,
  // The server is on this machine under the name its certificate is for.
  args: [`--host-resolver-rules=MAP ${host} 127.0.0.1`],
});
try {
  // The test server's certificate is from an authority made for the test.
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  // Anything the page's security policy refuses, and any script error,
  // shows up here.
  const problems = [];
  page.on("pageerror", (error) => problems.push(`script error: ${error.message}`));
  page.on("console", (message) => {
    // Expected: asking who is signed in while nobody is, and the icon
    // browsers ask for on the server's own sign-in pages, which have none.
    const expected =
      message.text().includes("401") || message.location().url.endsWith("/favicon.ico");
    if (message.type() === "error" && !expected) {
      problems.push(`console error: ${message.text()}`);
    }
  });

  // Nobody is signed in: the console says so and offers the way in.
  await page.goto(`${base}/admin`);
  await page.getByRole("heading", { name: "Admin console" }).waitFor();
  const signIn = page.getByRole("link", { name: "Sign in" });
  assert.equal(await signIn.getAttribute("href"), "/admin/login");
  // Clients send people here whose device waits for approval.
  await page.getByText("rustscale nodes approve").waitFor();
  await picture(page, "signed-out");

  // The link shows who it signs in, and its button does it.
  await page.goto(link);
  await page.getByText(login).waitFor();
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL(`${base}/admin`);
  await page.getByRole("heading", { name: "Overview" }).waitFor();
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

  assert.deepEqual(problems, []);
  console.log("console: ok");
} finally {
  await browser.close();
}
