// What the console's browser tests share: Chromium at a running
// rustscale, told where by the environment:
//
//   CONSOLE_URL    the server's address, e.g. https://host.docker.internal:4321
//   CONSOLE_LINK   a sign-in link from `rustscale web login`
//   CONSOLE_CHROMIUM  optional path of the Chromium to run
//   CONSOLE_SHOTS     optional directory to leave pictures of the pages in

import assert from "node:assert/strict";
import { chromium } from "playwright";

export const need = (name) => {
  const value = process.env[name];
  assert.ok(value, `${name} is not set`);
  return value;
};

export const base = need("CONSOLE_URL");
const host = new URL(base).hostname;
const shots = process.env.CONSOLE_SHOTS;

export const picture = async (page, name) => {
  if (shots) {
    await page.screenshot({ path: `${shots}/${name}.png` });
  }
};

/**
 * Run `test` with a page in a browser nobody is signed in with. Fails on
 * any script error, and on any error the browser reports whose text
 * `expected` does not match, such as a thing the page's security policy
 * refuses.
 */
export async function inBrowser(expected, test) {
  const browser = await chromium.launch({
    executablePath: process.env.CONSOLE_CHROMIUM || undefined,
    // The server is on this machine under the name its certificate is for.
    args: [`--host-resolver-rules=MAP ${host} 127.0.0.1`],
  });
  try {
    // The test server's certificate is from an authority made for the test.
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    const problems = [];
    page.on("pageerror", (error) => problems.push(`script error: ${error.message}`));
    page.on("console", (message) => {
      // Browsers ask for this icon on the server's own sign-in pages,
      // which have none.
      const known = message.location().url.endsWith("/favicon.ico");
      if (message.type() === "error" && !known && !expected.test(message.text())) {
        problems.push(`console error: ${message.text()}`);
      }
    });
    await test(page, context);
    assert.deepEqual(problems, []);
  } finally {
    await browser.close();
  }
}

/** Sign in with the link, whose page names `login`. */
export async function signIn(page, login) {
  await page.goto(need("CONSOLE_LINK"));
  await page.getByText(login).waitFor();
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL(`${base}/admin`);
  await page.getByRole("heading", { name: "Overview" }).waitFor();
}
