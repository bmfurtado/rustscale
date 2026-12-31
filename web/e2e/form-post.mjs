// Signing in through a provider that has the browser post its answer to
// rustscale, as SAML and `response_mode=form_post` do. The browser sends
// rustscale's cookies with a form of rustscale's own only, which is what
// this is about: it takes a real one to tell.
//
// The provider is here too, on another site than rustscale. It has to be
// there before rustscale starts, so this prints `issuer <address>` and
// then reads rustscale's address from its input.

import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import { createInterface } from "node:readline/promises";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const encoded = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
let issuer;
let nonce;

const idToken = () => {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: issuer,
    sub: "alice",
    aud: "rustscale",
    iat: now,
    exp: now + 300,
    nonce,
    email: "alice@example.com",
    email_verified: true,
    groups: ["netops"],
  };
  const signed = `${encoded({ alg: "EdDSA", kid: "key" })}.${encoded(claims)}`;
  return `${signed}.${sign(null, Buffer.from(signed), privateKey).toString("base64url")}`;
};

const pages = {
  "/.well-known/openid-configuration": () => ({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    jwks_uri: `${issuer}/jwks`,
    response_types_supported: ["code"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["EdDSA"],
  }),
  "/jwks": () => ({
    keys: [{ ...publicKey.export({ format: "jwk" }), kid: "key", use: "sig", alg: "EdDSA" }],
  }),
  "/token": () => ({ access_token: "a", token_type: "Bearer", id_token: idToken() }),
  // Signed in already: the page posts the answer at once.
  "/authorize": (query) => {
    assert.equal(query.get("response_mode"), "form_post");
    nonce = query.get("nonce");
    return `<!doctype html><form method="post" action="${query.get("redirect_uri")}">
      <input type="hidden" name="code" value="a+code/with = & characters">
      <input type="hidden" name="state" value="${query.get("state")}"></form>
      <script>document.forms[0].submit()</script>`;
  },
};

const provider = createServer((request, response) => {
  const url = new URL(request.url, issuer);
  const page = pages[url.pathname]?.(url.searchParams);
  const html = typeof page === "string";
  response.writeHead(page ? 200 : 404, {
    "content-type": html ? "text/html" : "application/json",
  });
  response.end(html ? page : JSON.stringify(page ?? {}));
});
await new Promise((listening) => provider.listen(0, "127.0.0.1", listening));
issuer = `http://127.0.0.1:${provider.address().port}`;
console.log(`issuer ${issuer}`);

const input = createInterface({ input: process.stdin });
process.env.CONSOLE_URL = (await input[Symbol.asyncIterator]().next()).value;
input.close();
const { base, inBrowser } = await import("./browser.mjs");

try {
  await inBrowser(/^$/, async (page) => {
    const posts = [];
    page.on("request", (request) => {
      if (request.method() === "POST" && request.url() === `${base}/oidc/callback`) {
        posts.push(request);
      }
    });
    await page.goto(`${base}/admin/login`);
    await page.waitForURL(`${base}/admin`);
    const cookies = await Promise.all(posts.map((post) => post.headerValue("cookie")));
    assert.equal(cookies.length, 2);
    assert.equal(cookies[0], null, "the provider's form came with a cookie");
    assert.match(cookies[1], /^rs_login_/);

    const session = await page.goto(`${base}/admin/api/session`);
    assert.equal(session.status(), 200);
    assert.equal((await session.json()).user.login, "alice@example.com");
  });
} finally {
  provider.close();
  provider.closeAllConnections();
}
