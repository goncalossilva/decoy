import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [singlePort, sharedPort, proxyPort, profile, playwrightPath, executablePath] = process.argv.slice(2);
const host = '127.0.0.1';
const single = `https://${host}:${Number(singlePort)}`;
const shared = `https://${host}:${Number(sharedPort)}`;
const { firefox } = await import(playwrightPath ? pathToFileURL(playwrightPath).href : 'playwright-core');

// Apply the loopback proxy before Playwright attaches to the fresh profile.
const prefs = {
  'network.proxy.type': 1,
  'network.proxy.http': host, 'network.proxy.http_port': Number(proxyPort),
  'network.proxy.ssl': host, 'network.proxy.ssl_port': Number(proxyPort),
  'network.proxy.no_proxies_on': '', 'network.proxy.allow_hijacking_localhost': true,
  'network.proxy.failover_direct': false, 'network.trr.mode': 5,
  'network.dns.disablePrefetch': true, 'network.prefetch-next': false,
  'network.captive-portal-service.enabled': false, 'network.connectivity-service.enabled': false,
  'security.enterprise_roots.enabled': false, 'signon.rememberSignons': false,
};
writeFileSync(join(profile, 'user.js'), Object.entries(prefs)
  .map(([key, value]) => `user_pref("${key}", ${JSON.stringify(value)});`).join('\n'));

const cases = [
  [`${single}/email`, 'user@decoy.invalid', 'Decoy123456!'],
  [`${single}/login`, 'decoy', 'Decoy123456!'],
  [`${shared}/named-email`, 'staging-admin@decoy.invalid', 'Decoy123456!staging-admin'],
  [`${shared}/user-email`, 'user+user@decoy.invalid', 'Decoy123456!user'],
  [`${shared}/user-email`, 'user@decoy.invalid', 'Decoy123456!user', 409],
];
const allowed = new Set(cases.map(([url]) => url));
const context = await firefox.launchPersistentContext(profile, {
  executablePath: executablePath || undefined, headless: true, timeout: 15000,
});
try {
  context.setDefaultTimeout(6000);
  await context.route('**/*', route => allowed.has(route.request().url()) ? route.continue() : route.abort());
  const page = context.pages()[0];
  const username = page.getByLabel('Username');
  for (const [url, user, password, status = 200] of cases) {
    assert.equal((await page.goto(url)).status(), 200);
    await username.fill(user);
    await page.getByLabel('Password').fill(password);
    await page.getByLabel('Confirm').fill(password);
    assert(await username.evaluate(input => input.validity.valid), `${url}: invalid native username field`);

    const [response] = await Promise.all([
      page.waitForResponse(r => r.url() === url && r.request().method() === 'POST'),
      page.getByRole('button', { name: 'Sign in' }).click(),
    ]);
    const fields = new URLSearchParams(response.request().postData());
    assert.deepEqual(Object.fromEntries(fields), { user, pass: password, copy: password });
    assert.equal(response.status(), status);
    if (status === 200) assert.equal(await response.text(), 'Signed in');
  }
} finally {
  await context.close();
}
