const [singlePort, sharedPort] = process.argv.slice(2).map(Number);
const single = `https://127.0.0.1:${singlePort}`;
const shared = `https://127.0.0.1:${sharedPort}`;
const fields = { user: 'DECOY_USERNAME', pass: 'DECOY_PASSWORD', copy: 'DECOY_SECRET' };

async function check(url, options) {
  const response = await fetch(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(5000) });
  if (response.status !== 204) throw new Error(`${url}: expected 204, got ${response.status}`);
}

function json(fields) {
  return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(fields) };
}

await check(`${single}/bearer`, { headers: { Authorization: 'Bearer DECOY_PASSWORD' } });
const form = new URLSearchParams({ ...fields, user: 'DECOY_EMAIL' });
form.append('copy', 'literal +&');
await check(`${single}/form`, { method: 'POST', body: form });
await check(`${shared}/named`, json({ pass: 'DECOY_PASSWORD_STAGING_ADMIN' }));
