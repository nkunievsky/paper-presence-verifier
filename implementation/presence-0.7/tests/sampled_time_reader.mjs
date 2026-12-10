// Exercise the shipping browser verifier with only local assets.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {gunzipSync} from 'node:zlib';
import {sampleSize} from '../verifier-site/sampled-time.js';
import {verify} from '../verifier-site/verify.js';

const site = new URL('../verifier-site/', import.meta.url);
const fixture = new URL('fixtures/sampled-allocation/', import.meta.url);
globalThis.fetch = async (url) => {
  const local = new URL(url);
  assert.ok(local.href.startsWith(site.href), 'Reader attempted to access a nonlocal resource');
  return new Response(await readFile(local));
};
for (const [seconds, sample] of [[100,95],[1000,258],[360000,298],[3600000,299]]) {
  assert.equal(sampleSize(seconds), sample);
}
const pdf = await readFile(new URL('paper.pdf', fixture));
const certificate = JSON.parse(gunzipSync(await readFile(new URL('certificate.json.gz', fixture))));
const trust = JSON.parse(await readFile(new URL('trust.json', fixture)));
const result = await verify(pdf, certificate, trust, () => {});
assert.equal(result.privateSeconds, 36);
assert.equal(result.scopedSeconds, 35);
assert.equal(result.sampledTime, 35);
