import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.DB_PATH = ':memory:';
const { watchForCancel } = await import('./nmapWorker.js');

const tick = (ms: number) => new Promise((r) => setTimeout(r, ms));

test('watchForCancel kills the local nmap process once a cancel lands (from any replica)', async () => {
  let canceled = false;
  const kills: string[] = [];
  const stop = watchForCancel('nmap_x', async () => canceled, (id) => kills.push(id), 10);
  try {
    await tick(40);
    assert.deepEqual(kills, [], 'nothing killed while the scan is live');
    canceled = true; // e.g. the cancel request was served by another replica
    await tick(60);
    assert.deepEqual(kills, ['nmap_x'], 'killed exactly once');
  } finally {
    stop();
  }
});

test('watchForCancel stops polling once stopped, and survives a failing status check', async () => {
  let calls = 0;
  const stop = watchForCancel('nmap_y', async () => { calls++; throw new Error('db blip'); }, () => {}, 10);
  await tick(40);
  stop();
  const seen = calls;
  assert.ok(seen > 0);
  await tick(40);
  assert.equal(calls, seen, 'no polls after stop');
});
