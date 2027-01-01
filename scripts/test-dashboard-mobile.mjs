import {execFile, spawn} from 'node:child_process';
import {on, once} from 'node:events';
import {mkdtemp, realpath, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {dashboardMobileFixture} from '../backend/test/fixtures/dashboard-mobile.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const frontend = join(root, 'frontend');
const harness = 'integration/dashboard_mobile_test.dart';
const controller = new AbortController();
const {signal} = controller;
for (const name of ['SIGINT', 'SIGTERM']) process.once(name, () => controller.abort());

async function flutter(args, handoff) {
  const env = {
    CI: 'true', FLUTTER_SUPPRESS_ANALYTICS: 'true', DART_SUPPRESS_ANALYTICS: 'true',
    ...(handoff ? {TESTLAB_LOOPBACK_CONFIG: handoff} : {}),
  };
  for (const key of ['PATH', 'HOME', 'PUB_CACHE', 'LANG', 'FLUTTER_ROOT', 'TMPDIR']) {
    if (process.env[key]) env[key] = process.env[key];
  }
  // Never echo arbitrary child output. Flutter diagnostics can include the
  // contents of a text controller, even when its input is obscured.
  await promisify(execFile)('flutter', args, {
    cwd: frontend, env, timeout: 180000, signal, maxBuffer: 4 * 1024 * 1024,
  });
}

async function waitForApi(server) {
  const ready = AbortSignal.any([signal, AbortSignal.timeout(30000)]);
  let text = '';
  for await (const [chunk] of on(server.stdout, 'data', {
    signal: ready, close: ['end', 'close'],
  })) {
    text += chunk;
    const match = /TestLab local API listening on (http:\/\/127\.0\.0\.1:\d+)\r?\n/.exec(text);
    if (match) return match[1];
    if (text.length > 4096) break;
  }
  throw Error('API startup failed');
}

async function stop(server) {
  if (server.exitCode !== null || server.signalCode !== null) throw Error('Unexpected API exit');
  const done = once(server, 'exit');
  server.kill('SIGTERM');
  const force = setTimeout(() => server.kill('SIGKILL'), 10000);
  try {
    const [code] = await done;
    if (code !== 0) throw Error('Unclean API shutdown');
  } finally {
    clearTimeout(force);
  }
}

process.umask(0o077);
const dir = await mkdtemp(join(await realpath(tmpdir()), 'testlab-dashboard-'));
let phase = 'building the Flutter fixture';
try {
  await flutter(['build', 'bundle', '--no-pub', '--debug', '--target-platform=linux-x64',
    '--asset-dir=' + join(dir, 'bundle')]);
  phase = 'preparing the private queue';
  const fixture = await dashboardMobileFixture(dir, join(frontend, harness));
  const server = spawn(process.execPath, [join(root, 'backend/src/server.js')], {
    cwd: dir, env: fixture.env, stdio: ['ignore', 'pipe', 'ignore'],
  });
  try {
    phase = 'starting the loopback API';
    const origin = await waitForApi(server);
    phase = 'driving the Flutter dashboard';
    await flutter(['test', '--no-pub', '--reporter', 'expanded', harness], await fixture.handoff(origin));
    phase = 'stopping the coordinator';
  } finally {
    await stop(server);
  }
  phase = 'checking the durable cancellation and absence of dispatch';
  fixture.verifyCancelled();
  console.log('PASS: Flutter and Node queued, read and cancelled one job before dispatch. No device ran.');
} catch {
  console.error('Dashboard mobile integration failed while ' + phase + '.');
  process.exitCode = 1;
} finally {
  await rm(dir, {recursive: true, force: true});
}
