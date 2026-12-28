import { execFileSync, spawn } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { createServer } from 'node:net';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function getFreePort(): Promise<number> {
  const srv = createServer();
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', resolve);
  });
  const addr = srv.address();
  if (!addr || typeof addr === 'string') throw new Error('Unable to allocate free port');
  await new Promise<void>((resolve, reject) => srv.close((e) => (e ? reject(e) : resolve())));
  return addr.port;
}

async function main(): Promise<void> {
  if (!existsSync(join(process.cwd(), 'packages/cck-ts-sdk/dist/index.js')) || !existsSync(join(process.cwd(), 'dist/index.html'))) {
    execFileSync('npm', ['run', 'build'], { cwd: process.cwd(), stdio: 'inherit' });
  }
  const extraArgs = process.argv.slice(2);
  let targetBaseUrl = process.env.CCK_TEST_BASE_URL || '';
  let dataDir = '';
  let serverChild: ReturnType<typeof spawn> | null = null;
  let serverLogs = '';

  const cleanup = async () => {
    if (serverChild && serverChild.exitCode === null) {
      serverChild.kill('SIGTERM');
      await pause(300);
      if (serverChild.exitCode === null) serverChild.kill('SIGKILL');
    }
    if (dataDir) {
      await rm(dataDir, { recursive: true, force: true }).catch(() => {});
    }
  };

  if (!targetBaseUrl) {
    dataDir = await mkdtemp(join(tmpdir(), 'cck-test-suite-'));
    const port = await getFreePort();
    targetBaseUrl = `http://127.0.0.1:${port}`;

    serverChild = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'server.ts')], {
      cwd: process.cwd(),
      env: {
        HOME: process.env.HOME || tmpdir(),
        PATH: process.env.PATH || '',
        PORT: String(port),
        NODE_ENV: 'test',
        CCK_DISABLE_VITE: '1',
        CCK_DATA_FILE: join(dataDir, 'cck_suite_storage.json'),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    serverChild.stdout?.on('data', (c: Buffer) => {
      serverLogs = (serverLogs + c.toString()).slice(-8000);
    });
    serverChild.stderr?.on('data', (c: Buffer) => {
      serverLogs = (serverLogs + c.toString()).slice(-8000);
    });

    const deadline = Date.now() + 30_000;
    let healthy = false;
    while (Date.now() < deadline) {
      if (serverChild.exitCode !== null) {
        await cleanup();
        throw new Error(`Ephemeral CCK test server exited early:\n${serverLogs}`);
      }
      try {
        const res = await fetch(`${targetBaseUrl}/health`);
        if (res.ok) {
          healthy = true;
          break;
        }
      } catch {
        await pause(200);
      }
    }
    if (!healthy) {
      await cleanup();
      throw new Error(`Ephemeral CCK test server failed health check at ${targetBaseUrl}:\n${serverLogs}`);
    }
  }

  try {
    const exitCode = await new Promise<number>((resolve, reject) => {
      const testFiles =
        extraArgs.length > 0
          ? extraArgs
          : readdirSync(join(process.cwd(), 'tests/ts_tests'))
              .filter((name) => name.endsWith('.test.ts'))
              .sort()
              .map((name) => join('tests/ts_tests', name));
      if (testFiles.length === 0) {
        return reject(new Error('No *.test.ts files found in tests/ts_tests'));
      }
      const args = [
        'tsx',
        '--test',
        '--test-concurrency=1',
        ...testFiles,
      ];
      const runner = spawn('npx', args, {
        cwd: process.cwd(),
        env: {
          ...process.env,
          CCK_TEST_BASE_URL: targetBaseUrl,
        },
        stdio: 'inherit',
      });
      runner.once('error', reject);
      runner.once('exit', (code) => resolve(code ?? 1));
    });
    process.exitCode = exitCode;
  } finally {
    await cleanup();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
