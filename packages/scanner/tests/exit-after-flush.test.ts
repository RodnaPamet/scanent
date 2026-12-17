/**
 * A report printed to a pipe must arrive whole. `run()` used to call
 * `process.exit` as soon as `main` resolved; on a pipe Node writes the first
 * 64 KiB at once and queues the rest, and the exit dropped the queue, so a
 * signed report from `scan --dry-run` arrived cut at exactly 65,536 bytes.
 *
 * The child processes here run `src/exit.ts` as it stands (it imports
 * nothing), print far more than a pipe holds, and exit while the reader has
 * not yet read anything. The control, a bare `process.exit`, shows the set-up
 * really loses the end of the output.
 */
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as ts from 'typescript';

import { exitAfterFlush } from '../src/exit';

const SRC = path.join(__dirname, '..', 'src');
const PRINTED = 1024 * 1024;

let dir: string;

beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-exit-'));
    const source = fs.readFileSync(path.join(SRC, 'exit.ts'), 'utf8');
    const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
    fs.writeFileSync(path.join(dir, 'exit.js'), js);
    const line = `'{"report":"' + 'x'.repeat(${PRINTED}) + '"}\\n'`;
    fs.writeFileSync(
        path.join(dir, 'flushed.js'),
        `const { exitAfterFlush } = require('./exit.js');\nprocess.stdout.write(${line});\nexitAfterFlush(3, { stdout: process.stdout, stderr: process.stderr, exit: (c) => process.exit(c) });\n`,
    );
    fs.writeFileSync(path.join(dir, 'bare.js'), `process.stdout.write(${line});\nprocess.exit(3);\n`);
});

afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

/** Run a script with stdout on a pipe that is not read for the first 500 ms. */
function runThroughSlowPipe(script: string): Promise<{ out: string; code: number | null }> {
    return new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [path.join(dir, script)], { stdio: ['ignore', 'pipe', 'pipe'] });
        const chunks: Buffer[] = [];
        child.stdout.pause();
        child.stdout.on('data', (c: Buffer) => chunks.push(c));
        setTimeout(() => child.stdout.resume(), 500);
        child.on('error', reject);
        child.on('close', (code) => resolve({ out: Buffer.concat(chunks).toString('utf8'), code }));
    });
}

describe('exitAfterFlush', () => {
    it('lets a report far larger than a pipe holds arrive whole, then exits with the code', async () => {
        const { out, code } = await runThroughSlowPipe('flushed.js');
        expect(code).toBe(3);
        expect(out.endsWith('"}\n')).toBe(true);
        expect((JSON.parse(out) as { report: string }).report).toHaveLength(PRINTED);
    }, 20_000);

    it('control: a bare process.exit loses the end of the same output', async () => {
        const { out, code } = await runThroughSlowPipe('bare.js');
        expect(code).toBe(3);
        expect(out.length).toBeLessThan(PRINTED);
    }, 20_000);

    it('exits only after stdout and then stderr have called back', () => {
        const order: string[] = [];
        exitAfterFlush(4, {
            stdout: { write: (_c, cb) => { order.push('stdout'); cb(); return true; } },
            stderr: { write: (_c, cb) => { order.push('stderr'); cb(); return true; } },
            exit: (c) => order.push(`exit ${c}`),
        });
        expect(order).toEqual(['stdout', 'stderr', 'exit 4']);
    });

    it('does not exit while stdout has not called back', () => {
        const exit = jest.fn();
        exitAfterFlush(0, {
            stdout: { write: () => true },
            stderr: { write: (_c, cb) => { cb(); return true; } },
            exit,
        });
        expect(exit).not.toHaveBeenCalled();
    });

    it('is how the command line exits after main, on success and on error', () => {
        const cli = fs.readFileSync(path.join(SRC, 'cli.ts'), 'utf8');
        const run = cli.slice(cli.indexOf('export function run(): void {'));
        const afterMain = run.slice(run.indexOf('main(process.argv'), run.indexOf('\n}\n'));
        expect(afterMain).toContain('(code) => exitAfterFlush(code, io)');
        expect(afterMain).toContain('exitAfterFlush(exitCodeForError(err), io)');
        expect(afterMain).not.toContain('process.exit(');
    });
});
