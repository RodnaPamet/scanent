/**
 * Exit once stdout and stderr have taken everything written to them.
 *
 * On a pipe, Node writes the first 64 KiB at once and queues the rest, and
 * `process.exit` drops the queue. A signed report printed to a pipe
 * (`scan --dry-run`, the stdout delivery) arrived cut at exactly 65,536 bytes
 * once the report outgrew that. An empty write's callback runs after every
 * write queued before it, so the exit waits for both streams.
 *
 * This module imports nothing, so a test can run it in a child process as it
 * stands (`tests/exit-after-flush.test.ts`). The streams are handed in: only
 * `cli.ts` touches the process's own.
 */
export interface ExitIo {
    stdout: { write(chunk: string, cb: () => void): unknown };
    stderr: { write(chunk: string, cb: () => void): unknown };
    exit: (code: number) => void;
}

export function exitAfterFlush(code: number, io: ExitIo): void {
    io.stdout.write('', () => io.stderr.write('', () => io.exit(code)));
}
