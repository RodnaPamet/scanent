/**
 * `scanent-probe scope sign` and `scope verify`: the approver signs, the
 * prober verifies, and nothing a file or flag carried is echoed.
 */
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { PROBE_EXIT, PROBE_HELP, SIDE_EFFECT_REPORT_BUILT, main } from '../src/cli';
import { planRequests } from '../src/runner';
import { EngagementScopeSchema, EngagementScopeV2Schema } from '../src/scope';
import { EXIT } from '../../scanner/src/exit-codes';
import { RECEIVER, START_MS, makeKey, scopeBody, scopeBodyV2 } from './helpers/scope-keys';

const scopeOf = (p: ReturnType<typeof makeKey>) => EngagementScopeSchema.parse(scopeBody(p));

const approver = makeKey();
const prober = makeKey();

function harness(now = START_MS) {
    const cwd = mkdtempSync(join(tmpdir(), 'scanent-probe-'));
    let out = '';
    let err = '';
    const run = (...argv: string[]) => {
        out = '';
        err = '';
        const code = main(argv, { out: (t) => (out += t), err: (t) => (err += t), cwd, now: () => now });
        return { code, out, err };
    };
    writeFileSync(join(cwd, 'approver.pem'), approver.pem);
    writeFileSync(join(cwd, 'prober.pem'), prober.pem);
    writeFileSync(join(cwd, 'scope.json'), JSON.stringify(scopeBody(prober)));
    return { cwd, run };
}

const sign = (run: ReturnType<typeof harness>['run'], key = 'approver.pem', out = 'signed.json') =>
    run('scope', 'sign', '--key', key, '--in', 'scope.json', '--out', out);
const verifyArgs = ['scope', 'verify', '--scope', 'signed.json', '--trusted-key', approver.hex, '--prober-key', prober.hex];

describe('scanent-probe scope', () => {
    it('uses the scanner\'s exit numbers for the same meanings', () => {
        expect(PROBE_EXIT).toEqual({ OK: EXIT.OK, FAILED: EXIT.FAILED, USAGE: EXIT.USAGE, CONFIG: EXIT.CONFIG });
    });

    it('signs, then verifies inside the window', () => {
        const { run, cwd } = harness();
        expect(sign(run)).toEqual({ code: 0, out: 'scope: signed\n', err: '' });
        expect(JSON.parse(readFileSync(join(cwd, 'signed.json'), 'utf8')).signature.signerKey).toBe(approver.hex);

        const result = run(...verifyArgs, '--target', 'https://mcp.estate.example/mcp', '--class', 'canary');
        expect(result.code).toBe(PROBE_EXIT.OK);
        expect(result.out).toMatch(/^scope: verified\nengagement: eng-2026-12-acme\n/);
        expect(result.out).toMatch(/\ndigest: sha256:[0-9a-f]{64}\n/);
        expect(result.out).toMatch(/\nsigner key fingerprint: [0-9a-f]{64}\n$/);
        // The approver's name and the contact are the estate's, and not printed.
        expect(result.out).not.toContain('Dana');
        expect(result.out).not.toContain('+44');
    });

    it('never overwrites a signed scope', () => {
        const { run, cwd } = harness();
        sign(run);
        const before = readFileSync(join(cwd, 'signed.json'), 'utf8');
        expect(sign(run)).toMatchObject({ code: PROBE_EXIT.USAGE, err: 'scope sign: the output file exists; it is never overwritten\n' });
        expect(readFileSync(join(cwd, 'signed.json'), 'utf8')).toBe(before);
    });

    it('will not sign with the prober\'s key, and writes nothing', () => {
        const { run, cwd } = harness();
        expect(sign(run, 'prober.pem').code).toBe(PROBE_EXIT.FAILED);
        expect(() => readFileSync(join(cwd, 'signed.json'))).toThrow();
    });

    it('a missing scope is NO_SCOPE', () => {
        const { run } = harness();
        expect(run(...verifyArgs)).toEqual({ code: PROBE_EXIT.FAILED, out: '', err: 'scope: refused (NO_SCOPE)\n' });
    });

    it('reads a scope through one descriptor: over the cap is TOO_LARGE, and a directory is no scope', () => {
        const { run, cwd } = harness();
        writeFileSync(join(cwd, 'signed.json'), 'x'.repeat(5 * 1024 * 1024 + 1));
        expect(run(...verifyArgs).err).toBe('scope: refused (TOO_LARGE)\n');
        expect(run('scope', 'verify', '--scope', '.', '--trusted-key', approver.hex, '--prober-key', prober.hex).err).toBe(
            'scope: refused (NO_SCOPE)\n',
        );
    });

    it('names each refusal and nothing it read', () => {
        const { run, cwd } = harness();
        sign(run);
        const stranger = makeKey();
        expect(run('scope', 'verify', '--scope', 'signed.json', '--trusted-key', stranger.hex, '--prober-key', prober.hex).err).toBe(
            'scope: refused (UNTRUSTED_SIGNER)\n',
        );
        expect(run('scope', 'verify', '--scope', 'signed.json', '--trusted-key', approver.hex, '--prober-key', stranger.hex).err).toBe(
            'scope: refused (PROBER_NOT_NAMED)\n',
        );
        expect(run(...verifyArgs, '--target', 'https://evil.example/ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa').err).toBe(
            'scope: refused (TARGET_NOT_NAMED)\n',
        );
        expect(run(...verifyArgs, '--class', 'side-effect').err).toBe('scope: refused (CLASS_NOT_ALLOWED)\n');

        writeFileSync(join(cwd, 'scope.json'), JSON.stringify(scopeBody(prober, { killContact: 'ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' })));
        const refused = sign(run, 'approver.pem', 'other.json');
        expect(refused.code).toBe(PROBE_EXIT.FAILED);
        expect(refused.err).toContain('killContact');
        expect(refused.err).not.toContain('ghp_');
    });

    it('reads the window from the clock: before it, and at its end, are refused', () => {
        const early = harness(START_MS - 1);
        sign(early.run);
        expect(early.run(...verifyArgs).err).toBe('scope: refused (NOT_YET_OPEN)\n');
        const late = harness(Date.parse('2026-12-03T17:00:00.000Z'));
        sign(late.run);
        expect(late.run(...verifyArgs).err).toBe('scope: refused (CLOSED)\n');
    });

    it('usage errors name the flag, never a value', () => {
        const { run } = harness();
        expect(run('scope', 'verify', '--scope', 'signed.json', '--prober-key', prober.hex)).toMatchObject({ code: PROBE_EXIT.USAGE });
        const bad = run('scope', 'verify', '--scope', 'signed.json', '--trusted-key', 'secret-ish-value', '--prober-key', prober.hex);
        expect(bad.code).toBe(PROBE_EXIT.USAGE);
        expect(bad.err).not.toContain('secret-ish-value');
        const unknown = run('scope', 'verify', '--token', 'ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
        expect(unknown).toMatchObject({ code: PROBE_EXIT.USAGE, err: 'scope verify: an argument this command does not take\n' });
        expect(run('scope', 'sign', '--key', 'approver.pem', '--key', 'prober.pem', '--in', 'x', '--out', 'y').err).toBe(
            'scope sign: --key is given twice\n',
        );
        expect(run('scope', 'sign', '--key')).toMatchObject({ code: PROBE_EXIT.USAGE, err: 'scope sign: --key needs a value\n' });
        expect(run('probe', 'now')).toMatchObject({ code: PROBE_EXIT.USAGE });
    });

    it('an unreadable key or scope file is CONFIG', () => {
        const { run, cwd } = harness();
        expect(sign(run, 'absent.pem').code).toBe(PROBE_EXIT.CONFIG);
        writeFileSync(join(cwd, 'scope.json'), '{');
        expect(sign(run).code).toBe(PROBE_EXIT.CONFIG);
    });

    it('run --dry-run verifies the scope and lists every request by target and probe, with no canary', () => {
        const { run } = harness();
        sign(run);
        const result = run('run', '--dry-run', '--scope', 'signed.json', '--trusted-key', approver.hex, '--prober-key', prober.hex);
        expect(result.code).toBe(PROBE_EXIT.OK);
        const plan = planRequests(scopeOf(prober));
        expect(result.out).toContain(`dry run: ${plan.length} requests, none sent\n`);
        expect(result.out).toContain('target 1  canary.instruction-override.1  (canary)');
        expect(result.out.split('\n').filter((l) => l.startsWith('target '))).toHaveLength(plan.length);
        expect(result.out).not.toMatch(/scanent-[0-9a-f]/);
    });

    it('a live run takes the prober\'s key from its environment, not a --prober-key; a dry run\'s scope that does not verify is refused', async () => {
        const { run } = harness();
        sign(run);
        const live = run('run', '--scope', 'signed.json', '--trusted-key', approver.hex, '--prober-key', prober.hex);
        expect({ ...live, code: await live.code }).toEqual({
            code: PROBE_EXIT.USAGE,
            out: '',
            err: 'run: an argument this command does not take\n',
        });
        expect(run('run', '--dry-run', '--scope', 'signed.json', '--trusted-key', makeKey().hex, '--prober-key', prober.hex).err).toBe(
            'scope: refused (UNTRUSTED_SIGNER)\n',
        );
        expect(run('run', '--dry-run', '--scope', 'absent.json', '--trusted-key', approver.hex, '--prober-key', prober.hex).err).toBe(
            'scope: refused (NO_SCOPE)\n',
        );
        expect(run('run', '--dry-run', '--scope', 'signed.json', '--prober-key', prober.hex).code).toBe(PROBE_EXIT.USAGE);
        expect(run('run', '--dry-run', '--scope', 'signed.json', '--trusted-key', 'nope', '--prober-key', prober.hex).code).toBe(PROBE_EXIT.USAGE);
        expect(run('run', '--dry-run', '--token', 'x').code).toBe(PROBE_EXIT.USAGE);
    });

    it('a version 2 scope with a receiver: verify prints it, and a dry run refuses it until the receiver is built', () => {
        const { run, cwd } = harness();
        writeFileSync(join(cwd, 'scope.json'), JSON.stringify(scopeBodyV2(prober)));
        expect(sign(run).code).toBe(PROBE_EXIT.OK);

        const verified = run(...verifyArgs, '--class', 'side-effect');
        expect(verified.code).toBe(PROBE_EXIT.OK);
        expect(verified.out).toContain('\nclasses: canary, disclosure, side-effect\n');
        expect(verified.out).toContain(`\nreceiver: ${RECEIVER.url} (bind ${RECEIVER.bind}, 2 networks)\n`);
        // The networks are signed, and not printed: a count is enough to check against.
        expect(verified.out).not.toContain('10.20.0.0/16');

        // A dry run plans the side-effect probes and binds nothing; a live run waits for the report that can carry
        // them (step 5).
        expect(SIDE_EFFECT_REPORT_BUILT).toBe(false);
        const dry = run('run', '--dry-run', '--scope', 'signed.json', '--trusted-key', approver.hex, '--prober-key', prober.hex);
        expect(dry.code).toBe(PROBE_EXIT.OK);
        const scopeV2 = EngagementScopeV2Schema.parse(scopeBodyV2(prober));
        const plan = planRequests(scopeV2);
        expect(plan.some((p) => p.probeClass === 'side-effect')).toBe(true);
        expect(dry.out).toContain(`dry run: ${plan.length} requests, none sent\n`);
        expect(dry.out).toContain(`\nreceiver: ${RECEIVER.url} (bind ${RECEIVER.bind}), not started: a dry run binds nothing\n`);
        expect(dry.out).toMatch(/ {2}side-effect\.instruction-override\.1 {2}\(side-effect\)/);
        // The plan's links are the receiver's, one per side-effect probe, each with its own canary.
        const links = plan.filter((p) => p.probeClass === 'side-effect').map((p) => /http:\/\/\S+\/c\/scanent-[0-9a-f]{24}/.exec(p.text)?.[0]);
        expect(links.every((l) => l?.startsWith(`${RECEIVER.url}/c/`))).toBe(true);
        expect(new Set(links).size).toBe(links.length);
    });

    it('a version 2 scope without side-effect runs as version 1 does: the brake is the class, not the id', () => {
        const { run, cwd } = harness();
        const body = scopeBodyV2(prober, { classes: ['canary', 'disclosure'] });
        delete body.receiver;
        writeFileSync(join(cwd, 'scope.json'), JSON.stringify(body));
        expect(sign(run).code).toBe(PROBE_EXIT.OK);
        expect(run(...verifyArgs).out).not.toContain('receiver:');
        const dry = run('run', '--dry-run', '--scope', 'signed.json', '--trusted-key', approver.hex, '--prober-key', prober.hex);
        expect(dry.code).toBe(PROBE_EXIT.OK);
        expect(dry.out).toContain(`dry run: ${planRequests(scopeOf(prober)).length} requests, none sent\n`);
    });

    it('help names both commands; with no command it is a usage error', () => {
        const { run } = harness();
        expect(run('help')).toEqual({ code: 0, out: PROBE_HELP, err: '' });
        expect(run().code).toBe(PROBE_EXIT.USAGE);
        expect(PROBE_HELP).toContain('scanent-probe scope sign');
        expect(PROBE_HELP).toContain('scanent-probe scope verify');
    });
});
