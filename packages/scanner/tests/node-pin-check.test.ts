import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

// The weekly Node pin watch (#105): scripts/node-pin-check.js, and the workflow that runs it.

const REPO = path.resolve(__dirname, '../../..');
interface Result {
    pinned: string;
    latest: string;
    behind: boolean;
    security: string[];
    title?: string;
    body?: string;
}
interface Check {
    checkPin(pinned: string, index: unknown): Result;
    parseVersion(v: string): number[] | null;
    PinCheckError: new (m: string) => Error;
    EXIT_BEHIND: number;
}
// eslint-disable-next-line @typescript-eslint/no-require-imports
const check = require(path.join(REPO, 'scripts/node-pin-check.js')) as Check;

const release = (version: string, security = false) => ({ version: `v${version}`, date: '2026-12-01', lts: 'Krypton', security });

describe('checkPin', () => {
    it('says current when the pin is the newest of its line, whatever other lines hold', () => {
        const r = check.checkPin('24.24.0', [release('25.3.0', true), release('24.24.0', true), release('24.23.0')]);
        expect(r).toEqual({ pinned: '24.24.0', latest: '24.24.0', behind: false, security: [] });
    });

    it('says behind, with the newest of the line and the security releases after the pin', () => {
        const r = check.checkPin('24.22.0', [release('24.24.0', true), release('24.23.0'), release('24.22.3', true), release('24.22.0', true), release('24.21.0', true)]);
        expect(r.behind).toBe(true);
        expect(r.latest).toBe('24.24.0');
        expect(r.security).toEqual(['24.24.0', '24.22.3']);
        expect(r.title).toBe('Node 24.24.0 is out; the portable zips pin 24.22.0');
        expect(r.body).toContain('security releases: 24.24.0, 24.22.3.');
        expect(r.body).toContain('`scripts/update-node.sh 24.24.0`');
    });

    it('says when no release after the pin was a security release', () => {
        const r = check.checkPin('24.23.0', [release('24.24.0'), release('24.23.0', true)]);
        expect(r.security).toEqual([]);
        expect(r.body).toContain('none of the releases after the pin');
    });

    it('compares versions as numbers, never as text', () => {
        expect(check.checkPin('24.9.0', [release('24.10.0'), release('24.9.0')]).latest).toBe('24.10.0');
        expect(check.checkPin('24.10.0', [release('24.9.9'), release('24.10.0')]).behind).toBe(false);
        expect(check.checkPin('24.9.9', [release('24.9.10')]).behind).toBe(true);
    });

    it('refuses an index with no release of the pin\'s line, and anything that is not an index', () => {
        expect(() => check.checkPin('24.24.0', [release('25.1.0'), release('22.9.0')])).toThrow(/no 24\.x release/);
        expect(() => check.checkPin('24.24.0', [])).toThrow(check.PinCheckError);
        expect(() => check.checkPin('24.24.0', { versions: [] })).toThrow(/not a list/);
        expect(() => check.checkPin('24', [release('24.1.0')])).toThrow(/not x\.y\.z/);
        // Entries it cannot read are skipped, not taken for the line's newest.
        expect(check.checkPin('24.1.0', [{ version: 'v24.99' }, null, release('24.1.0')]).behind).toBe(false);
    });
});

describe('the command', () => {
    let dir: string;
    beforeEach(() => {
        dir = fs.mkdtempSync(path.join(os.tmpdir(), 'node-pin-'));
    });
    afterEach(() => {
        fs.rmSync(dir, { recursive: true, force: true });
    });
    const run = (index: unknown) => {
        fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify(index));
        return spawnSync(process.execPath, [path.join(REPO, 'scripts/node-pin-check.js'), '--index', path.join(dir, 'index.json')], { encoding: 'utf8' });
    };
    const pinned = (JSON.parse(fs.readFileSync(path.join(REPO, 'deploy/portable/node.json'), 'utf8')) as { version: string }).version;
    const [major, minor, patch] = pinned.split('.').map(Number);

    it('exits 0 when the repository\'s pin is current, 10 when it is behind, 1 when the index cannot answer', () => {
        const current = run([release(pinned)]);
        expect(current.status).toBe(0);
        expect(JSON.parse(current.stdout)).toMatchObject({ pinned, behind: false });
        const behind = run([release(`${major}.${minor}.${patch + 1}`, true), release(pinned)]);
        expect(behind.status).toBe(check.EXIT_BEHIND);
        expect(JSON.parse(behind.stdout)).toMatchObject({ behind: true, security: [`${major}.${minor}.${patch + 1}`] });
        const none = run([release(`${major + 1}.0.0`)]);
        expect(none.status).toBe(1);
        expect(none.stdout).toBe('');
        expect(none.stderr).toContain(`no ${major}.x release`);
        fs.writeFileSync(path.join(dir, 'index.json'), 'not json');
        expect(spawnSync(process.execPath, [path.join(REPO, 'scripts/node-pin-check.js'), '--index', path.join(dir, 'index.json')]).status).toBe(1);
    });
});
