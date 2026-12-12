import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

// scripts/delete-old-images.sh, run against a stub gh on PATH that serves a
// listing of versions and logs every deletion. Nothing reaches GitHub.

const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'scripts/delete-old-images.sh');

interface Version {
    id: number;
    name: string;
    metadata: { container: { tags: string[] } };
}
const digest = (n: number): string => `sha256:${n.toString(16).padStart(64, '0')}`;
const sigOf = (n: number, suffix = '.sig'): string => `sha256-${n.toString(16).padStart(64, '0')}${suffix}`;
const version = (id: number, tags: string[]): Version => ({ id, name: digest(id), metadata: { container: { tags } } });

// A registry shaped like the real one: indexes with their floating tags, the
// platform images, signatures of each, and untagged versions.
function registry(): Version[] {
    return [
        version(1, ['0.13.0', '0.13']),
        version(2, ['0.13.0-amd64']),
        version(3, [sigOf(1)]),
        version(4, ['0.22.0', '0.22']),
        version(5, ['0.22.0-arm64']),
        version(6, [sigOf(4)]),
        version(7, ['0.24.0-amd64']),
        version(8, ['0.24.1', '0.24']),
        version(9, ['0.24.1-amd64']),
        version(10, [sigOf(8)]),
        version(11, ['0.26.0', '0.26']),
        version(12, ['0.26.0-arm64']),
        version(13, [sigOf(11, '.att')]),
        version(14, []),
        version(15, [sigOf(999)]),
        // A floating tag alone, on either side of keep-from's line.
        version(16, ['0.23']),
        version(17, ['0.25']),
    ];
}

let dir: string;
beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'delete-old-images-'));
    fs.mkdirSync(path.join(dir, 'bin'));
    // Pages of 100 from versions.json; a DELETE is logged; FAIL_LIST makes the listing fail.
    fs.writeFileSync(
        path.join(dir, 'bin/gh'),
        `#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = api ] && [ "$2" = -X ] && [ "$3" = DELETE ]; then echo "$4" >> "$STUB_DIR/deleted"; exit 0; fi
[ -z "\${FAIL_LIST:-}" ] || { echo "HTTP 403" >&2; exit 1; }
echo "$2" >> "$STUB_DIR/listed"
page=$(sed -E 's/.*[?&]page=([0-9]+).*/\\1/' <<<"$2")
jq --argjson p "$page" '.[(($p - 1) * 100):($p * 100)]' "$STUB_DIR/versions.json"
`,
        { mode: 0o755 },
    );
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

function run(args: string[], versions: Version[] = registry(), env: Record<string, string> = {}) {
    fs.writeFileSync(path.join(dir, 'versions.json'), JSON.stringify(versions));
    const r = spawnSync('bash', [SCRIPT, ...args], {
        encoding: 'utf8',
        env: { ...process.env, PATH: `${path.join(dir, 'bin')}:${process.env.PATH}`, STUB_DIR: dir, ...env },
    });
    const lines = (f: string): string[] => (fs.existsSync(path.join(dir, f)) ? fs.readFileSync(path.join(dir, f), 'utf8').trim().split('\n') : []);
    return { ...r, deleted: lines('deleted'), listed: lines('listed') };
}
const ids = (urls: string[]): number[] => urls.map((u) => Number(u.split('/').pop())).sort((a, b) => a - b);

describe('scripts/delete-old-images.sh', () => {
    it('is executable and parses', () => {
        expect(execFileSync('git', ['ls-files', '-s', 'scripts/delete-old-images.sh'], { cwd: REPO, encoding: 'utf8' })).toMatch(/^100755 /);
        expect(spawnSync('bash', ['-n', SCRIPT]).status).toBe(0);
    });

    it('lists the plan with a link for each version and deletes nothing without --delete', () => {
        const r = run(['--keep-from', '0.24.1']);
        expect(r.status).toBe(0);
        expect(r.deleted).toEqual([]);
        expect(r.stdout).toContain('Versions: 17  keep: 7  untagged (kept): 1  delete: 9  (keeping 0.24.1 and later)');
        expect(r.stdout).toContain('https://github.com/orgs/RodnaPamet/packages/container/scanent/4');
        expect(r.stdout).toContain('Nothing deleted.');
    });

    it('with --delete, deletes exactly the older tagged versions, their signatures and signatures of nothing kept', () => {
        const r = run(['--keep-from', '0.24.1', '--delete']);
        expect(r.status).toBe(0);
        // Deleted: 0.13 and 0.22 with their platform images and signatures, the 0.24.0 platform image,
        // a signature whose image is not kept, and a floating tag of an older line.
        expect(ids(r.deleted)).toEqual([1, 2, 3, 4, 5, 6, 7, 15, 16]);
        for (const url of r.deleted) expect(url).toMatch(/^\/orgs\/RodnaPamet\/packages\/container\/scanent\/versions\/\d+$/);
    });

    it('keeps the floating tag of keep-from\'s own line, and never an untagged version', () => {
        const r = run(['--keep-from', '0.24.1', '--delete']);
        for (const kept of [8, 9, 10, 11, 12, 13, 14, 17]) expect(ids(r.deleted)).not.toContain(kept);
    });

    it('reads every page of the listing', () => {
        const many = Array.from({ length: 150 }, (_, i) => version(100 + i, [`0.1.${i}`]));
        const r = run(['--keep-from', '0.24.1', '--delete'], [...many, ...registry()]);
        expect(r.status).toBe(0);
        expect(r.listed).toHaveLength(2);
        expect(r.deleted).toHaveLength(150 + 9);
    });

    it('refuses a keep-from that is not x.y.z, before listing anything', () => {
        for (const bad of [[], ['--keep-from'], ['--keep-from', '0.24'], ['--keep-from', 'v0.24.1'], ['--keep-from', '0.24.1; rm -rf /']]) {
            const r = run([...bad, '--delete']);
            expect(r.status).toBe(2);
            expect(r.listed).toEqual([]);
            expect(r.deleted).toEqual([]);
        }
    });

    it('refuses a plan that would keep no release, deleting nothing', () => {
        const r = run(['--keep-from', '9.0.0', '--delete']);
        expect(r.status).toBe(3);
        expect(r.stderr).toContain('would keep no release of 9.0.0 or later');
        expect(r.deleted).toEqual([]);
    });

    it('deletes nothing when the listing fails', () => {
        const r = run(['--keep-from', '0.24.1', '--delete'], registry(), { FAIL_LIST: '1' });
        expect(r.status).not.toBe(0);
        expect(r.deleted).toEqual([]);
    });

    it('refuses an argument it does not know', () => {
        const r = run(['--keep-from', '0.24.1', '--yes']);
        expect(r.status).toBe(2);
        expect(r.deleted).toEqual([]);
    });
});
