/**
 * The launcher around the container image (#104): deploy/launcher/scanent.sh.
 *
 * Run against stub `docker`, `podman` and `getenforce` on a PATH of their own,
 * which log their arguments: what is asserted is the exact command line the
 * launcher hands the runtime. The real image runs it in CI.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const REPO = path.resolve(__dirname, '../../..');
// Absolute, because the runs below replace PATH with the stub folder.
const PWSH = (() => {
    const named = process.env.SCANENT_TEST_PWSH ?? 'pwsh';
    if (path.isAbsolute(named)) return named;
    for (const dir of (process.env.PATH ?? '').split(path.delimiter)) {
        const candidate = path.join(dir, named);
        try {
            fs.accessSync(candidate, fs.constants.X_OK);
            return candidate;
        } catch {
            // not in this folder
        }
    }
    return named;
})();
const hasPwsh = spawnSync(PWSH, ['-NoProfile', '-Command', '1']).status === 0;
const IMAGE = 'ghcr.io/rodnapamet/scanent@sha256:' + 'a'.repeat(64);
const HARDENED = ['run', '--rm', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'];

let work: string;
let bin: string;
let log: string;
const uid = String(process.getuid?.() ?? 1000);
const gid = String(process.getgid?.() ?? 1000);

/** A stub runtime: logs each call's arguments, answers `info` and `mounts` from the environment. */
function stub(name: string): void {
    fs.writeFileSync(
        path.join(bin, name),
        `#!/bin/sh
{ printf '%s\\n' "${name}"; for a in "$@"; do printf '%s\\n' "$a"; done; printf '%s\\n' '--END--'; } >> "$STUB_LOG"
if [ "$1" = info ]; then printf '%s\\n' "\${STUB_INFO:-[name=seccomp]}"; exit 0; fi
for a in "$@"; do if [ "$a" = mounts ]; then printf '%s' "\${STUB_MOUNTS:-}"; exit \${STUB_MOUNTS_EXIT:-0}; fi; done
exit 0
`,
        { mode: 0o755 },
    );
}

beforeEach(() => {
    work = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-launcher-')));
    bin = path.join(work, 'bin');
    fs.mkdirSync(bin);
    log = path.join(work, 'calls.log');
    // Only what the launcher needs, so a runtime installed on this machine is never found.
    for (const tool of ['bash', 'sh', 'env', 'mkdir', 'chmod', 'dirname', 'basename', 'grep', 'id', 'cat']) {
        const real = execFileSync('sh', ['-c', `command -v ${tool}`], { encoding: 'utf8' }).trim();
        fs.symlinkSync(real, path.join(bin, tool));
    }
});
afterEach(() => {
    fs.rmSync(work, { recursive: true, force: true });
});

interface Run {
    status: number | null;
    stderr: string;
    calls: string[][];
}
interface Shell {
    readonly name: 'bash' | 'pwsh';
    readonly script: string;
    /** What the stub runtime prints for `mounts`: lines for the shell launcher, JSON for PowerShell. */
    answer(list: readonly [string, string][]): string;
    readonly askTail: readonly string[];
}
const SHELLS: Shell[] = [
    { name: 'bash', script: path.join(REPO, 'deploy/launcher/scanent.sh'), answer: (l) => l.map(([a, p]) => `${a}\t${p}\n`).join(''), askTail: ['--format', 'lines'] },
];
if (hasPwsh) {
    SHELLS.push({
        name: 'pwsh',
        script: path.join(REPO, 'deploy/launcher/scanent.ps1'),
        answer: (l) => JSON.stringify({ schema: 'scanent-mounts/1', mounts: l.map(([access, p]) => ({ path: p, access, why: 'x' })) }),
        askTail: [],
    });
} else if (process.env.CI !== undefined) {
    it('has PowerShell on CI, so that scanent.ps1 is run there', () => {
        expect(hasPwsh).toBe(true);
    });
}
let shell: Shell = SHELLS[0];
function launch(args: readonly string[], env: Record<string, string> = {}, cwd = work): Run {
    const exe = shell.name === 'bash' ? [path.join(bin, 'bash'), [shell.script, ...args]] as const : [PWSH, ['-NoProfile', '-NonInteractive', '-File', shell.script, ...args]] as const;
    const r = spawnSync(exe[0], [...exe[1]], {
        cwd,
        encoding: 'utf8',
        env: { PATH: bin, HOME: work, STUB_LOG: log, SCANENT_LAUNCHER_TEST: '1', SCANENT_IMAGE: IMAGE, ...env },
        input: '',
    });
    const text = fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '';
    const calls = text
        .split('--END--\n')
        .filter((c) => c !== '')
        .map((c) => c.replace(/\n$/, '').split('\n'));
    return { status: r.status, stderr: r.stderr, calls };
}
const lastRun = (r: Run) => r.calls.filter((c) => c[1] === 'run').at(-1) as string[];

describe.each(SHELLS)('the launcher, under $name', (current) => {
    beforeEach(() => {
        shell = current;
    });

    /** The launcher run as a released one would be: no test mode. */
    const released = (args: readonly string[], env: Record<string, string>) =>
        current.name === 'bash'
            ? spawnSync(path.join(bin, 'bash'), [current.script, ...args], { encoding: 'utf8', env })
            : spawnSync(PWSH, ['-NoProfile', '-NonInteractive', '-File', current.script, ...args], { encoding: 'utf8', env });

    it('parses, and pins nothing until it is built', () => {
        if (current.name === 'bash') {
            expect(execFileSync('git', ['ls-files', '-s', 'deploy/launcher/scanent.sh'], { cwd: REPO, encoding: 'utf8' })).toMatch(/^100755 /);
            expect(spawnSync('bash', ['-n', current.script]).status).toBe(0);
        } else {
            const parse =
                '$e = $null; $null = [System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$null, [ref]$e); ' +
                '$e | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }';
            const r = spawnSync(PWSH, ['-NoProfile', '-NonInteractive', '-Command', parse], { input: fs.readFileSync(current.script, 'utf8'), encoding: 'utf8' });
            expect([r.status, r.stdout.trim(), r.stderr]).toEqual([0, '', '']);
        }
        expect(fs.readFileSync(current.script, 'utf8')).toMatch(current.name === 'bash' ? /^IMAGE='@IMAGE@'$/m : /^\$Image = '@IMAGE@'$/m);
        stub('docker');
        const r = released(['help'], { PATH: bin, HOME: work, STUB_LOG: log });
        expect(r.status).toBe(1);
        expect(r.stderr).toContain('no image is pinned');
    });

    it('takes SCANENT_IMAGE only in test mode', () => {
        stub('docker');
        const r = released(['help'], { PATH: bin, HOME: work, STUB_LOG: log, SCANENT_IMAGE: IMAGE });
        expect(r.status).toBe(1);
        expect(r.stderr).toContain('no image is pinned');
    });

    it('runs help with the hardened line, as the invoking user, with no network', () => {
        stub('docker');
        const r = launch(['help']);
        expect(r.status).toBe(0);
        expect(r.calls.at(-1)).toEqual(['docker', ...HARDENED, '--user', `${uid}:${gid}`, '--network', 'none', IMAGE, 'help']);
    });

    it('prefers Podman, with keep-id; uses uid 0 under rootless Docker; and turns SELinux labelling off, never relabels', () => {
        stub('docker');
        stub('podman');
        expect(launch(['help']).calls.at(-1)?.slice(0, 11)).toEqual(['podman', ...HARDENED, '--userns=keep-id', '--user', `${uid}:${gid}`]);
        fs.rmSync(log);
        const rootless = launch(['--runtime', 'docker', 'help'], { STUB_INFO: '[name=seccomp,profile=builtin name=rootless name=cgroupns]' });
        expect(rootless.calls.at(-1)?.slice(0, 10)).toEqual(['docker', ...HARDENED, '--user', '0:0']);
        fs.rmSync(log);
        fs.writeFileSync(path.join(bin, 'getenforce'), '#!/bin/sh\necho Enforcing\n', { mode: 0o755 });
        const selinux = launch(['--runtime=podman', 'help']).calls.at(-1) as string[];
        expect(selinux.slice(11, 13)).toEqual(['--security-opt', 'label=disable']);
        expect(selinux.join(' ')).not.toMatch(/:Z|:z|relabel/);
    });

    it('refuses an unknown runtime or command, and a runtime that is not installed', () => {
        stub('docker');
        expect(launch(['--runtime', 'lxc', 'help']).status).toBe(2);
        expect(launch(['--runtime', 'podman', 'help']).stderr).toContain('podman is not installed');
        expect(launch(['rm', '-rf']).status).toBe(2);
        fs.rmSync(path.join(bin, 'docker'));
        expect(launch(['help']).stderr).toContain('neither podman nor docker is installed');
    });

    it('init: makes the folder 0700, mounts it writable at its own path, no network, and the results under it', () => {
        stub('docker');
        const r = launch(['init', '--dir', 'site']);
        expect(r.status).toBe(0);
        const dir = path.join(work, 'site');
        expect(fs.statSync(dir).mode & 0o777).toBe(0o700);
        expect(lastRun(r)).toEqual([
            'docker', ...HARDENED, '--user', `${uid}:${gid}`, '-i', '--network', 'none', '-e', 'SCANENT_PORTABLE=1',
            '--mount', `type=bind,src=${dir},dst=${dir}`, IMAGE, 'init', '--dir', dir,
        ]);
    });

    it('init: an answers file is mounted read-only, by its absolute path', () => {
        stub('docker');
        fs.writeFileSync(path.join(work, 'answers.json'), '{}');
        const call = lastRun(launch(['init', '--answers', 'answers.json', '--force']));
        expect(call).toContain(`type=bind,src=${work}/answers.json,dst=${work}/answers.json,readonly`);
        expect(call.slice(-5)).toEqual(['--dir', `${work}/scanent`, '--answers', `${work}/answers.json`, '--force']);
        expect(launch(['init', '--answers', 'missing.json']).status).toBe(4);
    });

    it('verify and diff: each file\'s folder read-only, no network, flags passed as they are', () => {
        stub('docker');
        fs.mkdirSync(path.join(work, 'runs/a'), { recursive: true });
        fs.writeFileSync(path.join(work, 'runs/a/report.signed.json'), '{}');
        const call = lastRun(launch(['verify', 'runs/a/report.signed.json', '--trust-key', 'ab', '--json']));
        expect(call.slice(-6)).toEqual([IMAGE, 'verify', `${work}/runs/a/report.signed.json`, '--trust-key', 'ab', '--json']);
        expect(call).toContain(`type=bind,src=${work}/runs/a,dst=${work}/runs/a,readonly`);
        expect(call).toEqual(expect.arrayContaining(['--network', 'none']));
    });

    describe('a command that reads a configuration', () => {
        let cfgDir: string;
        let agents: string;
        let out: string;
        beforeEach(() => {
            cfgDir = path.join(work, 'scanent');
            agents = path.join(work, 'agents');
            out = path.join(cfgDir, 'out');
            fs.mkdirSync(cfgDir, { mode: 0o700 });
            fs.mkdirSync(agents);
            fs.writeFileSync(path.join(cfgDir, 'config.json'), '{}');
            fs.writeFileSync(path.join(cfgDir, 'scanent.env'), `# a comment\nSCANNER_SIGNING_KEY_FILE=${cfgDir}/signing-key.pem\nGITHUB_TOKEN=ghp_never_on_a_command_line\nNODE_EXTRA_CA_CERTS=${cfgDir}/ca.pem\nbad name_FILE=/x\n`);
            stub('docker');
        });
        const mountsAnswer = () => current.answer([['ro', agents], ['ro', cfgDir], ['rw', out], ['ro', `${cfgDir}/signing-key.pem`]]);

        it('asks the scanner for its mounts offline with the NAME_FILE paths only, then mounts each at its own path', () => {
            fs.writeFileSync(path.join(cfgDir, 'signing-key.pem'), 'k');
            const r = launch(['assess', '--config', 'scanent/config.json', '--continue-on-warn'], { STUB_MOUNTS: mountsAnswer() });
            expect(r.status).toBe(0);
            const [ask, real] = r.calls.filter((c) => c[1] === 'run');
            expect(ask).toEqual([
                'docker', ...HARDENED, '--user', `${uid}:${gid}`, '--network', 'none',
                '-e', `SCANNER_SIGNING_KEY_FILE=${cfgDir}/signing-key.pem`, '-e', `NODE_EXTRA_CA_CERTS=${cfgDir}/ca.pem`,
                '--mount', `type=bind,src=${cfgDir},dst=${cfgDir},readonly`,
                IMAGE, 'mounts', '--config', `${cfgDir}/config.json`, ...current.askTail,
            ]);
            expect(real).toEqual([
                'docker', ...HARDENED, '--user', `${uid}:${gid}`, '--env-file', `${cfgDir}/scanent.env`,
                '--mount', `type=bind,src=${agents},dst=${agents},readonly`,
                '--mount', `type=bind,src=${cfgDir},dst=${cfgDir},readonly`,
                '--mount', `type=bind,src=${out},dst=${out}`,
                '--mount', `type=bind,src=${cfgDir}/signing-key.pem,dst=${cfgDir}/signing-key.pem,readonly`,
                IMAGE, 'assess', '--config', `${cfgDir}/config.json`, '--continue-on-warn',
            ]);
            // A credential value is never on a command line: only the env file carries it.
            expect(fs.readFileSync(log, 'utf8')).not.toContain('ghp_never');
            // The writable folder was made, 0700.
            expect(fs.statSync(out).mode & 0o777).toBe(0o700);
        });

        it('passes --out to the mounts it asks for, and runs share, hosts and public-key with no network', () => {
            fs.writeFileSync(path.join(cfgDir, 'signing-key.pem'), 'k');
            const r = launch(['share', '--config', `${cfgDir}/config.json`, '--out', 'elsewhere'], { STUB_MOUNTS: mountsAnswer() });
            const [ask, real] = r.calls.filter((c) => c[1] === 'run');
            expect(ask.slice(-2)).toEqual(['--out', `${work}/elsewhere`]);
            expect(real).toEqual(expect.arrayContaining(['--network', 'none']));
            expect(real.slice(-5)).toEqual(['share', '--config', `${cfgDir}/config.json`, '--out', `${work}/elsewhere`]);
            fs.rmSync(log);
            const scan = launch(['scan', '--config', `${cfgDir}/config.json`], { STUB_MOUNTS: mountsAnswer() });
            expect(lastRun(scan)).not.toContain('--network');
        });

        it('refuses a configuration path this computer does not have, and a path that cannot be mounted', () => {
            const r = launch(['scan', '--config', `${cfgDir}/config.json`], { STUB_MOUNTS: current.answer([['ro', '/estate']]) });
            expect(r.status).toBe(4);
            expect(r.stderr).toContain('names /estate, which does not exist on this computer');
            expect(r.calls.filter((c) => c[1] === 'run')).toHaveLength(1);
            const comma = launch(['scan', '--config', `${cfgDir}/config.json`], { STUB_MOUNTS: current.answer([['ro', `${work}/a,b`]]) });
            expect(comma.status).toBe(4);
        });

        it('stops when the scanner cannot read the configuration, and runs nothing', () => {
            const r = launch(['doctor', '--config', `${cfgDir}/config.json`], { STUB_MOUNTS_EXIT: '4' });
            expect(r.status).toBe(4);
            expect(r.calls.filter((c) => c[1] === 'run')).toHaveLength(1);
        });

        it('takes another env file with --env-file, and none when there is none', () => {
            fs.writeFileSync(path.join(work, 'other.env'), 'X=1\n');
            const r = launch(['--env-file', 'other.env', 'hosts', '--config', `${cfgDir}/config.json`], { STUB_MOUNTS: current.answer([['ro', cfgDir]]) });
            expect(lastRun(r)).toEqual(expect.arrayContaining(['--env-file', `${work}/other.env`]));
            fs.rmSync(path.join(cfgDir, 'scanent.env'));
            fs.rmSync(log);
            const none = launch(['hosts', '--config', `${cfgDir}/config.json`], { STUB_MOUNTS: current.answer([['ro', cfgDir]]) });
            expect(lastRun(none)).not.toContain('--env-file');
        });

        it('wants --config', () => {
            expect(launch(['scan']).status).toBe(2);
        });
    });
});

(hasPwsh ? describe : describe.skip)('scanent.ps1 on Windows: a drive path and its path inside the Linux container', () => {
    const ps = (expr: string) => {
        const script = path.join(REPO, 'deploy/launcher/scanent.ps1');
        const r = spawnSync(PWSH, ['-NoProfile', '-NonInteractive', '-Command', `. '${script}'; ${expr}`], { encoding: 'utf8' });
        return { status: r.status, out: r.stdout.trim(), err: r.stderr };
    };

    it('maps C:\\ to /c/ and back, folders and spaces kept', () => {
        expect(ps(String.raw`ConvertTo-ContainerPath 'C:\Users\op\scanent'`).out).toBe('/c/Users/op/scanent');
        expect(ps(String.raw`ConvertTo-ContainerPath 'd:\agent code\x'`).out).toBe('/d/agent code/x');
        expect(ps(String.raw`ConvertTo-ContainerPath 'C:\'`).out).toBe('/c');
        expect(ps(`ConvertTo-HostPath '/c/Users/op/scanent' $true`).out).toBe(String.raw`C:\Users\op\scanent`);
        expect(ps(`ConvertTo-HostPath '/d' $true`).out).toBe('D:\\');
        // Away from Windows, a path is the same on both sides.
        expect(ps(`ConvertTo-ContainerPath '/home/op/x'`).out).toBe('/home/op/x');
        expect(ps(`ConvertTo-HostPath '/home/op/x' $false`).out).toBe('/home/op/x');
    });

    it('refuses a network path, and on Windows a configuration path that names no drive', () => {
        const unc = ps(String.raw`ConvertTo-ContainerPath '\\server\share\x'`);
        expect(unc.status).toBe(4);
        expect(unc.err).toContain('a network path cannot be mounted');
        const notDrive = ps(`ConvertTo-HostPath '/estate' $true`);
        expect(notDrive.status).toBe(4);
        expect(notDrive.err).toContain('on Windows a path is written /c/folder for C:\\folder');
    });
});

describe('scripts/build-launcher-zip.js', () => {
    interface Built {
        launcherEntries(o: { version: string; digest: string }): { prefix: string; entries: { name: string; content: Buffer; executable?: boolean }[] };
        BuildError: new (m: string) => Error;
        REPOSITORY: string;
    }
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const build = require(path.join(REPO, 'scripts/build-launcher-zip.js')) as Built;
    const DIGEST = 'sha256:' + 'b'.repeat(64);

    it('stamps the image by digest and the version into both scripts, LF for sh, CRLF for ps1, the sh executable', () => {
        const { prefix, entries } = build.launcherEntries({ version: '9.8.7', digest: DIGEST });
        expect(prefix).toBe('scanent-launcher-9.8.7');
        expect(entries.map((e) => e.name)).toEqual(['README.md', 'VERIFY.md', 'scanent.ps1', 'scanent.sh'].map((f) => `${prefix}/${f}`));
        const text = (f: string) => (entries.find((e) => e.name === `${prefix}/${f}`) as { content: Buffer }).content.toString('utf8');
        expect(text('scanent.sh')).toContain(`IMAGE='${build.REPOSITORY}@${DIGEST}'`);
        expect(text('scanent.sh')).toContain("VERSION='9.8.7'");
        expect(text('scanent.sh')).not.toContain('\r');
        expect(text('scanent.ps1')).toContain(`$Image = '${build.REPOSITORY}@${DIGEST}'\r\n`);
        expect(text('scanent.ps1').replace(/\r\n/g, '')).not.toContain('\n');
        for (const f of ['README.md', 'VERIFY.md']) {
            expect(text(f)).toContain('9.8.7');
            expect(text(f)).toContain(`${build.REPOSITORY}@${DIGEST}`);
            expect(text(f)).not.toMatch(/@(IMAGE|VERSION|DIGEST)@/);
        }
        expect(entries.filter((e) => e.executable === true).map((e) => e.name)).toEqual([`${prefix}/scanent.sh`]);
    });

    it('refuses a digest that is not one, or a tag, and a version that is not x.y.z', () => {
        expect(() => build.launcherEntries({ version: '1.2.3', digest: 'latest' })).toThrow(build.BuildError);
        expect(() => build.launcherEntries({ version: '1.2.3', digest: 'sha256:' + 'B'.repeat(64) })).toThrow(/64 lowercase hex/);
        expect(() => build.launcherEntries({ version: '1.2', digest: DIGEST })).toThrow(/x\.y\.z/);
    });

    it('writes the same bytes twice, and the stamped launcher checks the image with cosign once per digest', () => {
        execFileSync(process.execPath, [path.join(REPO, 'scripts/build-launcher-zip.js'), '--digest', DIGEST, '--out', path.join(work, 'a'), '--when', '2026-12-12T00:00:00Z']);
        execFileSync(process.execPath, [path.join(REPO, 'scripts/build-launcher-zip.js'), '--digest', DIGEST, '--out', path.join(work, 'b'), '--when', '2026-12-12T00:00:00Z']);
        const [zip] = fs.readdirSync(path.join(work, 'a'));
        expect(zip).toMatch(/^scanent-launcher-\d+\.\d+\.\d+\.zip$/);
        expect(fs.readFileSync(path.join(work, 'a', zip)).equals(fs.readFileSync(path.join(work, 'b', zip)))).toBe(true);
        const unpacked = path.join(work, 'u');
        execFileSync('python3', ['-I', '-m', 'zipfile', '-e', path.join(work, 'a', zip), unpacked]);
        const sh = path.join(unpacked, zip.replace(/\.zip$/, ''), 'scanent.sh');
        fs.chmodSync(sh, 0o755);
        stub('docker');
        fs.writeFileSync(path.join(bin, 'cosign'), `#!/bin/sh\n{ printf 'cosign\\n'; for a in "$@"; do printf '%s\\n' "$a"; done; printf -- '--END--\\n'; } >> "$STUB_LOG"\nexit \${COSIGN_EXIT:-0}\n`, { mode: 0o755 });
        const env = { PATH: bin, HOME: work, STUB_LOG: log };
        const first = spawnSync(path.join(bin, 'bash'), [sh, 'help'], { encoding: 'utf8', env });
        expect(first.status).toBe(0);
        // The runtime's `info` probe is left out: what is asserted is what checks and what runs.
        const calls = () => fs.readFileSync(log, 'utf8').split('--END--\n').filter(Boolean).map((c) => c.trim().split('\n')).filter((c) => c[1] !== 'info');
        expect(calls()[0]).toEqual([
            'cosign', 'verify', `${build.REPOSITORY}@${DIGEST}`,
            '--certificate-identity', `https://github.com/RodnaPamet/scanent/.github/workflows/release.yml@refs/tags/v${zip.replace(/^scanent-launcher-|\.zip$/g, '')}`,
            '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com',
        ]);
        expect(calls()[1].slice(-2)).toEqual([`${build.REPOSITORY}@${DIGEST}`, 'help']);
        expect(fs.existsSync(path.join(work, '.cache/scanent/verified', 'b'.repeat(64)))).toBe(true);
        // Checked once: the second run does not ask again.
        fs.rmSync(log);
        spawnSync(path.join(bin, 'bash'), [sh, 'help'], { encoding: 'utf8', env });
        expect(calls().map((c) => c[0])).toEqual(['docker']);
        // A signature that does not verify runs nothing.
        fs.rmSync(path.join(work, '.cache'), { recursive: true });
        fs.rmSync(log);
        const bad = spawnSync(path.join(bin, 'bash'), [sh, 'help'], { encoding: 'utf8', env: { ...env, COSIGN_EXIT: '1' } });
        expect(bad.status).toBe(1);
        expect(bad.stderr).toContain("signature did not verify; nothing was run");
        expect(calls().map((c) => c[0])).toEqual(['cosign']);
        // No cosign: said, and run.
        fs.rmSync(path.join(bin, 'cosign'));
        fs.rmSync(log);
        const none = spawnSync(path.join(bin, 'bash'), [sh, 'help'], { encoding: 'utf8', env });
        expect(none.status).toBe(0);
        expect(none.stderr).toContain('cosign is not installed, so the image was not checked here');
    });
});
