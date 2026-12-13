/**
 * The access pack: `init --draft` before any access exists, the grant and
 * removal scripts it writes, and `init --returned` after the grants.
 *
 * The scripts are run here, under Bash (and PowerShell, where `pwsh` is
 * installed: on CI it always is), against stand-ins for `az`, `gcloud` and
 * `curl` placed first on PATH. Each stand-in logs its arguments and answers
 * as the real tool would for the calls the scripts make. What is proved:
 * without `--apply` no changing call is made; with it, exactly the expected
 * calls are; the removal script undoes what the record names; and no secret
 * reaches standard output, standard error or a command line.
 */
import { spawnSync } from 'child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

import { main } from '../src/cli';
import { ACCESS_GUIDE } from '../src/init/access-guide';
import { azureGroupsOf, renderAccessPack, renderRequestsMarkdown } from '../src/init/access-pack';
import { InitError, parseInitAnswers, type InitAnswers } from '../src/init/answers';
import { applyReturned, parseReturnedValues, pendingValuesOf, planDraft, PENDING_CLIENT_ID } from '../src/init/draft';
import { GCP_READ_ROLE, gcpServiceAccountName, graphRolesFor, KEY_VAULT_READER_ROLE, OKTA_READ_ROLE, psq, shq } from '../src/init/grant-scripts';
import { planInit } from '../src/init/plan';
import { AGENT365_REQUIRED_ROLE } from '../src/sources/agent365';
import { ENTRA_REQUIRED_ROLE } from '../src/sources/entra';
import { ENTRA_AGENT_IDENTITY_REQUIRED_ROLE } from '../src/sources/entra-agent-identities';
import { ENTRA_INTEGRATIONS_REQUIRED_ROLES, ENTRA_SIGN_IN_ROLE } from '../src/sources/entra-integrations';

const REPO = resolve(__dirname, '../../..');
const DIRECTORY = '11111111-2222-4333-8444-555555555555';
const NEW_APP = '0a0b0c0d-0000-4000-8000-00000000a001';
/** Stand-in secrets, built at run time so that no credential-shaped literal is in this file. */
const PASSWORD = ['stub', 'Pw', 'Q9x'.repeat(8)].join('-');
const OKTA_ADMIN = ['00', 'Zz9'.repeat(14)].join('');

/** The example estate's answers, with every client id left out: what scoping knows. */
function draftAnswers(): InitAnswers {
    const raw = JSON.parse(readFileSync(join(REPO, 'deploy/examples/everything.answers.json'), 'utf8')) as { sources: Record<string, unknown>[] };
    for (const s of raw.sources) delete s.clientId;
    return parseInitAnswers(raw);
}

let dir: string;
let err: string[];
beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'scanent-pack-'));
    err = [];
    jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
    jest.spyOn(process.stderr, 'write').mockImplementation((chunk) => (err.push(String(chunk)), true));
});
afterEach(() => {
    jest.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
});

describe('1. the grant data is the source readers\' own', () => {
    it('asks Graph for exactly the roles the Entra sources check for, and AuditLog only for sign-in activity', () => {
        expect(graphRolesFor({ entraSp: true, entraIntegrations: false, signInActivity: false })).toEqual([ENTRA_REQUIRED_ROLE]);
        expect(graphRolesFor({ entraSp: true, entraIntegrations: true, signInActivity: false })).toEqual([...new Set([ENTRA_REQUIRED_ROLE, ...ENTRA_INTEGRATIONS_REQUIRED_ROLES])]);
        expect(graphRolesFor({ entraSp: false, entraIntegrations: true, signInActivity: true })).toEqual([...ENTRA_INTEGRATIONS_REQUIRED_ROLES, ENTRA_SIGN_IN_ROLE]);
        expect(graphRolesFor({ entraSp: false, entraIntegrations: false, signInActivity: true })).toEqual([]);
        // The Agent 365 sources (#128) ask for their own role each, and only when configured.
        expect(graphRolesFor({ entraSp: true, entraIntegrations: false, signInActivity: false, agent365: true, entraAgentIdentities: true })).toEqual([
            ENTRA_REQUIRED_ROLE,
            ENTRA_AGENT_IDENTITY_REQUIRED_ROLE,
            AGENT365_REQUIRED_ROLE,
        ]);
    });

    it('names a secret several sources share once, in the line that says to put it in each', () => {
        // The example's Entra and the two Agent 365 sources read with one application, under one variable.
        const markdown = renderRequestsMarkdown(planInit(parseInitAnswers(JSON.parse(readFileSync(join(REPO, 'deploy/examples/everything.answers.json'), 'utf8')))).config);
        const line = markdown.split('\n').find((l) => l.includes('The same secret serves')) ?? '';
        expect(line).toBe('- The same secret serves `ENTRA_CLIENT_SECRET`, `ENTRA_INTEGRATIONS_CLIENT_SECRET`, `AZURE_CLIENT_SECRET`: put it in each.');
    });

    it('names in each script the role the access guide names, and no other', () => {
        expect(ACCESS_GUIDE['gcp-sa'].grant).toContain(GCP_READ_ROLE);
        expect(ACCESS_GUIDE.vault.grant).toContain(KEY_VAULT_READER_ROLE);
        expect(OKTA_READ_ROLE).toBe('READ_ONLY_ADMIN');
        expect(ACCESS_GUIDE['okta-app'].grant).toContain('Read-only Administrator');
    });

    it('quotes a value for each shell so that it stays one word', () => {
        const nasty = "a'b $(touch x) `y` $z";
        expect(spawnSync('bash', ['-c', `printf '%s' ${shq(nasty)}`]).stdout.toString()).toBe(nasty);
        expect(psq("it's")).toBe("'it''s'");
    });

    it('cuts a service account name to Google\'s 30 characters, never ending on a hyphen', () => {
        expect(gcpServiceAccountName('acme-prod')).toBe('scanent-acme-prod');
        const long = gcpServiceAccountName('a-very-long-estate-name-that-goes-on');
        expect(long.length).toBeLessThanOrEqual(30);
        expect(long).toMatch(/^[a-z]([-a-z0-9]*[a-z0-9])$/);
    });
});

describe('2. a draft', () => {
    it('leaves each pending client id to one Azure group, and writes no configuration', () => {
        const draft = planDraft(draftAnswers());
        expect(draft.pending.map((p) => [p.kind, p.group])).toEqual([
            ['entra-sp', 'azure'],
            ['vault', 'azure'],
            ['agent365', 'azure'],
            ['entra-agent-id', 'azure'],
            ['entra-integrations', 'azure'],
        ]);
        const names = draft.pack.map((f) => f.name);
        expect(names[0]).toBe('README.md');
        expect(names.at(-1)).toBe('firewall-hosts.txt');
        for (const prefix of ['azure', 'gcp', 'okta']) {
            for (const suffix of ['-request.md', '-grant.sh', '-grant.ps1', '-remove.sh', '-remove.ps1']) expect(names).toContain(`${prefix}${suffix}`);
        }
        for (const manual of ['github', 'langsmith', 'mcp', 'code']) {
            expect(names).toContain(`${manual}-request.md`);
            expect(names).not.toContain(`${manual}-grant.sh`);
        }
        // The placeholder only checks the rules; it is in no file.
        for (const f of draft.pack) expect(f.content).not.toContain(PENDING_CLIENT_ID);
    });

    it('scripts only a group whose application does not exist yet', () => {
        const answers = draftAnswers();
        (answers.sources[0] as Record<string, unknown>).clientId = NEW_APP;
        const draft = planDraft(answers);
        // The entra-sp source names an application: its request asks for the grant on it, and nothing is scripted for it.
        expect(draft.pending.map((p) => p.group)).toEqual(['azure-2', 'azure-2', 'azure-2', 'azure-2']);
        const first = draft.pack.find((f) => f.name === 'azure-request.md');
        expect(first?.content).toContain(`the existing app registration whose application (client) id is ${NEW_APP}`);
        expect(draft.pack.some((f) => f.name === 'azure-grant.sh')).toBe(false);
        expect(draft.pack.some((f) => f.name === 'azure-2-grant.sh')).toBe(true);
    });

    it('groups by directory and by application', () => {
        const groups = azureGroupsOf([
            { index: 0, kind: 'entra-sp', directory: DIRECTORY, clientId: null },
            { index: 1, kind: 'vault', directory: 'contoso.onmicrosoft.com', clientId: null },
            { index: 2, kind: 'entra-integrations', directory: DIRECTORY.toUpperCase(), clientId: null },
        ]);
        expect(groups.map((g) => [g.prefix, g.sources])).toEqual([
            ['azure', [0, 2]],
            ['azure-2', [1]],
        ]);
    });

    it('lists every host the configuration reaches, for the firewall', () => {
        const draft = planDraft(draftAnswers());
        const firewall = draft.pack.find((f) => f.name === 'firewall-hosts.txt')?.content ?? '';
        for (const host of ['graph.microsoft.com:443', 'login.microsoftonline.com:443', 'acme-agents.vault.azure.net:443', 'acme.okta.com:443', 'api.github.com:443', 'iam.googleapis.com:443']) {
            expect(firewall.split('\n')).toContain(host);
        }
    });

    it('still refuses what the configuration refuses', () => {
        const answers = draftAnswers();
        (answers.sources[0] as Record<string, unknown>).directoryId = 'not-a-guid';
        expect(() => planDraft(answers)).toThrow(InitError);
    });

    it('writes every Bash script so that it parses', () => {
        for (const f of planDraft(draftAnswers()).pack.filter((p) => p.name.endsWith('.sh'))) {
            const r = spawnSync('bash', ['-n'], { input: f.content });
            expect([f.name, r.status, r.stderr.toString()]).toEqual([f.name, 0, '']);
        }
    });

    it('writes every PowerShell script so that it parses (where pwsh is installed; always on CI)', () => {
        const scripts = planDraft(draftAnswers()).pack.filter((p) => p.name.endsWith('.ps1'));
        expect(scripts.length).toBeGreaterThan(0);
        const probe = spawnSync('pwsh', ['-NoProfile', '-Command', '1'], { encoding: 'utf8' });
        if (probe.status !== 0 && process.env.CI === undefined) return;
        // PowerShell's own parser, over the text: nothing in the script runs.
        const parse =
            '$e = $null; $null = [System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$null, [ref]$e); ' +
            '$e | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }';
        for (const f of scripts) {
            const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', parse], { input: f.content, encoding: 'utf8' });
            expect([f.name, r.status, r.stdout.trim(), r.stderr]).toEqual([f.name, 0, '', '']);
        }
    });
});

describe('3. the returned values', () => {
    const returned = (pack = 'azure', directoryId = DIRECTORY) => parseReturnedValues({ returned: 'scanent-returned/1', kind: 'azure', pack, directoryId, clientId: NEW_APP }, 'test');

    it('fill each pending client id of their group, after which the answers plan', () => {
        const filled = applyReturned(draftAnswers(), [returned()]);
        expect(pendingValuesOf(filled)).toEqual([]);
        const plan = planInit(filled);
        expect(plan.config.sources.filter((s) => 'clientId' in s).map((s) => (s as { clientId: string }).clientId)).toEqual([NEW_APP, NEW_APP, NEW_APP, NEW_APP, NEW_APP]);
    });

    it('are refused from another directory, for a group with nothing pending, or when one is missing', () => {
        expect(() => applyReturned(draftAnswers(), [returned('azure', '99999999-2222-4333-8444-555555555555')])).toThrow(/different directory/);
        expect(() => applyReturned(draftAnswers(), [returned('azure-2')])).toThrow(/no value of these answers waits for it/);
        expect(() => applyReturned(draftAnswers(), [])).toThrow(/still pending/);
    });

    it('carry ids only: anything else is refused', () => {
        expect(() => parseReturnedValues({ returned: 'scanent-returned/1', kind: 'azure', pack: 'azure', directoryId: DIRECTORY, clientId: NEW_APP, secret: PASSWORD }, 'x')).toThrow(InitError);
        expect(() => parseReturnedValues({ returned: 'scanent-returned/1', kind: 'azure', pack: 'azure', directoryId: DIRECTORY, clientId: PASSWORD }, 'x')).toThrow(InitError);
    });
});

describe('4. the command', () => {
    it('init --draft writes the answers and the pack, 0600 in 0700 directories, and no configuration', async () => {
        const answers = join(dir, 'draft.json');
        writeFileSync(answers, JSON.stringify(draftAnswers()));
        const setup = join(dir, 'setup');
        expect(await main(['init', '--draft', '--answers', answers, '--dir', setup], {})).toBe(0);
        expect(existsSync(join(setup, 'config.json'))).toBe(false);
        expect(existsSync(join(setup, 'signing-key.pem'))).toBe(false);
        expect(statSync(join(setup, 'access')).mode & 0o777).toBe(0o700);
        for (const name of readdirSync(join(setup, 'access'))) expect([name, statSync(join(setup, 'access', name)).mode & 0o777]).toEqual([name, 0o600]);
        // A second draft is refused without --force, and with it a stale file of the pack goes, a grant's record stays.
        expect(await main(['init', '--draft', '--answers', answers, '--dir', setup], {})).toBe(2);
        writeFileSync(join(setup, 'access', 'azure-9-grant.sh'), 'stale');
        writeFileSync(join(setup, 'access', 'azure-grant-record.json'), '{}');
        expect(await main(['init', '--draft', '--answers', answers, '--dir', setup, '--force'], {})).toBe(0);
        expect(existsSync(join(setup, 'access', 'azure-9-grant.sh'))).toBe(false);
        expect(existsSync(join(setup, 'access', 'azure-grant-record.json'))).toBe(true);
    });

    it('init without the pending ids is refused, and says which file carries them', async () => {
        const answers = join(dir, 'draft.json');
        writeFileSync(answers, JSON.stringify(draftAnswers()));
        expect(await main(['init', '--answers', answers, '--dir', join(dir, 'setup')], {})).toBe(4);
        expect(err.join('')).toContain('pass --returned access/azure-returned-values.json');
    });

    it('init --returned writes the configuration with the ids the grant returned', async () => {
        const answers = join(dir, 'draft.json');
        writeFileSync(answers, JSON.stringify(draftAnswers()));
        const back = join(dir, 'azure-returned-values.json');
        writeFileSync(back, JSON.stringify({ returned: 'scanent-returned/1', kind: 'azure', pack: 'azure', directoryId: DIRECTORY, clientId: NEW_APP }));
        const setup = join(dir, 'setup');
        expect(await main(['init', '--answers', answers, '--returned', back, '--dir', setup, '--no-keygen'], {})).toBe(0);
        const config = JSON.parse(readFileSync(join(setup, 'config.json'), 'utf8')) as { sources: { clientId?: string }[] };
        expect(config.sources.filter((s) => s.clientId !== undefined).map((s) => s.clientId)).toEqual([NEW_APP, NEW_APP, NEW_APP, NEW_APP, NEW_APP]);
    });

    it('refuses --returned with --draft, or without --answers', async () => {
        expect(await main(['init', '--draft', '--returned', 'x.json', '--dir', join(dir, 's')], {})).toBe(2);
        expect(await main(['init', '--returned', 'x.json', '--dir', join(dir, 's')], {})).toBe(2);
    });
});

describe('5. the published request templates', () => {
    it('are the pack\'s requests for the example estate (npm run docs:access-requests)', () => {
        const raw = JSON.parse(readFileSync(join(REPO, 'deploy/examples/everything.answers.json'), 'utf8'));
        expect(readFileSync(join(REPO, 'docs/engagement/access-request-templates.md'), 'utf8')).toBe(renderRequestsMarkdown(planInit(parseInitAnswers(raw)).config));
    });

    it('include the integrations sources, and no longer forbid what the integrations source needs', () => {
        const text = readFileSync(join(REPO, 'docs/engagement/access-request-templates.md'), 'utf8');
        expect(text).toContain('Directory.Read.All');
        expect(text).toContain('Administration: Read-only, Webhooks: Read-only');
        expect(text).not.toMatch(/Any `?Directory\.\*`? permission/);
    });
});

// ───────────────────────────── the scripts, run against stand-ins ─────────────────────────────

/** A directory of stand-ins, first on PATH, each logging its arguments one call per line. */
function standIns(root: string, extraEnv: Record<string, string> = {}): { env: NodeJS.ProcessEnv; log: () => string[] } {
    const bin = join(root, 'bin');
    mkdirSync(bin);
    const log = join(root, 'calls.log');
    const tool = (name: string, body: string) => {
        writeFileSync(join(bin, name), `#!/usr/bin/env bash\nprintf '%s\\n' "${name} $*" >> "$STUB_LOG"\nargs="$*"\n${body}\n`);
        chmodSync(join(bin, name), 0o755);
    };
    tool(
        'az',
        `case "$args" in
  "account show"*) echo "$STUB_TENANT" ;;
  "ad app list"*) echo "\${STUB_EXISTING_APP:-}" ;;
  "ad app create"*) echo "$STUB_NEW_APP" ;;
  "ad sp list"*) echo "" ;;
  "ad sp create"*) echo "sp-0001" ;;
  "ad sp show"*) echo "role-$(printf '%s' "$args" | sed -n "s/.*value=='\\([A-Za-z.]*\\)'.*/\\1/p")" ;;
  "ad app permission"*) ;;
  "keyvault show"*"--query id"*) echo "/subscriptions/s1/resourceGroups/r1/providers/Microsoft.KeyVault/vaults/acme-agents" ;;
  "keyvault show"*) echo "\${STUB_RBAC:-true}" ;;
  "role assignment create"*) echo "/subscriptions/s1/providers/Microsoft.Authorization/roleAssignments/ra-1" ;;
  "ad app credential reset"*) echo "$STUB_PASSWORD" ;;
  *) ;;
esac`,
    );
    tool(
        'gcloud',
        `case "$args" in
  "iam service-accounts describe"*) exit 1 ;;
  "iam service-accounts keys create"*) out=$(printf '%s' "$args" | awk '{print $5}'); printf '{"private_key_id":"key-0001","private_key":"%s"}' "$STUB_PASSWORD" > "$out" ;;
  *) ;;
esac`,
    );
    tool(
        'curl',
        `cfg=$(cat)
case "$cfg" in *"SSWS $STUB_OKTA_TOKEN"*) ;; *) echo "no token on stdin" >&2; exit 9 ;; esac
case "$args" in
  *"-X GET"*) printf '{"errorCode":"E0000007"}\\n404' ;;
  *"-X POST"*"/roles"*) echo '{"id":"ra-okta-1"}' ;;
  *"-X POST"*"/api/v1/users?activate=true"*) echo '{"id":"00u-new"}' ;;
  *) echo '{}' ;;
esac`,
    );
    return {
        env: {
            PATH: `${bin}:${process.env.PATH ?? ''}`,
            HOME: root,
            STUB_LOG: log,
            STUB_TENANT: DIRECTORY,
            STUB_NEW_APP: NEW_APP,
            STUB_PASSWORD: PASSWORD,
            STUB_OKTA_TOKEN: OKTA_ADMIN,
            ...extraEnv,
        },
        log: () => (existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : []),
    };
}

const CHANGES = /^(az (ad app create|ad sp create|ad app permission (add|admin-consent)|role assignment (create|delete)|keyvault (set-policy|delete-policy)|ad app credential reset|ad app delete)|gcloud (services enable|iam service-accounts (create|delete|keys (create|delete))|projects (add|remove)-iam-policy-binding))/;

const shells: { name: string; run: (script: string, args: string[], cwd: string, env: NodeJS.ProcessEnv) => { status: number | null; out: string } }[] = [
    {
        name: 'bash',
        run: (script, args, cwd, env) => {
            const r = spawnSync('bash', [script, ...args], { cwd, env, encoding: 'utf8' });
            return { status: r.status, out: `${r.stdout}${r.stderr}` };
        },
    },
];
const pwsh = spawnSync('pwsh', ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.Major'], { encoding: 'utf8' });
if (pwsh.status === 0) {
    shells.push({
        name: 'pwsh',
        run: (script, args, cwd, env) => {
            const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-File', script.replace(/\.sh$/, '.ps1'), ...args], { cwd, env, encoding: 'utf8' });
            return { status: r.status, out: `${r.stdout}${r.stderr}` };
        },
    });
} else if (process.env.CI !== undefined) {
    it('has PowerShell on CI, so that the PowerShell scripts are run there', () => {
        expect(pwsh.status).toBe(0);
    });
}

/** The PowerShell spelling of a Bash flag. */
const flag = (shell: string, bashFlag: string) => (shell === 'bash' ? bashFlag : { '--apply': '-Apply', '--secret-out': '-SecretOut', '--key-out': '-KeyOut', '--email': '-Email' }[bashFlag] ?? bashFlag);

describe.each(shells)('6. the scripts, under $name', ({ name, run }) => {
    function packIn(root: string): string {
        const access = join(root, 'access');
        mkdirSync(access);
        for (const f of planDraft(draftAnswers()).pack) writeFileSync(join(access, f.name), f.content);
        return access;
    }

    it('Azure: changes nothing without --apply', () => {
        const access = packIn(dir);
        const stub = standIns(dir);
        const r = run(join(access, 'azure-grant.sh'), [], access, stub.env);
        expect(r.status).toBe(0);
        expect(stub.log().filter((c) => CHANGES.test(c))).toEqual([]);
        expect(r.out).toContain('would run');
        expect(existsSync(join(access, 'azure-grant-record.json'))).toBe(false);
    });

    it('Azure: with --apply makes exactly the grants, writes the secret only to its file, and returns ids only', () => {
        const access = packIn(dir);
        const stub = standIns(dir);
        const r = run(join(access, 'azure-grant.sh'), [flag(name, '--apply'), flag(name, '--secret-out'), 'secret.txt'], access, stub.env);
        expect([r.status, r.out]).toEqual([0, expect.any(String)]);
        expect(stub.log().filter((c) => CHANGES.test(c)).map((c) => c.split(' --')[0])).toEqual([
            'az ad app create',
            'az ad sp create',
            'az ad app permission add',
            'az ad app permission add',
            'az ad app permission add',
            'az ad app permission add',
            'az ad app permission add',
            'az ad app permission admin-consent',
            'az role assignment create',
            'az ad app credential reset',
        ]);
        expect(stub.log().filter((c) => c.startsWith('az ad app permission add')).map((c) => c.match(/role-[A-Za-z.]+=Role/)?.[0])).toEqual([
            'role-Application.Read.All=Role',
            'role-Directory.Read.All=Role',
            'role-AuditLog.Read.All=Role',
            'role-AgentIdentity.Read.All=Role',
            'role-CopilotPackages.Read.All=Role',
        ]);
        expect(stub.log().find((c) => c.startsWith('az role assignment create'))).toContain(`--role ${KEY_VAULT_READER_ROLE}`);
        expect(readFileSync(join(access, 'secret.txt'), 'utf8').trim()).toBe(PASSWORD);
        expect(statSync(join(access, 'secret.txt')).mode & 0o077).toBe(0);
        expect(r.out).not.toContain(PASSWORD);
        const back = parseReturnedValues(JSON.parse(readFileSync(join(access, 'azure-returned-values.json'), 'utf8')), 'returned');
        expect(back).toEqual({ returned: 'scanent-returned/1', kind: 'azure', pack: 'azure', directoryId: DIRECTORY, clientId: NEW_APP });
        expect(JSON.stringify(back)).not.toContain(PASSWORD);
        // ... and the removal undoes what the record names, after planning first.
        const before = stub.log().length;
        expect(run(join(access, 'azure-remove.sh'), [], access, stub.env).status).toBe(0);
        expect(stub.log().slice(before).filter((c) => CHANGES.test(c))).toEqual([]);
        const granted = stub.log().filter((c) => CHANGES.test(c)).length;
        expect(run(join(access, 'azure-remove.sh'), [flag(name, '--apply')], access, stub.env).status).toBe(0);
        expect(stub.log().filter((c) => CHANGES.test(c)).slice(granted).map((c) => c.split(' --')[0])).toEqual(['az role assignment delete', 'az ad app delete']);
        expect(stub.log().find((c) => c.startsWith('az ad app delete'))).toContain(NEW_APP);
    });

    it('Azure: refuses a directory other than the one the request names', () => {
        const access = packIn(dir);
        const stub = standIns(dir, { STUB_TENANT: '99999999-2222-4333-8444-555555555555' });
        const r = run(join(access, 'azure-grant.sh'), [flag(name, '--apply')], access, stub.env);
        expect(r.status).not.toBe(0);
        expect(stub.log().filter((c) => CHANGES.test(c))).toEqual([]);
    });

    it('Azure: an access-policy vault gets List on secrets and certificates, and its removal takes the policy away', () => {
        const access = packIn(dir);
        const stub = standIns(dir, { STUB_RBAC: 'false' });
        expect(run(join(access, 'azure-grant.sh'), [flag(name, '--apply')], access, stub.env).status).toBe(0);
        const policy = stub.log().find((c) => c.startsWith('az keyvault set-policy'));
        expect(policy).toContain('--secret-permissions list --certificate-permissions list');
        expect(stub.log().some((c) => c.startsWith('az role assignment create'))).toBe(false);
        expect(run(join(access, 'azure-remove.sh'), [flag(name, '--apply')], access, stub.env).status).toBe(0);
        expect(stub.log().find((c) => c.startsWith('az keyvault delete-policy'))).toContain('--name acme-agents');
    });

    it('Google Cloud: plans, then grants the one role on each project and keeps the key out of the output', () => {
        const access = packIn(dir);
        const stub = standIns(dir);
        expect(run(join(access, 'gcp-grant.sh'), [], access, stub.env).status).toBe(0);
        expect(stub.log().filter((c) => CHANGES.test(c))).toEqual([]);
        const r = run(join(access, 'gcp-grant.sh'), [flag(name, '--apply'), flag(name, '--key-out'), 'key.json'], access, stub.env);
        expect(r.status).toBe(0);
        expect(stub.log().filter((c) => CHANGES.test(c)).map((c) => c.split(' --')[0])).toEqual([
            'gcloud services enable cloudresourcemanager.googleapis.com',
            'gcloud iam service-accounts create scanent-acme-prod',
            'gcloud projects add-iam-policy-binding acme-prod-204',
            'gcloud iam service-accounts keys create key.json',
        ]);
        expect(stub.log().find((c) => c.startsWith('gcloud projects add-iam-policy-binding'))).toContain(`--role ${GCP_READ_ROLE}`);
        expect(r.out).not.toContain(PASSWORD);
        expect(JSON.parse(readFileSync(join(access, 'gcp-grant-record.json'), 'utf8'))).toMatchObject({ kind: 'gcp', serviceAccount: 'scanent-acme-prod@acme-prod-204.iam.gserviceaccount.com', projects: ['acme-prod-204'], keyIds: ['key-0001'] });
        expect(run(join(access, 'gcp-remove.sh'), [flag(name, '--apply')], access, stub.env).status).toBe(0);
        expect(stub.log().filter((c) => CHANGES.test(c)).slice(4).map((c) => c.split(' --')[0])).toEqual([
            'gcloud iam service-accounts keys delete key-0001',
            'gcloud projects remove-iam-policy-binding acme-prod-204',
            'gcloud iam service-accounts delete scanent-acme-prod@acme-prod-204.iam.gserviceaccount.com',
        ]);
    });

    // PowerShell talks to Okta itself (Invoke-RestMethod), which no stand-in on PATH intercepts: given a
    // token it would reach the org's real host, even to plan. So only Bash is run with one; PowerShell
    // is run only where it refuses before any request (the next test).
    (name === 'bash' ? it : it.skip)('Okta: never puts the administrator\'s token on a command line or in the output', () => {
        const access = packIn(dir);
        const stub = standIns(dir, { OKTA_ADMIN_TOKEN: OKTA_ADMIN });
        const r = run(join(access, 'okta-grant.sh'), [flag(name, '--email'), 'scanent-reader@acme.example', flag(name, '--apply')], access, stub.env);
        {
            expect(r.status).toBe(0);
            // A request body spans lines, so the log is split per curl call, not per line.
            const calls = stub.log().join('\n').split(/\n(?=curl )/);
            const changes = calls.filter((c) => / -X (POST|DELETE) /.test(c));
            expect(changes).toEqual([expect.stringMatching(/-X POST [\s\S]*\/api\/v1\/users\?activate=true$/), expect.stringMatching(/-X POST [\s\S]*\/api\/v1\/users\/00u-new\/roles$/)]);
            expect(changes[1]).toMatch(new RegExp(`"type":\\s*"${OKTA_READ_ROLE}"`));
            expect(stub.log().join('\n')).not.toContain(OKTA_ADMIN);
            expect(JSON.parse(readFileSync(join(access, 'okta-grant-record.json'), 'utf8'))).toMatchObject({ kind: 'okta', userId: '00u-new', roleAssignmentId: 'ra-okta-1' });
        }
        expect(r.out).not.toContain(OKTA_ADMIN);
    });

    it('Okta: refuses to run without the administrator\'s token in the environment', () => {
        const access = packIn(dir);
        const stub = standIns(dir);
        expect(run(join(access, 'okta-grant.sh'), [flag(name, '--email'), 'a@acme.example'], access, stub.env).status).not.toBe(0);
        expect(stub.log()).toEqual([]);
    });
});

describe('7. the pack names no secret and no person', () => {
    it('holds nothing that looks like a credential', () => {
        const pack = renderAccessPack(planInit(parseInitAnswers(JSON.parse(readFileSync(join(REPO, 'deploy/examples/everything.answers.json'), 'utf8')))).config, []);
        for (const f of pack) expect([f.name, /(gh[pousr]_|xox[bp]-|AKIA|-----BEGIN)/.test(f.content)]).toEqual([f.name, false]);
    });
});
