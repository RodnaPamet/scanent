/**
 * The doctor's write checks (#19): Okta, Azure Key Vault and Google Cloud.
 *
 *   1. Each judge, on its own: what reads only, what writes, and what it
 *      cannot tell. Unknown is never read as read-only.
 *   2. Google's permission test on the wire: one fixed question, and an answer
 *      to any other question is refused. A scan holds a wire that refuses it.
 *   3. Through `doctor`, against the fake estate: a credential that can write
 *      is a WARN naming what it holds, and a check that cannot answer is NOT
 *      OBSERVABLE with its reason, never a failed source.
 */
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import { runDoctor } from '../src/doctor/run';
import type { DoctorReport } from '../src/doctor/types';
import { createSourceWire, GCP_WRITE_PERMISSIONS, NO_PERMISSION_TEST, type FetchLike } from '../src/http';
import { SourceReadError, type SourceContext } from '../src/source';
import { azureActionCovers, judgeKeyVaultWrite, keyVaultWriteObservation, tokenObjectId } from '../src/sources/azure-key-vault';
import { gcpWriteObservation } from '../src/sources/gcp-service-accounts';
import { classifyOktaRoles } from '../src/sources/okta-roles';
import { AZURE_APP_OBJECT_ID, ARM, ARM_ACCESS_TOKEN_VALUE, KEY_VAULT_READER_PERMISSIONS, OKTA_ORG, VAULT_RESOURCE_ID } from './helpers/agent-harness-source-fakes';
import { createDoctorWorld, fullEstateConfig, fullEstateEnv, type DoctorWorld } from './helpers/doctor-world';

const NOW = Date.parse('2026-10-19T03:00:00.000Z');
const OKTA_HOST = new URL(OKTA_ORG).host;
const ARM_HOST = new URL(ARM).host;

describe('1. the judges', () => {
    describe('Okta: the roles of the token user', () => {
        const role = (type: string) => ({ id: `ra-${type}`, type, status: 'ACTIVE', assignmentType: 'USER' });

        it('Read-only and Report Administrator read only', () => {
            expect(classifyOktaRoles([role('READ_ONLY_ADMIN')])).toEqual({ state: 'READ_ONLY', detail: "the token's user holds READ_ONLY_ADMIN only" });
            expect(classifyOktaRoles([role('REPORT_ADMIN'), role('READ_ONLY_ADMIN')])).toMatchObject({ state: 'READ_ONLY' });
        });

        it('any standard role that writes is WRITE, named, whatever else is held', () => {
            expect(classifyOktaRoles([role('READ_ONLY_ADMIN'), role('SUPER_ADMIN'), role('APP_ADMIN'), role('CUSTOM')])).toMatchObject({
                state: 'WRITE',
                names: ['APP_ADMIN', 'SUPER_ADMIN'],
            });
        });

        it('a custom or unknown role is not guessed to read only', () => {
            expect(classifyOktaRoles([role('READ_ONLY_ADMIN'), role('CUSTOM')])).toMatchObject({ state: 'NOT_OBSERVABLE', verify: expect.stringContaining('CUSTOM') });
            expect(classifyOktaRoles([{ id: 'x' }])).toMatchObject({ state: 'NOT_OBSERVABLE', verify: expect.stringContaining('UNKNOWN') });
            expect(classifyOktaRoles([role('A_ROLE_OKTA_ADDS_LATER')])).toMatchObject({ state: 'NOT_OBSERVABLE' });
        });

        it('no role, or no role list, says nothing', () => {
            expect(classifyOktaRoles([])).toMatchObject({ state: 'NOT_OBSERVABLE' });
            expect(classifyOktaRoles({ errorCode: 'E0000006' })).toMatchObject({ state: 'NOT_OBSERVABLE' });
        });
    });

    describe('Azure Key Vault: the vault and the application\'s permissions on it', () => {
        const rbac = { properties: { enableRbacAuthorization: true } };
        const entry = (e: Partial<Record<'actions' | 'notActions' | 'dataActions' | 'notDataActions', string[]>>) => ({ value: [{ actions: [], notActions: [], dataActions: [], notDataActions: [], ...e }] });

        it('the action patterns: `*` is any run of characters, and case is ignored', () => {
            expect(azureActionCovers('*', 'Microsoft.KeyVault/vaults/write')).toBe(true);
            expect(azureActionCovers('Microsoft.KeyVault/vaults/*', 'Microsoft.KeyVault/vaults/secrets/setSecret/action')).toBe(true);
            expect(azureActionCovers('microsoft.keyvault/VAULTS/write', 'Microsoft.KeyVault/vaults/write')).toBe(true);
            expect(azureActionCovers('Microsoft.KeyVault/vaults/*/read', 'Microsoft.KeyVault/vaults/write')).toBe(false);
            expect(azureActionCovers('Microsoft.Resources/deployments/*', 'Microsoft.KeyVault/vaults/write')).toBe(false);
            // A dot is a dot, not any character.
            expect(azureActionCovers('Microsoft.KeyVault/vaults/write', 'MicrosoftXKeyVault/vaults/write')).toBe(false);
        });

        it('Key Vault Reader reads only: its deployment and support actions are not writes to the vault', () => {
            expect(judgeKeyVaultWrite(rbac, KEY_VAULT_READER_PERMISSIONS, null)).toEqual({ readOnly: true });
        });

        it('Owner, Key Vault Administrator and a role that may assign roles each write, by name', () => {
            expect(judgeKeyVaultWrite(rbac, entry({ actions: ['*'] }), null)).toEqual({
                write: ['Microsoft.Authorization/roleAssignments/write', 'Microsoft.KeyVault/vaults/accessPolicies/write', 'Microsoft.KeyVault/vaults/delete', 'Microsoft.KeyVault/vaults/write'],
            });
            expect(judgeKeyVaultWrite(rbac, entry({ dataActions: ['Microsoft.KeyVault/vaults/*'] }), null)).toMatchObject({
                write: expect.arrayContaining(['Microsoft.KeyVault/vaults/secrets/setSecret/action', 'Microsoft.KeyVault/vaults/keys/create/action']),
            });
            expect(judgeKeyVaultWrite(rbac, entry({ actions: ['Microsoft.Authorization/roleAssignments/*'] }), null)).toEqual({ write: ['Microsoft.Authorization/roleAssignments/write'] });
        });

        it('an exclusion takes its action back, within the same assignment only', () => {
            expect(judgeKeyVaultWrite(rbac, entry({ actions: ['*'], notActions: ['Microsoft.KeyVault/*', 'Microsoft.Authorization/*'] }), null)).toEqual({ readOnly: true });
            const two = { value: [entry({ actions: ['*'], notActions: ['*'] }).value[0], entry({ actions: ['Microsoft.KeyVault/vaults/write'] }).value[0]] };
            expect(judgeKeyVaultWrite(rbac, two, null)).toEqual({ write: ['Microsoft.KeyVault/vaults/write'] });
        });

        it('on an access-policy vault, data-plane RBAC grants nothing, and the application\'s own policy decides', () => {
            const policies = (list: unknown[]) => ({ properties: { enableRbacAuthorization: false, accessPolicies: list } });
            const mine = (perms: Record<string, string[]>) => ({ tenantId: 't', objectId: AZURE_APP_OBJECT_ID.toUpperCase(), permissions: perms });
            expect(judgeKeyVaultWrite(policies([mine({ secrets: ['List'], certificates: ['List', 'Get'] })]), entry({ dataActions: ['*'] }), AZURE_APP_OBJECT_ID)).toEqual({ readOnly: true });
            expect(judgeKeyVaultWrite(policies([mine({ secrets: ['List', 'Set'], keys: ['Purge'] })]), KEY_VAULT_READER_PERMISSIONS, AZURE_APP_OBJECT_ID)).toEqual({
                write: ['access policy keys/purge', 'access policy secrets/set'],
            });
        });

        it('a policy naming another object may be a group the application is in: not read-only', () => {
            const props = { properties: { enableRbacAuthorization: false, accessPolicies: [{ objectId: 'aaaaaaaa-0000-4000-8000-000000000000', permissions: { secrets: ['Get'] } }] } };
            expect(judgeKeyVaultWrite(props, KEY_VAULT_READER_PERMISSIONS, AZURE_APP_OBJECT_ID)).toMatchObject({ unknown: expect.stringContaining('group') });
        });

        it('what cannot be read is never read-only, and a write still wins', () => {
            expect(judgeKeyVaultWrite(rbac, { value: 'nope' }, null)).toMatchObject({ unknown: expect.any(String) });
            expect(judgeKeyVaultWrite({ properties: { enableRbacAuthorization: 'yes' } }, KEY_VAULT_READER_PERMISSIONS, null)).toMatchObject({ unknown: expect.any(String) });
            expect(judgeKeyVaultWrite({ properties: { enableRbacAuthorization: false } }, KEY_VAULT_READER_PERMISSIONS, AZURE_APP_OBJECT_ID)).toMatchObject({ unknown: expect.any(String) });
            expect(judgeKeyVaultWrite({ properties: { enableRbacAuthorization: false, accessPolicies: [] } }, KEY_VAULT_READER_PERMISSIONS, null)).toMatchObject({ unknown: expect.any(String) });
            expect(judgeKeyVaultWrite({}, entry({ actions: ['*'] }), null)).toMatchObject({ write: expect.arrayContaining(['Microsoft.KeyVault/vaults/write']) });
        });

        it('the object id is read from the token the application was issued, and nothing else is', () => {
            expect(tokenObjectId(ARM_ACCESS_TOKEN_VALUE)).toBe(AZURE_APP_OBJECT_ID);
            expect(tokenObjectId('not-a-jwt')).toBeNull();
            expect(tokenObjectId(`e30.${Buffer.from('{"oid":"not a guid"}').toString('base64url')}.s`)).toBeNull();
        });

        it('a configuration with no resource id reads nothing and says so', async () => {
            const ctx = { tokens: { clientCredentials: () => Promise.reject(new Error('no exchange')) } } as unknown as SourceContext;
            await expect(
                keyVaultWriteObservation(ctx, { vaultUrls: ['https://a.vault.azure.net'], directoryTenantId: 't', clientId: 'c', clientSecret: 's', principalTag: 'p', ownerTag: 'o' }, 1),
            ).resolves.toMatchObject({ state: 'NOT_OBSERVABLE', verify: expect.stringContaining('vaultResourceIds') });
        });
    });

    describe('Google Cloud: the permission test, project by project', () => {
        const ctxWith = (answer: (project: string) => Promise<readonly string[]>) => ({ permissions: { gcpProjectWritePermissions: answer } }) as unknown as SourceContext;

        it('none held on every project is READ_ONLY', async () => {
            await expect(gcpWriteObservation(ctxWith(async () => []), ['acme-a1', 'acme-b2'], 't')).resolves.toEqual({
                state: 'READ_ONLY',
                detail: `the service account holds none of the ${GCP_WRITE_PERMISSIONS.length} write permissions tested, on 2 projects`,
            });
        });

        it('one held anywhere is WRITE, even when another project did not answer', async () => {
            const answer = async (project: string) => {
                if (project === 'acme-b2') throw new SourceReadError('AUTH_FAILED', 'refused', 403);
                return ['iam.serviceAccountKeys.create'];
            };
            await expect(gcpWriteObservation(ctxWith(answer), ['acme-a1', 'acme-b2'], 't')).resolves.toMatchObject({ state: 'WRITE', names: ['iam.serviceAccountKeys.create'] });
        });

        it('a refused test is NOT_OBSERVABLE, naming the likely cause', async () => {
            const refused = async () => {
                throw new SourceReadError('AUTH_FAILED', 'refused', 403);
            };
            await expect(gcpWriteObservation(ctxWith(refused), ['acme-a1'], 't')).resolves.toMatchObject({
                state: 'NOT_OBSERVABLE',
                verify: expect.stringContaining('Cloud Resource Manager API'),
            });
        });
    });
});

describe('2. the permission test on the wire', () => {
    function wireAnswering(body: unknown, status = 200) {
        const seen: { url: string; init: RequestInit }[] = [];
        const fetchImpl: FetchLike = async (url, init) => {
            seen.push({ url, init });
            return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
        };
        return { wire: createSourceWire({ fetchImpl, deadline: NOW + 60_000, now: () => NOW }).permissions, seen };
    }

    it('asks one fixed question, at one fixed place, without following a redirect', async () => {
        const { wire, seen } = wireAnswering({ permissions: ['iam.serviceAccounts.actAs'] });
        await expect(wire.gcpProjectWritePermissions('acme-prod-1', 'tok')).resolves.toEqual(['iam.serviceAccounts.actAs']);
        expect(seen).toHaveLength(1);
        expect(seen[0].url).toBe('https://cloudresourcemanager.googleapis.com/v1/projects/acme-prod-1:testIamPermissions');
        expect(seen[0].init).toMatchObject({ method: 'POST', redirect: 'error', body: JSON.stringify({ permissions: [...GCP_WRITE_PERMISSIONS] }) });
    });

    it('an identity holding none of them gets an empty object, which is none', async () => {
        await expect(wireAnswering({}).wire.gcpProjectWritePermissions('acme-prod-1', 'tok')).resolves.toEqual([]);
    });

    it('refuses an answer to another question, a malformed answer, a project that is not a project id, and a refusal', async () => {
        await expect(wireAnswering({ permissions: ['storage.buckets.delete'] }).wire.gcpProjectWritePermissions('acme-prod-1', 't')).rejects.toMatchObject({ reason: 'PAGINATION_TORN' });
        await expect(wireAnswering({ permissions: 'all' }).wire.gcpProjectWritePermissions('acme-prod-1', 't')).rejects.toMatchObject({ reason: 'PAGINATION_TORN' });
        await expect(wireAnswering([]).wire.gcpProjectWritePermissions('acme-prod-1', 't')).rejects.toMatchObject({ reason: 'PAGINATION_TORN' });
        const { wire, seen } = wireAnswering({});
        await expect(wire.gcpProjectWritePermissions('../../v1/organizations/1', 't')).rejects.toMatchObject({ reason: 'UNPARSEABLE' });
        expect(seen).toHaveLength(0);
        await expect(wireAnswering({ error: {} }, 403).wire.gcpProjectWritePermissions('acme-prod-1', 't')).rejects.toMatchObject({ reason: 'AUTH_FAILED', status: 403 });
    });

    it('a scan holds a wire that refuses it, without a request', async () => {
        await expect(NO_PERMISSION_TEST.gcpProjectWritePermissions('acme-prod-1', 't')).rejects.toThrow('a scan does not test permissions');
    });
});

describe('3. through doctor', () => {
    let dir: string;
    let configPath: string;
    beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), 'scanent-write-checks-'));
        mkdirSync(join(dir, 'out'), { mode: 0o700 });
        configPath = join(dir, 'config.json');
        writeFileSync(configPath, JSON.stringify(fullEstateConfig(join(dir, 'out'))), { mode: 0o600 });
        chmodSync(configPath, 0o600);
    });
    afterEach(() => rmSync(dir, { recursive: true, force: true }));

    const doctor = (world: DoctorWorld): Promise<DoctorReport> =>
        runDoctor({ configPath, env: fullEstateEnv(), fetchImpl: world.fetchImpl, resolveHost: async () => ['93.184.216.34'], now: () => NOW, nodeVersion: 'v24.1.0', uid: 1000 });
    const writeCheck = (report: DoctorReport, scope: string) => report.checks.find((c) => c.scope === scope && c.id === 'write.absent');
    const readPermitted = (report: DoctorReport, scope: string) => report.checks.find((c) => c.scope === scope && c.id === 'read.permitted')?.status;

    it('a fixture estate with read-only credentials passes all three, each naming what it saw', async () => {
        const report = await doctor(createDoctorWorld());
        expect(writeCheck(report, 'okta-app')).toMatchObject({ status: 'PASS', detail: "the token's user holds READ_ONLY_ADMIN only" });
        expect(writeCheck(report, 'vault')).toMatchObject({ status: 'PASS', detail: 'the application holds no write action on the 1 vault read' });
        expect(writeCheck(report, 'gcp-sa')).toMatchObject({ status: 'PASS' });
    });

    it('credentials that can write are WARNs naming what they hold, and the reads still pass', async () => {
        const world = createDoctorWorld();
        world.override = (req) => {
            if (req.host === OKTA_HOST && /^\/api\/v1\/users\/[^/]+\/roles$/.test(req.path)) return { status: 200, body: [{ id: 'r', type: 'SUPER_ADMIN' }] };
            if (req.host === ARM_HOST && req.path.endsWith('/providers/Microsoft.Authorization/permissions')) {
                return { status: 200, body: { value: [{ actions: ['*'], notActions: [], dataActions: [], notDataActions: [] }] } };
            }
            if (req.host === 'cloudresourcemanager.googleapis.com') return { status: 200, body: { permissions: ['resourcemanager.projects.setIamPolicy'] } };
            return undefined;
        };
        const report = await doctor(world);
        expect(writeCheck(report, 'okta-app')).toMatchObject({ status: 'WARN', detail: expect.stringContaining('SUPER_ADMIN') });
        expect(writeCheck(report, 'vault')).toMatchObject({ status: 'WARN', detail: expect.stringContaining('Microsoft.KeyVault/vaults/write') });
        expect(writeCheck(report, 'gcp-sa')).toMatchObject({ status: 'WARN', detail: expect.stringContaining('resourcemanager.projects.setIamPolicy') });
        for (const scope of ['okta-app', 'vault', 'gcp-sa']) expect(readPermitted(report, scope)).toBe('PASS');
    });

    it('a write check that is refused is NOT OBSERVABLE with the refusal, and never fails the source', async () => {
        const world = createDoctorWorld();
        world.override = (req) => {
            if (req.host === OKTA_HOST && req.path.endsWith('/roles')) return { status: 403, body: { errorCode: 'E0000006' } };
            if (req.host === ARM_HOST) return { status: 403, body: { error: { code: 'AuthorizationFailed' } } };
            if (req.host === 'cloudresourcemanager.googleapis.com') return { status: 403, body: { error: { status: 'PERMISSION_DENIED', reason: 'SERVICE_DISABLED' } } };
            return undefined;
        };
        const report = await doctor(world);
        expect(writeCheck(report, 'okta-app')).toMatchObject({ status: 'SKIPPED', cause: 'NOT_OBSERVABLE', detail: expect.stringContaining('HTTP 403') });
        expect(writeCheck(report, 'vault')).toMatchObject({ status: 'SKIPPED', cause: 'NOT_OBSERVABLE', detail: expect.stringContaining('HTTP 403') });
        expect(writeCheck(report, 'gcp-sa')).toMatchObject({ status: 'SKIPPED', cause: 'NOT_OBSERVABLE', detail: expect.stringContaining('Cloud Resource Manager API') });
        for (const scope of ['okta-app', 'vault', 'gcp-sa']) expect(readPermitted(report, scope)).toBe('PASS');
        expect(report.checks.filter((c) => c.status === 'FAIL').map((c) => `${c.scope} ${c.id} ${c.detail}`)).toEqual([]);
    });

    it('reads ARM twice per vault named, and a scan never reaches ARM or the permission test', async () => {
        const world = createDoctorWorld();
        await doctor(world);
        const arm = world.log.filter((r) => r.host === ARM_HOST);
        expect(arm.map((r) => `${r.method} ${r.path}`).sort()).toEqual([`GET ${VAULT_RESOURCE_ID}`, `GET ${VAULT_RESOURCE_ID}/providers/Microsoft.Authorization/permissions`]);
        expect(world.log.filter((r) => r.host === 'cloudresourcemanager.googleapis.com').map((r) => r.method)).toEqual(['POST']);
    });
});
