/**
 * The two Agent 365 sources over a fixture directory (#128).
 *
 *   1. ENTRA AGENT IDENTITIES: each enabled identity once, under the id the
 *      register and the `entra-sp` source use for a service principal; a
 *      disabled one counted and reported as nothing; no credential, owner or
 *      verdict; its name for the local files only; no link from a name.
 *   2. THE AGENT 365 CATALOGUE: a package that runs as an identity under that
 *      identity's id, one without under its own; the catalogue's owners never
 *      read; a refusal said in the words an operator acts on.
 *   3. READ-ONLY, by the request log: one token exchange each, then GETs of the
 *      one declared listing, paged.
 *   4. A read that stops is INCOMPLETE with the contract's reason: a refusal, a
 *      torn page, an item with no id, and more agents than a report may carry.
 *   5. Through the runner: one agent found through both, and a report that
 *      speaks `/6` only when one of the two is configured, or `/7` signed
 *      with both keys.
 */
import { generateKeyPairSync } from 'crypto';

import { HARNESS_CONTRACT_V4, HARNESS_CONTRACT_V6, HARNESS_CONTRACT_V7, MAX_AGENTS, verifyAndParseHarnessReport } from '@rodnapamet/scanent-contract/harness-contract';
import { modelSignsOf } from '@rodnapamet/scanent-contract/harness-findings';

import { parseScannerConfig } from '../src/config';
import { createSourceWire } from '../src/http';
import { jsonLineLog } from '../src/log';
import { buildReportBody, contractForKinds, rawPublicKeyHex, signReport } from '../src/report';
import { loadSigningKey, runScan } from '../src/scan';
import { isDeclaredRequest } from '../src/scanner-surface';
import { AGENT365_REFUSED, agent365Source } from '../src/sources/agent365';
import { entraAgentIdentitySource } from '../src/sources/entra-agent-identities';
import type { SourceRead } from '../src/source';
import {
    AGENT_IDENTITY_OBJECT_ID,
    AGENT_PACKAGE_WITHOUT_IDENTITY,
    AZURE_CLIENT_ID,
    AZURE_CLIENT_SECRET_VALUE,
    createSourceFakes,
    DISABLED_AGENT_IDENTITY_OBJECT_ID,
    ENTRA_DIRECTORY_ID,
    graphFixture,
    INGEST,
    type Fakes,
} from './helpers/agent-harness-source-fakes';

const ASOF = new Date('2026-12-13T03:00:00.000Z');
const IDENTITY = `entra:sp:${AGENT_IDENTITY_OBJECT_ID}`;
const PACKAGE_ONLY = `m365:package:${AGENT_PACKAGE_WITHOUT_IDENTITY}`;
/** The catalogue owner the fixture lists: never read, so never anywhere. */
const CATALOGUE_OWNER = '7d1b0000-0000-4000-8000-00000000c0de';

const opts = { directoryId: ENTRA_DIRECTORY_ID, clientId: AZURE_CLIENT_ID, clientSecret: AZURE_CLIENT_SECRET_VALUE };

async function readWith(kind: 'agent365' | 'entra-agent-id', fakes: Fakes): Promise<SourceRead> {
    const wire = createSourceWire({ fetchImpl: fakes.fetchImpl, deadline: ASOF.getTime() + 60_000, now: () => ASOF.getTime() });
    const source = kind === 'agent365' ? agent365Source(opts) : entraAgentIdentitySource(opts);
    return source.read({ asOf: ASOF, deadline: Number.MAX_SAFE_INTEGER, now: Date.now, ...wire });
}

/** A fixture directory whose two listings are the ones given. */
const directoryWith = (over: { agentPackages?: unknown[][]; agentIdentities?: unknown[][] }) => createSourceFakes({ graph: { ...graphFixture(), ...over } });

describe('1. Entra agent identities', () => {
    it('each enabled identity once, under the service-principal id; the disabled one counted and reported as nothing', async () => {
        const result = await readWith('entra-agent-id', createSourceFakes());
        expect(result).toMatchObject({ kind: 'entra-agent-id', status: 'COMPLETE', rows: 2 });
        expect(result.observations.map((o) => o.discoveredId)).toEqual([IDENTITY]);
        expect(JSON.stringify(result)).not.toContain(DISABLED_AGENT_IDENTITY_OBJECT_ID);
    });

    it('no credential, no owner and no verdict; its name and a summary for the local files', async () => {
        const [identity] = (await readWith('entra-agent-id', createSourceFakes())).observations;
        expect(identity).toMatchObject({ owner: null, credentials: [], verdicts: [], observedName: 'Expense helper' });
        expect(identity.observedSummary).toBe(
            'Entra agent identity, made from an agent identity blueprint: an AI agent signs in as it. It holds no secret of its own; its permissions are not read.',
        );
    });

    it('a name the register would give it links nothing: the register links through its own record', async () => {
        const fakes = directoryWith({
            agentIdentities: [[{ id: AGENT_IDENTITY_OBJECT_ID, displayName: 'Inflect: Expense helper (agt_expense)', accountEnabled: true }]],
        });
        const [identity] = (await readWith('entra-agent-id', fakes)).observations;
        expect(identity).not.toHaveProperty('registeredAgentId');
        expect(identity.observedSummary).toContain('whose blueprint the directory did not name');
        const body = buildReportBody({ scanId: 's1', asOf: ASOF, scannerAgentId: 'agt' }, [await readWith('entra-agent-id', fakes)]);
        expect(body.agents.map((a) => [a.discoveredId, a.registeredAgentId])).toEqual([[IDENTITY, null]]);
    });

    it('an identity listed twice is one agent', async () => {
        const one = { id: AGENT_IDENTITY_OBJECT_ID, displayName: 'Expense helper', accountEnabled: true };
        const result = await readWith('entra-agent-id', directoryWith({ agentIdentities: [[one], [one]] }));
        expect(result).toMatchObject({ status: 'COMPLETE', rows: 2 });
        expect(result.observations).toHaveLength(1);
    });
});

describe('2. the Agent 365 catalogue', () => {
    it('a package that runs as an identity is reported under it; one with none under its own id', async () => {
        const result = await readWith('agent365', createSourceFakes());
        expect(result).toMatchObject({ kind: 'agent365', status: 'COMPLETE', rows: 2 });
        expect(result.observations.map((o) => o.discoveredId)).toEqual([IDENTITY, PACKAGE_ONLY]);
        for (const o of result.observations) expect(o).toMatchObject({ owner: null, credentials: [], verdicts: [] });
    });

    it('its name and what the entry says are local; the catalogue\'s owners are never read', async () => {
        const result = await readWith('agent365', createSourceFakes());
        const [custom, external] = result.observations;
        expect(custom.observedName).toBe('Expense helper');
        expect(custom.observedSummary).toBe(
            'Agent 365 catalogue: an agent built for this tenant, published by Contoso. Deployed to some people. It runs as an Entra agent identity.',
        );
        expect(external.observedSummary).toBe(
            "Agent 365 catalogue: another publisher's agent, published by Fabrikam. Deployed to nobody. Blocked by an administrator. It names no Entra agent identity.",
        );
        expect(JSON.stringify(result)).not.toContain(CATALOGUE_OWNER);
    });

    it('two packages that run as one identity are one agent', async () => {
        const pkg = (id: string) => ({ id, displayName: id, type: 'custom', agentIdentityId: AGENT_IDENTITY_OBJECT_ID });
        const result = await readWith('agent365', directoryWith({ agentPackages: [[pkg('P_one'), pkg('P_two')]] }));
        expect(result).toMatchObject({ status: 'COMPLETE', rows: 2 });
        expect(result.observations.map((o) => o.discoveredId)).toEqual([IDENTITY]);
    });

    it('an identity id that is not a GUID is not trusted as one: the package keeps its own id', async () => {
        const result = await readWith('agent365', directoryWith({ agentPackages: [[{ id: 'P_odd', agentIdentityId: 'not-a-guid' }]] }));
        expect(result.observations.map((o) => o.discoveredId)).toEqual(['m365:package:P_odd']);
    });

    it.each([
        ['a refusal: no licence, or no permission', 403, 'AUTH_FAILED', AGENT365_REFUSED],
        ['an unauthenticated token', 401, 'AUTH_FAILED', null],
    ])('%s is AUTH_FAILED (%s)', async (_label, status, reason, detail) => {
        const fakes = createSourceFakes();
        fakes.override = (r) => (r.path === '/v1.0/copilot/admin/catalog/packages' ? { status, body: { error: { code: 'Forbidden' } } } : undefined);
        const result = await readWith('agent365', fakes);
        expect(result).toMatchObject({ status: 'INCOMPLETE', reason });
        if (detail !== null) expect(result.detail).toBe(detail);
        else expect(result.detail).not.toBe(AGENT365_REFUSED);
    });

    it('a refusal of the catalogue leaves the agent identities to be read in full', async () => {
        const fakes = createSourceFakes();
        fakes.override = (r) => (r.path === '/v1.0/copilot/admin/catalog/packages' ? { status: 403 } : undefined);
        expect((await readWith('agent365', fakes)).status).toBe('INCOMPLETE');
        expect((await readWith('entra-agent-id', fakes)).status).toBe('COMPLETE');
    });
});

describe('3. read-only, by the request log', () => {
    it.each([
        ['entra-agent-id', '/beta/servicePrincipals/microsoft.graph.agentIdentity'],
        ['agent365', '/v1.0/copilot/admin/catalog/packages'],
    ] as const)('%s: one token exchange, then GETs of its one listing, page by page', async (kind, path) => {
        const fakes = createSourceFakes();
        expect((await readWith(kind, fakes)).status).toBe('COMPLETE');
        const [token, ...reads] = fakes.log;
        expect(token).toMatchObject({ method: 'POST', host: 'login.microsoftonline.com', path: `/${ENTRA_DIRECTORY_ID}/oauth2/v2.0/token` });
        expect(reads.map((r) => `${r.method} ${r.host}${r.path}`)).toEqual([`GET graph.microsoft.com${path}`, `GET graph.microsoft.com${path}`]);
        for (const r of fakes.log) expect(isDeclaredRequest(r.method, `https://${r.host}${r.path}`)).toBe(true);
    });

    it('the identity listing asks for the five members it reads, and the largest page', async () => {
        const fakes = createSourceFakes();
        await readWith('entra-agent-id', fakes);
        const first = decodeURIComponent(fakes.log[1].query);
        expect(first).toContain('$select=id,displayName,agentIdentityBlueprintId,createdByAppId,accountEnabled');
        expect(first).toContain('$top=100');
    });
});

describe('4. a read that stops is incomplete, never "none"', () => {
    it.each([
        ['an answer that is not the listing', { status: 200, body: { hello: 'world' } }],
        ['a 200 whose value is not a list', { status: 200, body: { value: 'nope' } }],
    ])('%s is a torn listing', async (_label, answer) => {
        for (const [kind, path] of [
            ['agent365', '/v1.0/copilot/admin/catalog/packages'],
            ['entra-agent-id', '/beta/servicePrincipals/microsoft.graph.agentIdentity'],
        ] as const) {
            const fakes = createSourceFakes();
            fakes.override = (r) => (r.path === path ? answer : undefined);
            const result = await readWith(kind, fakes);
            expect([kind, result.status, result.observations]).toEqual([kind, 'INCOMPLETE', []]);
            expect(['PAGINATION_TORN', 'UNPARSEABLE']).toContain(result.reason);
        }
    });

    it('an item with no usable id stops the read, rather than being dropped', async () => {
        const identities = await readWith('entra-agent-id', directoryWith({ agentIdentities: [[{ displayName: 'No id', accountEnabled: true }]] }));
        expect(identities).toMatchObject({ status: 'INCOMPLETE', reason: 'PAGINATION_TORN' });
        const packages = await readWith('agent365', directoryWith({ agentPackages: [[{ id: 'has spaces', displayName: 'Bad id' }]] }));
        expect(packages).toMatchObject({ status: 'INCOMPLETE', reason: 'PAGINATION_TORN' });
    });

    it('a second page that is refused after a good first one keeps what was read, and is incomplete', async () => {
        const fakes = createSourceFakes();
        fakes.override = (r) => (r.path === '/v1.0/copilot/admin/catalog/packages' && r.query.includes('skiptoken') ? { status: 503 } : undefined);
        const result = await readWith('agent365', fakes);
        expect(result.status).toBe('INCOMPLETE');
        expect(result.observations.map((o) => o.discoveredId)).toEqual([IDENTITY]);
    });

    it('more agents than one report may carry is BYTE_CAP, not a quiet truncation', async () => {
        const many = Array.from({ length: MAX_AGENTS + 1 }, (_, i) => ({
            id: `a${i.toString(16).padStart(7, '0')}-0000-4000-8000-000000000128`,
            accountEnabled: true,
        }));
        const result = await readWith('entra-agent-id', directoryWith({ agentIdentities: [many] }));
        expect(result).toMatchObject({ status: 'INCOMPLETE', reason: 'BYTE_CAP' });
        expect(result.observations).toHaveLength(MAX_AGENTS);
    });
});

describe('5. through the runner', () => {
    const config = (kinds: readonly string[]) =>
        parseScannerConfig({
            estate: 'contoso',
            scanner: { agentId: 'agt_scanner_contoso', signingKeyEnv: 'SCANNER_SIGNING_KEY' },
            inflect: { baseUrl: INGEST, tenantSlug: 'contoso', apiKeyEnv: 'INFLECT_INGEST_KEY' },
            schedule: { everyHours: 24 },
            sources: kinds.map((kind) => ({ kind, directoryId: ENTRA_DIRECTORY_ID, clientId: AZURE_CLIENT_ID, clientSecretEnv: 'ENTRA_CLIENT_SECRET' })),
        });
    const scan = async (kinds: readonly string[], pem: string) =>
        runScan({
            config: config(kinds),
            env: { SCANNER_SIGNING_KEY: pem, INFLECT_INGEST_KEY: 'iflk_fake-ingest-key-128', ENTRA_CLIENT_SECRET: AZURE_CLIENT_SECRET_VALUE },
            log: jsonLineLog(() => undefined),
            fetchImpl: createSourceFakes().fetchImpl,
            now: () => ASOF.getTime(),
        });

    it('one agent found through both, a package with no identity on its own, in a /6 report the ingest verifies', async () => {
        const { privateKey, publicKey } = generateKeyPairSync('ed25519');
        const { raw, body } = await scan(['agent365', 'entra-agent-id'], privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());
        expect(body.contract).toBe(HARNESS_CONTRACT_V6);
        expect(verifyAndParseHarnessReport(raw, [rawPublicKeyHex(publicKey)])).toMatchObject({ ok: true, complete: true });
        expect(body.agents.map((a) => [a.discoveredId, a.discoveredVia])).toEqual([
            [IDENTITY, ['agent365', 'entra-agent-id']],
            [PACKAGE_ONLY, ['agent365']],
        ]);
        // Each is held to be an agent: the directory lists it as one.
        for (const agent of body.agents) expect(modelSignsOf({ ...agent, models: agent.models ?? null })).toEqual(['LISTED_AS_AN_AGENT']);
        // What stays local stays local.
        for (const local of ['Expense helper', 'Travel booker', 'Contoso', 'Fabrikam', CATALOGUE_OWNER]) expect(raw).not.toContain(local);
    });

    it('a report holding neither kind speaks /4, so a reader that knows only /4 still reads it', () => {
        expect(contractForKinds(['entra-sp', 'vault'])).toBe(HARNESS_CONTRACT_V4);
        expect(contractForKinds(['entra-sp', 'entra-agent-id'])).toBe(HARNESS_CONTRACT_V6);
        expect(contractForKinds(['agent365'])).toBe(HARNESS_CONTRACT_V6);
    });

    it('signed with both keys, the same body is /7', async () => {
        const ed = generateKeyPairSync('ed25519');
        const ml = generateKeyPairSync('ml-dsa-65');
        const { body } = await scan(['entra-agent-id'], ed.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());
        const keys = { ...loadSigningKey(ed.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()), mlDsa65: ml.privateKey };
        const raw = signReport(body, keys);
        expect(JSON.parse(raw).contract).toBe(HARNESS_CONTRACT_V7);
        const mlHex = (ml.publicKey.export({ format: 'jwk' }) as { pub?: string }).pub;
        expect(mlHex).toBeDefined();
        const trusted = { ed25519: rawPublicKeyHex(ed.publicKey), mlDsa65: Buffer.from(mlHex as string, 'base64url').toString('hex') };
        expect(verifyAndParseHarnessReport(raw, [trusted])).toMatchObject({ ok: true, suite: 'ed25519+ml-dsa-65' });
    });
});
