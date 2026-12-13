import { ENTRA_OBJECT_ID, GITHUB_APP_SLUG } from '../src/integrations-contract-rules';
import { KNOWN_AI_AGENT_APPS, KNOWN_AI_AGENT_APPS_VERSION, knownAiAgentAppOf } from '../src/known-ai-agent-apps';

describe('the list of applications a vendor publishes to run its AI (#133)', () => {
    it('has a reviewed date as its version', () => {
        expect(KNOWN_AI_AGENT_APPS_VERSION).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    });

    it('keys every entry on the vendor\'s own id, in that product\'s shape', () => {
        expect(KNOWN_AI_AGENT_APPS.length).toBeGreaterThan(0);
        for (const e of KNOWN_AI_AGENT_APPS) {
            if (e.provider === 'github') {
                expect([e.appId, /^[1-9][0-9]{0,19}$/.test(e.appId)]).toEqual([e.appId, true]);
                expect([e.appId, e.slug !== null && GITHUB_APP_SLUG.test(e.slug)]).toEqual([e.appId, true]);
                expect(e.record).toBe(`https://github.com/apps/${e.slug}`);
            } else {
                expect([e.appId, ENTRA_OBJECT_ID.test(e.appId)]).toEqual([e.appId, true]);
                expect(e.slug).toBeNull();
            }
        }
    });

    it('cites two public https pages for every entry, and names a vendor and a product', () => {
        for (const e of KNOWN_AI_AGENT_APPS) {
            for (const url of [e.record, e.vendorDoc]) {
                const u = new URL(url);
                expect([url, u.protocol, u.username, u.password, u.search]).toEqual([url, 'https:', '', '', '']);
            }
            for (const word of [e.vendor, e.product]) expect([word, /^[\x20-\x7e]{1,64}$/.test(word) && word.trim() === word]).toEqual([word, true]);
        }
    });

    it('lists each application once', () => {
        const keys = KNOWN_AI_AGENT_APPS.map((e) => `${e.provider}:${e.appId}`);
        expect(new Set(keys).size).toBe(keys.length);
        const slugs = KNOWN_AI_AGENT_APPS.filter((e) => e.slug !== null).map((e) => e.slug);
        expect(new Set(slugs).size).toBe(slugs.length);
    });

    it('is frozen, so no reader can change it', () => {
        expect(Object.isFrozen(KNOWN_AI_AGENT_APPS)).toBe(true);
        for (const e of KNOWN_AI_AGENT_APPS) expect(Object.isFrozen(e)).toBe(true);
    });

    it('matches a GitHub App only on its id AND its slug', () => {
        const e = KNOWN_AI_AGENT_APPS.find((x) => x.provider === 'github');
        if (e === undefined) throw new Error('the list holds a GitHub App');
        expect(knownAiAgentAppOf('github-integrations', e.appId, e.slug)).toEqual({ vendor: e.vendor, product: e.product });
        // The report carries the id as a number; a store of it, as a string.
        expect(knownAiAgentAppOf('github-integrations', Number(e.appId), e.slug)).toEqual({ vendor: e.vendor, product: e.product });
        expect(knownAiAgentAppOf('github-integrations', e.appId, 'someone-elses-app')).toBeNull();
        expect(knownAiAgentAppOf('github-integrations', '999999999', e.slug)).toBeNull();
        expect(knownAiAgentAppOf('github-integrations', e.appId, null)).toBeNull();
        expect(knownAiAgentAppOf('github-integrations', null, e.slug)).toBeNull();
    });

    it('never matches on a name, and never labels an Okta app', () => {
        for (const e of KNOWN_AI_AGENT_APPS) {
            expect(knownAiAgentAppOf('okta-integrations', e.appId, e.slug)).toBeNull();
            expect(knownAiAgentAppOf('github-integrations', e.slug, e.slug)).toBeNull();
            expect(knownAiAgentAppOf('entra-integrations', e.slug)).toBeNull();
        }
    });

    it('matches an Entra application id in any case, and only under Entra', () => {
        const guid = '00000000-0000-4000-8000-0000000000ab';
        const local = [...KNOWN_AI_AGENT_APPS];
        // An Entra entry is matched case-insensitively; with none listed, a GUID matches nothing.
        if (!local.some((x) => x.provider === 'entra')) {
            expect(knownAiAgentAppOf('entra-integrations', guid)).toBeNull();
            return;
        }
        const e = local.find((x) => x.provider === 'entra') as (typeof local)[number];
        expect(knownAiAgentAppOf('entra-integrations', e.appId.toUpperCase())).toEqual({ vendor: e.vendor, product: e.product });
        expect(knownAiAgentAppOf('github-integrations', e.appId, null)).toBeNull();
    });
});
