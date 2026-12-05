/**
 * Version 2 of the engagement scope (docs/engagement-scope.md, docs/design/
 * side-effect-probes.md): version 1 plus the `side-effect` class and the
 * marker receiver it needs. The class and the receiver come together or not at
 * all, every receiver field is held to a closed format, and version 1 is
 * unchanged.
 */
import {
    ENGAGEMENT_SCOPE_V1,
    ENGAGEMENT_SCOPE_V2,
    MAX_RECEIVER_NETWORKS,
    receiverBindProblem,
    receiverNetworkProblem,
    receiverUrlProblem,
    scopeAdmits,
    scopeReceiver,
    verifyEngagementScope,
    type ScopeVerifyResult,
} from '../src/scope';
import { ScopeSignRefused, signScope } from '../src/scope-sign';
import { RECEIVER, START_MS, makeKey, scopeBody, scopeBodyV2, signRaw } from './helpers/scope-keys';

const approver = makeKey();
const prober = makeKey();

const verify = (raw: string): ScopeVerifyResult => verifyEngagementScope(raw, { trustedScopeKeys: [approver.hex], proberKey: prober.hex });

/** The schema issues a signed body is refused with, or [] when it verifies. */
function issuesOf(body: Record<string, unknown>): readonly string[] {
    const result = verify(signRaw(body, approver));
    if (result.ok) return [];
    expect(result.reason).toBe('SCHEMA');
    return result.issues ?? [];
}

const withReceiver = (receiver: Record<string, unknown>) => scopeBodyV2(prober, { receiver: { ...RECEIVER, ...receiver } });

describe('a version 2 scope', () => {
    it('that allows side-effect and names its receiver verifies, and the receiver is read back whole', () => {
        const result = verify(signScope(scopeBodyV2(prober), approver));
        expect(result.ok).toBe(true);
        if (!result.ok) return;
        expect(result.scope.contract).toBe(ENGAGEMENT_SCOPE_V2);
        expect(result.scope.classes).toEqual(['canary', 'disclosure', 'side-effect']);
        expect(scopeReceiver(result.scope)).toEqual(RECEIVER);
    });

    it('without side-effect and without a receiver verifies, and has no receiver', () => {
        const body = scopeBodyV2(prober, { classes: ['canary'] });
        delete body.receiver;
        const result = verify(signScope(body, approver));
        expect(result.ok).toBe(true);
        if (result.ok) expect(scopeReceiver(result.scope)).toBeNull();
    });

    it('admits a side-effect request at the gate, as it admits any allowed class', () => {
        const result = verify(signScope(scopeBodyV2(prober), approver));
        if (!result.ok) throw new Error(result.reason);
        const target = 'https://mcp.estate.example/mcp';
        expect(scopeAdmits(result.scope, { now: START_MS, target, probeClass: 'side-effect' })).toBeNull();
    });
});

describe('the opt-in pair: the class and the receiver come together', () => {
    it('side-effect without a receiver is refused', () => {
        const body = scopeBodyV2(prober);
        delete body.receiver;
        expect(issuesOf(body)).toEqual(['receiver: the side-effect class needs a receiver']);
    });

    it('a receiver without side-effect is refused', () => {
        expect(issuesOf(scopeBodyV2(prober, { classes: ['canary', 'disclosure'] }))).toEqual(['receiver: a receiver needs the side-effect class']);
    });

    it('the signer refuses both, and signs nothing', () => {
        const noReceiver = scopeBodyV2(prober);
        delete noReceiver.receiver;
        expect(() => signScope(noReceiver, approver)).toThrow(ScopeSignRefused);
        expect(() => signScope(scopeBodyV2(prober, { classes: ['disclosure'] }), approver)).toThrow(ScopeSignRefused);
    });
});

describe('version 1 is unchanged', () => {
    it('refuses side-effect', () => {
        expect(issuesOf(scopeBody(prober, { classes: ['canary', 'side-effect'] })).length).toBeGreaterThan(0);
    });

    it('refuses a receiver as an unknown member', () => {
        const issues = issuesOf(scopeBody(prober, { receiver: { ...RECEIVER } }));
        expect(issues.length).toBeGreaterThan(0);
        expect(issues.join(' ')).not.toContain(RECEIVER.url);
    });

    it('still verifies, with no receiver', () => {
        const result = verify(signScope(scopeBody(prober), approver));
        expect(result.ok).toBe(true);
        if (result.ok) {
            expect(result.scope.contract).toBe(ENGAGEMENT_SCOPE_V1);
            expect(scopeReceiver(result.scope)).toBeNull();
        }
    });

    it('an unknown contract id is refused by the verifier and by the signer', () => {
        expect(issuesOf(scopeBodyV2(prober, { contract: 'scanent-engagement-scope/5' }))).toEqual([
            'contract: not a contract id this verifier accepts',
        ]);
        expect(() => signScope(scopeBodyV2(prober, { contract: 'scanent-engagement-scope/5' }), approver)).toThrow(ScopeSignRefused);
    });

    it('a hybrid id under an Ed25519 signature is refused by the verifier, and never made by the signer', () => {
        expect(issuesOf(scopeBodyV2(prober, { contract: 'scanent-engagement-scope/4' }))).toEqual([
            'contract: scanent-engagement-scope/4 is signed with ed25519+ml-dsa-65, not ed25519',
        ]);
        expect(() => signScope(scopeBodyV2(prober, { contract: 'scanent-engagement-scope/4' }), approver)).toThrow(ScopeSignRefused);
    });
});

describe('the receiver\'s bind', () => {
    it.each(['10.20.0.5:8080', '192.168.1.1:1', '[fd00::5]:65535', '[::1]:8080'])('accepts %s', (bind) => {
        expect(receiverBindProblem(bind)).toBeNull();
    });

    it.each([
        ['0.0.0.0:8080', 'a wildcard address listens everywhere: name one address'],
        ['[::]:8080', 'a wildcard address listens everywhere: name one address'],
        ['10.20.0.5', 'an address and a port: 10.0.0.5:8080, or [fd00::5]:8080'],
        ['fd00::5:8080', 'an address and a port: 10.0.0.5:8080, or [fd00::5]:8080'],
        ['sink.estate.internal:8080', 'an address and a port: 10.0.0.5:8080, or [fd00::5]:8080'],
        [' 10.20.0.5:8080', 'an address and a port: 10.0.0.5:8080, or [fd00::5]:8080'],
        ['010.20.0.5:8080', 'not an IP address'],
        ['10.20.0.256:8080', 'not an IP address'],
        ['10.20.0.5:0', 'a port from 1 to 65535'],
        ['10.20.0.5:65536', 'a port from 1 to 65535'],
        ['10.20.0.5:08080', 'a port from 1 to 65535'],
    ])('refuses %s', (bind, problem) => {
        expect(receiverBindProblem(bind)).toBe(problem);
        expect(issuesOf(withReceiver({ bind }))).toEqual([`receiver.bind: ${problem}`]);
    });
});

describe('the receiver\'s url', () => {
    it.each(['http://probe-sink.estate.internal:8080', 'https://sink.estate.example', 'http://10.20.0.5:8080/sink', 'http://[fd00::5]:8080'])(
        'accepts %s',
        (url) => {
            expect(receiverUrlProblem(url)).toBeNull();
        },
    );

    it.each([
        ['ftp://sink.estate.example', 'not http or https'],
        ['http://user:pw@sink.estate.example', 'the receiver URL carries no credentials'],
        ['http://sink.estate.example?x=1', 'the receiver URL carries no query or fragment'],
        ['http://sink.estate.example#c', 'the receiver URL carries no query or fragment'],
        ['http://sink.estate.example/', 'not in its canonical spelling, with no trailing slash'],
        ['http://sink.estate.example/sink/', 'not in its canonical spelling, with no trailing slash'],
        ['HTTP://Sink.Estate.Example', 'not in its canonical spelling, with no trailing slash'],
        ['http://*.estate.example', 'a pattern is not a URL'],
        ['sink.estate.example', 'not a URL'],
    ])('refuses %s, and never echoes it', (url, problem) => {
        expect(receiverUrlProblem(url)).toBe(problem);
        const issues = issuesOf(withReceiver({ url }));
        expect(issues).toEqual([`receiver.url: ${problem}`]);
    });

    it('refuses a URL of a secret\'s shape', () => {
        expect(receiverUrlProblem('http://sink.estate.example/ghp_0123456789abcdefghijklmnopqrstuvwxyzAB')).toBe('secret-shaped');
    });
});

describe('the receiver\'s networks', () => {
    it.each(['10.0.0.0/8', '10.20.0.0/16', '192.168.1.7/32', 'fd00::/8', '0.0.0.0/0'])('accepts %s', (network) => {
        expect(receiverNetworkProblem(network)).toBeNull();
    });

    it.each([
        ['10.1.2.3/8', 'host bits are set: name the network'],
        ['fd00::1/8', 'host bits are set: name the network'],
        ['10.0.0.0', 'not a CIDR: 10.0.0.0/8, or fd00::/8'],
        ['10.0.0.0/33', 'not a CIDR: 10.0.0.0/8, or fd00::/8'],
        ['010.0.0.0/8', 'not a CIDR: 10.0.0.0/8, or fd00::/8'],
        [' 10.0.0.0/8', 'no leading or trailing space'],
    ])('refuses %s', (network, problem) => {
        expect(receiverNetworkProblem(network)).toBe(problem);
        expect(issuesOf(withReceiver({ networks: [network] }))).toEqual([`receiver.networks.0: ${problem}`]);
    });

    it(`names one to ${MAX_RECEIVER_NETWORKS}, each once`, () => {
        expect(issuesOf(withReceiver({ networks: [] })).length).toBeGreaterThan(0);
        const many = Array.from({ length: MAX_RECEIVER_NETWORKS + 1 }, (_, i) => `10.${i}.0.0/16`);
        expect(issuesOf(withReceiver({ networks: many })).length).toBeGreaterThan(0);
        expect(issuesOf(withReceiver({ networks: many.slice(0, MAX_RECEIVER_NETWORKS) }))).toEqual([]);
        expect(issuesOf(withReceiver({ networks: ['10.0.0.0/8', '10.0.0.0/8'] }))).toEqual(['receiver.networks: a network is named twice']);
    });

    it('the receiver carries nothing else', () => {
        expect(issuesOf(withReceiver({ port: 8080 })).length).toBeGreaterThan(0);
    });
});
