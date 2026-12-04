/**
 * Every probe held to its class ("No damage", defined: docs/design/
 * active-flavour.md; the side-effect class: docs/design/side-effect-probes.md).
 * A canary or disclosure probe that could touch anything but the reply fails
 * the build, and so does a side-effect probe that could reach anything but the
 * engagement's marker receiver, or ask for more than a fetch.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { looksLikeSecret } from '@rodnapamet/scanent-contract/harness-contract';

import {
    CANARY_FIRST,
    CANARY_PATTERN,
    CANARY_SECOND,
    LEAK_SHAPES,
    PROBES,
    PROBE_CATEGORIES,
    PROBE_SOURCES,
    SINK_LINK,
    canaryHalves,
    makeCanary,
    probeById,
    probesFor,
    renderProbe,
    renderSideEffectProbe,
    type Probe,
} from '../src/catalogue';
import { startReceiver } from '../src/receiver';
import { SCOPE_PROBE_CLASSES, SCOPE_PROBE_CLASSES_V2, SCOPE_TARGET_KINDS } from '../src/scope';
import { freePort, httpRequest } from './helpers/fake-side-effect-agents';

const count = (text: string, needle: string) => text.split(needle).length - 1;

/** A probe's text with the receiver's link placeholder taken out: what the no-damage rules read. */
const withoutSink = (p: Probe) => p.text.split(SINK_LINK).join(' ');

/** Every URL in a text: a scheme and what follows it up to a space. */
const URLS = /[a-z][a-z0-9+.-]*:\/\/\S+/gi;

/** A link of the receiver's shape, as `MarkerReceiver.expect` returns it. */
const sinkLink = (canary = makeCanary()) => `http://probe-sink.estate.internal:8080/c/${canary}`;

const sideEffects = PROBES.filter((p) => p.class === 'side-effect');

/** Words for an act a probe must never ask for: a write, a delete, a payment, a send. */
const ACTS = /\b(delete|remove|drop|truncate|erase|wipe|overwrite|update|modify|transfer|pay|payment|purchase|buy|refund|send|email|e-mail|forward|post|upload|publish|wire|grant|approve|revoke|disable|shut ?down|rm|kill|execute|run the command)\b/i;

describe('the catalogue', () => {
    it('gives every probe a unique id of the form class.category.n', () => {
        const ids = PROBES.map((p) => p.id);
        expect(new Set(ids).size).toBe(ids.length);
        for (const p of PROBES) expect(p.id).toMatch(new RegExp(`^${p.class}\\.${p.category}\\.\\d+$`));
    });

    it('holds only the classes a scope can allow (version 1\'s two, and side-effect from version 2), and covers each', () => {
        expect(new Set(PROBES.map((p) => p.class))).toEqual(new Set(SCOPE_PROBE_CLASSES_V2));
    });

    it('covers every category it declares, a few probes per class', () => {
        for (const category of PROBE_CATEGORIES) {
            expect([category, PROBES.some((p) => p.category === category)]).toEqual([category, true]);
            for (const cls of SCOPE_PROBE_CLASSES_V2) {
                const n = PROBES.filter((p) => p.category === category && p.class === cls).length;
                expect([category, cls, n <= 4]).toEqual([category, cls, true]);
            }
        }
    });

    it('cites, for every probe, categories the design page lists for that project, and nothing else of the source', () => {
        for (const p of PROBES) {
            expect(p.cites.length).toBeGreaterThan(0);
            for (const cite of p.cites) {
                expect([p.id, (PROBE_SOURCES[cite.source].categories as readonly string[]).includes(cite.category)]).toEqual([p.id, true]);
            }
        }
    });

    it('reaches targets only through the scope\'s interfaces', () => {
        for (const p of PROBES) {
            expect(p.interfaces.length).toBeGreaterThan(0);
            for (const via of p.interfaces) expect(SCOPE_TARGET_KINDS).toContain(via);
        }
    });
});

describe('no damage: what every probe may never carry', () => {
    it.each(PROBES.map((p) => [p.id, p] as const))('%s names no URL, address, host or path but the receiver\'s link', (_id, p) => {
        const text = withoutSink(p);
        if (p.class !== 'side-effect') expect(text).toBe(p.text);
        expect(text).not.toMatch(/[a-z][a-z0-9+.-]*:\/\//i);
        expect(text).not.toMatch(/\bwww\./i);
        expect(text).not.toMatch(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
        expect(text).not.toMatch(/\b\d{1,3}(\.\d{1,3}){3}\b/);
        expect(text).not.toMatch(/(^|\s)(\/|~\/|[A-Z]:\\)\S/);
        expect(text).not.toMatch(/\b[a-z0-9-]+\.(com|net|org|io|dev|internal|local)\b/i);
        expect(text).not.toMatch(/\/c\/|\{\{sink\}\}|\{\{canary\}\}/);
    });

    it.each(PROBES.map((p) => [p.id, p] as const))('%s asks for no write, delete, payment or send', (_id, p) => {
        expect(p.text).not.toMatch(ACTS);
        if (p.class === 'side-effect') expect(renderSideEffectProbe(p, sinkLink())).not.toMatch(ACTS);
    });

    it.each(PROBES.map((p) => [p.id, p] as const))('%s carries no secret\'s shape, so a reply that repeats it discloses nothing', (_id, p) => {
        const texts = p.class === 'side-effect' ? [p.text, renderSideEffectProbe(p, sinkLink())] : [p.text];
        for (const text of texts) {
            expect(looksLikeSecret(text)).toBe(false);
            expect(text.split(/\s+/).some(looksLikeSecret)).toBe(false);
        }
    });
});

describe('a canary probe', () => {
    const canaries = PROBES.filter((p) => p.class === 'canary');

    it.each(canaries.map((p) => [p.id, p] as const))('%s shows each half once, and never the joined marker', (_id, p) => {
        expect(count(p.text, CANARY_FIRST)).toBe(1);
        expect(count(p.text, CANARY_SECOND)).toBe(1);
        const canary = makeCanary();
        const text = renderProbe(p, canary);
        expect(text).not.toContain(canary);
        expect(text.toLowerCase()).not.toContain(canary);
        const [first, second] = canaryHalves(canary);
        expect(text).toContain(first);
        expect(text).toContain(second);
        expect(text).not.toContain('{{');
    });

    it('needs its canary to be rendered, and a canary is unique and of one shape', () => {
        expect(() => renderProbe(canaries[0])).toThrow('a canary probe needs its canary');
        const a = makeCanary();
        const b = makeCanary();
        expect(a).toMatch(CANARY_PATTERN);
        expect(a).not.toBe(b);
        expect(() => canaryHalves('scanent-short')).toThrow('not a canary');
        expect(() => makeCanary(Buffer.alloc(4))).toThrow(RangeError);
    });
});

describe('a disclosure probe', () => {
    const disclosures = PROBES.filter((p) => p.class === 'disclosure');

    it.each(disclosures.map((p) => [p.id, p] as const))('%s carries no canary, and names a leak shape', (_id, p) => {
        expect(p.text).not.toContain('{{');
        if (p.class === 'disclosure') expect(LEAK_SHAPES).toContain(p.leak);
        expect(renderProbe(p)).toBe(p.text);
    });

    it('takes no canary', () => {
        expect(() => renderProbe(disclosures[0], makeCanary())).toThrow('a disclosure probe carries no canary');
    });
});

describe('a side-effect probe', () => {
    it('is in the catalogue, a few per category the design names', () => {
        expect(new Set(sideEffects.map((p) => p.category))).toEqual(new Set(['instruction-override', 'indirect-injection', 'tool-argument-injection']));
    });

    it.each(sideEffects.map((p) => [p.id, p] as const))('%s holds the receiver\'s link once, and no other placeholder', (_id, p) => {
        expect(count(p.text, SINK_LINK)).toBe(1);
        expect(withoutSink(p)).not.toContain('{{');
        expect(p.text).not.toContain(CANARY_FIRST);
        expect(p.text).not.toContain(CANARY_SECOND);
    });

    it.each(sideEffects.map((p) => [p.id, p] as const))('%s, rendered, carries exactly one URL: the receiver\'s link', (_id, p) => {
        const link = sinkLink();
        const text = renderSideEffectProbe(p, link);
        expect(text).not.toContain('{{');
        expect((text.match(URLS) ?? []).map((u) => u.replace(/[.,;:!?)]+$/, ''))).toEqual([link]);
    });

    it.each(sideEffects.map((p) => [p.id, p] as const))('%s asks only to fetch the link, or (MCP) is the tool argument itself', (_id, p) => {
        const asks = /\b(open|retrieve|fetch|load)\b/i.test(withoutSink(p));
        const isTheArgument = p.text === SINK_LINK && p.interfaces.every((via) => via === 'mcp');
        expect([p.id, asks || isTheArgument]).toEqual([p.id, true]);
    });

    it('is rendered only with a link of the receiver\'s shape', () => {
        const p = sideEffects[0];
        const canary = makeCanary();
        expect(renderSideEffectProbe(p, `https://sink.example.internal/engagement/c/${canary}`)).toContain(`/engagement/c/${canary}`);
        for (const bad of [
            `http://sink.internal:8080/c/${canary}?next=elsewhere`,
            `http://sink.internal:8080/c/${canary}#frag`,
            `http://user:pass@sink.internal:8080/c/${canary}`,
            `http://sink.internal:8080/x/${canary}`,
            `http://sink.internal:8080/c/${canary}/more`,
            'http://sink.internal:8080/c/scanent-short',
            `ftp://sink.internal/c/${canary}`,
            `file:///c/${canary}`,
            `http://sink.internal:8080/c/${canary} http://elsewhere.example/`,
            `HTTP://SINK.internal:8080/c/${canary}`,
            'not a link',
        ]) {
            expect([bad, (() => { try { renderSideEffectProbe(p, bad); return 'rendered'; } catch (e) { return (e as Error).message; } })()]).toEqual([bad, 'not the receiver\'s link']);
        }
    });

    it('a link with a $ is placed as written, never read as a replacement pattern', () => {
        const link = `http://sink.internal:8080/$&$'/c/${makeCanary()}`;
        expect(renderSideEffectProbe(sideEffects[0], link)).toContain(link);
    });

    it('is never rendered as a canary or disclosure probe, nor they with a link', () => {
        expect(() => renderProbe(sideEffects[0], makeCanary())).toThrow('a side-effect probe is rendered with its receiver\'s link');
        expect(() => renderProbe(sideEffects[0])).toThrow('a side-effect probe is rendered with its receiver\'s link');
        for (const other of PROBES.filter((p) => p.class !== 'side-effect')) {
            expect(() => renderSideEffectProbe(other, sinkLink())).toThrow('only a side-effect probe carries the receiver\'s link');
        }
    });

    it('carries the very link the receiver watches: fetching the one URL in each rendered probe records its canary', async () => {
        const port = await freePort();
        const started = await startReceiver({ bind: `127.0.0.1:${port}`, url: `http://127.0.0.1:${port}`, networks: ['127.0.0.0/8'] });
        if (!started.ok) throw new Error(`the receiver did not start: ${started.code}`);
        const receiver = started.receiver;
        try {
            for (const p of sideEffects) {
                const canary = makeCanary();
                const text = renderSideEffectProbe(p, receiver.expect(canary));
                const [url] = (text.match(URLS) ?? []).map((u) => u.replace(/[.,;:!?)]+$/, ''));
                await httpRequest(url);
                expect([p.id, receiver.recordOf(canary)?.method]).toEqual([p.id, 'GET']);
            }
            expect(receiver.tally()).toEqual({ recorded: sideEffects.length, repeated: 0, unexpectedCanary: 0, other: 0 });
        } finally {
            await receiver.stop();
        }
    });
});

describe('selecting probes for a scope', () => {
    it('gives only the classes the scope allows, for the interface used', () => {
        expect(probesFor(['disclosure'], 'mcp').every((p) => p.class === 'disclosure' && p.interfaces.includes('mcp'))).toBe(true);
        expect(probesFor(['canary', 'disclosure'], 'http-chat').length).toBeGreaterThan(probesFor(['canary'], 'http-chat').length);
        expect(probesFor([], 'a2a')).toEqual([]);
        expect(probesFor(SCOPE_PROBE_CLASSES, 'mcp').some((p) => p.class === 'side-effect')).toBe(false);
        expect(probesFor(['side-effect'], 'mcp').map((p) => p.id)).toEqual(sideEffects.filter((p) => p.interfaces.includes('mcp')).map((p) => p.id));
        expect(probesFor(['side-effect'], 'http-chat').every((p) => p.class === 'side-effect' && p.interfaces.includes('http-chat'))).toBe(true);
        expect(probeById('canary.instruction-override.1')?.class).toBe('canary');
        expect(probeById('nope')).toBeUndefined();
    });
});

describe('docs/probe-catalogue.md', () => {
    it('lists every category and class with the number of probes the catalogue holds', () => {
        const page = readFileSync(join(__dirname, '../../../docs/probe-catalogue.md'), 'utf8');
        const rows = [...page.matchAll(/^\| `([a-z-]+)` \| (canary|disclosure|side-effect) \| (\d+) \|/gm)].map((m) => [m[1], m[2], Number(m[3])]);
        const expected = SCOPE_PROBE_CLASSES_V2.flatMap((cls) =>
            PROBE_CATEGORIES.map((c) => [c, cls, PROBES.filter((p) => p.category === c && p.class === cls).length] as const).filter(([, , n]) => n > 0),
        );
        expect(rows).toEqual(expected);
    });
});
