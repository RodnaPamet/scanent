/**
 * THE DRAFT — scoping answers written before any access exists.
 *
 * In scoping, the identifiers of what is to be scanned are known (a directory
 * id, an org URL, repositories, projects), but an id that a grant creates is
 * not: the Microsoft Entra application the scanner reads with does not exist
 * until its administrator makes it. A draft leaves that id out:
 *
 *   • `planDraft` checks every answer against the configuration's own schema,
 *     standing in a placeholder for each missing client id, and returns the
 *     pending values and the access pack (`access-pack.ts`). No configuration
 *     is written from a draft.
 *   • `applyReturned` fills the pending ids from the files the grant scripts
 *     write (`scanent-returned/1`: a directory id and a client id, no secret),
 *     after which the answers plan as any others.
 *
 * Pure: answers in, answers and files out.
 */
import { z } from 'zod';

import { renderAccessPack, azureGroupsOf, RETURNED_SCHEMA, type AzureSourceView, type PackFile, type PendingValue } from './access-pack';
import { InitError, parseInitAnswers, type InitAnswers } from './answers';
import { planInit, type InitDefaults } from './plan';

/** A version-4 GUID nobody's directory holds, standing in for a client id while it is pending. Never written to a configuration. */
export const PENDING_CLIENT_ID = '00000000-0000-4000-8000-000000000000';

const PENDABLE = ['entra-sp', 'entra-integrations', 'agent365', 'entra-agent-id', 'vault'] as const;
type Pendable = (typeof PENDABLE)[number];

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);

/** The Azure sources of a set of answers, as the grouping reads them; a missing client id is pending. */
function azureViews(answers: InitAnswers): AzureSourceView[] {
    const views: AzureSourceView[] = [];
    answers.sources.forEach((raw, index) => {
        const s = raw as Record<string, unknown>;
        if (!PENDABLE.includes(s.kind as Pendable)) return;
        const directory = s.kind === 'vault' ? s.directoryTenantId : s.directoryId;
        views.push({
            index,
            kind: s.kind as Pendable,
            directory: typeof directory === 'string' ? directory : '',
            clientId: typeof s.clientId === 'string' && s.clientId !== '' ? s.clientId : null,
        });
    });
    return views;
}

/** The values the answers leave for a grant to create, each with the pack group that creates it. */
export function pendingValuesOf(answers: InitAnswers): PendingValue[] {
    const groups = azureGroupsOf(azureViews(answers));
    const out: PendingValue[] = [];
    for (const g of groups) {
        if (g.clientId !== null) continue;
        for (const index of g.sources) out.push({ source: index, kind: answers.sources[index].kind as Pendable, field: 'clientId', group: g.prefix });
    }
    return out;
}

export interface DraftPlan {
    /** The answers as given: the file `answers.json` holds these, pending values left out. */
    readonly answers: InitAnswers;
    readonly pending: readonly PendingValue[];
    readonly pack: readonly PackFile[];
}

/** Check a draft's answers and make its access pack. Throws `InitError`. */
export function planDraft(answers: InitAnswers, defaults: InitDefaults = {}): DraftPlan {
    const pending = pendingValuesOf(answers);
    const filled = {
        ...answers,
        sources: answers.sources.map((s, i) => (pending.some((p) => p.source === i) ? { ...s, clientId: PENDING_CLIENT_ID } : s)),
    } as InitAnswers;
    // The whole configuration's rules, with a placeholder where an id will come from a grant.
    const plan = planInit(filled, defaults);
    return { answers, pending, pack: renderAccessPack(plan.config, pending) };
}

const GuidSchema = z.string().regex(/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/);

export const ReturnedValuesSchema = z
    .object({
        returned: z.literal(RETURNED_SCHEMA),
        kind: z.literal('azure'),
        /** The pack group whose script wrote it. */
        pack: z.string().regex(/^azure(-[0-9]{1,2})?$/),
        directoryId: GuidSchema,
        clientId: GuidSchema,
    })
    .strict();
export type ReturnedValues = z.infer<typeof ReturnedValuesSchema>;

/** Parse one returned-values file. Throws `InitError`, naming the file's role, never a value. */
export function parseReturnedValues(json: unknown, name: string): ReturnedValues {
    const parsed = ReturnedValuesSchema.safeParse(json);
    if (!parsed.success) throw new InitError(parsed.error.issues.map((i) => `${name}: ${i.path.join('.') || '(root)'}: ${i.code}`));
    return parsed.data;
}

/**
 * Fill each pending client id from the returned values of the group that
 * created it. Refuses a returned file for a group with nothing pending, a
 * directory that is not the group's, and a pending value no file filled.
 */
export function applyReturned(answers: InitAnswers, returned: readonly ReturnedValues[]): InitAnswers {
    const pending = pendingValuesOf(answers);
    const groups = azureGroupsOf(azureViews(answers));
    const issues: string[] = [];
    const sources = answers.sources.map((s) => ({ ...(s as Record<string, unknown>) }));
    for (const r of returned) {
        const group = groups.find((g) => g.prefix === r.pack);
        if (group === undefined || !pending.some((p) => p.group === r.pack)) {
            issues.push(`${r.pack}-returned-values.json: no value of these answers waits for it`);
            continue;
        }
        // A directory named by its id must be the one the grant ran in; one named by a domain cannot be compared here, and doctor checks it.
        if (/^[0-9a-fA-F-]{36}$/.test(group.directory) && group.directory !== r.directoryId.toLowerCase()) {
            issues.push(`${r.pack}-returned-values.json: written in a different directory from the one these answers name`);
            continue;
        }
        for (const p of pending.filter((v) => v.group === r.pack)) sources[p.source].clientId = r.clientId;
    }
    for (const p of pending) if (!isRecord(sources[p.source]) || typeof sources[p.source].clientId !== 'string') issues.push(`sources.${p.source}.clientId: still pending; pass --returned ${p.group}-returned-values.json`);
    if (issues.length > 0) throw new InitError(issues);
    return parseInitAnswers({ ...answers, sources });
}
