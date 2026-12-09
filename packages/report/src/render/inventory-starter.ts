/**
 * `inventory-starter.csv` (#92): the operator's inventory, started for them.
 *
 * An estate with no register and no inventory reads every principal it has as
 * unregistered, and the inventory that answers "is this one known, and who
 * owns it" had to be written from nothing. This file is that inventory's first
 * draft, written beside `agents.csv` by every agent run:
 *
 *   • ONE ROW PER PRINCIPAL NOTHING NAMES: no register link and no inventory
 *     row (`registration.basis` NONE). With no inventory that is every
 *     principal; with one, only the new ones, as rows to add to it.
 *   • THE HEADER IS `scanent-inventory/2`'s (`discoveredId,name,owner,purpose`),
 *     so a filled-in copy loads as the next run's `inventory` unchanged.
 *   • `name` is the name the estate gives the principal, or, where no source
 *     read one, its id without the kind prefix: never blank, so the operator is
 *     never asked to invent a label for a row they cannot recognise.
 *   • `owner` is the owner a source READ, as `<kind> <ref>` (owner decision on
 *     #92), and blank where none was read.
 *   • `purpose` is ALWAYS blank. The loader refuses a blank required cell, so a
 *     starter nobody reviewed stops the run with CONFIG rather than declaring
 *     every principal registered and owned: what a source read is confirmed by
 *     the person who writes the purpose beside it.
 *
 * Local only, like `agents.csv`: it names the estate's principals, and is
 * never posted.
 */
import { csvFile } from './csv';
import type { LocalAgentResult, LocalResults } from '../results/types';

export const INVENTORY_STARTER_COLUMNS = ['discoveredId', 'name', 'owner', 'purpose'] as const;

/** One under the inventory's 256 UTF-16 units: the CSV writer may prefix a formula guard. */
const MAX_CELL = 255;

function bounded(text: string): string {
    if (text.length <= MAX_CELL) return text;
    const cut = text.slice(0, MAX_CELL);
    return /[\ud800-\udbff]$/.test(cut) ? cut.slice(0, -1) : cut;
}

/**
 * A principal's label when no source read a name: its id without the leading
 * `<product>:<kind>:` (`github:workflow:org/repo/ci.yml` → `org/repo/ci.yml`),
 * or the whole id when it has no such prefix.
 */
export function starterNameFromId(discoveredId: string): string {
    const parts = discoveredId.split(':');
    const tail = parts.length >= 3 ? parts.slice(2).join(':') : parts.length === 2 ? parts[1] : discoveredId;
    return bounded(tail.trim().length === 0 ? discoveredId : tail);
}

function starterRow(agent: LocalAgentResult): string[] {
    const name = agent.observedName ?? null;
    const owner = agent.observedOwner === null ? '' : bounded(`${agent.observedOwner.kind} ${agent.observedOwner.ref}`);
    return [agent.discoveredId, name === null ? starterNameFromId(agent.discoveredId) : bounded(name), owner, ''];
}

/** The principals the starter lists: those no register and no inventory names, in the results' order. */
export function starterAgents(results: Pick<LocalResults, 'agents'>): readonly LocalAgentResult[] {
    return results.agents.filter((a) => a.registration.basis === 'NONE');
}

/** The starter file: a header, and a row per principal nothing names (none when everything is named). */
export function renderInventoryStarterCsv(results: Pick<LocalResults, 'agents'>): string {
    return csvFile(INVENTORY_STARTER_COLUMNS, starterAgents(results).map(starterRow));
}
