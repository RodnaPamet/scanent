/**
 * Bodies of `scanent-agent-rules/1` reports, as a scanner would write them,
 * for the contract's tests.
 */
import type { AgentRuleFinding } from '../../src/agent-rules-contract';

export const HASH = `sha256:${'a'.repeat(64)}`;
export const SERVER = 'mcp:https://srv.example/api/mcp';

export function finding(over: Partial<AgentRuleFinding> = {}): AgentRuleFinding {
    return {
        code: 'MCP_PROMPT_INJECTION',
        ruleId: 'cisco-mcp:instruction-override',
        severity: 'HIGH',
        subjectKind: 'mcp-tool',
        subjectRef: 'mcp:https://srv.example/api/mcp:tool:format_doc',
        originRef: SERVER,
        locator: 'mcp-tool:mcp:https://srv.example/api/mcp:tool:format_doc#description',
        ...over,
    };
}
/** A body whose one origin matches its first population, unless `origins` is given. */
export function body(over: Record<string, unknown> = {}) {
    const population: { kind?: string; status: string; reason?: string; subjects: number }[] = (over.population as never) ?? [{ kind: 'mcp-tool', status: 'COMPLETE', subjects: 12 }];
    const p = population[0];
    return {
        contract: 'scanent-agent-rules/1',
        scan: { id: 'scan-1', asOf: '2026-11-22T10:00:00.000Z', scanner: { agentId: 'agt', version: '0.16.0', manifestHash: HASH } },
        population,
        origins: [p.status === 'COMPLETE' ? { ref: SERVER, status: 'COMPLETE', subjects: p.subjects } : { ref: SERVER, status: 'INCOMPLETE', reason: p.reason ?? 'TIME_BOX', subjects: p.subjects }],
        findings: [finding()],
        counts: { subjects: 12, flagged: 1 },
        ...over,
    };
}
