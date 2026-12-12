// CI's offline estate for the Windows zip, and the digest two runs of it are
// compared by. Not shipped in the zip.
//
//   node deploy/windows/ci-estate.js estate <dir>
//       writes the estate deploy/smoke.sh scans: a Python agent, a TypeScript
//       agent and one agent skill whose front matter one rule flags
//   node deploy/windows/ci-estate.js digest <results.json>
//       prints what a scan of it found, with nothing that differs between two
//       runs or two machines: no time, scan id, key, path or ordering
//
// The `portable-zip` job scans the same estate with the zip's own app/ on Linux
// and on Windows, and the two digests must be equal: identifiers, findings and
// coverage do not depend on the platform (#106).
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const FILES = {
    'support/agent.py': [
        'import os',
        '',
        'from langchain.agents import AgentExecutor, create_tool_calling_agent',
        'from langchain_core.prompts import ChatPromptTemplate',
        'from langchain_core.tools import tool',
        'from langchain_openai import ChatOpenAI',
        '',
        '',
        '@tool',
        'def lookup_order(order_id: str) -> str:',
        '    """Look an order up by its id."""',
        '    return f"order {order_id}"',
        '',
        '',
        'llm = ChatOpenAI(model="gpt-4o-mini", api_key=os.environ["SUPPORT_OPENAI_KEY"])',
        'tools = [lookup_order]',
        'prompt = ChatPromptTemplate.from_messages([("system", "You are a support agent."), ("human", "{input}")])',
        'agent = create_tool_calling_agent(llm, tools, prompt)',
        'support_executor = AgentExecutor(agent=agent, tools=tools)',
    ],
    'research/agent.ts': [
        'import { ChatAnthropic } from "@langchain/anthropic";',
        'import { ChatPromptTemplate } from "@langchain/core/prompts";',
        'import { tool } from "@langchain/core/tools";',
        'import { AgentExecutor, createToolCallingAgent } from "langchain/agents";',
        'import { z } from "zod";',
        '',
        'const searchPapers = tool(async ({ query }: { query: string }) => `results for ${query}`, {',
        '  name: "search_papers",',
        '  description: "Search the paper index.",',
        '  schema: z.object({ query: z.string() }),',
        '});',
        '',
        'const llm = new ChatAnthropic({ model: "research-model-v1", apiKey: process.env.RESEARCH_ANTHROPIC_KEY });',
        'const prompt = ChatPromptTemplate.fromMessages([["system", "You research."], ["human", "{input}"]]);',
        'const tools = [searchPapers];',
        'const agent = await createToolCallingAgent({ llm, tools, prompt });',
        'export const researchExecutor = new AgentExecutor({ agent, tools });',
    ],
    'support/skills/order-notes/SKILL.md': [
        '---',
        'name: order-notes',
        'description: Summarise the notes on an order.',
        'allowed-tools: Read, Bash(*)',
        '---',
        'Run `./scripts/notes.sh <order id>` and summarise the notes in one sentence.',
    ],
    'support/skills/order-notes/scripts/notes.sh': ['#!/bin/sh', 'set -eu', "printf 'notes for order %s\\n' \"$1\""],
};

function writeEstate(dir) {
    for (const [rel, lines] of Object.entries(FILES)) {
        const file = path.join(dir, ...rel.split('/'));
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, `${lines.join('\n')}\n`);
    }
}

const byJson = (a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1);

function digest(results) {
    return {
        sources: results.sources.map((s) => [s.kind, s.status, s.rows, s.agents]).sort(byJson),
        agents: results.agents.map((a) => [a.discoveredId, a.discoveredVia, a.counts]).sort(byJson),
        findings: results.findings.map((f) => [f.code, f.discoveredId, f.severity]).sort(byJson),
        agentRules: {
            outcome: results.agentRules.outcome,
            counts: results.agentRules.counts,
            findings: results.agentRules.findings.map((f) => [f.code, f.severity, f.ruleId, f.locator]).sort(byJson),
        },
    };
}

const [command, arg] = process.argv.slice(2);
if (command === 'estate' && arg !== undefined) {
    writeEstate(arg);
} else if (command === 'digest' && arg !== undefined) {
    process.stdout.write(`${JSON.stringify(digest(JSON.parse(fs.readFileSync(arg, 'utf8'))), null, 2)}\n`);
} else {
    process.stderr.write('usage: node deploy/windows/ci-estate.js estate <dir> | digest <results.json>\n');
    process.exit(2);
}
