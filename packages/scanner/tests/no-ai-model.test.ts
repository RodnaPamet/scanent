/**
 * NO AI MODEL. scanent calls no model, contains no model, and sends nothing
 * to a model provider: not in a run, not in doctor, not in the summary a
 * starter carries. A client asking "which model sees our data?" is answered
 * "none", and this file is what keeps that answer true:
 *
 *   1. no package the image ships (the lockfile's production set) is a model
 *      provider's SDK or a framework built to call one;
 *   2. no source file imports one;
 *   3. no host the scanner can be configured to reach, and nothing in the
 *      declared request surface, is a model provider's API host.
 *
 * The scanner's code does NAME model providers: the `code` source recognises
 * agents built on their SDKs by reading the client's code, without running it.
 * Those names are patterns it looks for, never a dependency or a destination,
 * which is why the checks below are on dependencies, imports and hosts, and
 * not on words.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

import * as ts from 'typescript';

import { parseScannerConfig } from '../src/config';
import { hostsFor } from '../src/hosts';
import { SCANNER_SURFACE } from '../src/scanner-surface';

const REPO = path.resolve(__dirname, '../../..');

/** Packages that exist to call a model: providers' SDKs and the frameworks over them. */
const MODEL_PACKAGE = new RegExp(
    [
        '^@anthropic-ai/',
        '^openai$',
        '^@azure/openai',
        '^@google/(generative-ai|genai)',
        '^@google-cloud/(vertexai|aiplatform)',
        '^@aws-sdk/client-bedrock',
        '^@mistralai/',
        '^cohere-ai$',
        '^ollama$',
        '^groq-sdk$',
        '^together-ai$',
        '^replicate$',
        '^@huggingface/',
        '^langchain$',
        '^@langchain/',
        '^llamaindex$',
        '^ai$',
        '^@ai-sdk/',
        '^@modelcontextprotocol/',
    ].join('|'),
);

/** Model providers' API hosts, and the shapes of the regional ones. */
const MODEL_HOST =
    /(^|\.)(api\.anthropic\.com|api\.openai\.com|openai\.azure\.com|generativelanguage\.googleapis\.com|([a-z0-9-]+-)?aiplatform\.googleapis\.com|api\.mistral\.ai|api\.cohere\.(ai|com)|api\.groq\.com|api\.together\.xyz|api\.replicate\.com|api-inference\.huggingface\.co)$|^bedrock(-runtime|-agent-runtime)?\.[a-z0-9-]+\.amazonaws\.com$/;

function productionPackages(): string[] {
    const lock = JSON.parse(fs.readFileSync(path.join(REPO, 'package-lock.json'), 'utf8')) as { packages: Record<string, { dev?: boolean }> };
    return Object.entries(lock.packages)
        .filter(([key, entry]) => key.includes('node_modules/') && entry.dev !== true)
        .map(([key]) => key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length));
}

function sourceFiles(dir: string): string[] {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
        const p = path.join(dir, e.name);
        return e.isDirectory() ? sourceFiles(p) : e.name.endsWith('.ts') ? [p] : [];
    });
}

/**
 * Every module specifier a file imports, re-exports, requires or loads
 * dynamically, read from its syntax tree: a specifier written in a comment
 * (the `code` source's docstrings quote the SDKs it recognises) is not one.
 */
function specifiersOf(file: string, text: string): string[] {
    const out: string[] = [];
    const visit = (node: ts.Node): void => {
        if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
            out.push(node.moduleSpecifier.text);
        } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference) && ts.isStringLiteral(node.moduleReference.expression)) {
            out.push(node.moduleReference.expression.text);
        } else if (ts.isCallExpression(node) && node.arguments.length === 1 && ts.isStringLiteralLike(node.arguments[0])) {
            const callee = node.expression;
            if (callee.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(callee) && callee.text === 'require')) out.push(node.arguments[0].text);
        }
        ts.forEachChild(node, visit);
    };
    visit(ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS));
    return out;
}

describe('scanent uses no AI model', () => {
    it('ships no model provider SDK and no framework built to call one', () => {
        const shipped = productionPackages();
        // The set is real: the image's own packages are in it.
        expect(shipped).toEqual(expect.arrayContaining(['zod', 'pdfkit', 'js-yaml']));
        expect(shipped.filter((name) => MODEL_PACKAGE.test(name))).toEqual([]);
    });

    it('imports none, in any package’s source', () => {
        const files = ['contract', 'report', 'scanner', 'probe'].flatMap((p) => sourceFiles(path.join(REPO, 'packages', p, 'src')));
        expect(files.length).toBeGreaterThan(50);
        const hits = files.flatMap((file) =>
            specifiersOf(file, fs.readFileSync(file, 'utf8'))
                .filter((s) => MODEL_PACKAGE.test(s))
                .map((s) => `${path.relative(REPO, file)}: ${s}`),
        );
        expect(hits).toEqual([]);
    });

    it('reaches no model provider: not in the hosts of a configuration with every source, nor anywhere in the declared surface', () => {
        const everything = parseScannerConfig(JSON.parse(fs.readFileSync(path.join(REPO, 'deploy', 'examples', 'everything.json'), 'utf8')));
        const hosts = hostsFor(everything).map((e) => e.host);
        expect(hosts.length).toBeGreaterThan(5);
        expect(hosts.filter((h) => MODEL_HOST.test(h))).toEqual([]);

        const surface = JSON.stringify(SCANNER_SURFACE);
        const named = [...surface.matchAll(/https?:\/\/([a-z0-9.{}-]+)/gi)].map((m) => m[1].toLowerCase());
        expect(named.length).toBeGreaterThan(5);
        expect(named.filter((h) => MODEL_HOST.test(h))).toEqual([]);
    });

    it('the patterns catch what they are for', () => {
        // The import reader sees real imports, and not one quoted in a comment.
        expect(specifiersOf('a.ts', "// import Anthropic from '@anthropic-ai/sdk'\nimport x from 'zod';\nexport * from './y';\nconst z = require('openai');\nconst w = import('ai');")).toEqual(['zod', './y', 'openai', 'ai']);
        // Without this, a pattern that matched nothing would pass every check above.
        for (const name of ['@anthropic-ai/sdk', 'openai', '@google/genai', '@aws-sdk/client-bedrock-runtime', '@langchain/core', 'ai', '@ai-sdk/openai']) {
            expect([name, MODEL_PACKAGE.test(name)]).toEqual([name, true]);
        }
        for (const host of ['api.anthropic.com', 'api.openai.com', 'acme.openai.azure.com', 'bedrock-runtime.eu-west-1.amazonaws.com', 'europe-west1-aiplatform.googleapis.com']) {
            expect([host, MODEL_HOST.test(host)]).toEqual([host, true]);
        }
        for (const host of ['graph.microsoft.com', 'iam.googleapis.com', 'api.github.com', 'api.smith.langchain.com']) {
            expect([host, MODEL_HOST.test(host)]).toEqual([host, false]);
        }
    });
});
