/**
 * What a principal presumably does: the one-line summaries the `cicd`,
 * `entra-sp` and `gcp-sa` sources build for `inventory-starter.csv`. Each is
 * built from the fixed tables in `src/summaries/` and from what the source
 * already read, and says what it did not read.
 */
import * as yaml from 'js-yaml';

import { entraPrincipalSummary, gcpAccountSummary } from '../src/summaries/principal-summary';
import { workflowFactsOf, workflowSummaryText } from '../src/summaries/workflow-summary';
import { analyseWorkflow, writableScopesOf, workflowObservation } from '../src/sources/github-actions';
import type { ObservedCredential } from '../src/source';

const facts = (text: string) => workflowFactsOf(yaml.load(text) as Record<string, unknown>);

describe('a workflow’s summary', () => {
    const DEPLOY = `name: Deploy
on:
  push:
    branches: [main]
  workflow_dispatch: {}
permissions:
  contents: read
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: google-github-actions/auth@v2
      - uses: docker/build-push-action@v6
      - uses: google-github-actions/deploy-cloudrun@v2
      - uses: someone/unknown-action@v1
      - run: npx prisma migrate deploy
  notify:
    uses: ./.github/workflows/notify.yml
`;

    it('names what its actions and commands presumably do, in file order, and counts what the tables do not hold', () => {
        expect(facts(DEPLOY)).toEqual({
            name: 'Deploy',
            triggers: ['push', 'manual run'],
            doings: ['signs in to Google Cloud', 'builds a container image', 'deploys to Cloud Run', 'migrates a database'],
            calls: ['notify.yml'],
            otherActions: 1,
        });
    });

    it('reads as one line: what it presumably does, its name, when it runs, what its token may write, its secrets', () => {
        const analysis = analyseWorkflow(DEPLOY);
        expect(writableScopesOf(analysis)).toEqual(['id-token']);
        expect(workflowSummaryText(analysis.facts!, writableScopesOf(analysis), 0, false)).toBe(
            'Presumably signs in to Google Cloud, builds a container image, deploys to Cloud Run and migrates a database. '
            + 'Also runs notify.yml. 1 other action. Workflow "Deploy". Runs on push and manual run. '
            + 'Token may write id-token.',
        );
    });

    it('says when its steps show no purpose, rather than guessing one', () => {
        const f = facts('on: [push, pull_request, deployment]\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n');
        expect(f.triggers).toEqual(['push', 'pull request', 'another event']);
        expect(workflowSummaryText(f, [], 2, false)).toBe('Purpose not evident from its steps. Runs on push, pull request and another event. Uses 2 secrets.');
        expect(workflowSummaryText(f, ['everything'], 0, true)).toContain('Token may write everything. Reaches secrets dynamically.');
        // A job with no permissions of its own, in a workflow with none, takes the repository default, which is never assumed read-only.
        expect(writableScopesOf(analyseWorkflow('on: push\njobs:\n  a:\n    runs-on: x\n'))).toEqual(['whatever the repository default allows']);
    });

    it('a step that is housekeeping says nothing, and an action is matched by its owner and repository, whatever its version or path', () => {
        expect(facts('on: push\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/cache@main\n').doings).toEqual([]);
        expect(facts('on: push\njobs:\n  a:\n    steps:\n      - uses: github/codeql-action/analyze@v3\n').doings).toEqual(['runs CodeQL code scanning']);
        // A prefix only at a slash: `docker/build-push-action-fork` is not `docker/build-push-action`.
        expect(facts('on: push\njobs:\n  a:\n    steps:\n      - uses: docker/build-push-action-fork@v1\n').otherActions).toBe(1);
    });

    it('ends on a whole clause, never past 255 characters', () => {
        const long = `name: ${'x'.repeat(300)}\non: push\njobs:\n  a:\n    steps:\n      - uses: docker/build-push-action@v6\n`;
        const text = workflowSummaryText(facts(long), [], 1, false);
        expect(text.length).toBeLessThanOrEqual(255);
        expect(text).toBe('Presumably builds a container image.');
    });

    it('reaches the observation, and never the credentials or verdicts it carried before', () => {
        const analysis = analyseWorkflow(DEPLOY);
        const o = workflowObservation('acme/api', 'deploy.yml', analysis, new Map(), new Date('2026-12-10T00:00:00Z'));
        expect(o?.observedSummary).toMatch(/^Presumably signs in to Google Cloud/);
        const { facts: _f, ...withoutFacts } = analysis;
        const bare = workflowObservation('acme/api', 'deploy.yml', withoutFacts, new Map(), new Date('2026-12-10T00:00:00Z'));
        expect(bare?.observedSummary).toBeUndefined();
        const { observedSummary: _s, ...rest } = o!;
        expect(rest).toEqual(bare);
    });
});

describe('a directory or cloud principal’s summary', () => {
    const cred = (ref: string): ObservedCredential => ({ ref, ageDays: 1, expires: true, boundToAgent: true, grant: 'unknown' });

    it('an Entra principal: its type and what it signs in with, and that its permissions were not read', () => {
        expect(entraPrincipalSummary('managed', [])).toMatch(/^Azure managed identity: presumably an Azure workload/);
        expect(entraPrincipalSummary('own-application', [cred('entra://d/applications/a/password/1'), cred('entra://d/applications/a/password/2'), cred('entra://d/servicePrincipals/s/certificate/3')])).toBe(
            'Application registered in this directory: presumably a service or integration that signs in as itself, with 2 client secrets and 1 certificate. Its Graph and Azure permissions are not read.',
        );
        expect(entraPrincipalSummary('third-party', [])).toMatch(/^Another organisation's application, consented in this directory: .* with no credential of its own\./);
    });

    it('a Google account: the default accounts by the shape of their address, the others by project and keys', () => {
        expect(gcpAccountSummary('123456789-compute@developer.gserviceaccount.com', 'p', 0)).toBe(
            'Compute Engine default account: VMs and other workloads run as it unless given another. No downloadable key, so only workloads Google runs (attached or impersonating) act as it. Its roles are not read.',
        );
        expect(gcpAccountSummary('p@appspot.gserviceaccount.com', 'p', 0)).toMatch(/^App Engine default account/);
        expect(gcpAccountSummary('firebase-adminsdk-ab12c@p.iam.gserviceaccount.com', 'p', 2)).toMatch(/^Firebase Admin SDK account.* 2 downloadable keys, so it is presumably also used from outside Google\./);
        expect(gcpAccountSummary('deployer@p.iam.gserviceaccount.com', 'p', 0)).toMatch(/^Service account in project p: a workload or a pipeline presumably acts as it\./);
    });
});
