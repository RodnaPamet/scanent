/**
 * WHICH READER CAN ANSWER WHICH CRITERION.
 *
 * A level is the ladder's rule over the verdicts a scan reported, and
 * unanswered counts as no. That is right, and it is also easy to misread: an
 * agent at H1 in a run with no reader for `H2.policy_card` did not fail that
 * criterion, nobody looked. This table is what lets a result say so. For each
 * criterion it names the readers that report a verdict about it (`reportedBy`)
 * and, among them, the ones that can report it MET (`metBy`).
 *
 * `metBy` is the smaller set on purpose. The `code` source reports NOT MET only
 * (code can show a control is missing, never that one works), and Okta's
 * `H2.credential_bound` verdict is always about an API token that acts as a
 * person, which is NOT MET. A reader that can only fail a criterion does not
 * make it reachable.
 *
 * `'inventory'` is the operator's inventory file: it declares the four H1
 * criteria and nothing above them.
 *
 * Exhaustive by type: a criterion added to the ladder is a compile error here
 * until somebody says who reads it. Held to the readers themselves by
 * `tests/criterion-readers.test.ts`, which reads each source's code for the
 * criteria it names and runs each source for the verdicts it reports.
 *
 * The table is keyed by source KIND. `runtime` has two products, LangSmith
 * and OpenShell; a configuration names one. LangSmith reports no criterion,
 * so every `runtime` entry below is OpenShell's: the gateway's policy in force
 * and, when providers are read, whether each credential is scoped.
 */
import type { HarnessSourceKind } from '@rodnapamet/scanent-contract/harness-findings';
import type { CriterionReaders, ReaderKind } from '@scanent/report/results/types';

import type { ScannerConfig } from './config';
import { isAgentSourceKind } from './scanners';

const both = (...readers: ReaderKind[]) => ({ reportedBy: readers, metBy: readers });

export const CRITERION_READERS: CriterionReaders = Object.freeze({
    'H1.registered': both('inflect-register', 'inventory'),
    'H1.owner': both('inflect-register', 'inventory'),
    'H1.axes_declared': both('inflect-register', 'inventory'),
    'H1.tier_scored_fresh': both('inflect-register', 'inventory'),

    'H2.credential_bound': {
        reportedBy: ['entra-sp', 'okta-app', 'gcp-sa', 'cicd', 'inflect-register', 'runtime'],
        metBy: ['entra-sp', 'gcp-sa', 'cicd', 'inflect-register', 'runtime'],
    },
    'H2.grant_kind_declared': both('okta-app', 'gcp-sa', 'cicd', 'inflect-register'),
    'H2.tools_allowlisted': { reportedBy: ['cicd', 'inflect-register', 'code', 'runtime'], metBy: ['cicd', 'inflect-register', 'runtime'] },
    'H2.audience_tokens': both('inflect-register'),
    'H2.policy_card': both('inflect-register'),

    'H3.manifests_pinned': both('inflect-register'),
    'H3.payloads_guarded': { reportedBy: ['inflect-register', 'code', 'runtime'], metBy: ['inflect-register', 'runtime'] },
    'H3.propose_not_commit': { reportedBy: ['inflect-register', 'code'], metBy: ['inflect-register'] },
    'H3.prior_state_reads': both('inflect-register'),
    'H3.skills_declared': { reportedBy: ['inflect-register', 'code'], metBy: ['inflect-register'] },
    'H3.delegation_narrows': both('inflect-register'),
    'H3.egress_enforced': both('inflect-register', 'runtime'),

    'H4.ledger_baseline': both('inflect-register'),
    'H4.receipts': both('inflect-register'),
    'H4.kill_switch_drilled': both('inflect-register'),
    'H4.token_budget': both('inflect-register'),

    'H5.asi_coverage': both('inflect-register'),
    'H5.evidence_emitted': both('inflect-register'),
    'H5.skills_evaluated': both('inflect-register'),
    'H5.sample_audit': both('inflect-register'),
    'H5.independent_audit': both('inflect-register'),
});

/**
 * The agent scanner's source kinds one configuration reads, in the order it
 * lists them. Another scanner's kinds read nothing that answers a criterion.
 */
export function configuredSourceKinds(config: Pick<ScannerConfig, 'sources'>): HarnessSourceKind[] {
    // Every `runtime` entry in the table is OpenShell's, so a LangSmith source
    // configures no reader: counting it would say a LangSmith-only run could
    // have shown egress enforced, which nothing it reads can.
    return config.sources
        .filter((s) => !(s.kind === 'runtime' && s.product !== 'openshell'))
        .map((s) => s.kind)
        .filter(isAgentSourceKind);
}
