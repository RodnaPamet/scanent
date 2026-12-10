/**
 * WHAT A WORKFLOW PRESUMABLY DOES — one line for `inventory-starter.csv`.
 *
 * Built only from the workflow file the `cicd` source already read: its
 * `name`, its triggers, the actions its steps use and a few commands its
 * scripts run, matched against the fixed tables below. No model, no request,
 * no guess beyond the tables: an action or a command they do not hold is
 * counted, never described. The line says "Presumably" because a step's
 * name is what it is called, not what it does.
 *
 * PURE: the parsed YAML document in, facts out; `workflowSummaryText` turns
 * facts and the token scopes into the line.
 */

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Triggers, in the words a reader uses. A trigger not listed is counted as "another event". */
const TRIGGER_WORDS: Readonly<Record<string, string>> = {
    push: 'push',
    pull_request: 'pull request',
    pull_request_target: 'pull request (target)',
    merge_group: 'merge queue',
    schedule: 'schedule',
    workflow_dispatch: 'manual run',
    workflow_call: 'call from another workflow',
    workflow_run: 'another workflow finishing',
    release: 'release',
    repository_dispatch: 'API dispatch',
    issues: 'issue activity',
    issue_comment: 'issue comment',
    pull_request_review: 'pull request review',
    pull_request_review_comment: 'review comment',
};

/**
 * Actions by `owner/repo` (or `owner/repo/path` prefix), each with what using
 * it presumably means. `null`: housekeeping that says nothing about purpose.
 * The first entry whose key is the action or a prefix of it at a `/` wins.
 */
const ACTION_WORDS: readonly (readonly [string, string | null])[] = [
    ['actions/checkout', null],
    ['actions/cache', null],
    ['actions/upload-artifact', null],
    ['actions/download-artifact', null],
    ['actions/setup-node', null],
    ['actions/setup-python', null],
    ['actions/setup-go', null],
    ['actions/setup-java', null],
    ['actions/setup-dotnet', null],
    ['docker/setup-buildx-action', null],
    ['docker/setup-qemu-action', null],
    ['docker/metadata-action', null],
    ['docker/build-push-action', 'builds a container image'],
    ['docker/login-action', 'signs in to a container registry'],
    ['google-github-actions/auth', 'signs in to Google Cloud'],
    ['google-github-actions/deploy-cloudrun', 'deploys to Cloud Run'],
    ['google-github-actions/deploy-cloud-functions', 'deploys Cloud Functions'],
    ['google-github-actions/setup-gcloud', 'runs gcloud'],
    ['google-github-actions/get-gke-credentials', 'deploys to GKE'],
    ['aws-actions/configure-aws-credentials', 'signs in to AWS'],
    ['azure/login', 'signs in to Azure'],
    ['azure/webapps-deploy', 'deploys an Azure web app'],
    ['azure/k8s-deploy', 'deploys to Kubernetes'],
    ['hashicorp/setup-terraform', 'runs Terraform'],
    ['sigstore/cosign-installer', 'signs with cosign'],
    ['actions/attest-build-provenance', 'attests build provenance'],
    ['actions/attest-sbom', 'attests an SBOM'],
    ['anchore/sbom-action', 'generates an SBOM'],
    ['softprops/action-gh-release', 'publishes a GitHub release'],
    ['ncipollo/release-action', 'publishes a GitHub release'],
    ['github/codeql-action', 'runs CodeQL code scanning'],
    ['aquasecurity/trivy-action', 'scans for vulnerabilities'],
    ['actions/dependency-review-action', 'reviews dependency changes'],
    ['dependabot/fetch-metadata', 'handles Dependabot pull requests'],
    ['peter-evans/create-pull-request', 'opens pull requests'],
    ['actions/github-script', 'scripts the GitHub API'],
    ['actions/create-github-app-token', 'acts as a GitHub App'],
    ['actions/labeler', 'labels pull requests'],
    ['actions/stale', 'closes stale issues'],
    ['actions/deploy-pages', 'publishes GitHub Pages'],
    ['actions/upload-pages-artifact', 'publishes GitHub Pages'],
    ['anthropics/claude-code-action', 'runs Claude Code, a model agent'],
    ['azure/setup-helm', 'deploys with Helm'],
    ['helm/kind-action', 'tests on a local Kubernetes cluster'],
];

/** Commands a `run:` script may hold, each with what it presumably means. Matched as words. */
const COMMAND_WORDS: readonly (readonly [RegExp, string])[] = [
    [/\bnpm\s+publish\b/, 'publishes an npm package'],
    [/\bdocker\s+push\b/, 'pushes a container image'],
    [/\bterraform\s+apply\b/, 'applies Terraform'],
    [/\bkubectl\s+apply\b/, 'deploys to Kubernetes'],
    [/\bhelm\s+(upgrade|install)\b/, 'deploys with Helm'],
    [/\bgcloud\s+compute\s+ssh\b/, 'runs commands on a VM over SSH'],
    [/\bgcloud\s+run\s+deploy\b/, 'deploys to Cloud Run'],
    [/\bgh\s+release\s+create\b/, 'publishes a GitHub release'],
    [/\bgh\s+pr\s+merge\b/, 'merges pull requests'],
    [/\bcosign\s+sign\b/, 'signs with cosign'],
    [/\bnpx\s+prisma\s+migrate\s+deploy\b/, 'migrates a database'],
];

/** What one workflow file says about itself, for the summary. */
export interface WorkflowFacts {
    /** Its `name:`, or null. Free text, cleaned by the caller. */
    readonly name: string | null;
    /** Its triggers, in reader's words, in file order. */
    readonly triggers: readonly string[];
    /** What the actions and commands it uses presumably do, deduplicated, in file order. */
    readonly doings: readonly string[];
    /** Workflows in this repository it calls, by file name. */
    readonly calls: readonly string[];
    /** Actions it uses that the table does not describe. */
    readonly otherActions: number;
}

function triggersOf(on: unknown): string[] {
    const keys = typeof on === 'string' ? [on] : Array.isArray(on) ? on.filter((t): t is string => typeof t === 'string') : isRecord(on) ? Object.keys(on) : [];
    const words: string[] = [];
    let other = false;
    for (const key of keys) {
        const word = TRIGGER_WORDS[key];
        if (word === undefined) other = true;
        else if (!words.includes(word)) words.push(word);
    }
    if (other) words.push('another event');
    return words;
}

function actionWord(uses: string): string | null | undefined {
    const ref = uses.split('@')[0].toLowerCase();
    for (const [key, word] of ACTION_WORDS) {
        if (ref === key || ref.startsWith(`${key}/`)) return word;
    }
    return undefined;
}

/** The facts of a parsed workflow document. Never throws: what it cannot read it leaves out. */
export function workflowFactsOf(doc: Record<string, unknown>): WorkflowFacts {
    const doings: string[] = [];
    const calls: string[] = [];
    let otherActions = 0;
    const add = (word: string) => {
        if (!doings.includes(word)) doings.push(word);
    };
    const use = (uses: unknown) => {
        if (typeof uses !== 'string') return;
        if (uses.startsWith('./')) {
            const file = uses.split('@')[0].split('/').pop() ?? '';
            if (file !== '' && !calls.includes(file)) calls.push(file);
            return;
        }
        if (uses.startsWith('docker://')) {
            otherActions += 1;
            return;
        }
        const word = actionWord(uses);
        if (word === undefined) otherActions += 1;
        else if (word !== null) add(word);
    };
    const jobs = isRecord(doc.jobs) ? Object.values(doc.jobs) : [];
    for (const job of jobs) {
        if (!isRecord(job)) continue;
        use(job.uses);
        const steps = Array.isArray(job.steps) ? job.steps : [];
        for (const step of steps) {
            if (!isRecord(step)) continue;
            use(step.uses);
            if (typeof step.run === 'string') {
                for (const [pattern, word] of COMMAND_WORDS) if (pattern.test(step.run)) add(word);
            }
        }
    }
    // js-yaml reads `on` as the string key "on" (YAML 1.2); a YAML 1.1 reader would have made it `true`.
    const on = 'on' in doc ? doc.on : (doc as Record<string, unknown>).true;
    return {
        name: typeof doc.name === 'string' ? doc.name : null,
        triggers: triggersOf(on),
        doings,
        calls,
        otherActions,
    };
}

/** The longest summary kept: the observed-name bound, so a cell fits the inventory's 256. */
const MAX_SUMMARY = 255;

function joinWords(words: readonly string[]): string {
    if (words.length <= 1) return words.join('');
    return `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

/**
 * The line: what it presumably does, then what it is called, when it runs,
 * what its token may write and how many repository secrets it holds. Cut at
 * `MAX_SUMMARY` on a clause, never mid-word.
 */
export function workflowSummaryText(facts: WorkflowFacts, mayWrite: readonly string[], secretCount: number, dynamicSecrets: boolean): string {
    const clauses: string[] = [];
    if (facts.doings.length > 0) clauses.push(`Presumably ${joinWords(facts.doings)}.`);
    else if (facts.calls.length > 0) clauses.push(`Presumably runs ${joinWords(facts.calls)}.`);
    else clauses.push('Purpose not evident from its steps.');
    if (facts.doings.length > 0 && facts.calls.length > 0) clauses.push(`Also runs ${joinWords(facts.calls)}.`);
    if (facts.otherActions > 0) clauses.push(`${facts.otherActions} other action${facts.otherActions === 1 ? '' : 's'}.`);
    if (facts.name !== null && facts.name.trim() !== '') clauses.push(`Workflow "${facts.name.trim()}".`);
    if (facts.triggers.length > 0) clauses.push(`Runs on ${joinWords(facts.triggers)}.`);
    if (mayWrite.length > 0) clauses.push(`Token may write ${joinWords(mayWrite)}.`);
    if (dynamicSecrets) clauses.push('Reaches secrets dynamically.');
    else if (secretCount > 0) clauses.push(`Uses ${secretCount} secret${secretCount === 1 ? '' : 's'}.`);
    let text = '';
    for (const clause of clauses) {
        const next = text === '' ? clause : `${text} ${clause}`;
        if (next.length > MAX_SUMMARY) break;
        text = next;
    }
    return text;
}
