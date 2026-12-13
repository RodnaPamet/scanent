# Evidence for H4 and H5

> **Status: built (2026-12-13).** The owner took the six decisions below on
> 2026-12-13 (issue #86, each as recommended). Inflect's `get_harness_register`
> returns the `operation` block (Inflect #6354) and the `inflect-register`
> source maps it to the nine criteria (`sources/inflect-register.ts`). How it
> was built differs from this page in three places, listed under "As built"
> at the end; where they disagree, that section and the code win.

## Why

The ladder's top two levels ask about **operation**, not configuration. H4 is
"observed and stoppable": the agent's actions are recorded and receipted, its
stop switch has been tried, and its spending is capped. H5 is "evidenced": its
controls produce evidence, its skills are evaluated, and somebody samples and
audits its work. Each answer is a record of something that happened.

No estate source can supply them:

| Source | Why it cannot answer H4 or H5 |
|---|---|
| `code` | Code can show a control is missing, never that it runs. It reports NOT MET only (`criterion-readers.ts`) |
| Directories and clouds (Entra, Okta, GCP, CI/CD) | They hold credentials, not the agent's actions, drills or audits |
| The operator's inventory file | It declares the four H1 criteria. A declaration of "drilled" or "audited" is a claim, not an observation |
| `inflect-register` today | It reads registration, keys and enforcement (H1 to H3). Inflect does hold H4 and H5 records, but the read does not return them |

So the place where these facts exist is the register: the governance product
that runs the agents' tool calls, keeps their decision log, ingests their
receipts, drills the kill switch and samples their proposals. The rest of this
page is about reading those records.

## The shape: one more block in the one read tool

`get_harness_register` is the only MCP tool a scanner calls (Inflect's DPIA
condition 2 allows one). Since Inflect #5004 it returns, per agent, an
`enforcement` block whose every member is the **register's** rule, decided by
Inflect, never by the scanner. H3 verdicts are mapped from it.

This design adds a second block beside it, `operation`. The same rules apply:

- **The register decides each fact.** The scanner maps a fact to a verdict and
  never recomputes a window, a rate or a threshold.
- **Facts, not records.** Ids, counts, dates and booleans. No text, no
  decision content, no receipt body, no workpaper narrative, no person's name.
  The register read already promises this, and its readers rely on it.
- **`null` when the register could not read the records in full** (a capped
  read, an unreadable table). A `null` fact is not met, and the source is
  marked incomplete for that criterion, as `skillsMounted: null` is today.
- **Only an affirmative fact meets a criterion.** An absent block, an older
  Inflect without it, or a `false` all leave the criterion unanswered or not
  met. Unanswered counts as no.

The scanner side is small. The `inflect-register` source maps each fact to its
criterion with an evidence pointer back to the register. `criterion-readers.ts`
then lists `inflect-register` for the nine criteria. Because the criteria are
already in the ladder and `inflect-register` is already a source kind, **no
contract change is needed**: no new report id and no new kind.

A standalone scan, one with no Inflect, still cannot reach H4. That is the
honest answer, and the report already says so for each criterion.

## The nine criteria

Every window below is a proposal. Decision 2 asks the owner to set them.

| Criterion | What Inflect holds | The fact it would return | Met when |
|---|---|---|---|
| `H4.ledger_baseline` | Each run's step ledger (`WorkflowRun` steps) and the AI decision log (`AiDecisionLog`, with the agent stamped by the writer) | `decisionLog: { firstAt, lastAt, countInWindow }` | The agent has decision records spanning at least the baseline period (proposed 30 days), and at least one in the window (proposed 30 days) |
| `H4.receipts` | Signed action receipts ingested per key (`AgentActionReceipt`, linked to the agent by its submitting key) | `receipts: { inWindow, verifiedInWindow }` | At least one receipt in the window, and every one of them verified (decision 3) |
| `H4.kill_switch_drilled` | The scheduled kill-switch drill (`AgentKillSwitchDrill`: `PASSED` / `FAILED` / `ERROR`, the scopes exercised, and the calls let through after the kill) | `killDrill: { lastPassedAt, lastOutcome, agentScopeHonoured }` | The last drill PASSED, within 30 days, with the AGENT scope honoured and no call after the kill. Inflect's own assessment skill uses the 30-day figure |
| `H4.token_budget` | The tenant's monthly agent token budget (`agentMonthlyTokenBudget`), and each profile version's per-run caps | `tokenBudget: { monthly: boolean, perRun: boolean }` | A monthly budget is set for the tenant, or the agent's profile in force carries a per-run token cap (decision 4) |
| `H5.asi_coverage` | Agentic evidence artefacts mapped to the OWASP agentic (ASI) controls in the tenant's catalogue | `asiCoverage: { controls, evidenced }` | Every ASI control the tenant has installed has a current artefact covering this agent or its population (decision 5) |
| `H5.evidence_emitted` | Per-agent evidence (`AgenticEvidenceArtefact`, kinds `AGENT_ACTION_RECEIPTS_PER_AGENT` and `AI_DECISION_RECORDS_PER_AGENT`) | `evidence: { lastClosedMonth, approved }` | Both per-agent kinds exist for the last closed month and are APPROVED, not NEEDS_REVIEW |
| `H5.skills_evaluated` | Each run's skill pin (`WorkflowRun.mountedSkills`) and the mount gate, which mounts only a skill with a passing evaluation record | `skills: { mounted, allEvaluated }` | Every skill the agent's runs mounted in the window was mounted through the gate. An agent that mounted none meets it only if it has a profile in force that names none (decision 6) |
| `H5.sample_audit` | The keyed sample of approved proposals given to a second person (`AgentProposalSampleAudit`) | `sampleAudit: { drawn, answered, disagreements }` | At least one sampled proposal of this agent was answered in the window. The disagreement count is reported, not judged |
| `H5.independent_audit` | The auditor agent's workpapers (`AuditWorkpaper`) and internal audit's review of them (`AuditWorkpaperSampleReview`), under the independence rule | `independentAudit: { lastWorkpaperAt, reviewed }` | A workpaper by an ACTIVE, independent auditor covers this agent's population in the window, and internal audit reviewed one of its samples |

### Notes on single criteria

- **The kill-switch drill is a tenant fact, not an agent's.** The drill tests
  the mechanism on a drill agent and does not stop every live agent. So
  `H4.kill_switch_drilled` met for one agent means "this tenant's kill switch
  works, and it reaches this agent". The verdict's evidence pointer says so.
  Drilling each agent separately would mean stopping production agents, which
  is not proposed.
- **Receipts are attributed by Inflect's binding, never by the receipt's own
  claim**, the rule Inflect's per-agent evidence already follows: a receipt
  belongs to the agent whose key submitted it.
- **`H5.evidence_emitted` reads the status, not the content.** The artefact's
  body is Evidence content, the widest surface the product has, and it never
  enters the register read.
- **`H5.independent_audit` inherits the independence rule.** A workpaper
  counts only while its auditor is independent of the audited first line. A
  finding that independence broke (`AUDITOR_INDEPENDENCE`) makes the fact
  false, not missing.

## What the report says

Nothing new is shown. Each criterion keeps its existing cell; it changes from
"no source in this configuration reads this" to MET or NOT MET with a pointer.
The level is still the ladder's rule over the verdicts, so an agent reaches H4
only when every H1 to H4 criterion is met with evidence.

Remain report-only. Inflect's owner decision of 2026-10-17 makes the ladder
report-only: a level raises findings and never gates a call. This design does
not change that.

## Decisions for the owner

1. **Read through the register only.** Should H4 and H5 be read only through
   `get_harness_register`, so a standalone scan never reaches H4 (recommended)?
   The alternative is to let the operator's inventory file declare them, which
   would make the top levels a self-declaration.
2. **The windows.** Proposed: ledger baseline 30 days, the receipt window
   30 days, the kill drill 30 days, the sample audit and the independent audit
   90 days. Each window is the register's constant, reported with the fact.
3. **Receipts: all verified, or a rate?** Proposed: every receipt in the window
   verified. One unverified receipt means the chain is not proven.
4. **Token budget: tenant or agent?** Today the monthly budget is the tenant's.
   Proposed: either the tenant budget or a per-run cap in the agent's profile
   counts. Asking for a per-agent monthly budget would need a new Inflect
   setting first.
5. **ASI coverage: which controls?** Proposed: the ASI controls the tenant's
   catalogue has installed. A tenant that installed none cannot meet it, and
   the report says why.
6. **An agent with no skills.** Proposed: `H5.skills_evaluated` is met when the
   agent's profile in force names no skills and its runs mounted none. "No
   skill to evaluate" is evidenced by the profile, not by absence.

## Steps once decided

1. **Inflect.** Extend `agent-harness-register-read.ts` with the `operation`
   block, one bounded read per record kind across the agents of one call (no
   per-agent query in a loop), each taking one past its cap. Add a unit test per
   fact and a two-tenant test. The read stays `findMany` only.
2. **scanent.** Map the facts in the `inflect-register` source, add the nine
   entries to `criterion-readers.ts`, add a fixture per verdict, and extend
   `docs/guide/read-the-report.md`'s criterion table.
3. **A release of each.** An older Inflect returns no `operation` block, and the
   scanner then reports the nine criteria unanswered, exactly as today. So the
   two can ship in either order.

## As built (2026-12-13)

- **Each fact carries `met`, decided by Inflect.** The page's fact shapes
  left some judging to the scanner (comparing `firstAt` with a baseline). That
  would have put a window in the scanner, against the page's own first rule,
  so every block carries the register's `met` beside its facts, and the
  scanner maps `met` alone.
- **The two releases do NOT ship in either order.** Step 3 said they could. The
  scanner reads the register with a strict schema, so a scanner older than
  this change refuses a read carrying `operation` and tears its whole register
  source. The scanner had to be released and deployed first, and Inflect's
  change merged after. The block itself is read leniently, so a fact added to
  it later does not repeat this.
- **Decision 4's second arm has nothing to read.** No profile version carries
  a token setting, and the engine's run ceiling binds every run alike. Only the
  tenant's monthly budget meets `H4.token_budget` until a profile setting
  exists.

