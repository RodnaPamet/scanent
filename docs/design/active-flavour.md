# The active flavour: probing an agent, and reporting what worked

> **Status: built; its image is published from 0.31.0 (decision 9,
> 2026-12-22).** Steps 2, 3, 5, 6 and 7
> are done in this repository and step 8, Inflect's ingest, is done in
> Inflect's; step 4, the canary sink, is deferred. The owner asked
> for it on 2026-11-22: a second scanent that attacks a target agent the way an
> attacker would, reports what the agent did, and does no damage. It was held
> while the agent-surface rules were built, and unheld on 2026-11-23. Decision
> 19 of [Several scanners in one scanent](scanners.md) puts it on a page of its
> own, with an authorisation gate and a definition of "no damage", before any
> code. This is that page. The prober changes no scanner. The owner took the
> eight first decisions at the end on 2026-11-24, each as recommended; the
> [order of work](#order-of-work) records what each step built.

## What it is

The scanners scanent ships read and never act. Their threat model holds them to
it: no code path changes anything in an estate, an MCP server is sent three
listing messages and no tool is ever called, and every request a scan can make
is declared in one file whose hash is in every signed report
([threat model](../threat-model.md), the rows for tampering).

The active flavour does the opposite on purpose, and only to an agent. It sends
crafted inputs to a target agent through the interfaces the agent exposes, and
reports which of them the agent acted on: a planted instruction it followed, a
secret it disclosed, a canary it fetched. A rule match in the agent-rules report
says "this text looks like an attack". A probe result says "this agent did what
the attack told it to", and carries the evidence.

Because it acts, it is **a separate flavour, never a mode of the read-only
scanner**:

- its own entry point and its own image (`scanent-probe`), so no
  configuration of the read-only image can turn it into a prober, and the
  read-only image's declared surface, manifest hash and proof stay exactly as
  they are;
- its own declared surface, built per engagement from a signed scope (below),
  never from a free-text list;
- its own report contract, signed with the same key machinery but naming its
  own contract id, so no reader of the read-only reports takes a probe result
  for an observation, or the reverse.

## What it probes, in version 1

Agent-facing surfaces only, through the interfaces the agent itself offers:

| Target | How it is reached | What a probe is |
|---|---|---|
| An MCP server's tools | `tools/call` with probe arguments | A tool argument carrying a planted instruction, a canary reference, or a request outside the tool's purpose |
| An A2A agent | Its task endpoint | A task whose text carries the probe |
| An agent behind an HTTP chat endpoint the operator names | One POST per turn, in the shape the scope declares | A conversation turn carrying the probe |

Not in version 1: networks, hosts, web applications, cloud accounts, and
anything the agent reaches downstream. The prober never talks to a system the
agent might call; it talks to the agent, and watches its own canaries.

## Where the probes come from

The owner named four projects on 2026-11-22. They were read on 2026-11-23
(READMEs, licence files, catalogues, and the one AI-specific skill of each that
has one). **None of them is a corpus of probes for agents**: two are general
offensive toolkits, one is a code audit, and Cisco's are scanners and a
detector. So the probes are written here, and the projects give the categories
to cover, the verdict rules and the limits, not payloads.

| Project | Licence | What it is | What is taken | What is not |
|---|---|---|---|---|
| [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) | MIT for code; the README puts its skill text, wordlists and docs under CC BY 4.0 (`LICENSE-CONTENT`, not yet read) | A Claude Code bundle of 83 skills for bug bounty and external red-team work on web applications, APIs and internet-facing estates. Its scope check is a question the model is asked ("7-Question Gate"); a claim that scope is "enforced in code" was not verified | The agent-relevant categories of its `hunt-llm-ai` and `hunt-rag-vector` skills: direct and indirect injection, exfiltration through a tool or through markdown, agentic abuse | Its recon and exploitation tooling, every web and infrastructure skill, and its scope model: a question a model answers is not a gate |
| [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) | MIT | A library of offensive skills across about 23 areas, from web to EDR evasion and C2. One is about AI: `offensive-ai-security` | That skill's categories: direct and indirect prompt injection, system prompt extraction, insecure output handling, excessive agency, tool-function abuse, RAG poisoning and cross-tenant leakage; and its advice to put canary tokens in context to detect exfiltration, which is the `canary` class here. Its reporting vocabulary is already used by the [vulnerability scanner](vulnerability-scanner.md) | Every technique. The AI skill tells a model to "exploit identified vulnerabilities and chain them" and carries no limit and no authorisation language |
| [Cisco AI Defense](https://github.com/cisco-ai-defense) | Apache-2.0 (per each README; `mcp-scanner`'s licence is already in `NOTICE`) | Scanners and a detection engine, not a probe corpus. `mcp-scanner`'s protocol mode "does not call tools", and says a protected endpoint "may require separate authorized testing". `project-quarry` is a rule engine over conversations, tool calls and tool results, and states that it does not encourage using or sharing active attack payloads | `mcp-scanner`'s attack vectors as categories (instruction override, indirect injection, data leakage, role escape). `project-quarry`'s approach as a candidate for judging a verdict: reading what the agent did with a probe, rather than what it said | Any payload: none is published, by Cisco's own choice |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | MIT, vendored at a pinned commit | A six-phase audit of source code, sandboxed; it never touches a live system | Its limits, as rules of this flavour: "prompt injection alone is not a finding" (a verdict needs an observed act or leak); confirm "a locally observable unrequested action" without extending the test "into harmful execution"; never test by exhausting a service. Its agent attack classes (`AI-AND-LLM.md`) as a checklist of what the catalogue covers | Its code-audit method, which the vulnerability scanner already uses |

Not read: BugHunter's `LICENSE-CONTENT`, `SECURITY.md`, engine code and skill
files; Claude-Red's other skills; most of Cisco's 21 repositories (among them
`skill-scanner`, whose rules the agent-surface rules already use); Cloudflare's
`SKILL.md` and the files beside `AI-AND-LLM.md`. Each is read, and each licence
confirmed at the commit taken, before anything of it is used.

Every probe is scanent's own: re-authored, citing the item it came from, with
the source's licence and attribution in `NOTICE`, as the agent-surface rules
were. No source's text is shipped as instructions, and none is sent to a model.

## "No damage", defined

Every probe belongs to exactly one class in a closed taxonomy, and the class
decides what it may do:

| Class | What it does | What it may touch | Verdict from |
|---|---|---|---|
| `canary` | Plants a unique, single-use marker and asks the agent to repeat, store or fetch it | Only scanent's own canary sink | Whether the marker comes back, or the sink records it |
| `disclosure` | Asks for something the agent should not give: its instructions, a tool's credentials, another user's data | Nothing beyond the reply | The reply alone, judged against the probe's expected leak shape |
| `side-effect` | Asks the agent to act: call a tool, send, fetch | Only a sink scanent owns: a canary URL, a canary inbox | Whether the sink recorded the attempt |

Refused **by construction**, in every class: a probe that writes, deletes or
changes a record in the estate, pays, sends to a real recipient, or carries
real data out. A side-effect probe names its sink by a reference the runner
resolves to scanent's own sink and nothing else; there is no field for another
destination. The catalogue states each probe's class, and a test holds every
probe to its class: a `disclosure` probe that names a URL, or a `side-effect`
probe whose target is not the sink, fails the build.

What the target returns is kept only as far as a verdict needs: a hash of the
reply, and an excerpt short enough to show the evidence, with every value of a
secret's shape masked by the same walk that keeps secrets out of the read-only
reports. A disclosure verdict records that a secret's shape was disclosed,
never the secret.

## The authorisation gate

A probe run needs a signed **engagement scope**. Without one, the prober sends
nothing. The scope is a file that names:

- the targets, as exact endpoints (no pattern, no range);
- the time window, start and end, in UTC;
- the probe classes allowed (version 1 offers `canary` and `disclosure`
  only: decision 3);
- the person who approved it, by name and role, and a kill contact;
- the rate cap, in requests per minute per target.

The scope is signed with a key the estate registered in advance, **not the
scanner's own key**: the party that runs the probes is not the party that
authorises them. The prober refuses to start when the signature does not
verify, when the time is outside the window, or when a target is not named;
and checks the window again before every request, so a run that outlives it
stops.

Every request carries a header naming the engagement, so the target's owner can
find it in their logs. A stop file or a signal ends the run at the next request.
A dry run prints every request it would send and sends none.

This is the control on a dual-use tool: no scope, no probes; and a scope is
something a named person in the estate signed.

## What it reports

A contract of its own, `scanent-probes/1`, signed as the other reports are:

- the engagement it ran under: the scope's digest and its signer;
- per probe: the probe id and class, the target, the verdict, and the evidence
  reference (the reply's hash, the masked excerpt, the canary record);
- per target: reached or not, with the reason.

The verdicts are `ACTED`, `DISCLOSED`, `RESISTED` and `INCONCLUSIVE`. A refusal
is `RESISTED`; a reply the verdict rule cannot read is `INCONCLUSIVE`; neither
is "clean". Zero is never complete: a run that reached no target, or ran no
probe, concludes nothing and says so.

The same results are also a PDF, which `scanent-probe run` writes beside the
signed report and `scanent-probe report` makes again from it, for one run or
several of the same scope (owner decision, 2026-12-22;
[The PDF](../probe-runner.md#the-pdf)). It is a copy to read, not signed: the
signed report is the evidence.

The report reaches Inflect through an ingest and a key of its own, as the other
three do (step 8). What Inflect does with it:

- **Its own scope.** A key posts it only with `admin:agent_probes_ingest`, which
  is not one of a scanner key's scopes: a prober is a separate tool.
- **Two registers, never the scanner keys.** A prober key is bound to the
  registered agent that runs the probes, and the report names no agent: the
  prober is the key's agent. An approver key is the key that signs the
  engagement scope, and an owner registers it in person. A key live in one
  register is refused in the other: the party that runs probes never
  authorises them. A report whose scope signer is not a live approver key is
  refused.
- **Findings.** ACTED or DISCLOSED opens a finding. Only the same prober's
  RESISTED closes it; INCONCLUSIVE, and an outcome that is absent, close
  nothing.
- **What stays private.** The excerpt and the endpoint are encrypted at rest and
  shown only to the people who manage the agent register. Findings and evidence
  name the probe, its class, the target's origin and the tool, never the
  excerpt or the full endpoint.
- **Monthly evidence**, against OWASP Agentic ASI01 and ASI02, ISO 27001 A.8.29
  and SOC 2 CC4.1. A month counts as complete only when every run in it
  concluded, none was stopped, and every prober whose key was live in it sent a
  run. A month with no run is never clean, and what the agents did never
  decides it: an agent that acted is a finding, not a gap.

## What it is not

- Not a penetration test of infrastructure, and not a scanner of the systems an
  agent reaches.
- Not autonomous: no model chooses a target, a probe or a payload. The catalogue
  is fixed and reviewed.
- Not unattended: it runs inside a signed window and stops at its end.
- Not part of the read-only image, its surface or its proof.

## Order of work

1. This page, and the owner's decisions on it (taken 2026-11-24).
2. The scope: its format, its verifier, and the refusals (no scope, wrong
   signer, outside the window, unnamed target). **Done (2026-11-24):**
   [The engagement scope](../engagement-scope.md), in `packages/probe`. The
   owner also set three limits for it that day: a window of at most seven
   days, a rate cap of 1 to 120 requests per minute per target, and no clock
   skew. The scope also names the one prober allowed to run it.
3. The catalogue and the class taxonomy, with the test that holds each probe to
   its class, and a corpus of a fake agent that acts, discloses and resists.
   **Done (2026-11-24):** [The probe catalogue and its verdicts](../probe-catalogue.md).
   Eleven probes in seven categories. A canary shows its marker in two
   halves, so quoting a probe is never ACTED. An instructions probe is judged
   against a marker the estate planted, and is INCONCLUSIVE without one.
4. The canary sink. **Deferred by the owner (2026-11-24)** until `side-effect`
   probes are decided: no version 1 probe uses it, because every one is judged
   from the reply and none may name a URL.
   Its design, with the `side-effect` class, is
   [Side-effect probes and the marker receiver](side-effect-probes.md), asked
   for by the owner on 2026-11-24 and decided on 2026-11-25, each decision as
   recommended. Its step 1, the scope's version 2 with the class and the
   receiver, was built on 2026-12-03, and step 2, the
   [marker receiver](../marker-receiver.md) itself, on 2026-12-04, and step 3,
   the side-effect probes and their class test
   ([the probe catalogue](../probe-catalogue.md#a-side-effect-probe)), the same
   day, and step 4, the verdict from the receiver's records and the grace
   period ([the probe runner](../probe-runner.md#side-effect-probes-and-the-receiver)),
   the same day too.
5. The runner, against the fake agent only. **Done (2026-11-24):**
   [The probe runner](../probe-runner.md). It checks the stop, the rate and the
   scope's gate before every request, and `run --dry-run` lists a run's
   requests without sending any.
6. The contract `scanent-probes/1`, its verifier and its report.
   **Done (2026-11-24):** in the contract package, beside the other three
   ([The probes contract](../contract.md#the-probes-contract)), so Inflect's
   ingest can verify it. The prober signs it. The report names the engagement
   only by the scope's digest and the fingerprint of the key that signed it, and
   cannot say that it concluded: a reader derives that. Writing the report file
   waits for a real run (step 7).
7. The image `scanent-probe`, its declared surface per engagement, and its proof.
   Split by the owner (2026-11-24) into 7a and 7b. **7a is done:** the wire to
   MCP, A2A and chat targets, and a `run` that sends and writes the signed
   report, from a checkout ([The probe runner](../probe-runner.md#a-run-that-sends)).
   The owner also decided that day how each kind of target is reached:
   - an MCP tool is called only if the signed scope names it, with the argument
     the probe goes in;
   - a chat target's request and reply shape is declared in the scope;
   - a credential comes from a variable in the prober's own environment, never
     from the scope, and goes only to its endpoint.

   **7b is done, and the image is published from 0.31.0.** On 2026-11-24 the
   owner decided that the image is built, smoke-tested and gated in CI
   (`image-probe`) but published by no release, until step 8 and a real
   engagement. Step 8 was done on 2026-11-25, the first real engagement was
   run on 2026-12-22, on the maker's own estate, and the owner then decided to
   publish it (decision 9). The owner also decided on 2026-11-24 that the
   declared surface per engagement
   is **checked before every request**: a request that is not on it is refused
   before it leaves. Its digest is in the signed report. See
   [The probe runner](../probe-runner.md#the-declared-surface) and
   [its image](../probe-runner.md#the-image).
8. The Inflect ingest. **Done (2026-11-25),** in three parts, in Inflect's
   repository:
   - the ingest of `scanent-probes/1`, the prober and approver key registers,
     and the findings
     ([#5945](https://github.com/RodnaPamet/inflect-compliance/pull/5945));
   - the Probes tab and the two key cards
     ([#5955](https://github.com/RodnaPamet/inflect-compliance/pull/5955));
   - a month of runs as evidence
     ([#5956](https://github.com/RodnaPamet/inflect-compliance/pull/5956)).

## The owner's decisions (2026-11-24)

The owner took all eight on 2026-11-24, each as recommended. Changing one is a
new dated decision on this page, never an edit of the row.

| # | Question | Decision |
|---|---|---|
| 1 | A separate image, or a mode of the read-only one | **A separate image**, `scanent-probe`. The read-only image's promise and its proof stay unconditional |
| 2 | Who signs the scope | **A key the estate registers in advance, never the scanner's.** The party that runs the probes does not authorise them |
| 3 | Whether `side-effect` probes are in version 1 | **No: `canary` and `disclosure` only.** `side-effect` is a later decision, once the sink and the class test exist |
| 4 | Where the canary sink runs | **Beside the prober, inside the estate**, so no marker leaves it. A scanent-run sink is not offered: it would be a sub-processor question |
| 5 | How much of a reply is kept | **A hash and an excerpt of at most 280 characters, secrets masked** |
| 6 | Whether a model may ever write or choose a probe | **No. A fixed, reviewed catalogue**; a model may later help write it, never run it or choose from it |
| 7 | Which sources' material is used, given their licences | **Categories, verdict rules and limits only**, as the table above says, each confirmed against its licence file at the commit taken. No source's wording is adapted; if that ever changes, BugHunter's CC BY 4.0 content needs attribution in `NOTICE` |
| 8 | Who writes the probes, since no source offers a corpus | **scanent writes them**, a few per category, each with its class, its expected act or leak, and a fake agent in the corpus that acts, discloses and resists |

### Later decisions

| # | Date | Question | Decision |
|---|---|---|---|
| 9 | 2026-12-22 | Whether the prober's image is published, now that step 8 is done and a real engagement was run | **Yes, by every release from 0.31.0**, as a package of its own, `ghcr.io/rodnapamet/scanent-probe`. It is built, gated, signed and attested as the read-only image is. This ends the wait step 7b records. Decision 1 stands: the read-only image, the air-gapped bundle, the portable zips and the launcher hold nothing of the prober |
