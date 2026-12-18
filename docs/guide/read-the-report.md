# Read the report

Each scan writes one folder with eight files, and two more when it read MCP servers or agent code (which holds agent skills):

| File | What it is for |
|---|---|
| `summary.html` | The report to read. Open it in a browser. It is one file, loads nothing from the internet, and prints. With JavaScript on, its top half lets you filter, sort and open each agent; with JavaScript off, it is the same results as a plain page |
| `report.pdf` | The same report as a document, to file, print or send. Its text can be selected and searched |
| `agents.csv` | One line for each agent, for a spreadsheet |
| `findings.csv` | One line for each finding, for a spreadsheet |
| `inventory-starter.csv` | Your inventory, started for you: one line for each agent no register and no inventory names, ready to fill in. See "inventory-starter.csv" below |
| `results.json` | Everything above, as data for another program |
| `report.signed.json` | The signed record of what the scanner read. The other files are worked out from it |
| `manifest.json` | The size and a checksum of each of the other files, to check that a copy of the folder is whole. A checksum is a short code worked out from a file; if the file changes, so does the code |
| `report.agent-rules.signed.json` | The signed record of what the agent-surface rules found in the MCP tool definitions and agent skills the scan read. See "Agent surface" below |
| `agent-rule-findings.csv` | One line for each rule that fired, for a spreadsheet |

This page explains `summary.html` from top to bottom, then `report.pdf`, then
the spreadsheets, then how to compare two scans.

## The one rule behind everything

**What nobody checked counts as not done.** The scanner gives an agent credit
for a control only when it saw evidence of it. A control that nobody looked
at, or that somebody claimed with nothing to show for it, counts the same as a
control that is missing.

This is deliberate. The other choice would give the best score to the agent
nobody can see into.

It has a consequence you must keep in mind: **a low level does not always mean
a badly controlled agent.** It can mean that this scan had no way to look. The
report tells the two apart, and this page shows where.

## The six levels

Every agent is placed on a ladder of six levels. An agent is at a level only
when every check on that level **and on every level below it** is met with
evidence.

<!-- guide:levels -->
| Level | Name | In plain words | An example |
|---|---|---|---|
| H0 | Shadow | It exists. Nothing more is established | A service account found in Google Cloud that is on nobody's list. The scan can say it exists and which keys it holds. Nobody has said who owns it |
| H1 | Registered | Your organisation knows it: it is on a list, has an owner, is described, and has a recent risk rating | Your inventory has a line for "Invoice triage". It names finance operations as the owner, says that the agent drafts changes for a person to approve, that it can change your content, that what it does cannot be undone but can be made up for, and that it was written in-house, and carries a risk rating dated two months ago |
| H2 | Bounded | What it can use is limited and known: its own credential, an explicit list of what it may touch | A GitHub Actions workflow that uses only the token GitHub gives each run, and states the permissions of every job explicitly, meets three of the five checks on this level: it has a credential of its own, the kind of credential is known, and what it may use is an explicit list. The other two can be checked only through an Inflect tenant |
| H3 | Guarded | What it does is checked before it takes effect | An agent whose changes are put to a person as proposals, whose tool descriptions are locked so they cannot change unnoticed, and whose outgoing connections are held to a list. The opposite: an agent whose code tells it to approve all of its own actions fails this level |
| H4 | Observed and stoppable | Going by the names of its checks: what it does is recorded, it has a spending limit, and stopping it has been practised | An agent with a record of every action, and a stop switch that was tried in a drill |
| H5 | Evidenced | Going by the names of its checks: the controls are backed by evidence and by somebody independent | An agent whose controls were audited by somebody outside the team that runs it |
<!-- /guide:levels -->

A level never stops an agent. It is a statement in a report.

The name of level H0, "Shadow", is not the same thing as a "shadow agent".
A shadow agent is an agent that is on no list. An agent can be on your list
and still be at level H0, for example when your inventory gives no risk
rating for it, or a rating older than a year. So the page can show agents at
"H0 Shadow" in its chart and "Shadow agents: 0" beside it, and both are
right.

### The checks on each level

The spreadsheet has one column for each check, named as in the first column
below. Where this guide can only go by a check's name, it says "by its name":
the full definition belongs to the people who maintain the ladder, and the
engagement team can get it for you.

<!-- guide:criteria -->
| Check | In plain words |
|---|---|
| `H1.registered` | It is on a list of known agents |
| `H1.owner` | It has a named owner |
| `H1.axes_declared` | Four things are written down: how far it acts on its own, how far into your data it reaches, how hard it is to undo what it does, and who wrote it |
| `H1.tier_scored_fresh` | It has a risk rating, and the rating is current. For an inventory: dated within the 365 days before the scan. An Inflect tenant goes by change, not by age: the rating stops counting when the agent has since changed in a way that raises its risk |
| `H2.credential_bound` | It acts with a credential of its own. A token that acts as a person does not count; nor does a workflow that is handed a stored secret |
| `H2.grant_kind_declared` | It is known which kind of credential it has: one that acts for the agent itself, or one that acts on behalf of a person |
| `H2.tools_allowlisted` | What it may use (its tools, or for a workflow its permissions) is an explicit list. "Everything", or a wildcard (a `*` that means "all"), is not a list |
| `H2.audience_tokens` | Its keys work only through short-lived tokens limited to named tools. Checked only through an Inflect tenant |
| `H2.policy_card` | By its name: a written policy for the agent (a "policy card") exists. Checked only through an Inflect tenant |
| `H3.manifests_pinned` | The descriptions of its tools are locked ("pinned"), so a changed tool is noticed |
| `H3.payloads_guarded` | Something inspects a call before it runs |
| `H3.propose_not_commit` | It proposes changes for approval. It does not apply them by itself |
| `H3.prior_state_reads` | By its name: it reads how things stand before it changes them |
| `H3.skills_declared` | Its instructions and skills come from places that are declared, not from whatever files happen to be on the machine |
| `H3.delegation_narrows` | By its name: when it hands work to another agent, that agent gets less authority, not more |
| `H3.egress_enforced` | Its outgoing network connections are held to a list, and the limit is really enforced, not only written down |
| `H4.ledger_baseline` | A record of its decisions goes back at least 30 days, and it has one from the last 30. Checked only through an Inflect tenant |
| `H4.receipts` | Its actions in the last 30 days left signed receipts, and every one of them checked out. Checked only through an Inflect tenant |
| `H4.kill_switch_drilled` | The stop switch was tried in a drill in the last 30 days, it passed, and it reached agents. The drill is the organisation's, not this agent's alone. Checked only through an Inflect tenant |
| `H4.token_budget` | A monthly limit on what agents may spend is set. Checked only through an Inflect tenant |
| `H5.asi_coverage` | Every agent security control the organisation installed (OWASP's agentic list) has current evidence for this agent or for all agents. Checked only through an Inflect tenant |
| `H5.evidence_emitted` | Its evidence for last month exists and was approved. Checked only through an Inflect tenant |
| `H5.skills_evaluated` | The skills it used passed an evaluation before they were loaded, or it uses none. Checked only through an Inflect tenant |
| `H5.sample_audit` | Somebody answered a check of a sample of its proposals in the last 90 days. Checked only through an Inflect tenant |
| `H5.independent_audit` | An independent auditor's work in the last 90 days was itself reviewed. The audit is the organisation's, not this agent's alone. Checked only through an Inflect tenant |
<!-- /guide:criteria -->

## What a scan on its own can show

This is the most important limit to understand. A scan "on its own" is one
with no Inflect tenant: the normal case in this guide. (An Inflect tenant is
an organisation's own account on Inflect, a separate compliance product from
the company that licenses this scanner. It keeps a register of the
organisation's agents. You do not need one.)

Many checks can only be confirmed by a system that holds an organisation's
own register of agents. The scanner reads one such system, an Inflect tenant.
Without it, nothing the scanner reads can confirm those checks, so they count
as not done, for every agent.

<!-- guide:ceilings -->
| What the scan had | Highest level it can show for any agent |
|---|---|
| The systems only, and no inventory | H0 |
| The systems and your inventory | H1 |
| The systems and an Inflect tenant's register | H5 |
<!-- /guide:ceilings -->

Level by level:

| Level | Can a scan on its own show it? |
|---|---|
| H0 | Yes. It is where every agent starts |
| H1 | Yes, with your inventory. Everything it rests on is then "declared by the operator" |
| H2 | No. Two of its five checks can be confirmed only through an Inflect tenant. The scan can still show the other three one by one, from Microsoft Entra ID, Google Cloud, Okta, GitHub Actions and an NVIDIA OpenShell gateway |
| H3 | No. Five of its seven checks can be confirmed only through an Inflect tenant. The other two, that outgoing connections are held to a list and that something inspects a call before it runs, an NVIDIA OpenShell gateway can also confirm, for an agent in one of its sandboxes. From agent code the scan can show three of them as **failed**, never as met: code can show that a control is missing, not that one works |
| H4 | No. Every check on it can be confirmed only through an Inflect tenant, from the records it keeps of the agent's work |
| H5 | No. The same |

So in a scan on its own, **every agent is reported below its expected
level**. That is a limit of what was read. The report says so itself, in its
second section, in these words: "This run could not have shown any agent at
its bar". Do not read it as every agent having failed.

What a scan on its own does show well: which agents exist, which of them you
did not know about, which keys they hold and how old those are, which tools
they can call, and which individual checks were seen to fail.

## The page, from top to bottom

The page has two layers.

- **The plain page** is every section below, in this order. It is what you see
  with JavaScript turned off, and what prints.
- **The interactive view** sits after the first two sections, once the page's
  own script has run. It shows the same results with controls, and it hides the
  plain sections it repeats (the summary, the main table, the shadow agents,
  the identities, the findings and the comparison) so they are not shown
  twice. Everything it shows comes from the same results; it works nothing
  out for itself. [The interactive view](#the-interactive-view) describes it.

Neither layer loads anything. The page carries its own data and its own
script, and tells the browser to run that script and nothing else.

### The top of the page

The name you gave the scan, its id, and the time of the scan. Then one line:

- **"Complete. Every listed source was read in full."** A "source" is one
  kind of system that was read.
- **"Incomplete:"** followed by how many sources were not read in full.

Read this line first. Everything below depends on it.

### Completeness per source

A table with one line for each kind of system: whether it was read in full,
the reason if not, how many records were read, and how many agents were found
there.

When a system is "Incomplete", the reason is one of these:

| Reason | What happened | What to do |
|---|---|---|
| `AUTH_FAILED` | The credential was missing, refused or unusable | Check the credential and its role. Run the check step again |
| `UNREACHABLE` | The system did not answer, or answered with an error | Check the network path and the firewall |
| `RATE_LIMITED` | The system said the scanner was asking too fast | Scan again later |
| `TIME_BOX` | The scan ran out of time before this system was read in full. The whole scan is given ten minutes unless the set-up changes it; systems are read side by side, and one that is not finished by then is marked incomplete | Scan again, or ask for the time limit to be raised |
| `BYTE_CAP` | A size limit was reached: there was more than one scan may hold | Look at the note under the table, which names what was too large. Split the scan into smaller ones. The engagement team can advise |
| `PAGINATION_TORN` | A list came back broken, or its next page could not be followed | Scan again. If it repeats, report it |
| `UNPARSEABLE` | A piece of agent code was read but part of it could not be worked out | Tell the engagement team. An agent the scanner could make out is in the report, with no level, because what it holds may be incomplete. An agent in a file the scanner could not read at all is missing from the report |

Under the table, each incomplete system has a note that says why in a
sentence. For agent code it also lists the places that were not read, up to
25 of them, each as `code://<folder label>/<path>#L<line>`. Those are the
files to look at.

**An incomplete scan is never a clean result.** A system that was read only in
part may hold agents, tools and failed checks that the page does not show. So
on an incomplete scan the page never says that something is gone, closed or
resolved.

### What this scan could not evidence

This section states the highest level the scan could have shown for any
agent, as explained above. It then lists every check that nothing in this
scan could have confirmed, and why:

- "No reader in scanent reports this criterion": no scan can confirm it today.
- "A reader exists; this run did not configure it": a system that could
  confirm it was not part of this scan.

A "criterion" is a check, and a "reader" is the part of the scanner that
reads one kind of system. The page uses several words like these where this
guide uses plainer ones:
[Words the results use](#words-the-results-use) lists them.

### Estate summary

Eight numbers:

| Number | Meaning |
|---|---|
| Agents found | Everything the scan found: agents, and automated accounts that may not be agents |
| Judged | Those that were given a level |
| Not judged | Those that were given no level, because a system they depend on was not read in full |
| Below their bar | Judged agents below the level expected of them (see "The bar" below). An unregistered identity is held to no bar and is not counted here |
| Shadow agents | On no list, and showing a sign of an AI model |
| Unregistered identities | On no list, and showing no sign of an AI model |
| Can pay | Agents whose code calls a payment client. Only in a scan that read code under the newest report format |
| Orphan credentials | Keys and secrets that no agent uses |

Then a small chart of how many judged agents are on each level.

**If the scan found no agents at all**, this section says so in a highlighted
box: "This scan found no agents. That is a finding, not a clean result." An empty result
is what a scanner pointed at the wrong place looks like. It is never good
news by itself.

### Agents and criteria

The main table. One line for each agent, one column for each check.

The first columns:

| Column | Meaning |
|---|---|
| Agent | The scanner's id for the agent. If your inventory names it, the name is shown, marked "name declared by the operator". An agent whose code calls a payment client is marked "Code calls a payment client" |
| Registration | "Not registered", "Declared by the operator" (it is in your inventory) or "In the Inflect register" |
| Reach | "Read only", "Write or external", or "Unknown" |
| Level | The level, or "Not judged" |
| Bar | The level expected of this agent, and "At bar", "Below bar", or "Held to no bar". An unregistered identity is held to no bar: its row shows the bar its reach would carry and "Held to no bar", and it is never counted as below one |

Then one small cell for each check:

| Cell | In the spreadsheet | Meaning |
|---|---|---|
| E | `EVIDENCED` | Met. A system showed it |
| D | `DECLARED` | Met on what your inventory says. The scanner did not see it for itself |
| M | `MET_UNEVIDENCED` | Reported as met, with nothing to show for it. Counts as not met |
| N | `NOT_MET` | Not met. A system showed it failing |
| n | `NOT_MET_DECLARED` | Not met on what your inventory says. No system saw it fail. Only on two of the H1 checks: see below the table |
| · | `UNANSWERED` | Nobody answered, although something in this scan could have. Counts as not met |
| – | `NOT_READABLE` | Nothing in this scan could have answered. Counts as not met |

The difference between a capital N and the last two matters. N is a failure
somebody saw. The dot and the dash mean nobody looked.

The small n is different again, and it appears on two checks only. When you
give an inventory, `H1.axes_declared` or `H1.tier_scored_fresh` is not met
when the line for that agent leaves out the four descriptions or the risk
rating, or when its rating is not dated within the 365 days before the scan.
No system saw anything fail. The page's pop-up text for that cell says "Not
met on what the operator declared in the inventory; no source saw it fail".
The fix is to complete the inventory.

**Reach** is what the agent can do. A tool that does not state that it only
reads is treated as able to change things. An agent is shown as "Read only"
only when all its tools say so **and** the scan read your MCP servers in
full; otherwise a tool that can write might simply be missing from the
picture, and the reach is "Unknown".

**The bar** is the level expected of an agent: H2 for an agent that only
reads, and H3 for one that can write, can reach outside, or whose reach is
unknown. An agent that can only read can do less harm, so less is expected
of it.

On a large scan this table shows the 500 agents that most need attention, and
says so. The spreadsheet always has all of them.

### Shadow agents

The agents that are on no list, and that show a sign of an AI model: found in
agent code, in a tracing system or on a tool server, or listing a tool or a
model. With no inventory and no Inflect tenant, nothing is on a list, so the
section says that instead of repeating the table.

### Unregistered identities

The automated accounts that are on no list and show no sign of an AI model: a
build workflow that holds a key, a service account. The page says "The scan
cannot show that one of these runs no model." Each has one finding of medium
severity, and none is held to the bar.
[findings.md](findings.md#unregistered_identity) says what to do with them.

### Payment capabilities

The agents whose code calls a payment client: a library that lets a program
pay for something on its own. For each, the page names the library and the
place in the code, as a file and a line, and never an amount, a wallet or a
key. The scanner reads this from code only, and only from the file that
defines the agent. The page says how many agents were read for it: for the
others, the scan says nothing about payment.

"None seen" is never "cannot pay". A payment client wrapped in another module
is out of the reader's sight, so the page says, for example, "None seen in the
code this scan read. That is not a statement that no agent can pay". The
scanner reads no spending limit either, so a registered agent that can pay
has a `SPENDING_AGENT_UNDECLARED` finding, and an unregistered one is a shadow
agent to register first.
[findings.md](findings.md#spending_agent_undeclared) says what to do.

### Orphan credentials

Keys and secrets that the scan saw attached to no agent. A second list, "Seen
unbound, not concluded", holds those the scan could not be sure about, because
a system that might have named their user was not read in full.

### Since the previous run

Shown in a run written to a folder (`--out`). Before the scanner writes a run,
it reads the run the folder last pointed to (`latest.json`) and compares the
two, by the same rules as `scanent diff`. The section starts with one of that
comparison's three sentences (see [Comparing two runs](#comparing-two-runs)),
names the earlier run, and lists level changes, new agents, agents gone,
agents not seen, changes in completeness, and findings opened or closed. Each
list shows at most 200 lines and says how many it holds.

Two other answers are possible:

- "This output directory held no earlier run, so there is nothing to compare
  with." The first run in a folder says this.
- "Not compared with …", and why: the earlier run is from another scanner, was
  scored on another version of the ladder, is not earlier, or its results file
  could not be read. A file that could not be read is never half-read.

### Findings

Every finding, most severe first. Click a title to open its explanation.
[findings.md](findings.md) explains each kind and what to do.

"No finding was raised" on an incomplete scan is followed by "The scan is
incomplete, so this is not a clean result."

### Integrations

Only when the integrations scanner is set up
([what-it-reads.md](what-it-reads.md#microsoft-entra-id-for-integrations)).
It opens with its own completeness: for each product it read (Microsoft Entra
ID, Okta, GitHub), whether its applications, their grants and, for Entra if
asked for, their sign-ins were read in full, and how many of the product's
own applications (Microsoft's, Okta's) were left out as the platform. Then the counts, the integration
findings ([findings.md](findings.md#integration-findings)), the questions that
could not be concluded and why, grouped by product, and one row per
application: its product, its publisher, its owners, its grants, whether any
is high-privilege, and when it last signed in. "Not read" in a cell means the
scan did not read that part, not that it is empty. "Not exposed by Okta" (or
GitHub) means that product does not record it at all, so the scan cannot
answer it. Permissions the scanner's lists do not know are listed next, for
you to judge, and last, for GitHub, the organisation's webhooks: where it
sends its events, by the server's name only.

**"AI agent: Codex, published by OpenAI"** under an application's name means
it is on scanent's list of applications whose own vendor publishes them to run
its AI on what they are granted: AI coding agents installed as GitHub Apps,
for example. The match is on the vendor's own id for the application (a GitHub
App's id and its name, or an Entra application id), never on the name it was
given, and the counts say how many such applications there are and how many of
them hold a high-privilege grant. It is a label, not a finding: what the
application may do is still judged from its grants, and an application the
list does not name may run a model too. Each entry on the list cites the
application's public page and the vendor's own documentation; ask your scanner
provider which applications it names. These applications are not in the agent table: an installed application lists
no tool, model or code the agent scanner can read.

The same section is in `report.pdf`, and the same rows are in
`integrations.csv` and `integration-findings.csv`. The signed report it comes
from is `report.integrations.signed.json`, beside `report.signed.json`.

It ends with "Since the previous run": the applications new, gone and not
seen, and the integration findings opened, closed and "no longer raised, not
concluded", by the same rules as the agent comparison. A finding is closed
only when this scan answered its question; when, say, the sign-in read failed,
an "unused" finding that is no longer raised is not concluded, with the
reason.

**When only the integrations scanner ran** (you configured no agent source),
the page and the PDF are titled "Integrations scan results", say first that
the agent scanner did not run, and hold only this section, the provenance and
the limits. Nothing on them is an agent result: there is no estate, no
matrix, no agent finding, and no `agents.csv`.

### Agent surface

Shown when you configured an `mcp` source, or a `code` source (which reads the
agent skills in its folders unless told not to). Static rules are run over the
text of each MCP tool definition the scan read, its description and its input
schema, and over each agent skill's `SKILL.md` and the scripts beside it,
looking for an attack written into them: a hidden instruction to the model, an
executable payload, an instruction to send data or take credentials, a claim to
be vouched for by a model vendor. The section says first whether everything was
read: "No rule fired" appears only after a complete read, and an incomplete
read keeps what it found and says nothing clean. "Nothing was read" means the
scan found no tool definition and no skill: that is not a clean result either.
Then how many tool definitions, skills and scripts were read, each place read
(an MCP server or a code folder) and whether it was read in full, and each
finding: its severity, its code, the rule that fired and where (the tool or the
file, and the field).

A finding is a suggestion for you to confirm, not proof: a legitimate tool can
describe reading a file, and a skill about security can quote an attack. It
never changes an agent's level, and the text it fired on is not in any output,
so open the tool's definition on its server, or the skill's file, to judge
it. The same section is in `report.pdf`, the same rows are in
`agent-rule-findings.csv`, and the signed report is
`report.agent-rules.signed.json`, beside `report.signed.json`.

### Inventory

Shown only when you gave an inventory. How many lines it has, how many
matched an agent the scan found, and which did not. A line that matched
nothing is "declared, not found by this scan". That is not a statement that
the agent is gone: the scan may not read the place where it lives.

### What this page does not say

The last section of the page, and of `report.pdf`. Seven sentences that say
what the results cannot tell you: that a system not read in full closes
nothing, that a check nobody answered counts as not met, that a declaration is
never shown as an observation, that an unregistered identity is held to no
bar, that an empty scan is a finding, that "no payment client seen" is not
"cannot pay", and that the signed report is the record.

### Provenance

The technical record: which version of the scanner ran, the fingerprint of
the signing key, and a checksum of the signed report. Keep this section with
any copy of the report you pass on. It lets somebody else check that the
files belong together.

Two lines here are easy to misread:

- **"Signer key fingerprint"** is a checksum of the public half of the
  signing key. It is not the key itself, so it does not look like the key.
  The set-up step and the check step print both: the key, and beside it a
  line "Signer key fingerprint, as a report's summary shows it". That second
  value is the one to compare with this page.
- **"Register claims"** has three possible values. "No register was read by
  this run" is the usual one: the scan read no Inflect register, so nothing
  here comes from one. "Read from the register by this run" means the scan
  read an Inflect register itself. "Taken from the report as stated; not
  verified by this run" appears only when the page was made later from
  somebody else's report.

## The interactive view

With JavaScript on, the page shows the following after "What this scan could
not evidence". Every count is over the whole scan, never over what a filter
shows.

- **Overview.** First, which systems were not read in full, if any. Then the
  number of agents below their bar, beside a ladder of how many judged agents
  are on each level, and a row of tiles: agents found, not judged, below their
  bar, shadow agents, unregistered identities, orphan credentials, can pay,
  sources incomplete and findings. Selecting a tile or a level filters the
  table below to those agents.
- **Three charts.** Judged agents per level, with a dashed line after the
  highest level this scan could have shown: a level to its right could not
  have been stated by this scan, so an empty bar there says nothing. Findings
  by severity. And each system that was read, incomplete ones first, with how
  many agents and records came from it.
- **Since the previous run**, when there was one, as above.
- **Agents and criteria.** The same table as the plain page, with every agent,
  in pages of 25 to 250 rows. You can search by id, name, owner, purpose or
  system, filter by level, by where an agent stands against its bar, by
  registration, by the system it was found through, by finding, by payment,
  and by the state of one check, and sort. Selecting an agent opens a panel
  with everything about it: where it was found, who owns it (as declared and
  as observed), its level and bar, why it was not judged if it was not, every
  check with its evidence, and its findings. Selecting a cell opens that one
  check: its state, whether it was observed or declared, and the evidence. In
  the table, the arrow keys move between cells.
- **Shadow agents and unregistered identities**, each a list you can page
  through, each name opening the same panel.
- **Findings**, filtered by severity, by code, or by words in the title.

An evidence reference is shown as text. It is a link only when it is an
address starting with `https://`; one that carries a user name or password is
never a link, and that part is shown as `***`.

On a scan of thousands of agents the page is larger: it carries every agent
and every finding for these controls (about 12 MB for 5,000 agents). The
findings past the 2,500 most severe are listed with their titles; their
descriptions are in `findings.csv`.

## report.pdf

The same results as a document, in this order: a cover with the scan's id and
time, the scanner's version and the checksum of its manifest, and the estate
in numbers; completeness per source and what the scan could not evidence;
findings by severity, then each finding; one line for each agent with its
registration, reach, level and bar; the table of agents and checks, by the
same letters as the page, on landscape pages; a section for each agent with
every check under its state; the shadow agents, unregistered identities,
orphan credentials and agents that can pay; the comparison with the previous
run; the integrations section and the agent-surface section, when those ran;
and what the document does not say.

On a large scan the document lists the first 500 agents, gives a section of
their own to the first 100, and describes the first 300 findings in full, in
the same order as the page, and says where the rest are. Its text is real text
in the standard PDF fonts. A character those fonts cannot show (most
non-Latin scripts) is written as a code such as `\u{540d}`; the page and the
spreadsheets show it as it was.

## Words the results use

| Word | Meaning |
|---|---|
| Incomplete | A system was not read in full. Things may be missing. Nothing is concluded from their absence |
| Not judged | The agent was found, but it has no level, because a system that could have said something about it was not read in full. In the spreadsheet its level is empty. It is never shown as H0 |
| Declared by the operator | It comes from your inventory. The scanner did not observe it. It counts for level H1 only, it is labelled in every file, and it is never put in the signed report |
| Not checked | Used by the check step (`doctor`), for a check it did not make. It always gives the cause: "not applicable" (there was nothing to check), "blocked" (an earlier check failed, so this one could not be made) or "not observable" (nothing the scanner reads can answer it, and the line says what to confirm by hand). It is never counted as passed |
| Not concluded | Something is no longer reported, and the scan cannot say that it is gone |
| Shadow agent | An agent that is on no list. Not the same as level H0, which is also named "Shadow": see [The six levels](#the-six-levels) |
| Orphan credential | A key or secret that no agent uses |
| Pinned | A tool's description has been locked to a known version, so a later change is noticed |
| Criterion (plural: criteria) | A check. This guide says "check" |
| Rung | A level. "The next rung" is the next level up |
| Harness | The set of controls around an agent. "Below the harness bar" means below the level expected of the agent |
| Estate | Everything you asked the scanner to read |
| Operator | Whoever supplied the inventory and runs the scanner: normally your organisation |
| Source, source kind | One kind of system that was read, such as Okta or agent code |
| Reader | The part of the scanner that reads one kind of system |
| Fingerprint | A short code worked out from something longer, such as a key or a list. If the thing changes, so does the code |

When an agent is not judged, the page gives a code and a sentence for each
reason:

| Code starts with | Meaning |
|---|---|
| `SOURCE_INCOMPLETE` | A system the agent was found in was not read in full |
| `VERDICT_SOURCE_INCOMPLETE` | A system that reports on agents found elsewhere was not read in full |
| `OTHER_SOURCE_INCOMPLETE` | Not a reason, a note: another system was not read in full, and it does not affect this agent |

## The two spreadsheets

Both open in any spreadsheet program. A cell that a spreadsheet might run as
a formula is written with a leading single quote, so it is shown and never
run.

### agents.csv

One line for each agent. The first columns:

| Column | Meaning |
|---|---|
| `discoveredId` | The scanner's id for the agent. Copy it exactly when you write an inventory |
| `observedName` | The name the system gives it: an Entra service principal's display name, a Google service account's email, an Okta app's label or API token's name. Empty when no system gave one. It is only a label; it registers nothing |
| `declaredName`, `declaredOwner`, `declaredPurpose` | What your inventory says. Empty if the agent is not in it |
| `observedOwnerKind`, `observedOwnerRef` | The owner a system reported: a user or a group, and its id |
| `discoveredVia` | The kind of system the agent was found in |
| `registration` | `NONE`, `DECLARED_INVENTORY` or `OBSERVED_REGISTER` |
| `classification` | `REGISTERED`, `SHADOW_AGENT` (on no list, with a sign of an AI model) or `UNREGISTERED_IDENTITY` (on no list, with none) |
| `modelSigns` | The signs of an AI model the scan saw, separated by `;`: `FOUND_IN_CODE`, `FOUND_IN_RUNTIME`, `FOUND_ON_MCP_SERVER`, `LISTS_A_TOOL`, `LISTS_A_MODEL`. Empty when it saw none |
| `judged` | `yes` or `no` |
| `level` | The level. Empty when not judged |
| `observedLevel` | The level if everything from your inventory is set aside |
| `notJudgedReasons` | Why not, when not judged |
| `reach` | `READ_ONLY`, `WRITE_OR_EXTERNAL` or `UNKNOWN` |
| `bar` | The level expected of it |
| `shortfall` | `yes` when the agent is below its bar. `not held to a bar` for an unregistered identity |
| `blockingNextRung` | The checks that stand between the agent and the next level |
| `credentials`, `tools`, `writeCapableTools`, `unpinnedWriteTools` | Counts: its keys, its tools, the tools that can change things, and those of them that are not pinned |
| `paymentCapabilities` | Where its code calls a payment client, as `<library> at <place>`, separated by `;`. `NONE_SEEN` when the code was read and none was seen in the agent's own file, which is not "cannot pay". `NOT_REPORTED` when the scan said nothing about it |

Then one column for each check, holding one of the six words in the table of
cells above.

Useful first sorts: by `classification` to see what you did not know about; by
`unpinnedWriteTools` to see the agents that can change the most with the
least review; by `observedOwnerRef` to find agents with no owner.

### inventory-starter.csv

Your inventory, started for you. An estate with no register and no inventory
reads every agent it has as unregistered; this file is the first draft of the
list that says which ones you know and who owns them. It has one line for
each agent that no register and no inventory names: with no inventory, every
agent; with one, only the new ones, to add to it.

| Column | What the scan put in it |
|---|---|
| `discoveredId` | The agent's id, exactly as the scan reports it |
| `name` | The name the system gives it, or its id without the leading kind (`github:workflow:`) when the system gives none |
| `owner` | The owner a system reported, as `user <id>` or `group <id>`, when one did. Empty otherwise |
| `purpose` | Always empty |

Fill in `owner` and `purpose` for each agent you know, and delete the line of
any you do not: an agent with no line stays unregistered, which is the honest
answer for one nobody owns. Then save the file, name it in the configuration
(`"inventory": { "path": "/etc/scanent/inventory.csv" }`) and scan again.
[The scanner guide](../scanner.md#the-inventory) has the optional columns.

A line with an empty `owner` or `purpose` stops the next scan with a
configuration error that names the line. That is on purpose: a starter nobody
reviewed must not declare every agent registered and owned. A pre-filled
owner is what a system reported, and you confirm it when you write the
purpose beside it.

Keep the file. Next year's scan, run with it, lists each line it no longer
finds as declared and not found, and shows each agent that is new since as
unregistered: that comparison is the year's change.

### findings.csv

One line for each finding:

| Column | Meaning |
|---|---|
| `code` | The kind of finding. [findings.md](findings.md) explains each |
| `severity` | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL` |
| `type` | `NONCONFORMITY` (something is not as it should be) or `OBSERVATION` (something to look at) |
| `sourceRef` | A stable reference for the finding. The same finding has the same reference in the next scan |
| `discoveredId` | The agent it is about. Empty for a finding about the scan itself or about a credential |
| `title`, `description` | What was found, in words |

## Comparing two runs

One scan is a snapshot. Two scans show what changed. The command is in
[run-it.md](run-it.md#running-it-again-and-comparing). It prints a short text
report.

It starts with one of three sentences:

| It says | Meaning |
|---|---|
| "No difference, and every comparison could be made." | Nothing changed |
| "The two runs differ." | Something changed, listed below |
| "No difference was found, but not every comparison could be made." | Do not read this as "nothing changed". Something could not be compared, and the end of the report says what |

The report then has up to ten headed parts, printed in this order. A part
with nothing to say is left out.

1. **Warnings.** Read these first: they change how to read the rest. For
   example `INVENTORY_DIFFERS` says that the two scans used different
   inventories, or that one had none. Then what you declared shows up as a
   change, although nothing in your systems moved.
2. **Completeness.** Did a system that was read in full before come back
   incomplete? If so, treat the rest with care.
3. **Agents.** "new" is an agent that was not there before. "gone" is used
   only when every system the agent was found in was read in full this time.
   Otherwise the word is "not seen", with the reason, and nothing is
   concluded.
4. **Levels.** "level up" or "level down". Levels are compared only for
   agents that both scans judged.
5. **Criteria.** One line for each check whose answer changed, written as
   "before -> after". Each side is the word the spreadsheet holds for that
   cell, from the table above: for example `NOT_READABLE -> DECLARED` for a
   check that nothing could answer before and that your inventory answers
   now.
6. **Criteria reported, not concluded.** The same lines, for an agent that
   one of the two scans did not judge. Nothing is concluded from them.
7. **Reach, bar, shortfall, registration and payment.** One line for each of
   these that changed for an agent, for example
   `registration: NONE -> DECLARED_INVENTORY` when you add an agent to your
   inventory. A payment line shows what the code was seen to call before and
   after. `NONE_SEEN` after a payment client is a change in what was seen, not
   evidence that the agent can no longer pay. Where only one of the two scans
   said anything about payment, nothing is compared, and the comparison says
   so under "Not concluded".
8. **Orphan credentials.** "opened" is new. "closed" is used only when the
   newer scan has the evidence to close it. Otherwise the line reads "no
   longer reported, not concluded".
9. **Findings.** The same three words. A `SPENDING_AGENT_UNDECLARED` finding
   is never closed by a scan (`NOT_CLOSED_BY_A_SCAN`): see
   [findings.md](findings.md#spending_agent_undeclared).
10. **Not concluded.** Every comparison that could not be made, and why.

The rule is the same as for one scan: **something missing counts as gone only
when the place it would be in was read in full.**

The comparison refuses to run, and says why, when the newer scan is not later
than the older one, when the two scans come from different scanners, or when
they were scored on different versions of the ladder.

A scan on its own does not remember earlier scans. So a drop in an agent's
level is something you see here, in the comparison, and not as a finding in
the report of one scan.

## Where the detail is

- [../scanner.md](../scanner.md#local-results): every file and every rule
  behind this page.
- [../contract.md](../contract.md#the-ladder): the ladder and the signed
  report, for a technical reader.
