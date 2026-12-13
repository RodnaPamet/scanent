# From agreement to report

The whole path of a client engagement, from the signed agreement to a shared
report and the next year's comparison. Each step says who does it, how long it
usually takes, and which page or command serves it. The
[run-book](run-book.md) has the detailed checklist for the days around the
scan; this page is the map.

Words used on this page are the run-book's: the **operator** types the
commands, the **engagement team** arranges and reads the scan, and the
client's **administrators** grant access.

## The steps

| # | Step | Who | How long | What serves it |
|---|---|---|---|---|
| 1 | The agreement, and the client's data protection review | Engagement team, the client's data protection contact | One to two weeks | [Data handling](data-handling.md); the assessment template in [Data protection](../data-protection.md) |
| 2 | Scoping: which systems, their identifiers, where it runs, who reads the results, how long they are kept | Engagement team and client | One to three meetings | [Scoping checklist](scoping-checklist.md); `scanent init --draft` in the meeting writes the answers and the access pack |
| 3 | The client's security review of the scanner | Client security | Days to weeks | The [security pack](../security-pack/README.md), [Assurance status](../security-pack/assurance-status.md) |
| 4 | Access: one read-only grant for each system in scope | Each system's administrator | One to three weeks. Usually the slowest step | The access pack `init --draft` wrote: one request per administrator with this estate's identifiers, and grant and removal scripts (Bash and PowerShell) for Azure, Google Cloud and Okta. [Access request templates](access-request-templates.md) is the same for an example estate |
| 5 | The firewall, if outbound traffic is filtered | The client's network team | Days | `firewall-hosts.txt` in the access pack; `scanent hosts --format egress-allow` prints the same |
| 6 | The machine: Docker, Podman or Kubernetes and the image (with the launcher zip, from 0.26.0, the long command lines are typed for you), or a portable zip where there is no container runtime; each checked by its signature | Operator | About an hour | [Run it](../guide/run-it.md), [With the launcher zip](../guide/run-it.md#with-the-launcher-zip), [Verify a release](../verify-a-release.md) |
| 7 | Set-up: the questions that write the configuration, the list of credentials to fill in and the signing key | Operator | A quarter of an hour | `scanent init --answers answers.json --returned access/azure-returned-values.json` after a draft; otherwise `scanent init` |
| 8 | Each credential put into the set-up's file by whoever holds it | Administrators | Hours to days | [Run it](../guide/run-it.md), step 4 |
| 9 | The check, then fixing what it names | Operator and administrators | One round trip for each fix | `scanent doctor` |
| 10 | The scan, and its completeness read first | Operator | Minutes | `scanent scan`; or `scanent assess`, which runs the check, the scan and the pack of step 13 in one command and stops at the first that is not right; [Read the report](../guide/read-the-report.md) |
| 11 | The results compared with what the client knows; the starter inventory filled in; a second scan | Engagement team and client | One to three days | `inventory-starter.csv` in each run; [Run it](../guide/run-it.md), step 7 |
| 12 | The walk-through: each finding, and who owns it | Engagement team | One meeting | `summary.html`, `report.pdf`, [Findings](../guide/findings.md) |
| 13 | The report shared with whoever the scoping agreed | Operator | Minutes | `scanent share`: one .zip of the run, checked against its manifest, with the signer's fingerprint (send it by another channel) and how to check the pack offline. `--without-local-names` leaves out the names the scan read and what the inventory declares |
| 14 | Access removed, credentials and key deleted, confirmed in writing | Administrators, engagement team | Days | Each request's "When the scan ends", and the access pack's removal scripts; [Data handling](data-handling.md#how-to-delete-everything-afterwards) |
| 15 | The next year: the same scan again, compared with this one | Operator | Minutes, once access is granted again | `scanent diff`; the filled inventory carries over |

## Where the time goes

Steps 1 to 5 take most of the calendar, and step 4 most of all. A grant with
the wrong permission is found only when the operator runs `scanent doctor`, and
costs a round trip each time. Steps 6 to 13 fit in a day once access exists.

Things that shorten the path today:

- Run `scanent init --draft` in the scoping meeting, and send each
  administrator their request from the access pack that day. Where the system
  has a command line, the request comes with a grant script that makes exactly
  the grant the scanner checks for, and a removal script for step 14.
- Ask for the firewall list in the same message as the access.
- Run `scanent doctor` as soon as the first credential arrives, one system at
  a time (`--source <kind>`), rather than waiting for all of them.
- Fill in the starter inventory in the walk-through meeting, with the people
  who know the agents in the room.
