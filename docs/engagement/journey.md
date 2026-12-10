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
| 2 | Scoping: which systems, their identifiers, where it runs, who reads the results, how long they are kept | Engagement team and client | One to three meetings | [Scoping checklist](scoping-checklist.md) |
| 3 | The client's security review of the scanner | Client security | Days to weeks | The [security pack](../security-pack/README.md), [Assurance status](../security-pack/assurance-status.md) |
| 4 | Access: one read-only grant for each system in scope | Each system's administrator | One to three weeks. Usually the slowest step | [Access request templates](access-request-templates.md); `scanent init --print-access` prints the same for one set-up |
| 5 | The firewall, if outbound traffic is filtered | The client's network team | Days | `scanent hosts --format egress-allow` prints the exact list for one set-up |
| 6 | The machine: Docker, Podman or Kubernetes; the image, checked by its signature | Operator | About an hour | [Run it](../guide/run-it.md), [Verify a release](../verify-a-release.md) |
| 7 | Set-up: the questions that write the configuration, the list of credentials to fill in and the signing key | Operator | A quarter of an hour | `scanent init`, or `scanent init --answers <file>` |
| 8 | Each credential put into the set-up's file by whoever holds it | Administrators | Hours to days | [Run it](../guide/run-it.md), step 4 |
| 9 | The check, then fixing what it names | Operator and administrators | One round trip for each fix | `scanent doctor` |
| 10 | The scan, and its completeness read first | Operator | Minutes | `scanent scan`; [Read the report](../guide/read-the-report.md) |
| 11 | The results compared with what the client knows; the starter inventory filled in; a second scan | Engagement team and client | One to three days | `inventory-starter.csv` in each run; [Run it](../guide/run-it.md), step 7 |
| 12 | The walk-through: each finding, and who owns it | Engagement team | One meeting | `summary.html`, `report.pdf`, [Findings](../guide/findings.md) |
| 13 | The report shared with whoever the scoping agreed | Operator | Minutes | The run's files; keep `report.signed.json` with any copy used as evidence |
| 14 | Access removed, credentials and key deleted, confirmed in writing | Administrators, engagement team | Days | Each [access request template](access-request-templates.md), "When the scan ends"; [Data handling](data-handling.md#how-to-delete-everything-afterwards) |
| 15 | The next year: the same scan again, compared with this one | Operator | Minutes, once access is granted again | `scanent diff`; the filled inventory carries over |

## Where the time goes

Steps 1 to 5 take most of the calendar, and step 4 most of all. Access is
asked for in words, granted by hand in each system's console, and checked only
when the operator runs `scanent doctor`, so a grant with the wrong permission
costs a round trip each time. Steps 6 to 13 fit in a day once access exists.

Things that shorten the path today:

- Send the access requests the day the scope is signed, not after the set-up.
  The templates need only the identifiers the scoping already names.
- Ask for the firewall list in the same message as the access.
- Run `scanent doctor` as soon as the first credential arrives, one system at
  a time (`--source <kind>`), rather than waiting for all of them.
- Fill in the starter inventory in the walk-through meeting, with the people
  who know the agents in the room.
