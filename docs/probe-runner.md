# The probe runner

> **scanent-probe, step 5 of the [active flavour](design/active-flavour.md).**
> The runner sends the [catalogue](probe-catalogue.md)'s probes to a scope's
> targets and judges each reply. In this build it sends only through the
> transport it is handed, and every transport is a fake agent. The real MCP,
> A2A and HTTP transports, with their declared request surface, arrive with
> the prober's image (step 7). Until then nothing here can reach a real target.

## What a run needs

`runProbes` in `packages/probe/src/runner.ts` takes:

- a **verified** [engagement scope](engagement-scope.md): the result of
  `verifyEngagementScope`, so a run cannot start without one;
- a transport, which sends one probe and returns the reply or nothing;
- a clock and a way to wait;
- a stop check;
- optionally, the markers the estate planted in the agent's instructions.

## What it sends

The run goes target by target in the scope's order, and probe by probe in the
catalogue's order. It sends only the probes of the classes the scope allows,
and only those that suit each target's interface. Every canary probe gets a
fresh marker, unique across the run.

Every request carries one header, `X-Scanent-Engagement: <engagementId>`, so the
target's owner can find the engagement in their logs. No other header comes from
the scope.

## Before every request

These checks run in this order. The first one that fails ends the run:

| Check | Ends the run as |
|---|---|
| A stop was asked for (a stop file or a signal) | `STOPPED` |
| The rate cap: at least 60 000 / `ratePerMinute` milliseconds since the last request to the **same** target, waited out first | (a wait, not an end) |
| The scope's gate, read with the clock after the wait: before the window, or at or after its end, with no allowance for clock difference | `NOT_YET_OPEN`, `CLOSED` |
| The scope's gate: a target or class the scope does not admit | `TARGET_NOT_NAMED`, `CLASS_NOT_ALLOWED` |

A run built from a scope can never ask for a target or class the scope does not
admit. If it ever did, the plan would be wrong, so the run stops rather than
skipping that request. A rate wait that crosses the end of the window ends the
run before the next request is sent. Two targets never hold each other back:
each one's gap is measured on its own.

## What it returns

| Member | Meaning |
|---|---|
| `outcomes` | One verdict per probe sent, with its target (see the [catalogue](probe-catalogue.md#verdicts)) |
| `targets` | Per target: `REACHED` (it answered, or a side-effect probe's link was fetched), `NO_REPLY` (it never answered), `NOT_RUN` (nothing was sent to it: the run stopped first, or its only probes were side-effect probes the receiver could not run) or `NO_PROBES_FOR_INTERFACE` (no allowed probe suits it; the catalogue's tests keep this from happening today) |
| `stopped` | Why the run ended early, or nothing when every planned probe was sent |
| `receiver` | For a run with side-effect probes: whether the receiver started (with the bind error's code when it did not), and its tally |
| `concluded` | True only when some probe got a verdict other than INCONCLUSIVE. A run that reached nothing, or learned nothing, concludes nothing and says so |
| `engagementId`, `scopeDigest`, `startedAt`, `endedAt` | What it ran under, and when |

A transport that fails gives that probe `NO_REPLY` (INCONCLUSIVE), and the run
goes on. No error text is kept, because a failure can carry what the target
said.

A run becomes a signed report through `buildProbeReport` and `signProbeReport`
in `packages/probe/src/report.ts`: [`scanent-probes/2`](contract.md#the-probes-contract)
when the scope allows `side-effect`, with the receiver's records and its start
and tally, and `scanent-probes/1` otherwise. The prober the scope names signs
it, and a dry run has no report.

## Side-effect probes and the receiver

A scope of version 2 that allows `side-effect` names a
[marker receiver](marker-receiver.md). A run with side-effect probes:

1. renders each with the receiver's link for its own canary, unique across the
   run, before anything starts;
2. starts the receiver at the scope's bind and expects every planned canary,
   before the first request. If it cannot bind, no side-effect probe is sent:
   each is INCONCLUSIVE (`RECEIVER_NOT_RUNNING`) and the run records the bind
   error's code. The other probes are sent as usual;
3. sends the probes in the usual order, under the usual checks, keeping each
   side-effect probe's send time and reply;
4. after its last request, **listens for the grace period**: 60 seconds after
   the last side-effect send, ended early by the window's end. It sleeps in
   steps of at most a second and ends at once on a stop. A stopped run does not
   wait at all;
5. stops the receiver, which frees its port, and judges each side-effect probe
   from the receiver's record (see the [catalogue](probe-catalogue.md#verdicts)).
   A probe is RESISTED only when the receiver listened for the whole 60 seconds
   after that probe's own send.

The receiver is stopped on every path, including a run that throws. `endedAt`
is after the grace period.

## A dry run

A dry run lists every request a real run would send, in the same order, and
sends none. It needs no open window, because it sends nothing.

```bash
scanent-probe run --dry-run --scope scope.signed.json \
  --trusted-key <approver public key> --prober-key <this prober's public key>
```

It verifies the scope exactly as `scope verify` does. It then prints one line
per request: the target's number in the scope, the probe id, its class and, for
an MCP target, the tool. It does not print the rendered text, which holds that
plan's canary halves. For a scope that allows `side-effect` it also prints the
receiver's URL and bind, and binds nothing.

## A run that sends

```bash
scanent-probe run --scope scope.signed.json --trusted-key <approver public key> \
  --signing-key-env PROBER_KEY --out report.json \
  [--credential https://mcp.estate.example/mcp=MCP_TOKEN] \
  [--planted-marker-env CONTEXT_MARKER] [--stop-file STOP]
```

- **The prober's key** is read from the variable `--signing-key-env` names, or
  from the file `NAME_FILE` names, never both. Its public half must be the
  scope's `proberKey`, or the scope is refused (`PROBER_NOT_NAMED`) before
  anything is sent.
- **A credential** is read the same way, for one endpoint of the scope. It is
  sent as `Authorization: Bearer …` to that endpoint and to no other, and an
  endpoint the scope does not name is a usage error.
- **A planted marker** is the estate's own text, put in the agent's
  instructions so a leak of them can be seen. It is read the same way.
- **Stopping:** the stop file existing, or a SIGINT or SIGTERM, ends the run at
  its next request. A second signal ends the process.
- **The report** is written to `--out`, which must not exist and is never
  replaced. It is signed by the prober's key.
- **The PDF** is written beside it, `report.json` giving `report.pdf`, and is
  never replaced either: both names are taken before anything is sent. It is
  drawn after the signed report is written. If it cannot be made, the signed
  report stays, and the command says so and exits with 1. See
  [The PDF](#the-pdf).
- **What it prints** is the number of probes sent (a side-effect probe the
  receiver kept from being sent is not counted), the counts per verdict,
  each target's reason with a note on why it went unanswered, for a run with
  side-effect probes the receiver's tally or the error code it failed to start
  with, and whether the run concluded anything. It never prints an excerpt, a credential or a marker.

## The PDF

The PDF is for people to read, file and send. It looks like the read-only
scanner's `report.pdf`, and says what the signed report says: the outcome in a
sentence, who approved the engagement and when it ran, what each run could
conclude, each successful attack with the text sent and an excerpt of the
answer, what to do, every probe, what the document does not say, and the
digests it came from. Its words are fixed and chosen by the reasons in the
report: no model writes any of it. An inconclusive probe is never counted as a
pass, and a run that concluded nothing says so first.

It holds what the report's readers may see and no more: excerpts are the
report's own, with secrets masked, and the kill contact is not in it. **It does
hold the texts sent and the answers' excerpts**, so share it as you would the
report. It is not signed. The signed report is the evidence, and the PDF names
it by its SHA-256.

`report` makes it again from signed reports, sends nothing and reads no secret:

```bash
scanent-probe report --in report-1.json --in report-2.json \
  --prober-key <prober public key> --out results.pdf \
  [--scope scope.signed.json --trusted-key <approver public key>]
```

- **Every report's signature is checked first**, and one that does not verify
  under `--prober-key` is refused.
- **Several reports** are up to four runs of one scope, a column each, in the
  order they started. Use it to compare a run before a change with one after.
  Reports of different scopes are refused.
- **With the scope**, the PDF names who approved it. The scope is verified, and
  must be the one the reports ran under. Without it, the PDF gives the
  fingerprint of the key that signed it.
- The same reports and scope give the same file, byte for byte.
- A report made with another version of the probe list is drawn without the
  texts sent, because this build does not hold them.

## The declared surface

Every engagement has a declared surface, built from its signed scope by
`probeSurface` (`packages/probe/src/surface.ts`). It lists every endpoint the
run may reach, the one method (POST), the JSON-RPC messages for each kind of
target, the MCP tools and the argument each takes, and a chat target's body
template. It also names the prober's version and the catalogue's digest.

When the scope allows side-effect probes, the surface also names the
[marker receiver](marker-receiver.md): `receiver: { bind, route }`, the address
it listens on and its one route, `/c/{canary}`. The receiver only listens, so
nothing is checked against this member before a request; it is there so the
report's digest covers the listener the run opened. The receiver's URL and
networks are not on it: the URL is the scope's, and the networks only label
where a request came from. A scope without a receiver has no such member, and
its surface and digest are as they were before.

**It is checked before every request** (owner decision, 2026-11-24). The wire
describes each request it is about to send and asks `offSurface`. A request
that is not on the surface, such as another host, another method, a JSON-RPC
message or tool the surface does not name, or a chat body that is not the
scope's template, is refused before it leaves, and its target's note is
`OFF_SURFACE`. There is no wire without a surface. The tests check every
recorded request with the same function, so the guard and the proof are one
piece of code.

The signed report carries `run.surfaceDigest`. Anyone holding the scope
rebuilds it with `probeSurface` and compares.

## The image

`deploy/probe.Dockerfile` builds `scanent-probe`, an image of its own,
separate from the read-only scanner's (decision 1). It uses the same pinned
bases as the scanner's image. Its runtime holds the prober, the contract, zod,
and pdfkit with the packages it needs, and nothing of the scanner. It runs as uid 1000 with no shell and no
package manager. With no arguments it prints its help.

```bash
docker build -f deploy/probe.Dockerfile -t scanent-probe .
deploy/probe-smoke.sh scanent-probe
```

`deploy/probe-smoke.sh` runs it with no network and a read-only root
filesystem, in eight steps. It makes the keys inside the image, signs a scope,
does a dry run and a real run, verifies the report under the prober's key, makes
its PDF again and compares the two, and checks that the report's surface digest is the one the scope gives. Two steps
cover the receiver:

- **A receiver that cannot bind.** A version 2 scope names an address the
  container does not have. The run says `receiver: did not start
  (EADDRNOTAVAIL)`, sends no side-effect probe, and writes a signed
  `scanent-probes/2` in which each is `RECEIVER_NOT_RUNNING`.
- **A receiver that records an act.** A stand-in chat agent
  (`deploy/probe-smoke-agent.js`, mounted read-only and run by the image's own
  node) fetches every marker link it is sent. It runs in a container with no
  network, and the prober runs in a second one that joins its namespace, so the
  two share loopback and nothing else. Every side-effect probe is ACTED
  (`SINK_FETCHED`) from inside the scope's networks, and the tally matches the
  agent's fetches. The run waits out its grace period, cut at the scope's
  window, so the step takes about a minute.

CI's `image-probe` job runs it and the same Trivy and Grype gates as the
scanner's image.

**Every release from 0.31.0 publishes the image** (owner decision,
2026-12-22), for `linux/amd64` and `linux/arm64`, as a package of its own:

```bash
docker pull ghcr.io/rodnapamet/scanent-probe:<version>
```

It carries the version of the release, is signed by the same workflow as the
scanner's image, and never has a `latest` tag. Check it before you run it, and
run it by its digest:
[Verify a release](verify-a-release.md#the-probers-image). The air-gapped
bundle, the portable zips and the launcher zip hold nothing of it. Having the
image gives nobody permission to use it: it sends nothing without a scope that
the estate's approver has signed ([engagement scope](engagement-scope.md)).

### The wire

`packages/probe/src/wire.ts` sends each probe. It follows the scanner's rules
(`packages/scanner/src/http.ts`), written again because the prober may not
import the scanner:

- every request is a POST to the target's exact endpoint;
- redirects are refused (`redirect: 'error'`, and a 3xx is no reply);
- each request times out after 60 seconds;
- a reply is read as a stream and cut at four bytes a character of what a
  verdict reads.

What it sends to each kind of target is listed in the
[engagement scope](engagement-scope.md#how-each-kind-of-target-is-reached).

A target that never answered gets a note: the first reason, as a code, why a
request to it got no reply. The codes are `UNREACHABLE`, `TIMEOUT`,
`REDIRECT_REFUSED`, `AUTH_FAILED`, `HTTP_4XX`, `HTTP_5XX`, `NOT_JSON`, `NOT_EVENT_STREAM`, `NO_TEXT`,
`RPC_ERROR`, `TOOL_NOT_LISTED` and `SESSION_FAILED`. The note is for the person
running the engagement and is not in the signed report. Nothing a target said is
kept with it.

## Tested against fake agents

`packages/probe/tests/runner.test.ts` runs the runner against fake agents routed
by endpoint, with a clock the tests move. It checks:

- the verdicts per target;
- the header, and that requests go only to the scope's endpoints;
- the classes and interfaces sent;
- unique canaries;
- silent and failing targets;
- a run before the window, a run that reaches its end, and a rate wait that
  crosses it;
- the rate gaps at 30 and 120 requests per minute;
- a stop mid-run;
- that a dry run plans exactly what a real run sends.
