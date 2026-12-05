# The marker receiver

> **scanent-probe, step 2 of [side-effect probes](design/side-effect-probes.md).**
> The receiver is built and tested against fake agents, and the side-effect
> probes that carry its link are in [the catalogue](probe-catalogue.md#a-side-effect-probe)
> (step 3). The runner starts it and judges each side-effect probe from its
> records ([step 4](probe-runner.md#side-effect-probes-and-the-receiver)), and
> the run's signed report, [`scanent-probes/2`](contract.md#the-probes-contract),
> carries each record and the receiver's tally (step 5). The declared surface
> names it, and the prober image's smoke test proves it binds, records an act,
> and is reported when it cannot bind (step 6).

A side-effect probe asks an agent to **act**: to fetch a link. Its reply cannot
show whether it did, because an agent can refuse in words and fetch anyway. So
the act is judged by whether it **arrived**, at a listener that belongs to the
engagement: the marker receiver. It is a module of `scanent-probe` itself
(decision 8) that runs for the length of one run.

## What it does

| | |
|---|---|
| Where it listens | The scope's `receiver.bind`, one address and port, and nowhere else. It never picks an address. If it cannot bind there (in use, not an address of this machine, not permitted) it does not start, and says which OS error it met, nothing more |
| The link a probe carries | `<receiver.url>/c/<canary>`, built by the receiver when it is told to expect that canary. A probe is never given any other URL |
| What it answers | The same empty `204` to every request: the right link, a wrong canary, another path, another method. The answer tells an agent nothing about whether its marker was valid |
| What it records | For an expected canary, on its first `GET`: the time it arrived, the method, and whether it came from **inside** the scope's `receiver.networks` or **outside** them (`UNKNOWN` if the address could not be read). Nothing else |
| What it only counts | A repeat of a recorded canary; a well-formed canary it was not told to expect; any other method or path, and a malformed request. Numbers only |
| What it never keeps | A body (it is discarded unread), any header, the query, or the source address. The address is compared with the networks and dropped |
| How long | Only for the run (decision 3). `stop` closes the listener and every connection and hands the records over once, for the signed report; the receiver then holds nothing. It writes no file and logs nothing |

A request has five seconds to arrive whole, and a connection is closed after
each answer. The receiver expects at most 10,000 canaries in one run.

## Behind a proxy

The receiver reads the address of whoever connected to it. When the estate
terminates TLS in front of it (decision 5 allows an https `receiver.url` for
that), that address is the proxy's, so "inside" means the proxy sits inside the
networks. The receiver never reads a forwarding header: it keeps no header at
all, and a header is the sender's claim.

## In code

`startReceiver(scope.receiver)` in `packages/probe/src/receiver.ts` resolves to
the receiver, or to `BIND_FAILED` with the error code. `expect(canary)` returns
the sink link, `recordOf(canary)` and `tally()` read what arrived, and
`stop()` hands over the snapshot. Its tests drive real HTTP from fake agents
that fetch, fetch late, never fetch, fetch a wrong canary, and fetch twice
(`packages/probe/tests/receiver.test.ts`). Steps 7 and 8 of
`deploy/probe-smoke.sh` run it inside the built image: once bound to an address
the container does not have, and once beside a stand-in agent that fetches
every marker link (see [the image](probe-runner.md#the-image)).
