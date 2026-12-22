# Benchmarks

A harness for measuring what the gateway costs you. The published numbers
live in `website/docs/benchmarks.md`, and the committed run evidence behind
them lives in `results/` — see "Raw results" below. This directory exists so
that anyone, including us, can produce their own.

## Run it

```bash
./benchmarks/gateway_overhead.sh
./benchmarks/gateway_overhead.sh --queries 5000 --concurrent 8 --warmup 500
```

Needs `docker`, `cargo`, `curl`, and `openssl`. Nothing else — no k6, no wrk, no JMeter.

The script starts the dev stack if it is not already up, builds and boots a
**release** gateway against `benchmarks/gateway.bench.yaml`, measures, prints a
Markdown report, writes raw JSON to `benchmarks/results/`, and tears down
whatever it started. A stack that was already running is left alone.

### Entry points and flags

| Entry point | What it does |
|---|---|
| `./benchmarks/gateway_overhead.sh` | Postgres gateway-vs-direct overhead, baseline → gateway → baseline |
| `./benchmarks/gateway_overhead.sh --backend mongo` | The same comparison against the `target-mongo` container (localhost:27018, database `app`) |
| `./benchmarks/gateway_overhead.sh --backend postgres-write` | The write path: a single-row `UPDATE … RETURNING` through `run_query` under a `query_write` grant vs the same statement direct |
| `./benchmarks/gateway_overhead.sh --instances 4` | Boots four gateway processes and spreads the load over them |
| `./benchmarks/gateway_overhead.sh --mysql-rejection` | Adds the boot-time MySQL query-target rejection check, in its own report section |
| `./benchmarks/gateway_overhead.sh --reference v2.9.0` | Answers another question: is `HEAD` slower than that commit? Builds both, interleaves them on this host, writes a verdict (see "Load gate") |
| `./benchmarks/load_gate.sh RESULT.json...` | Prints the comparison of one or more `--reference` results and exits non-zero unless a majority passed |

| Flag | Default | Meaning |
|---|---|---|
| `--backend postgres\|postgres-write\|mongo` | `postgres` | What to measure: postgres reads, the postgres write tier, or mongo reads |
| `--queries N` | `2000` | Measured requests per path, per shape |
| `--concurrent N` | `8` | Concurrent in-flight requests |
| `--warmup N` | `200` | Requests discarded before measuring |
| `--instances N` | `1` | Gateway instances to boot and spread load over |
| `--db-name NAME` | `app` | Database name for the measured request. Only `app` is supported — the database the dev stack provisions; anything else exits 2 before the stack starts |
| `--database postgres\|postgresql` | — | Legacy alias for `--backend postgres`; picks the postgres target. **Not** a database name — a bad value exits 2 |
| `--out PATH` | `benchmarks/results/latest.json` | Where the raw JSON result is written |
| `--resource-sample-ms N` | `1000` | Interval between gateway resource samples |
| `--mysql-rejection` | off | Also verify the `kind: mysql` boot-time rejection |
| `--reference REF` | — | Compare the gateway of `HEAD` with that of commit, tag or branch `REF` instead of measuring the overhead |
| `--rounds N` | `100` | How many rounds the lone caller's `--queries` are spread over in a `--reference` run (at least 6) |
| `-h`, `--help` | — | Usage; exits 0 |

`--database` keeps its original meaning: a **backend** selector, not a
database name. It accepts `postgres` or `postgresql` and selects the postgres
target; anything else exits 2. The database *name* is `--db-name`. The two
are not interchangeable — `--database postgres` measures the postgres target,
it does not ask for a database called `postgres`.

`--db-name` names the measured database on both backends: the gateway path
and the direct baseline are pointed at the same one, because a comparison
across two different databases means nothing. Only `app` is accepted — the
one database the dev stack provisions and the bench gateway config grants —
and any other name is rejected before the stack starts rather than seeded
and then refused.

Prerequisites per backend:

- **postgres** — the dev stack's `target-db` on `localhost:5434` (user `app`,
  database `app`). Started for you by the script.
- **postgres-write** — the same `target-db`, reached through the bench
  config's `target-write` server (see "The write path" below).
- **mongo** — the dev stack's `target-mongo` on `localhost:27018` (user `app`,
  database `app`, auth database `admin`). The script starts the container if
  the rest of the stack was already up without it, and stops it again
  afterwards.

The runner boots one gateway process per instance on consecutive ports
(`127.0.0.1:8899`, `:8900`, …), each with its own `/metrics` listener
(`METRICS_BIND=127.0.0.1:9899`, `:9900`, … — instances sharing the default
`:9090` would fail to boot), waits for each to answer `/healthz`, and hands
the harness the list of URLs. Everything it starts, it stops.

## What it measures

The same query, on the same host, at the same moment, down two paths:

- **direct** — the driver straight at the database, warm pool sized to the concurrency
- **gateway** — an MCP `tools/call` for `run_query` over HTTP

Postgres measures three query shapes: a primary-key lookup (harshest test —
the gateway is almost the entire measurement), a 1000-row indexed range scan
(shifts weight to serialization), and a server-side aggregate (database works
hard, response is tiny). Mongo measures its own read shapes against the
`target-mongo` container. `postgres-write` measures one write shape (below).

The gateway path is the real released binary over the real service-token auth
path, with the synchronous audit write intact. Nothing reaches into the
library to skip a layer. A benchmark of a build we do not ship would be worth
less than no benchmark.

Every phase reports the full distribution — p50, p90, p95, p99, min, max,
mean, coefficient of variation and the sample count — plus the concurrent
throughput that phase achieved. Gateway resource utilization (peak RSS and CPU
time) is sampled per phase and carried into the JSON report and the Markdown
output, so a reader can see what the overhead was bought with.

## How it tries not to lie to you

Benchmarks are easy to get wrong in ways that flatter the thing being
measured. The countermeasures here, and what each one catches:

| Guard | Catches |
|---|---|
| Run order is **baseline → gateway → baseline again** | The machine drifting mid-run. If the two baselines disagree by >5%, the row is marked untrustworthy — a background job starting is otherwise indistinguishable from gateway overhead |
| Warmup requests discarded | Cold pools, first-call permission resolution |
| Both paths drain and touch every row before stopping the clock | A baseline that "finishes" while the server is still streaming, which would inflate apparent overhead |
| Errors counted and reported, never retried | A misconfiguration publishing a fast number because half the requests failed |
| Response payload asserted non-empty | Measuring no-ops |
| A truncated response is not a measurement | Comparing a gateway response against a complete baseline result |
| Coefficient of variation reported per distribution | Noise being mistaken for signal. Above ~10% and the percentiles are describing the host, not the code |
| CPU steal read from `/proc/stat` | A shared host where the numbers describe the neighbours |
| Machine, commit, and dirty-tree flag recorded in every result | A published table claiming hardware it never ran on |
| Row cap set above what any shape returns | Truncation making the two paths incomparable |
| The MySQL rejection is reported in its own section | A config-validation result being read as a performance number |

Percentile deltas are differences **between the two distributions at that
percentile** — not the percentile of per-request differences. Those are
different statistics and only the first is computable from two independent
runs.

## The write path

`--backend postgres-write` measures `write_update`: `UPDATE bench_writes SET
val = val + 1 WHERE id = $n RETURNING id, val`, one row per request, `$n`
cycling over the 50k seeded rows. It updates in place rather than inserting,
so the table does not grow between the two baselines.

- The gateway path targets the bench config's `target-write` server — the
  same `target-db`, declared a second time with a write tier — under a
  `query_write` grant. Writes run as its `write_role` (`app`); the gateway
  requires a different read `role` and connects it on first use, so the
  harness creates a login role `bench_ro` (dev-only password, no privileges
  beyond the database defaults) if it does not exist. The read benchmark's
  `target` server and its `query_read` grant are untouched.
- The direct baseline runs the same statement as the same role (`app`),
  autocommit.
- The audit write stays synchronous: every gateway request commits an
  `audit_calls` row with `rows_affected` before the response goes out.
- Setup and cleanup: the seed drops and recreates the scratch table
  `bench_writes`; after the last phase the harness drops it. A run that dies
  mid-way leaves it behind until the next write run's seed drops it. The
  `bench_ro` role is kept — it owns nothing and is reused.

## Horizontal scaling: contention, not scaling

`--instances N` boots N gateway processes on one host and spreads the load
over them. What it measures is **contention on a single shared host**: the
load generator, the N gateways and the database all compete for the same
cores, so the curve describes how those processes divide this machine, not how
the gateway scales across a fleet.

It is labelled as contention wherever it appears — in the JSON report, in the
Markdown output, and in this file. Publishing it as a scaling law would be
publishing a number the harness did not take.

## MySQL is not a query target

The gateway has no mysql query adapter. `ServerKind::has_adapter()` is false
for `mysql` and `mssql`, and config validation refuses such a server at boot:

```text
server `mysql-target` has kind `Mysql`, which has no query adapter yet
(supported kinds: postgres, mongo)
```

That is a **boot-time config rejection**, not a query that fails at runtime —
the gateway refuses to start rather than accepting a target it cannot serve.
`benchmarks/gateway.bench.mysql.yaml` declares exactly such a server, and the
harness loads it through the gateway's own `ConfigFile::from_yaml_str` and
asserts the rejection.

There is no MySQL query performance to measure, and the harness does not
invent any. The rejection is reported in its own section, distinct from the
successful-query measurements. (The `permissions-mysql` container in the dev
stack is a permissions *store*, not a query target.)

## What it does not measure

Deliberately absent, because a single host cannot answer them honestly:

- **Absolute throughput ceilings (qps).** The load generator, the gateway and
  the database compete for the same cores. The ceiling you would measure is
  the one left over after the load generator takes its share. Throughput is
  still reported per phase — as what this host achieved — not as a ceiling.
- **Horizontal scaling.** See above: `--instances` measures contention on one
  host, and is labelled as such. A scaling result needs a separate load host.
- **Write workloads beyond one shape.** `postgres-write` covers a single-row
  UPDATE on the Postgres write tier. Multi-row writes, INSERT-heavy growth
  and `dry_run` are not measured; the mongo adapter refuses write commands
  before they reach the server.
- **Real MySQL query behaviour.** MySQL is not a query target; only the
  boot-time rejection is verified.

## Load gate (weekly CI)

`.github/workflows/load-gate.yml` asks every Monday whether `main` got slower
than the commit in `baselines/reference-commit`. Both gateways are built and
measured in the same job on the same machine, and only their ratio is judged.

**What it catches.** The smallest slowdown it reliably catches is 10% of what
the gateway adds to a lone caller's call: 0.4 ms where that is 4 ms. A pass
rules out 15% with 95% confidence on each runner that passed. Below 5% it nearly
always stays green, and between 5% and 10% it can go either way. One more round trip on a
runner's loopback is about 0.2 ms, so it can slip through: that takes an exact
count, not a stopwatch.

**Why never a stored number.** `ubuntu-latest` is a mix of CPU models. The
same gateway added 4.5 ms to a point lookup at p50 on one of them and 7.6 ms
on another in the same week. The gate used to compare those milliseconds with
one stored run: whether it was green said which machines it had been given.

**Why one caller.** Eight callers in a closed loop queue, for a CI runner's
four CPUs and for the target pool's four connections. There a call takes
`callers / throughput`, whatever it waited for, and extra waiting only shortens
the queue. The first paired gate measured that way and passed a build that
slept 5 ms in every call on two runners of three. So the gate drives two loads:

| Load | Shapes | Judged | Shows |
|---|---|---|---|
| `--concurrent` callers (8), 40 rounds of 200 requests per build | the first | mean latency, which is throughput inverted | calls that take turns: a lock costs a lone caller nothing |
| then one caller, 100 rounds of 20 requests per build | all | what the gateway adds over the direct path, p50 and p95 | extra work or waiting in a call |

The crowd goes first because it fills the connection pools the lone caller
then rotates through. On one connection per build, the same code once stayed 3%
apart on the aggregate from the first round to the last, which no number of
rounds averages out. `--concurrent 1` leaves the crowd out.

**How a run measures.** Both gateways are built from committed trees, `HEAD`
and the reference: uncommitted changes in the checkout are not measured, and the
result names the two commits. Both are up at once, each on a throwaway
state database. Each round measures the two builds in mirrored order (`R C C R`,
next round `C R R C`), with half of the direct path before and half after them,
so a host that drifts during a round drifts under all three. Every request moves
on to the next key, and all three
paths go through the same ones. A round yields one ratio per figure. `--queries`
is rounded up until every round is full, and the result records that number.

**How it decides** (`harness/verdict.rs`), from the median ratio and its 95%
sign-test interval:

| Interval | Verdict |
|---|---|
| entirely above 1.05, the noise floor | `regressed` |
| entirely below 1.15, the slowdown it must catch | `pass` |
| anything else | `inconclusive`: too noisy to rule a 15% slowdown out |

- A failed candidate request, or a peak RSS more than 20% up is a regression
  whatever the latencies say. A request that fails in the warm-up counts as well.
  A candidate that is not up a minute after the reference is measured all the
  same, and fails every request. How long it takes to start is not judged.
- A path whose failed requests have cost 60 s is not asked again, and measuring
  ends after 30 minutes: a gateway that hangs or answers seconds late ends in a
  verdict, not at the job's time limit. What is complete by then is judged. It
  can prove a regression, never a pass: the missing rounds may be the slow ones.
- A failed direct or reference request leaves that shape `inconclusive`: what is
  left of the baseline is a selection, and a ratio against it proves nothing.
- A round in which the reference added nothing measurable has no ratio. It counts
  as possibly the lowest and possibly the highest: a few such rounds widen the
  interval, 40 of 100 leave it open.
- An open question at p95 is reported and does not block: the tail of one
  round is a single request. A proven p95 regression counts.
- Three runners measure, all of them the same two commits under the same load;
  `load_gate.sh` refuses results that differ in that, and the same run twice.
  The gate is green only when two of the three pass.
  `REGRESSION` and `NO VERDICT` are both red and say so: the second means
  measure again, not find the slow commit.
- A green gate still says `PASS, BUT WORSE` and names what got worse when one
  runner called a regression (latency, memory or failed requests), or two
  measured the same figure as slower by less than the gate acts on.

**What it said about real binaries**, one run each on a shared 8-CPU host at
load 7 to 12, `e3dccdf` against builds of the same commit that wait or lock
just before the target call. Added p50 for one caller, candidate/reference:

| Candidate | point_lookup | range_scan | aggregate | 8 callers, mean | Verdict |
|---|---|---|---|---|---|
| the same code (6 runs) | 0.98 – 1.01 | 0.99 – 1.01 | 0.95 – 1.01 | 0.97 – 1.02 | pass, 6 of 6 |
| one more state-DB query (+0.3 to 0.5 ms) | 1.13 | 1.08 | 1.11 | 1.05 | regressed |
| `sleep(1 ms)`, which waits about 2 (+2.2 to 2.4 ms) | 1.55 | 1.54 | 1.50 | 1.07 | regressed |
| `sleep(5 ms)` (+6.4 to 6.7 ms) | 2.66 | 2.42 | 2.50 | 1.38 | regressed |
| one global lock around the target call | 1.01 | 1.01 | 1.00 | 1.85 | regressed |

Those runs still asked the same ten questions in every block. With a new key per
request, at load 13 to 20: the same code gave 0.97 to 1.02 for one caller in four
runs, three passes and one `inconclusive` (the crowd, 0.94 to 1.15), and
`sleep(1 ms)` was `regressed` at 1.31 to 1.54. Up to there the whole direct path
ran before the two builds. With half of it on either side, at load 5 to 7, the
same code gave 0.97 to 1.03 in two runs, both passes, and `sleep(1 ms)` was
`regressed` at 1.51 to 1.76.

**How often it is red for nothing.** Resampling the rounds of the six same-code
runs, with a fixed delay added to every candidate call:

| Every call slower by, of the added latency | One runner says `regressed` | Gate says `REGRESSION` | Gate not green |
|---|---|---|---|
| 0% | 0.2% | under 0.1% | 0.1% |
| 5% | 14% | 6% | 7% |
| 8% | 93% | 98.7% | 98.8% |
| 10% | 99.7% | over 99.9% | over 99.9% |

Those are that host's figures, from the runs with ten questions. The four later
ones, on a busier host, resample to 0.03% `REGRESSION` and 11% not green for the
same code, nearly all of it from the one `inconclusive` run; 8% slower is not
green in over 99.9%. Host load and new keys changed together, so which of them
costs the 11% is not known. If CI runners turn out that noisy, raise `--rounds`
or `--queries` before touching a threshold.

**Moving the reference** is a decision, not maintenance: a new
`reference-commit` accepts everything the gateway got slower by since the old
one. Do it in the PR that makes an intended performance change, with the
before and after of a `--reference` run in its description.

`load_gate.test.sh` covers the 2-of-3 decision, `gateway_overhead.test.sh` which
commits a `--reference` run builds, which databases it touches and what it makes
of a gateway that does not start, the harness's unit tests the two loads, the
measurement order and the verdict.

## Adding a query shape

Add a variant to `Shape` in `harness/workload.rs` and fill in `sql()`,
`description()` and `limit()`. Both paths pick it up automatically — that is
the point of the shared enum. Keep `limit()` above whatever the shape returns
or the gateway will truncate and the comparison becomes meaningless.

## Layout

```text
gateway_overhead.sh    runner: stack up, boot gateway, measure, tear down
load_gate.sh           weekly CI regression gate over several --reference results
load_gate.test.sh      its test
gateway_overhead.test.sh
                       the runner's --reference mode against stubs
gateway.bench.yaml     gateway config (dev credentials only) — postgres, postgres write tier, mongo
gateway.bench.mysql.yaml
                       a `kind: mysql` target, used only to prove the boot-time rejection
harness/
  main.rs              CLI, run order, report emission
  workload.rs          query shapes + seed data
  gateway.rs           the measured path (MCP over HTTP)
  direct.rs            the baseline path (sqlx)
  driver.rs            closed-loop concurrency, drift detection
  stats.rs             exact percentiles, overhead deltas
  env.rs               machine + build provenance
  report.rs            JSON + Markdown output
  paired.rs            --reference: two builds, interleaved on one host
  verdict.rs           --reference: ratio, interval, pass / regressed / inconclusive
baselines/
  reference-commit     the commit the load gate compares with
results/               committed run evidence + local scratch (latest.json)
```

Built only with `--features bench-harness`, so it never enters a release
build or the runtime image.

## Raw results

Named result files are **committed gzipped** (`gunzip -k` to read; the raw samples make them ~14 MB uncompressed) — `results/*-quiet.json.gz` (the
bare-metal run the page quotes), the earlier shared-host
`results/postgres.json.gz`, `results/mongo.json.gz` and `results/instances4.json.gz`,
and `results/REPORT.md` are the run evidence behind
`website/docs/benchmarks.md`, which links each figure to its artifact.
`REPORT.md` is append-only: a new run adds an invocation section, it never
rewrites an old one. Every run also writes one JSON file under
`benchmarks/results/`; it carries the workload definition, the effective
configuration, the software revision (commit hash plus a dirty-tree flag),
the environment, and the raw measurement samples — enough to re-derive the
published percentiles rather than take them on trust. `REPORT.md` records
every harness invocation: exact command, exit status, the Markdown report,
warnings, retries and failures.

The harness's default `--out` target, `results/latest.json`, stays
gitignored: it is per-run scratch, overwritten on every run, and not part of
the published evidence.

No credential, connection string, service token or password appears in any
result file, log line, error or Markdown report. The bench configs hold only
the development credentials already public in `docker-compose.dev.yml`.
