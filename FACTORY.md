# How the BAND team built Exposure Ledger

Dark Factory Hackathon 2026 · Team leslie-ller · Exposure · V2

The most informative moment came 32.8 seconds after an approval. On December 17 at 16:45:25 UTC the verifier approved `df1002e`. At 16:45:57 it reversed that decision after reproducing a case from the challenger. The implementation could pass its API checks and still spend its last upgrade slot on the wrong package. That reversal, two repairs and the final sign-off are all in [room 4](room-4.json).

## Who owned each decision

The factory started with four seats. With dependency bundles arriving in Stage 3, the team added an independent read-only challenger running a different model family. The same verifier kept final authority. Two writers could implement different parts of the solution, but only one held the working tree at a time. This cost some elapsed time and made the owner of a regression unambiguous.

| BAND seat | Work product and authority | Runtime | Commits under stage folders |
| --- | --- | --- | ---: |
| [architect](mandates/architect.md) | Distributes the complete spec, writes the interface contract, routes handoffs and closes the stage | Antigravity CLI 1.5.31 · `gemini-4-hydrogen` · high | 4 |
| [systems](mandates/systems.md) | Implements storage, state transitions, the API and the planner boundary | Antigravity CLI 1.5.31 · `gemini-4-neon` · high | 10 |
| [specialist](mandates/specialist.md) | Owns algorithms, optimization, UI delivery and focused regression tests | Antigravity CLI 1.5.31 · `gemini-4-neon` · high | 12 |
| [challenger](mandates/challenger.md) | Proposes counterexamples and probes the nominated revision with synthetic inputs | ChatGPT dot · `gpt-6.3-astra` · custom ACP via Ferdium-AX | 0 |
| [verifier](mandates/verifier.md) | Independently reproduces failures and issues the release verdict on a commit | Antigravity CLI 1.5.31 · `gemini-4-hydrogen` · high | 0 |

## Stand up the same workflow

1. Install Git, Python 3.12+, Docker and BAND Desktop. Set up a separate checkout of the [event kit](https://github.com/band-ai/starfield-buildathon-2026/tree/4c874963df9ac43f06327dd9367e254a2c697dd1). Keep the specification, simulator, harness and probe outputs outside the result repository. Give the seats the absolute paths to both roots, the Python environment and a temporary output directory.
2. Initialize a result repository on `main`. The four-seat [original roster](https://github.com/Leslie-ller/exposure-ledger/tree/7426920/mandates) predates the first stage. The [expanded roster](https://github.com/Leslie-ller/exposure-ledger/tree/9e4312a/mandates) applies from Stage 3 onward. Copy the applicable files into `mandates/` in the new repository. Replace the account prefix in mentions with your own BAND owner handle and keep the seat names consistent.
3. Create separate BAND identities and sessions for each seat. Connect the four Antigravity seats using ACP with the model and effort in their mandate. Use the result root as the shared working directory. Give each identity its own mandate as startup instructions and its own Git author. Verify that a direct mention reaches the correct seat and that a response returns to the originating room before dispatch.
4. The fifth seat in this run used a local adapter to deliver BAND requests to a persistent dot conversation and return its responses under `challenger`. The adapter and account credentials are external to this entry. To reproduce the review role without that adapter, connect a separate ACP client to a different model family, bind one session to the challenger, restrict it to read-only source access and allow temporary probes outside the tree. This substitutes a transport and may produce different advice. The four-seat workflow can proceed if the advisory seat is unavailable.
5. Create a fresh room for each stage, with the applicable roster. Send the architect one dispatch containing the full current specification, required earlier references, paths, stage boundary and acceptance conditions. Earlier delivered folders stay intact. The operator sent one text dispatch per room. The seats exchanged the remaining 45 text messages.
6. The architect commits `ARCHITECTURE.md`, then mentions the other seats with the contract revision and full specification. Systems owns the write turn until it commits a runnable service and hands the interface to the specialist. The specialist starts with a feasible policy, tests competing improvements and sends a committed revision for review. Read-only reviewers can work concurrently without staging changes.
7. The verifier checks authorship and scope, builds and exercises the container, runs cumulative isolated suites and probes untested edge cases. It tests recovery, simulator constraints and latency, and exercises the UI where present. The challenger separately stresses assumptions with small, reproducible cases. A rejection goes to the responsible writer. A new commit requires a fresh review. The architect closes on an approval naming the current commit. An outstanding independently reproduced defect reopens a decision, even after an earlier approval.

## What changed because of review

### Stage 1 — slow writes under load

At [`8b5c893`](https://github.com/Leslie-ller/exposure-ledger/commit/8b5c893) and [`55698a6`](https://github.com/Leslie-ller/exposure-ledger/commit/55698a6), the public checks and simulated audits passed, but the verifier measured slow requests over 180 simulated days. The team had set a 400 ms internal target to preserve margin below the 1 s limit. Truncating the SQLite write-ahead log on reset left a checkpoint stall during sustained use. Systems changed the journal and cached planning views. The specialist reduced planning latency. The verifier accepted [`e9884d8`](https://github.com/Leslie-ller/exposure-ledger/commit/e9884d8) after rerunning the workload. See [room 1](room-1.json), searching for `400.0 ms`.

### Stage 4 — two ways a late scan can mislead a planner

A previous plan requested version 2. The scanner has yet to confirm that upgrade. Today there is one slot and version 3 is available. Which risks could the earlier plan actually have changed?

| Revision | Evidence and decision |
| --- | --- |
| [`df1002e`](https://github.com/Leslie-ller/exposure-ledger/commit/df1002e) | Version 2 could fix a minor advisory while a serious one required version 3. The planner discounted the savings on both by the same factor. The challenger showed a one-slot decision that flipped. The verifier reproduced it and withdrew approval. |
| [`1813a0b`](https://github.com/Leslie-ller/exposure-ledger/commit/1813a0b) | The first repair priced each closed advisory separately. A second probe found that an advisory introduced only by version 3 still inherited a discount from version 2. That made a harmful candidate look attractive. The verifier rejected it again. |
| [`47815cc`](https://github.com/Leslie-ller/exposure-ledger/commit/47815cc) | The specialist separated the probability of introducing a new advisory from the probability of closing an old one. For the counterexample, the new advisory's day-zero cost in planner loss units went from 7,052.1378 to 9,540.9653, matching the no-prior control. Cases where the prior could matter retained the discount. The challenger retested, the verifier approved and the architect closed the stage. |

The two [regression tests](stage-4/tests/test_engine.py#L1131) preserve the mixed-advisory and [new-advisory](stage-4/tests/test_engine.py#L1273) cases. The [inference code](stage-4/app/planner/stage4_signals.py) affects ranking. It cannot itself confirm a deployment change or remove the requirement to schedule a feasible upgrade when the specification demands one.

## Time and model spend

Each row runs from the first through the last seat-authored text message in the named room, including pauses. Times are UTC, rounded to the nearest second for duration. The repeatable filter is `senderType == "Agent"` and `messageType == "text"`, using `insertedAt`. The four runs took place on December 15 and 17, 2026.

| Room | Date | First to last seat text | Elapsed | Seat texts | Stage commits | Rejections |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| [1](room-1.json) | Dec 15 | 12:48:42–15:08:46 | 2h 20m 04s | 17 | 8 | 2 |
| [2](room-2.json) | Dec 17 | 12:42:06–13:37:47 | 55m 41s | 5 | 6 | 0 |
| [3](room-3.json) | Dec 17 | 13:43:40–15:07:19 | 1h 23m 40s | 6 | 5 | 0 |
| [4](room-4.json) | Dec 17 | 15:15:02–18:16:55 | 3h 01m 53s | 17 | 7 | 2 |
| **Total** | | | **7h 41m 18s** | **45** | **26** | **4** |

A wider measure including seat tool calls, results and reasoning events, excluding joins, spans **7h 55m 04s** across the rooms. The full exports contain 8,480 events. In Stage 4 the interval from the first rejection to final approval was 1h 29m 32s. This is a measurable cost of reopening the review.

| Model | Observed seat activity spans summed across rooms | Attributable provider spend |
| --- | --- | --- |
| `gemini-4-hydrogen` | architect 7h 53m 49s, verifier 7h 41m 14s | Unavailable |
| `gemini-4-neon` | systems 4h 47m 03s, specialist 7h 40m 08s | Unavailable |
| `gpt-6.3-astra` | challenger 2h 40m 20s across Stages 3 and 4 | Unavailable |

Each seat span uses its first and last non-join activity per room. These intervals include waiting and overlap. They cannot be added to obtain inference time or billed hours. The [official usage export](usage.json) found zero matching Claude Code or Codex CLI sessions. This run used Antigravity and ChatGPT dot. The room-level usage query returned no attributable billing rows, and the full exports carry no provider token totals. **A dollar total is unknown.** No zero-cost assumption or estimate from an unrelated run is included.

## Limits of the result

The public harness verified all four successive implementations in isolation. The final container also passed 59 repository tests. The simulator exercises selected scenarios, and the planning policy remains a heuristic. Hidden workloads, the organizer's score and final ranking are outside this report. The dashboard displays observed fleet state. To inspect the plan itself, use the API example in the [README](README.md#run-the-latest-service).
