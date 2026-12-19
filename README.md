# Exposure Ledger

**Team leslie-ller** · Dark Factory Hackathon 2026 · Exposure track · Stages 1–4

Two deployments need the same fix. There is one upgrade slot left today. Can we protect both?

Exposure Ledger answers that question across a fleet. It ingests releases, advisories and scans, keeps a history of what was known on each day, and recommends upgrades subject to maintenance windows, dependencies and budget. Operators can see open, overdue and exploited exposures in a self-contained dashboard. A plan is a recommendation. Only new evidence changes the observed fleet.

In a synthetic run of the [Stage 4 service](stage-4/), `POST /plans` spent one shared slot on `heron/atlas@2.0` for both `checkout` and `orders`. After the scanner reported the upgrades, exploited open exposures fell from two to zero. Two unrelated exposures stayed open.

## Start with the evidence

- [The factory](FACTORY.md) explains the five roles, the single-writer handoff, delivery time and two rejected planner revisions. [Mandates](mandates/) hold the operating instructions.
- [The last room](room-4.json) is a complete BAND export. Search for `df1002e`, `1813a0b` and `47815cc` to follow the challenge, repair and independent approval. The two regression cases are in [test_engine.py](stage-4/tests/test_engine.py#L1131) and [the new-advisory test](stage-4/tests/test_engine.py#L1273).
- [The Stage 4 design](stage-4/ARCHITECTURE.md) connects [the HTTP API](stage-4/app/server.py), [temporal reads](stage-4/app/history.py), [the planner](stage-4/app/engine.py) and [the dashboard](stage-4/app/static/dashboard.html).

Each folder is an independently buildable service. Start with Stage 4 to see the whole application. Earlier folders preserve the implementations reviewed at each milestone.

| Stage | Added capability | Run | Full BAND export | Reviewed commit | Public checks |
| --- | --- | --- | --- | --- | ---: |
| 1 | Exposure tracking, persistence and a budgeted planner | [Run](stage-1/RUN.md) | [Room 1](room-1.json) | [`e9884d8`](https://github.com/Leslie-ller/exposure-ledger/commit/e9884d884dc106a7aa070fda0bd397101dc07e91) | 8/8 |
| 2 | Ecosystem version rules, freezes, yanks and a dashboard | [Run](stage-2/RUN.md) | [Room 2](room-2.json) | [`cec4b21`](https://github.com/Leslie-ller/exposure-ledger/commit/cec4b21f81b9bd01d72c2b9d746f3a997adffe8a) | 20/20 |
| 3 | Dependency constraints, upgrade bundles and historical queries | [Run](stage-3/RUN.md) | [Room 3](room-3.json) | [`44ed779`](https://github.com/Leslie-ller/exposure-ledger/commit/44ed779d96531ac785115806781af7c51bd3f944) | 26/26 |
| 4 | Amendments, withdrawals, late evidence and risk acceptance | [Run](stage-4/RUN.md) | [Room 4](room-4.json) | [`47815cc`](https://github.com/Leslie-ller/exposure-ledger/commit/47815cc4c67e4709055f1b82a104168c7cfc0156) | 32/32 |

Counts are from a local, isolated run of the public event harness on December 19, 2026. Each row includes earlier suites. The final row covers 32 distinct public checks. Hidden tests and official judging are separate.

## Run the latest service

From the repository root with Docker running, start a disposable container on loopback.

```sh
docker build -t exposure-ledger:stage4 stage-4
docker run -d --name exposure-ledger -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-ledger:stage4
curl --retry 15 --retry-all-errors --retry-delay 1 --fail --silent --show-error http://127.0.0.1:8080/health
```

Open [the dashboard](http://127.0.0.1:8080/dashboard). On a fresh container initialize a fixture first. The following command resets **all data in this disposable instance**. The token strings are local examples.

```sh
curl --fail -X POST http://127.0.0.1:8080/_test/reset -H 'Content-Type: application/json' -d '{
  "teams":[{"team_id":"retail","token":"demo-team"}],
  "deployments":[
    {"deployment_id":"checkout","team_id":"retail","criticality":5,"windows":[0,1,2,3,4,5,6]},
    {"deployment_id":"orders","team_id":"retail","criticality":4,"windows":[0,1,2,3,4,5,6]}
  ],
  "feed_token":"demo-feed","scanner_token":"demo-scanner","ops_token":"demo-ops"
}'
```

Enter `demo-ops` and select **Open**. To reproduce the shared-slot case, run these requests against the same disposable container. On day 12, the feed reports exploitation that began on day 7.

```sh
exposure_demo_post() {
  curl --fail -sS "http://127.0.0.1:8080/$1" -H 'Content-Type: application/json' \
    -H "Authorization: Bearer demo-$2" -H "Idempotency-Key: $3" -d "$4"
}
exposure_demo_post releases feed r1 '{"day":0,"package":"atlas","ecosystem":"heron","version":"1.0"}'
exposure_demo_post releases feed r2 '{"day":0,"package":"atlas","ecosystem":"heron","version":"2.0"}'
exposure_demo_post advisories feed a1 '{"day":0,"advisory_id":"ADV-ATLAS","package":"atlas","ecosystem":"heron","ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":98,"likelihood":100}'
for dep in checkout orders
do
  exposure_demo_post "deployments/$dep/scans" scanner "before-$dep" '{"day":1,"packages":[{"package":"atlas","ecosystem":"heron","version":"1.0"}]}'
done
exposure_demo_post advisories/ADV-ATLAS/exploited feed report '{"day":12,"since":7}'
exposure_demo_post plans ops plan '{"day":12,"slots":1}'
```

Refresh the dashboard. The plan lists both deployments, while both exposures remain open. Simulate the next scans in the same shell, then select **Refresh** again.

```sh
for dep in checkout orders
do
  exposure_demo_post "deployments/$dep/scans" scanner "after-$dep" '{"day":13,"packages":[{"package":"atlas","ecosystem":"heron","version":"2.0"}]}'
done
curl --fail http://127.0.0.1:8080/summary -H 'Authorization: Bearer demo-ops'
```

This minimal reproduction omits the two unrelated deployments from the video, so no exposures remain. Run the container tests and remove the disposable service when finished.

```sh
docker run --rm --network none exposure-ledger:stage4 pytest -q
docker rm -f exposure-ledger
```

## Reproduce the event checks

Set up the [organizer's harness](https://github.com/band-ai/starfield-buildathon-2026/tree/4c874963df9ac43f06327dd9367e254a2c697dd1) in a separate directory. From its root, with this checkout next to it, run the following commands.

```sh
python -m harness check ../exposure-ledger --track exposure
python -m harness run --track exposure --repo ../exposure-ledger --all --mode isolated --out ../exposure-preview
```

The four stage trees and their 26 development commits come from the BAND seats. The operator configured the mandates. AI assistance was used to assemble the submission notes, presentation and demonstration from the run records. [Usage](usage.json) and the [measurement notes](FACTORY.md#time-and-model-spend) explain which activity the organizer's usage scanner can see.
