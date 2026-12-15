# Running Exposure Stage 1

Build and start the HTTP service with Docker (no manual setup required):

```sh
docker build -t exposure-stage1 . && docker run -d --name exposure-stage1 -e PORT=8080 -p 8080:8080 exposure-stage1
```

Wait until `GET http://localhost:8080/health` returns `200`.

To run on a different port, pass `-e PORT=<port> -p <port>:<port>`.
State is persisted in SQLite WAL storage at `/app/data/exposure.db` inside the container and survives container restarts (`docker kill` + `docker start`).

To run the unit and API test suite inside the built image:

```sh
docker run --rm exposure-stage1 pytest -q
```
