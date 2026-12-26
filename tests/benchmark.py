"""Synthetic authenticated loopback benchmark. python tests/benchmark.py"""
import argparse, base64, concurrent.futures, hashlib, http.client, json, math
from contextlib import closing
import sqlite3, statistics, sys, tempfile, threading, time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import server
from core import Workspace

class Busy(RuntimeError):
    pass

def run(path, rows, batches, workers):
    results = {}
    errors = []
    busy = 0
    def measure(label, operation):
        start = time.perf_counter()
        result = operation()
        results.setdefault(label, []).append((time.perf_counter() - start) * 1000)
        return result

    def start_server():
        httpd, url = server(Workspace(path), 0)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        thread.start()
        parts = urlsplit(url)
        with_connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=20)
        try:
            with_connection.request("GET", parts.path + "?" + parts.query)
            response = with_connection.getresponse()
            assert response.status == 303
            cookie = response.getheader("Set-Cookie").split(";")[0]
            response.read()
        finally:
            with_connection.close()

        def request(route, body=None):
            connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=20)
            try:
                method = "GET" if body is None else "POST"
                payload = None if body is None else json.dumps(body).encode()
                connection.request(method, route, body=payload, headers={"Cookie": cookie, "Origin": "http://" + parts.netloc, "Content-Type": "application/json"})
                response = connection.getresponse()
                data = json.loads(response.read())
                if response.status == 503 and route.startswith("/api/search?"):
                    raise Busy("Search was rejected by the server admission limit")
                if response.status != 200:
                    raise RuntimeError(f"{method} {route.split('?')[0]}: HTTP {response.status}: {data}")
                return data
            finally:
                connection.close()
        return httpd, request

    def fixture(batch):
        return b"".join(
            json.dumps(dict(timestamp=1780000000 + batch * rows + i, host=f"host-{i % 10}", src_ip="192.0.2.4",
                            dst_ip="198.51.100.5", summary=f"Synthetic observation {batch}/{i}")).encode() + b"\n"
            for i in range(rows)
        )

    def ingest(client, batch):
        raw = fixture(batch)
        body = dict(site="bench", format="siem", name=f"batch-{batch}.jsonl", base64=base64.b64encode(raw).decode())
        data = measure("import", lambda: client("/api/import", body))
        assert data["accepted"] == rows and not data["duplicate"]
        assert data["digest"] == hashlib.sha256(raw).hexdigest()
        return raw

    def search(client, offset=0, kind="host"):
        query = urlencode(dict(site="bench", kind=kind, value="host-1", start="2026-01-01T00:00:00Z",
                               end="2027-01-01T00:00:00Z", offset=offset, limit=50))
        return client("/api/search?" + query)

    httpd, client = start_server()
    expected = batches * rows
    try:
        fixtures = [ingest(client, i) for i in range(batches)]
        matches = (rows + 8) // 10
        def validate_host(data, offset, counts):
            assert data["total"] in counts, data["total"]
            events = data["events"]
            assert len(events) == min(50, max(0, data["total"] - offset))
            assert all(event["host"] == "host-1" and event["site"] == "bench" for event in events)
            keys = [(e["time"], e["id"]) for e in events]
            assert len(set(keys)) == len(keys) and keys == sorted(keys)
        for _ in range(20):
            data = measure("indexed_search", lambda: search(client))
            validate_host(data, 0, {batches * matches})
        a = measure("pagination", lambda: search(client, 0, "all"))
        b = measure("pagination", lambda: search(client, 50, "all"))
        assert a["total"] == b["total"] == expected
        assert len(a["events"]) == len(b["events"]) == 50
        assert not ({r["id"] for r in a["events"]} & {r["id"] for r in b["events"]})
        with closing(sqlite3.connect(path)) as db, db:
            index = db.execute("EXPLAIN QUERY PLAN SELECT * FROM events WHERE site=? AND host=? AND time>=? AND time<=? ORDER BY time,id LIMIT 50",
                               ("bench", "host-1", "2026-01-01", "2027-01-01")).fetchall()
            assert any("USING INDEX" in row[3] for row in index), index
        def request_under_load(i):
            if i in (0, 1):
                return ingest(client, batches + i)
            offset = (i % 4) * 20
            result = measure("concurrent_indexed_search", lambda: search(client, offset))
            validate_host(result, offset, {n * matches for n in range(batches, batches + 3)})
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(request_under_load, i) for i in range(workers * 8)]
            for future in futures:
                try:
                    future.result()
                except Busy:
                    busy += 1
                except Exception as exc:
                    errors.append(f"{type(exc).__name__}: {exc}")
        for i in range(batches, batches + 2):
            fixtures.append(fixture(i))
        expected += 2 * rows
    finally:
        httpd.shutdown()
        httpd.server_close()

    httpd, client = measure("restart_and_session", start_server)
    try:
        first = search(client, 0, "all")
        assert first["total"] == expected
        validate_host(search(client), 0, {(batches + 2) * matches})
        overview = client("/api/overview")
        assert len(overview["imports"]) == batches + 2
        assert len({i["digest"] for i in overview["imports"]}) == batches + 2
        assert all(i["accepted"] == rows and i["rejected"] == 0 for i in overview["imports"])
        repeat = measure("duplicate_import", lambda: client("/api/import", dict(site="bench", format="siem",
                         name="duplicate.jsonl", base64=base64.b64encode(fixtures[0]).decode())))
        assert repeat["duplicate"] and repeat["digest"] == hashlib.sha256(fixtures[0]).hexdigest()
        assert client("/api/overview")["counts"]["events"] == expected
        evidence = first["events"][0]
        for _ in range(12):
            source = measure("evidence_integrity", lambda: client("/api/source?" + urlencode({"id": evidence["id"]})))
            assert source["verified"] and source["artifact_digest"] == hashlib.sha256(fixtures[0]).hexdigest()
            assert source["record_digest"] == hashlib.sha256(source["content"].encode()).hexdigest()
        with closing(sqlite3.connect(path)) as db, db:
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        httpd.shutdown()
        httpd.server_close()
    print(json.dumps({"scope": "synthetic single-host loopback; not a capacity or production SLA claim",
                      "python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version,
                      "final_rows": expected, "workers": workers, "search_503": busy, "unexpected_errors": errors, "host_query_plan": [row[3] for row in index],
                      "milliseconds": {k: {"n": len(v), "p50": round(statistics.median(v), 2),
                                          "p95": round(sorted(v)[math.ceil(.95 * len(v))-1], 2)}
                                       for k, v in results.items()}},indent=2))
    return bool(errors)

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--rows", type=int, default=10000)
    p.add_argument("--batches", type=int, default=4)
    p.add_argument("--workers", type=int, default=4)
    a = p.parse_args()
    if not (100 <= a.rows <= 20000 and 1 <= a.batches <= 10 and 2 <= a.workers <= 16):
        p.error("Use 100-20000 rows, 1-10 batches and 2-16 workers")
    with tempfile.TemporaryDirectory(prefix="project-x-benchmark-") as tmp:
        raise SystemExit(run(Path(tmp) / "bench.sqlite", a.rows, a.batches, a.workers))
