"""Multi-process durability, concurrency, and SIGKILL tests for WP-A3 (zero mocks)."""
import json, multiprocessing, os, signal, socket, sqlite3, subprocess, sys, tempfile, time, unittest, urllib.request
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)

from lokahi import OUTCOME_REFUSED
from lokahi_temporal import ALLOW, FORBIDDEN, TemporalLedger
from lokahi_window_store import WindowStore, WindowStoreError, open_or_rebuild
from test_temporal_principal import KEY, NODE, NOW, make_manifest as _manifest


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _mp_cap_worker(db_path: str, seq: dict, calls: int, barrier, out_q) -> None:
    store = WindowStore(db_path)
    try:
        tl = TemporalLedger.from_manifest(_manifest(seq), window_store=store)
        barrier.wait()
        admitted = 0
        for _ in range(calls):
            v = tl.admit([], "pay_invoice", {}, NOW, NODE, principal="user:swarm")
            if v.allowed:
                admitted += 1
                tl.record_decision(NODE, "pay_invoice", "compliant", NOW, principal="user:swarm",
                                   executed_amount=0, reservation_id=v.reservation, ledger_head_hash="h-mp")
        out_q.put(admitted)
    finally:
        store.close()


def _mp_conc_worker(db_path: str, seq: dict, attempts: int, barrier, inflight, peak, lock, out_q) -> None:
    store = WindowStore(db_path)
    try:
        tl = TemporalLedger.from_manifest(_manifest(seq), window_store=store)
        barrier.wait()
        admitted = 0
        for _ in range(attempts):
            v = tl.admit([], "pay_invoice", {"amount_usd": 1}, NOW, NODE, principal="user:conc", reserve_amount=1)
            if v.allowed:
                admitted += 1
                with lock:
                    inflight.value += 1
                    peak.value = max(peak.value, inflight.value)
                time.sleep(0.015)
                with lock:
                    inflight.value -= 1
                tl.record_decision(NODE, "pay_invoice", "compliant", NOW, principal="user:conc",
                                   executed_amount=1, reservation_id=v.reservation, ledger_head_hash="h-conc")
        out_q.put(admitted)
    finally:
        store.close()


def _mp_http_worker(url: str, bearer: str, count: int, barrier, out_q) -> None:
    barrier.wait()
    allowed, refused_ra = 0, 0
    for idx in range(count):
        body = json.dumps({"jsonrpc": "2.0", "id": f"{os.getpid()}-{idx}", "method": "tools/call",
                           "params": {"name": "pay_invoice", "arguments": {"meter_id": "M-1", "amount_usd": 1}}}).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            ra, payload = resp.headers.get("Retry-After"), json.loads(resp.read().decode("utf-8"))
        if not (payload.get("result") or {}).get("isError"):
            allowed += 1
        elif ra is not None and int(ra) >= 1:
            refused_ra += 1
    out_q.put((allowed, refused_ra))


class TestWindowStoreContract(unittest.TestCase):
    SEQ = {"window_seconds": 3600, "tools": ["pay_invoice"], "amount_arg": "amount_usd", "amount_cap": 100,
           "on_exceed": "refuse", "principal_scope": "per_agent", "principal_max_calls": 10, "principal_amount_cap": 100,
           "denied_calls": {"max": 3, "cooldown_seconds": 120}, "reservation": {"per_call_cap": 30, "ttl_seconds": 60, "max_concurrent": 5}}

    def test_refuses_memory_and_unwritable_path(self):
        for bad in (":memory:", "file::memory:?cache=shared", "   "):
            with self.assertRaises(WindowStoreError):
                WindowStore(bad)
        WindowStore(":memory:", test_only_memory=True).close()
        with tempfile.TemporaryDirectory() as d:
            blocker = os.path.join(d, "not_a_dir")
            open(blocker, "w", encoding="utf-8").write("x")
            with self.assertRaises(WindowStoreError):
                WindowStore(os.path.join(blocker, "window.db"))

    def test_fail_closed_on_busy_lock_and_corrupt_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "window.db")
            s1 = WindowStore(db, busy_timeout_ms=50)
            tl = TemporalLedger.from_manifest(_manifest(self.SEQ), window_store=s1)
            locker = sqlite3.connect(db, isolation_level=None)
            locker.execute("BEGIN EXCLUSIVE")
            try:
                v = tl.admit([], "pay_invoice", {"amount_usd": 10}, NOW, NODE, principal="user:a")
                self.assertEqual((v.verdict, v.outcome), (FORBIDDEN, OUTCOME_REFUSED))
                self.assertTrue(any("sequence_store_unmeasurable" in r for r in v.reasons))
            finally:
                locker.execute("ROLLBACK")
                locker.close()
                s1.close()
            open(db, "wb").write(b"NOT_A_VALID_SQLITE_HEADER_1234567890")
            with self.assertRaises(WindowStoreError):
                open_or_rebuild(db, ledger_readable=False)
            entries = [{"seq": 0, "ts": NOW, "node": NODE, "tool": "pay_invoice", "principal": "user:a",
                        "verdict": "compliant", "hash": "abc123", "sequence": {"executed": {"amount_usd": 45.0}}}]
            rebuilt = open_or_rebuild(db, entries=entries, node=NODE, config=tl.config, ledger_head_hash="abc123")
            try:
                self.assertEqual(rebuilt.ledger_head_hash(), "abc123")
                self.assertEqual(rebuilt.usage(tl.config, NODE, NOW + 1, principal="user:a"), (Decimal("45.0"), 1))
            finally:
                rebuilt.close()

    def test_ttl_orphan_expiry_charges_window_and_burst_persists(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "window.db")
            s1 = WindowStore(db)
            tl1 = TemporalLedger.from_manifest(_manifest(self.SEQ), window_store=s1)
            self.assertEqual(tl1.admit([], "pay_invoice", {"amount_usd": 30}, NOW, NODE, principal="user:a", reserve_amount=30).verdict, ALLOW)
            v_big = tl1.admit([], "pay_invoice", {"amount_usd": 60}, NOW, NODE, principal="user:big", reserve_amount=30)
            self.assertEqual(tl1.active_reservations(NOW, principal="user:big"), (Decimal("60"), 1))
            tl1.settle(v_big.reservation, None, now=NOW, release=True)
            self.assertEqual(tl1.active_reservations(NOW, principal="user:big"), (Decimal("0"), 0))
            for i in range(3):
                tl1.record_decision(NODE, "pay_invoice", "forbidden", NOW + i, principal="user:burst")
            s1.close()
            s2 = WindowStore(db)
            try:
                tl2 = TemporalLedger.from_manifest(_manifest(self.SEQ), window_store=s2)
                self.assertEqual(tl2.active_reservations(NOW + 10, principal="user:a"), (Decimal("30"), 1))
                self.assertEqual(tl2.active_reservations(NOW + 65, principal="user:a"), (Decimal("0"), 0))
                self.assertEqual(tl2.admit([], "pay_invoice", {"amount_usd": 80}, NOW + 65, NODE, principal="user:a").verdict, FORBIDDEN)
                burst = tl2.admit([], "pay_invoice", {"amount_usd": 1}, NOW + 10, NODE, principal="user:burst")
                self.assertTrue(any(r.startswith("sequence_failure_burst") for r in burst.reasons))
            finally:
                s2.close()


class TestMultiProcessAndSigkill(unittest.TestCase):
    def test_eight_processes_exact_cap_50_and_max_concurrent_20(self):
        with tempfile.TemporaryDirectory() as d:
            db1, db2 = os.path.join(d, "cap50.db"), os.path.join(d, "conc20.db")
            WindowStore(db1).close()
            WindowStore(db2).close()
            ctx = multiprocessing.get_context("fork")
            b1, q1 = ctx.Barrier(8), ctx.Queue()
            seq50 = {"window_seconds": 3600, "tools": ["pay_invoice"], "max_calls": 50}
            procs = [ctx.Process(target=_mp_cap_worker, args=(db1, seq50, 250, b1, q1)) for _ in range(8)]
            for p in procs: p.start()
            for p in procs:
                p.join(timeout=60)
                self.assertEqual(p.exitcode, 0)
            self.assertEqual(sum(q1.get() for _ in procs), 50)
            seq20 = {"window_seconds": 3600, "tools": ["pay_invoice"], "amount_arg": "amount_usd",
                     "amount_cap": 10000, "reservation": {"per_call_cap": 1, "ttl_seconds": 60, "max_concurrent": 20}}
            b2, q2, inflight, peak, lock = ctx.Barrier(8), ctx.Queue(), ctx.Value("i", 0), ctx.Value("i", 0), ctx.Lock()
            procs2 = [ctx.Process(target=_mp_conc_worker, args=(db2, seq20, 12, b2, inflight, peak, lock, q2)) for _ in range(8)]
            for p in procs2: p.start()
            for p in procs2:
                p.join(timeout=60)
                self.assertEqual(p.exitcode, 0)
            self.assertLessEqual(peak.value, 20)
            self.assertGreaterEqual(sum(q2.get() for _ in procs2), 20)

    def test_live_http_gateway_eight_procs_and_sigkill_restart(self):
        with tempfile.TemporaryDirectory() as d:
            key_path, manifest_path = os.path.join(d, "key.bin"), os.path.join(d, "manifest.json")
            ledger_path, window_db = os.path.join(d, "ledger.jsonl"), os.path.join(d, "window.db")
            open(key_path, "wb").write(KEY)
            m = _manifest({"window_seconds": 3600, "tools": ["pay_invoice"], "amount_arg": "amount_usd",
                           "amount_cap": 50, "max_calls": 50, "reservation": {"per_call_cap": 1, "ttl_seconds": 60}})
            json.dump({**m.to_dict(), "signature": m.signature}, open(manifest_path, "w", encoding="utf-8"))
            bearer = f"wp-a3-loopback-{os.getpid()}"
            def start_proxy(port: int) -> subprocess.Popen:
                proc = subprocess.Popen(
                    [sys.executable, os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"),
                     "--manifest", manifest_path, "--key-file", key_path, "--ledger", ledger_path,
                     "--window-db", window_db, "--http-listen", f"127.0.0.1:{port}", "--http-token", bearer],
                    cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                for _ in range(150):
                    if proc.poll() is not None:
                        raise RuntimeError(f"proxy exited: {proc.stderr.read()[-600:]}")
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=0.5) as r:
                            if r.status == 200:
                                return proc
                    except Exception:
                        time.sleep(0.05)
                proc.kill()
                raise RuntimeError("proxy did not start")
            p1_port = _free_port()
            proc1 = start_proxy(p1_port)
            try:
                ctx = multiprocessing.get_context("fork")
                b, q = ctx.Barrier(8), ctx.Queue()
                workers = [ctx.Process(target=_mp_http_worker, args=(f"http://127.0.0.1:{p1_port}/mcp", bearer, 10, b, q)) for _ in range(8)]
                for w in workers: w.start()
                for w in workers:
                    w.join(timeout=60)
                    self.assertEqual(w.exitcode, 0)
                res = [q.get() for _ in workers]
                self.assertEqual((sum(a for a, _ in res), sum(r for _, r in res)), (50, 30))
            finally:
                os.kill(proc1.pid, signal.SIGKILL)
                proc1.wait(timeout=5)
            p2_port = _free_port()
            proc2 = start_proxy(p2_port)
            try:
                body = json.dumps({"jsonrpc": "2.0", "id": "post-sigkill", "method": "tools/call",
                                   "params": {"name": "pay_invoice", "arguments": {"meter_id": "M-1", "amount_usd": 1}}}).encode("utf-8")
                req = urllib.request.Request(f"http://127.0.0.1:{p2_port}/mcp", data=body, method="POST",
                                             headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    self.assertIsNotNone(resp.headers.get("Retry-After"))
                    self.assertTrue((json.loads(resp.read().decode("utf-8")).get("result") or {}).get("isError"))
            finally:
                proc2.terminate()
                proc2.wait(timeout=5)
            verify = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "verify_ledger.py"), "--ledger", ledger_path, "--json"],
                                    cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)


if __name__ == "__main__":
    unittest.main()
