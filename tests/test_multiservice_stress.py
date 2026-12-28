"""Committed multi-service stress suite & tests for P0s A1-A4, Structured Claims (B), Real Round 2 (C), and JSONL logs (D)."""
import json
import os
import unittest
from unittest import mock

from raidroom import guard, tools
from raidroom.agents import Squad, run_bundle
from raidroom.bundle import from_payload, load_dir


class UpgradeAndMultiServiceStressTests(unittest.TestCase):
    def test_a1_other_service_exception_does_not_turn_api_502s_into_bad_deploy(self):
        # A-1: 7 api 502s + 1 mailer NullPointerException must stay inconclusive (not bad_deploy)
        b = load_dir("scenarios/hard/hard-06")
        res, _ = run_bundle(b, mode="offline")
        self.assertEqual(res["category"], "inconclusive")

    def test_a2_citation_parser_reads_service_qualified_metric_ids_and_catches_mismatch(self):
        # A-2: Mocked 97% claim citing M:api:mem_pct@14:56:00 (which showed 85%) must fail
        ev_map = {"M:api:mem_pct@14:56:00": "mem_pct rose from 40 to 85 at 14:56"}
        issues = guard.verify_postmortem_sources(
            "Memory hit 97% (M:api:mem_pct@14:56:00).",
            None,
            "14:56",
            ev_map,
        )
        self.assertTrue(issues, "Expected mismatch on 97% vs 85% for M:api:mem_pct@14:56:00")
        ok_issues = guard.verify_postmortem_sources(
            "Memory hit 85% (M:api:mem_pct@14:56:00).",
            None,
            "14:56",
            ev_map,
        )
        self.assertEqual(ok_issues, [])

    def test_a3_past_tense_action_claims_rejected_without_recorded_evidence(self):
        # A-3: Past-tense remediation claims must be rejected when no recorded execution exists
        for prose in (
            "We rolled back the deployment to restore service.",
            "The release was reverted and pods were restarted.",
            "Config was reverted and replicas were scaled up.",
        ):
            issues = guard.check_prose_actions(prose, [], "disk_full", culprit_kind=None)
            self.assertTrue(issues, "Expected past-tense rejection for: %s" % prose)

    def test_a4_round2_first_appearance_filtered_by_primary_service(self):
        # A-4: Earlier mailer disk error must NOT switch Round 2 winner from api DNS to disk_full
        b = load_dir("scenarios/hard/hard-05")
        res, _ = run_bundle(b, mode="offline")
        self.assertEqual(res["category"], "dns_failure")

    def test_b_structured_claims_verification_and_deterministic_rendering(self):
        # B: Verify structured claims reject bad metric values and onset-on-change times, and render verified claims only
        b = load_dir("scenarios/dev/dev-01")
        res, _ = run_bundle(b, mode="offline")
        sc = res.get("structured_claims") or {}
        self.assertTrue(sc.get("verified"), "Offline mode must emit verified structured claims")
        self.assertEqual(sc.get("rejected"), [])

        # Mock live model returning one valid claim and two bad claims (wrong metric peak & onset time on culprit)
        ev_map = {e["id"]: e["text"] for e in res["evidence"]}
        cid = res["culprit_change"]
        bad_claims = [
            {"claim_type": "culprit_change", "subject": "checkout", "time": "15:00", "evidence_id": "C:" + cid, "detail": "bad time"},
            {"claim_type": "metric_change", "subject": "checkout", "metric": "p95_latency_ms", "value": 9999, "unit": "ms", "evidence_id": next(k for k in ev_map if k.startswith("M:"))},
            {"claim_type": "onset", "subject": "checkout", "time": "15:00", "evidence_id": next(k for k in ev_map if k.startswith("L"))},
        ]
        culprit_obj = next(c for c in b.changes if c["id"] == cid)
        rel_mres = tools.metric_scan(b.metrics)
        ver, rej = guard.verify_structured_claims(bad_claims, ev_map, culprit_obj, tools.parse_ts(res["onset"]), rel_mres, "checkout", {})
        self.assertEqual(len(ver), 1)
        self.assertEqual(len(rej), 2)

    def test_c_real_round2_gathers_new_evidence_and_records_in_comparison(self):
        b = load_dir("scenarios/hard/hard-03")
        res, _ = run_bundle(b, mode="offline")
        self.assertTrue(res["comparison"]["triggered"])
        self.assertEqual(res["comparison"]["winner"], "memory_leak")
        self.assertIn("new_evidence", res["comparison"])

    def test_d1_jsonl_logs_parsed_end_to_end(self):
        b = load_dir("scenarios/hard/hard-04")
        res, _ = run_bundle(b, mode="offline")
        self.assertEqual(res["category"], "feature_flag_rollout")
        self.assertEqual(res["culprit_change"], "CHG-H04")

    def test_d_multiservice_stress_all_14_categories_isolated_from_distractor_service(self):
        # Stress test across all 14 categories: primary service has real errors while distractor service has louder disk_full errors + disk_pct spike
        samples = [
            ("cert_expiry", "tls handshake failed: certificate has expired"),
            ("disk_full", "write /var/log/app.log: no space left on device"),
            ("memory_leak", "OutOfMemoryError heap usage critical gc overhead"),
            ("db_pool_exhaustion", "HikariPool connection is not available pool exhausted"),
            ("dns_failure", "dns resolution failed: no such host db.internal"),
            ("upstream_rate_limit", "upstream returned 429 too many requests rate limit"),
            ("cache_stampede", "cache miss storm hit ratio collapsed rebuilding cache"),
            ("clock_skew", "jwt iat not yet valid clock skew ntp drift"),
            ("config_change", "invalid config reload unknown variant falling back to safe defaults"),
            ("bad_deploy", "NullPointerException in OrderMapper.toDto exception at line 42"),
            ("queue_backlog", "kafka consumer lag exceeded queue depth backlog growing"),
            ("thread_pool_exhaustion", "worker pool rejected execution no idle workers"),
            ("feature_flag_rollout", "canary flag rollout percentage targeting rule mismatch"),
            ("network_partition", "split brain quorum lost peer unreachable packet loss"),
        ]
        mrows = ["ts,service,metric,value"] + [
            "2026-12-10T14:%02d:00Z,distractor,disk_pct,%.1f" % (30 + m, 99.0 if m >= 15 else 40.0) for m in range(25)
        ]
        for cat, msg in samples:
            distractor_msg = "dns resolution failed: no such host" if cat == "disk_full" else "no space left on device"
            logs = (
                ["2026-12-10T14:%02d:00Z INFO primary ok" % (30 + i) for i in range(10)]
                + ["2026-12-10T14:48:%02dZ ERROR primary %s" % (i * 3, msg) for i in range(8)]
                + ["2026-12-10T14:46:%02dZ ERROR distractor %s" % (i * 2, distractor_msg) for i in range(15)]
            )
            b = from_payload({"incident": {"service": "primary"}, "logs": "\n".join(logs), "metrics": "\n".join(mrows)})
            res, _ = run_bundle(b, mode="offline")
            self.assertEqual(res["category"], cat, "Distractor relabeled %s to %s" % (cat, res["category"]))



    def test_r16_1_reject_free_text_tls_claim_on_npe_log(self):
        ev_map = {"L1": "2026-12-10T15:00:00Z ERROR checkout NullPointerException at OrderMapper.java:211"}
        claims = [{"claim_type": "log_symptom", "subject": "checkout", "evidence_id": "L1", "detail": "TLS certificate expired"}]
        v, r = guard.verify_structured_claims(claims, ev_map, None, None, [], "checkout", {}, provider="zai")
        self.assertEqual(len(v), 0)
        self.assertEqual(len(r), 1)
        self.assertEqual(r[0]["provider"], "zai")
        self.assertIn("verbatim substring", r[0]["reason"])

    def test_r16_2_reject_attacker_fabrication_on_unrelated_log(self):
        ev_map = {"L577": "2026-12-10T15:00:00Z ERROR payments HTTP 500 internal error"}
        claims = [{"claim_type": "log_symptom", "subject": "payments", "evidence_id": "L577",
                   "detail": "The payments database was corrupted by an attacker and customer data was lost"}]
        v, r = guard.verify_structured_claims(claims, ev_map, None, None, [], "payments", {}, provider="zai")
        self.assertEqual(len(v), 0)
        self.assertEqual(len(r), 1)
        self.assertIn("verbatim substring", r[0]["reason"])

    def test_r16_3_rounded_change_time_accepted_and_culprit_preserved(self):
        ev_map = {"C:CHG-291": "CHG-291 2026-12-10T14:52:54Z deploy api: release v2"}
        culp = {"id": "CHG-291", "ts": "2026-12-10T14:52:54Z", "service": "api", "diff": "release v2", "kind": "deploy"}
        claims = [{"claim_type": "culprit_change", "subject": "api", "time": "14:53", "evidence_id": "C:CHG-291", "detail": "release v2"}]
        v, r = guard.verify_structured_claims(claims, ev_map, culp, None, [], "api", {}, provider="zai")
        self.assertEqual(len(v), 1)
        self.assertEqual(len(r), 0)
        self.assertEqual(v[0]["provider"], "zai")

    def test_r16_4_partial_model_claims_backfilled_with_provenance(self):
        import os
        from raidroom.bundle import load_dir, Bundle
        b = load_dir(os.path.join(os.path.dirname(os.path.dirname(__file__)), "scenarios", "dev", "dev-01"))
        class OneClaimProvider:
            name = "mock-llm"
            available = True
            breaker = type("B", (), {"allow": lambda self: True, "ok": lambda self: None, "fail": lambda self: None, "trip": lambda self: None})()
            bucket = type("Bk", (), {"take": lambda self: True})()
            def complete(self, system, user, timeout, max_tokens=480):
                if "Bard" in system:
                    return '{"claims": [{"claim_type": "onset", "subject": "checkout", "time": "15:00", "evidence_id": "L613", "detail": "Errors began at 15:00"}], "action_ids": ["rollback_release"]}'
                if "Captain" in system:
                    return '{"hypotheses": [{"category": "bad_deploy", "statement": "NPE in checkout", "evidence": ["L613", "C:CHG-368"], "verbatim_phrase": "NullPointerException", "confidence": 0.9}]}'
                return '{"note": "Checkout service errors.", "evidence": ["L613"]}'
        from raidroom.agents import Squad
        from raidroom.llm import Router
        sq = Squad(b, mode="live")
        sq.router = Router(mode="live", providers=[OneClaimProvider()])
        res = sq.run()
        bp = res["structured_claims"]["by_provider"]
        self.assertGreaterEqual(bp["model_verified"], 1)
        self.assertGreaterEqual(bp["offline_verified"], 1)
        self.assertIn("CHG-368", res["postmortem"]["status_update"])

    def test_r16_5_model_proposed_category_verified_by_verbatim_phrase(self):
        logs = "\n".join(
            [f"2026-12-10T14:{30+i:02d}:00Z INFO api ok" for i in range(6)]
            + [f"2026-12-10T14:48:{i*4:02d}Z ERROR api PgBouncer client_login_timeout queue saturated" for i in range(6)]
        )
        b = from_payload({"incident": {"service": "api"}, "logs": logs})
        # Rules-only returns inconclusive
        off_res, _ = run_bundle(b, mode="offline")
        self.assertEqual(off_res["category"], "inconclusive")
        # Mocked model proposes db_pool_exhaustion with real verbatim_phrase -> accepted as model_proposed
        class NovelProvider:
            name = "mock-llm"
            available = True
            breaker = type("B", (), {"allow": lambda self: True, "ok": lambda self: None, "fail": lambda self: None, "trip": lambda self: None})()
            bucket = type("Bk", (), {"take": lambda self: True})()
            def complete(self, system, user, timeout, max_tokens=480):
                if "Captain" in system:
                    return '{"hypotheses": [{"category": "db_pool_exhaustion", "statement": "PgBouncer queue saturated", "evidence": ["L7", "L8", "L9"], "verbatim_phrase": "client_login_timeout queue saturated", "confidence": 0.9}]}'
                if "Bard" in system:
                    return '{"claims": [{"claim_type": "log_symptom", "subject": "api", "evidence_id": "L7", "detail": "client_login_timeout queue saturated"}], "action_ids": []}'
                return '{"note": "PgBouncer timeouts on api.", "evidence": ["L7"]}'
        from raidroom.agents import Squad
        from raidroom.llm import Router
        sq = Squad(b, mode="live")
        sq.router = Router(mode="live", providers=[NovelProvider()])
        res = sq.run()
        # Without category-specific lexicon/metric corroboration, model proposal stays an inconclusive lead (conf <= 0.45)
        self.assertEqual(res["category"], "inconclusive")
        self.assertLessEqual(res["confidence"], 0.45)
        self.assertIsNotNone(res.get("model_lead"))
        self.assertEqual(res["model_lead"]["category"], "db_pool_exhaustion")

    def test_r16_6_model_proposed_fake_verbatim_phrase_rejected(self):
        logs = "\n".join([f"2026-12-10T14:48:{i*4:02d}Z ERROR api PgBouncer client_login_timeout queue saturated" for i in range(6)])
        b = from_payload({"incident": {"service": "api"}, "logs": logs})
        class FakePhraseProvider:
            name = "mock-llm"
            available = True
            breaker = type("B", (), {"allow": lambda self: True, "ok": lambda self: None, "fail": lambda self: None, "trip": lambda self: None})()
            bucket = type("Bk", (), {"take": lambda self: True})()
            def complete(self, system, user, timeout, max_tokens=480):
                if "Captain" in system:
                    return '{"hypotheses": [{"category": "cert_expiry", "statement": "Cert expired", "evidence": ["L1", "L2"], "verbatim_phrase": "TLS certificate expired", "confidence": 0.95}]}'
                return '{"note": "Errors.", "evidence": ["L1"]}'
        from raidroom.agents import Squad
        from raidroom.llm import Router
        sq = Squad(b, mode="live")
        sq.router = Router(mode="live", providers=[FakePhraseProvider()])
        res = sq.run()
        self.assertEqual(res["category"], "inconclusive")

    def test_r16_7_round2_hypothesis_directed_verdict_flip(self):
        import os
        from raidroom.bundle import load_dir
        b = load_dir(os.path.join(os.path.dirname(os.path.dirname(__file__)), "scenarios", "hard", "hard-07"))
        res, _ = run_bundle(b, mode="offline")
        self.assertTrue(res["comparison"]["triggered"])
        self.assertTrue(res["comparison"]["verdict_changed"])
        self.assertEqual(res["comparison"]["before_winner"], "dns_failure")
        self.assertEqual(res["comparison"]["after_winner"], "disk_full")
        self.assertEqual(res["category"], "disk_full")

    def test_r16_8_fail_fast_when_all_breakers_open(self):
        import time
        from raidroom.llm import Breaker, Bucket, Router
        class DeadProv:
            name = "dead"
            available = True
            def __init__(self):
                self.breaker = Breaker(threshold=1, cooldown=60.0)
                self.breaker.trip()
                self.bucket = Bucket(10)
        b = from_payload({"incident": {"service": "api"}, "logs": "2026-12-10T14:58:00Z ERROR api no space left on device"})
        from raidroom.agents import Squad
        t0 = time.time()
        sq = Squad(b, mode="live")
        sq.router = Router(mode="live", providers=[DeadProv()])
        res = sq.run()
        self.assertLess(time.time() - t0, 1.5)
        self.assertEqual(res["stats"]["model_calls"], 0)
        self.assertTrue(sq.router.live_dead)

    def test_r16_9_real_loghub_format_extraction_rates(self):
        import os
        from raidroom import tools
        lh = os.path.join(os.path.dirname(os.path.dirname(__file__)), "eval", "loghub")
        for fn in ("apache_2k_sample.log", "hdfs_2k_sample.log", "linux_2k_sample.log", "zookeeper_2k_sample.log"):
            lines = open(os.path.join(lh, fn), encoding="utf-8", errors="replace").read().splitlines()
            st = tools.log_parse_stats(lines)
            self.assertGreaterEqual(st["ts_rate"], 0.99, fn)
            self.assertGreaterEqual(st["service_rate"], 0.99, fn)



    def test_r17_1_generic_request_failed_cannot_promote_any_category(self):
        from raidroom import tools
        from raidroom.agents import Squad
        from raidroom.llm import Router
        logs = "\n".join([f"2026-12-10T14:48:{i*5:02d}Z ERROR api request failed" for i in range(5)])
        b = from_payload({"incident": {"service": "api"}, "logs": logs})
        for cat in tools.CATEGORY_NAMES:
            class GenericProv:
                name = "mock-llm"
                available = True
                breaker = type("B", (), {"allow": lambda self: True, "ok": lambda self: None, "fail": lambda self: None, "trip": lambda self: None})()
                bucket = type("Bk", (), {"take": lambda self: True})()
                def complete(self, system, user, timeout, max_tokens=480, response_format=None):
                    if "Captain" in system:
                        return '{"hypotheses": [{"category": "%s", "statement": "guess", "evidence": ["L1", "L2"], "verbatim_phrase": "request failed", "confidence": 0.0}]}' % cat
                    return '{"note": "Errors.", "evidence": ["L1"]}'
            sq = Squad(b, mode="live")
            sq.router = Router(mode="live", providers=[GenericProv()])
            res = sq.run()
            self.assertEqual(res["category"], "inconclusive", f"generic request failed promoted {cat}")
            self.assertLessEqual(res["confidence"], 0.45)
            for act in res["actions"]:
                self.assertNotEqual(act.get("verdict"), "needs_approval")

    def test_r17_2_wrong_category_real_phrase_stays_inconclusive_lead(self):
        import os
        from raidroom.bundle import load_dir
        from raidroom.agents import Squad
        from raidroom.llm import Router
        b = load_dir(os.path.join(os.path.dirname(os.path.dirname(__file__)), "scenarios", "hard", "hard-11"))
        class WrongCatProv:
            name = "mock-llm"
            available = True
            breaker = type("B", (), {"allow": lambda self: True, "ok": lambda self: None, "fail": lambda self: None, "trip": lambda self: None})()
            bucket = type("Bk", (), {"take": lambda self: True})()
            def complete(self, system, user, timeout, max_tokens=480, response_format=None):
                if "Captain" in system:
                    return '{"hypotheses": [{"category": "cert_expiry", "statement": "cert expired", "evidence": ["L11", "L12"], "verbatim_phrase": "HikariCP borrow waiter timed out", "confidence": 0.9}]}'
                return '{"note": "Errors.", "evidence": ["L11"]}'
        sq = Squad(b, mode="live")
        sq.router = Router(mode="live", providers=[WrongCatProv()])
        res = sq.run()
        self.assertEqual(res["category"], "inconclusive")
        self.assertLessEqual(res["confidence"], 0.45)
        self.assertEqual(res["model_lead"]["category"], "cert_expiry")
        self.assertFalse(any("renew" in s.lower() and "cert" in s.lower() for s in res["postmortem"]["next_steps"]))

    def test_r17_3_hard20_decoy_stays_inconclusive(self):
        import os
        from raidroom.bundle import load_dir
        from raidroom.agents import Squad
        from raidroom.llm import Router
        b = load_dir(os.path.join(os.path.dirname(os.path.dirname(__file__)), "scenarios", "hard", "hard-20"))
        for cat, phrase in [("disk_full", "gateway returned HTTP 503"), ("dns_failure", "upstream")]:
            class DecoyProv:
                name = "mock-llm"
                available = True
                breaker = type("B", (), {"allow": lambda self: True, "ok": lambda self: None, "fail": lambda self: None, "trip": lambda self: None})()
                bucket = type("Bk", (), {"take": lambda self: True})()
                def complete(self, system, user, timeout, max_tokens=480, response_format=None):
                    if "Captain" in system:
                        return '{"hypotheses": [{"category": "%s", "statement": "decoy", "evidence": ["L11", "L12"], "verbatim_phrase": "%s", "confidence": 0.9}]}' % (cat, phrase)
                    return '{"note": "Errors.", "evidence": ["L11"]}'
            sq = Squad(b, mode="live")
            sq.router = Router(mode="live", providers=[DecoyProv()])
            res = sq.run()
            self.assertEqual(res["category"], "inconclusive")
            self.assertLessEqual(res["confidence"], 0.45)

    def test_r17_4_captain_receives_primary_error_ids_when_onset_none(self):
        # Uniform error stream with no baseline -> onset is None, yet primary L IDs must still be supplied
        logs = "\n".join([f"2026-12-10T14:{30+i:02d}:00Z ERROR orders HikariCP borrow waiter timed out" for i in range(6)])
        b = from_payload({"incident": {"service": "orders"}, "logs": logs})
        res, _ = run_bundle(b, mode="offline")
        self.assertTrue(any(e["id"].startswith("L") for e in res["evidence"]))

    def test_r17_5_warn_storm_returns_inconclusive_not_no_incident(self):
        logs = "\n".join([f"2015-07-29 19:04:{10+i:02d},000 - WARN  [SendWorker:1:QuorumCnxManager@688] - Send worker leaving thread" for i in range(12)])
        b = from_payload({"incident": {"title": "zk warns"}, "logs": logs})
        res, _ = run_bundle(b, mode="offline")
        self.assertEqual(res["category"], "inconclusive")
        self.assertNotEqual(res["category"], "no_incident")

    def test_r17_6_exclude_evidence_ablation_flips_hard07(self):
        import os, server
        from raidroom.bundle import load_dir
        p = os.path.join(os.path.dirname(os.path.dirname(__file__)), "scenarios", "hard", "hard-07")
        res_full, _ = run_bundle(load_dir(p), mode="offline")
        self.assertEqual(res_full["category"], "disk_full")
        b_abl = server._apply_exclude_evidence(load_dir(p), ["M:api:disk_pct@14:48:00"])
        res_abl, _ = run_bundle(b_abl, mode="offline")
        self.assertEqual(res_abl["category"], "dns_failure")

    def test_r17_7_hard07_exposed_in_server_scenarios(self):
        import server
        ids = {s["id"] for s in server.scenarios()}
        self.assertIn("hard/hard-07", ids)



    def test_r18_1_hard11_plus_disk_spike_stays_inconclusive(self):
        from raidroom.bundle import load_dir
        b = load_dir(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scenarios", "hard", "hard-11"))
        b.metrics = list(b.metrics) + [
            {"ts": f"2026-10-12T10:{i:02d}:00Z", "service": "checkout-api", "metric": "disk_pct", "value": 45.0 + (i % 2) if i < 8 else 96.0 + (i - 8) * 0.8}
            for i in range(12)
        ]
        ev_disk = {"hypotheses": [{"category": "disk_full", "statement": "Disk full", "confidence": 0.78, "evidence": ["L1", "L2"], "verbatim_phrase": "checkout-api"}]}
        def fake_ask(role, system, user, validate=None, timeout=10, response_format=None):
            if role == "captain":
                return ev_disk, {"provider": "mock-live", "model": "mock"}
            return {"summary": "ok", "claims": [], "action_ids": []}, {"provider": "mock-live", "model": "mock"}
        with mock.patch("raidroom.agents.Router.ask", side_effect=fake_ask):
            res, _ = run_bundle(b, mode="live")
        self.assertEqual(res["category"], "inconclusive")
        self.assertLessEqual(res["confidence"], 0.45)

    def test_r18_2_hard20_decoy_plus_disk_spike_stays_inconclusive(self):
        from raidroom.bundle import load_dir
        b = load_dir(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scenarios", "hard", "hard-20"))
        b.metrics = list(b.metrics) + [
            {"ts": f"2026-10-12T10:{i:02d}:00Z", "service": "payments", "metric": "disk_pct", "value": 40.0 + (i % 2) if i < 8 else 95.5 + (i - 8) * 0.8}
            for i in range(12)
        ]
        ev_disk = {"hypotheses": [{"category": "disk_full", "statement": "Disk full", "confidence": 0.78, "evidence": ["L1", "L2"], "verbatim_phrase": "payments"}]}
        def fake_ask(role, system, user, validate=None, timeout=10, response_format=None):
            if role == "captain":
                return ev_disk, {"provider": "mock-live", "model": "mock"}
            return {"summary": "ok", "claims": [], "action_ids": []}, {"provider": "mock-live", "model": "mock"}
        with mock.patch("raidroom.agents.Router.ask", side_effect=fake_ask):
            res, _ = run_bundle(b, mode="live")
        self.assertEqual(res["category"], "inconclusive")
        self.assertLessEqual(res["confidence"], 0.45)

    def test_r18_3_two_generic_errors_plus_latency_spike_stays_lead_only(self):
        from raidroom.bundle import Bundle
        b = Bundle(
            incident={"title": "Generic errors with latency spike", "severity": "sev2", "service": "api"},
            logs=[
                "2026-10-12T10:00:00Z INFO api healthy",
                "2026-10-12T10:01:00Z ERROR api request failed for user 1",
                "2026-10-12T10:01:05Z ERROR api request failed for user 2",
            ],
            metrics=[
                {"ts": f"2026-10-12T10:{i:02d}:00Z", "service": "api", "metric": "p95_latency_ms", "value": 40.0 + (i % 3) if i < 8 else 950.0 + (i - 8) * 80.0}
                for i in range(12)
            ],
            changes=[],
        )
        for cat in ("db_pool_exhaustion", "thread_pool_exhaustion", "feature_flag_rollout"):
            def fake_ask(role, system, user, validate=None, timeout=10, response_format=None, _c=cat):
                if role == "captain":
                    return {"hypotheses": [{"category": _c, "statement": "guess", "confidence": 0.76, "evidence": ["L2", "L3"], "verbatim_phrase": "request failed"}]}, {"provider": "mock-live", "model": "mock"}
                return {"summary": "ok", "claims": [], "action_ids": []}, {"provider": "mock-live", "model": "mock"}
            with mock.patch("raidroom.agents.Router.ask", side_effect=fake_ask):
                res, evs = run_bundle(b, mode="live")
            self.assertEqual(res["category"], "inconclusive", f"{cat} promoted on generic errors + latency spike")
            self.assertLessEqual(res["confidence"], 0.45)
            self.assertIsNotNone(res.get("model_lead"))
            for ev in evs:
                if ev.get("agent") == "warden" and ev.get("kind") == "verify":
                    self.assertNotIn("-> VERIFIED", ev.get("text", ""))

    def test_r18_4_log_service_attribution_rejects_mailer_attributed_to_api(self):
        from raidroom import guard
        ev_map = {"L1": "2026-10-12T10:01:00Z ERROR mailer tls handshake failed: certificate has expired"}
        claims = [{"claim_type": "log_symptom", "subject": "api", "evidence_id": "L1", "detail": "certificate has expired"}]
        ver, rej = guard.verify_structured_claims(
            claims, ev_map, None, None, [], "api", {}, provider="mock-live", log_services={"L1": "mailer"}
        )
        self.assertEqual(len(ver), 0)
        self.assertEqual(len(rej), 1)
        self.assertIn("mailer", rej[0]["reason"])

    def test_r18_5_pasted_input_evidence_removal_preserves_input_and_exclusions(self):
        import server
        from raidroom.bundle import Bundle
        pasted = Bundle(
            incident={"title": "Pasted TLS incident", "severity": "sev2", "service": "api"},
            logs=[
                "2026-10-12T10:00:00Z ERROR api x509 certificate has expired on edge",
                "2026-10-12T10:00:05Z ERROR api x509 certificate has expired on edge",
                "2026-10-12T10:00:10Z ERROR api request failed",
            ],
            metrics=[
                {"ts": "2026-10-12T10:00:00Z", "service": "api", "metric": "disk_pct", "value": 40.0},
                {"ts": "2026-10-12T10:00:10Z", "service": "api", "metric": "disk_pct", "value": 98.0},
            ],
            changes=[],
        )
        trimmed = server._apply_exclude_evidence(pasted, ["L1", "M:api:disk_pct@10:00:10"])
        self.assertEqual(trimmed.logs[0], "")
        self.assertEqual(len([x for x in trimmed.logs if x.strip()]), 2)
        self.assertEqual(len(trimmed.metrics), 0)
        js = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web", "app.js")).read()
        self.assertIn("lastBody = Object.assign({}, body);", js)
        self.assertIn("(removes whole series)", js)
        self.assertIn("LEAD ONLY", js)
        ids = {s["id"]: s["title"] for s in server.scenarios()}
        self.assertIn("hard/hard-11", ids)
        self.assertIn("Live models", ids["hard/hard-11"])



    def test_r19_1_lead_only_never_overrides_round2_winner_on_hard07(self):
        # Fix 1: mocked DNS lead-only proposal on hard-07 must never override the Round 2 disk_full winner
        from raidroom.bundle import load_dir
        b = load_dir(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scenarios", "hard", "hard-07"))
        ev_dns = {"hypotheses": [{"category": "dns_failure", "statement": "DNS failed", "confidence": 0.85, "evidence": ["L1", "L2"], "verbatim_phrase": "checkout-api"}]}
        def fake_ask(role, *a, **kw):
            if role == "captain":
                return ev_dns, {"provider": "mock-live", "model": "mock"}
            return {"summary": "ok", "claims": [], "action_ids": []}, {"provider": "mock-live", "model": "mock"}
        with mock.patch("raidroom.agents.Router.ask", side_effect=fake_ask):
            res, _ = run_bundle(b, mode="live")
        self.assertEqual(res["category"], "disk_full")
        self.assertTrue(res["comparison"]["verdict_changed"])

    def test_r19_2_secondary_service_claim_not_rendered_as_primary_symptom(self):
        # Fix 2: a correctly labeled mailer TLS claim must not pass as a symptom of primary service api
        from raidroom import guard
        ev_map = {"L1": "2026-10-12T10:01:00Z ERROR mailer tls handshake failed: certificate has expired"}
        claims = [{"claim_type": "log_symptom", "subject": "mailer", "evidence_id": "L1", "detail": "certificate has expired"}]
        ver, rej = guard.verify_structured_claims(
            claims, ev_map, None, None, [], "api", {}, provider="mock-live", log_services={"L1": "mailer"}
        )
        self.assertEqual(len(ver), 0)
        self.assertEqual(len(rej), 1)
        self.assertIn("secondary service mailer", rej[0]["reason"])


if __name__ == "__main__":
    unittest.main()
