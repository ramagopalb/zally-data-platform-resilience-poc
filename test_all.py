"""
Comprehensive tests for the Zally Data Platform Resilience POC.
70+ tests covering all five modules.
"""
import time
import pytest

from data_pipeline_resilience import (
    CircuitBreaker, CircuitState, DeadLetterQueue, RetryPolicy,
    PipelineStage, DataPipelineResilienceEngine,
)
from secops_hardening import (
    PolicyRule, OPAPolicyEngine, ContainerScanner, RBACRole,
    RBACManager, SecretsRotator, SecOpsHardeningLayer,
)
from platform_observability import (
    SLODefinition, SLOMonitor, AnomalyDetector, IncidentAction,
    IncidentResponder, DRCheck, DRReadinessChecker, PlatformObservabilityStack,
)
from infra_fault_injector import (
    FaultType, FaultExperiment, FaultInjector, ResilienceScorecard,
    InfraFaultInjector,
)
from data_quality_gatekeeper import (
    SchemaField, DataSchema, FreshnessChecker, QuarantineManager,
    PipelineHealthScorer, DataQualityGatekeeper,
)


# ── Circuit Breaker Tests ────────────────────────────────────────────────
class TestCircuitBreaker:
    def test_initial_state_closed(self):
        cb = CircuitBreaker()
        assert cb.state == CircuitState.CLOSED

    def test_can_execute_when_closed(self):
        cb = CircuitBreaker()
        assert cb.can_execute() is True

    def test_opens_after_threshold_failures(self):
        cb = CircuitBreaker(failure_threshold=3)
        for _ in range(3):
            cb.record_failure()
        assert cb.state == CircuitState.OPEN

    def test_blocked_when_open(self):
        cb = CircuitBreaker(failure_threshold=1)
        cb.record_failure()
        assert cb.can_execute() is False

    def test_success_resets_count(self):
        cb = CircuitBreaker(failure_threshold=3)
        cb.record_failure()
        cb.record_failure()
        cb.record_success()
        assert cb.failure_count == 0

    def test_half_open_after_recovery_timeout(self):
        cb = CircuitBreaker(failure_threshold=1, recovery_timeout=0.01)
        cb.record_failure()
        time.sleep(0.02)
        assert cb.can_execute() is True
        assert cb.state == CircuitState.HALF_OPEN

    def test_half_open_success_closes(self):
        cb = CircuitBreaker(failure_threshold=1, recovery_timeout=0.01)
        cb.record_failure()
        time.sleep(0.02)
        cb.can_execute()
        cb.record_success()
        assert cb.state == CircuitState.CLOSED


# ── Dead Letter Queue Tests ──────────────────────────────────────────────
class TestDeadLetterQueue:
    def test_enqueue_and_size(self):
        dlq = DeadLetterQueue()
        dlq.enqueue({"id": 1}, "error", "stage1")
        assert dlq.size() == 1

    def test_dequeue_returns_first(self):
        dlq = DeadLetterQueue()
        dlq.enqueue({"id": 1}, "err1", "s1")
        dlq.enqueue({"id": 2}, "err2", "s1")
        item = dlq.dequeue()
        assert item["record"]["id"] == 1
        assert dlq.size() == 1

    def test_dequeue_empty_returns_none(self):
        dlq = DeadLetterQueue()
        assert dlq.dequeue() is None

    def test_max_size_enforced(self):
        dlq = DeadLetterQueue(max_size=2)
        dlq.enqueue({"id": 1}, "e", "s")
        dlq.enqueue({"id": 2}, "e", "s")
        assert dlq.enqueue({"id": 3}, "e", "s") is False

    def test_peek_does_not_remove(self):
        dlq = DeadLetterQueue()
        dlq.enqueue({"id": 1}, "e", "s")
        dlq.peek()
        assert dlq.size() == 1


# ── Retry Policy Tests ───────────────────────────────────────────────────
class TestRetryPolicy:
    def test_should_retry_within_limit(self):
        rp = RetryPolicy(max_retries=3)
        assert rp.should_retry(0) is True
        assert rp.should_retry(2) is True

    def test_should_not_retry_at_limit(self):
        rp = RetryPolicy(max_retries=3)
        assert rp.should_retry(3) is False

    def test_exponential_backoff(self):
        rp = RetryPolicy(base_delay=1.0, backoff_factor=2.0)
        assert rp.get_delay(0) == 1.0
        assert rp.get_delay(1) == 2.0
        assert rp.get_delay(2) == 4.0

    def test_max_delay_cap(self):
        rp = RetryPolicy(base_delay=1.0, max_delay=5.0, backoff_factor=10.0)
        assert rp.get_delay(2) == 5.0


# ── Pipeline Stage Tests ─────────────────────────────────────────────────
class TestPipelineStage:
    def test_successful_processing(self):
        stage = PipelineStage(name="transform")
        result = stage.process({"data": "test"})
        assert result["status"] == "success"
        assert stage.processed_count == 1

    def test_failed_processing_goes_to_dlq(self):
        stage = PipelineStage(name="transform")
        def bad_processor(r):
            raise ValueError("bad data")
        result = stage.process({"data": "bad"}, bad_processor)
        assert result["status"] == "failed"
        assert stage.dlq.size() == 1

    def test_circuit_open_sends_to_dlq(self):
        stage = PipelineStage(name="t", circuit_breaker=CircuitBreaker(failure_threshold=1))
        stage.circuit_breaker.record_failure()
        result = stage.process({"data": "test"})
        assert result["status"] == "circuit_open"


# ── Pipeline Engine Tests ────────────────────────────────────────────────
class TestDataPipelineResilienceEngine:
    def test_multi_stage_pipeline(self):
        engine = DataPipelineResilienceEngine("test_pipeline")
        engine.add_stage(PipelineStage(name="extract"))
        engine.add_stage(PipelineStage(name="transform"))
        records = [{"id": i} for i in range(5)]
        result = engine.execute(records)
        assert result["processed"] == 5
        assert result["failed"] == 0

    def test_health_score_perfect(self):
        engine = DataPipelineResilienceEngine("test")
        engine.add_stage(PipelineStage(name="s1"))
        engine.execute([{"id": 1}])
        health = engine.get_health()
        assert health["health_score"] == 1.0

    def test_self_heal_resets_open_circuits(self):
        engine = DataPipelineResilienceEngine("test")
        stage = PipelineStage(name="s1", circuit_breaker=CircuitBreaker(failure_threshold=1))
        stage.circuit_breaker.record_failure()
        engine.add_stage(stage)
        result = engine.self_heal()
        assert any(a["action"] == "reset_to_half_open" for a in result["healing_actions"])


# ── OPA Policy Engine Tests ──────────────────────────────────────────────
class TestOPAPolicyEngine:
    def test_required_field_present(self):
        engine = OPAPolicyEngine()
        engine.add_policy(PolicyRule("labels", "pod", "required", "labels"))
        result = engine.evaluate({"labels": "app=web"}, "pod")
        assert result["compliant"] is True

    def test_required_field_missing(self):
        engine = OPAPolicyEngine()
        engine.add_policy(PolicyRule("labels", "pod", "required", "labels", severity="high"))
        result = engine.evaluate({}, "pod")
        assert result["compliant"] is False

    def test_forbidden_field(self):
        engine = OPAPolicyEngine()
        engine.add_policy(PolicyRule("no_root", "container", "forbidden", "run_as_root", severity="high"))
        result = engine.evaluate({"run_as_root": True}, "container")
        assert result["violations"] == 1

    def test_regex_pattern(self):
        engine = OPAPolicyEngine()
        engine.add_policy(PolicyRule("naming", "deployment", "regex", "name", r"^[a-z]+-[a-z]+$"))
        result = engine.evaluate({"name": "web-api"}, "deployment")
        assert result["compliant"] is True

    def test_range_check(self):
        engine = OPAPolicyEngine()
        engine.add_policy(PolicyRule("replicas", "deployment", "range", "replicas", (2, 10)))
        result = engine.evaluate({"replicas": 5}, "deployment")
        assert result["compliant"] is True


# ── Container Scanner Tests ──────────────────────────────────────────────
class TestContainerScanner:
    def test_clean_scan(self):
        scanner = ContainerScanner()
        result = scanner.scan("myapp:latest")
        assert result.passed is True
        assert result.total == 0

    def test_critical_vuln_blocks(self):
        scanner = ContainerScanner()
        result = scanner.scan("old:v1", {"critical": 2, "high": 0, "medium": 1, "low": 3})
        assert scanner.should_block(result) is True

    def test_medium_only_passes(self):
        scanner = ContainerScanner()
        result = scanner.scan("app:v2", {"critical": 0, "high": 0, "medium": 5, "low": 2})
        assert scanner.should_block(result) is False

    def test_scan_history(self):
        scanner = ContainerScanner()
        scanner.scan("a:1")
        scanner.scan("b:2")
        assert len(scanner.scan_history) == 2


# ── RBAC Tests ───────────────────────────────────────────────────────────
class TestRBACManager:
    def test_create_and_bind_role(self):
        rbac = RBACManager()
        role = RBACRole("viewer", "default", ["pods", "services"], ["get", "list"])
        rbac.create_role(role)
        assert rbac.bind_role("alice", "viewer") is True

    def test_access_allowed(self):
        rbac = RBACManager()
        rbac.create_role(RBACRole("viewer", "default", ["pods"], ["get"]))
        rbac.bind_role("alice", "viewer")
        result = rbac.check_access("alice", "pods", "get")
        assert result["allowed"] is True

    def test_access_denied(self):
        rbac = RBACManager()
        rbac.create_role(RBACRole("viewer", "default", ["pods"], ["get"]))
        rbac.bind_role("alice", "viewer")
        result = rbac.check_access("alice", "pods", "delete")
        assert result["allowed"] is False

    def test_wildcard_role(self):
        rbac = RBACManager()
        rbac.create_role(RBACRole("admin", "default", ["*"], ["*"]))
        rbac.bind_role("root", "admin")
        result = rbac.check_access("root", "secrets", "delete")
        assert result["allowed"] is True

    def test_bind_nonexistent_role(self):
        rbac = RBACManager()
        assert rbac.bind_role("alice", "ghost") is False

    def test_audit(self):
        rbac = RBACManager()
        rbac.create_role(RBACRole("r1", "ns", ["pods"], ["get"]))
        rbac.bind_role("u1", "r1")
        audit = rbac.audit()
        assert audit["total_roles"] == 1
        assert audit["total_bindings"] == 1


# ── Secrets Rotator Tests ────────────────────────────────────────────────
class TestSecretsRotator:
    def test_store_secret(self):
        sr = SecretsRotator()
        result = sr.store_secret("db_pass", "s3cret")
        assert result["version"] == 1

    def test_rotation_increments_version(self):
        sr = SecretsRotator()
        sr.store_secret("key", "v1")
        result = sr.rotate("key", "v2")
        assert result["version"] == 2

    def test_needs_rotation(self):
        sr = SecretsRotator(rotation_interval=0.01)
        sr.store_secret("key", "v1")
        time.sleep(0.02)
        assert sr.needs_rotation("key") is True

    def test_rotate_nonexistent(self):
        sr = SecretsRotator()
        result = sr.rotate("ghost", "v1")
        assert "error" in result


# ── SLO Monitor Tests ───────────────────────────────────────────────────
class TestSLOMonitor:
    def test_slo_met(self):
        mon = SLOMonitor()
        slo = SLODefinition("availability", "uptime", 0.99)
        mon.add_slo(slo)
        for _ in range(100):
            mon.record("availability", 1.0)
        results = mon.evaluate_all()
        assert results[0]["status"] == "met"

    def test_slo_breached(self):
        mon = SLOMonitor()
        slo = SLODefinition("availability", "uptime", 0.99)
        mon.add_slo(slo)
        for _ in range(90):
            mon.record("availability", 1.0)
        for _ in range(10):
            mon.record("availability", 0.5)
        results = mon.evaluate_all()
        assert results[0]["status"] == "breached"

    def test_no_data(self):
        mon = SLOMonitor()
        mon.add_slo(SLODefinition("test", "m", 0.99))
        results = mon.evaluate_all()
        assert results[0]["status"] == "no_data"

    def test_get_breached_filters(self):
        mon = SLOMonitor()
        mon.add_slo(SLODefinition("good", "m", 0.5))
        mon.add_slo(SLODefinition("bad", "m", 0.99))
        mon.record("good", 1.0)
        mon.record("bad", 0.1)
        breached = mon.get_breached()
        assert len(breached) == 1
        assert breached[0]["slo"] == "bad"


# ── Anomaly Detector Tests ──────────────────────────────────────────────
class TestAnomalyDetector:
    def test_no_anomaly_normal_value(self):
        ad = AnomalyDetector(min_samples=5)
        ad.add_baseline("latency", [100, 102, 98, 101, 99, 100, 103, 97, 101, 100])
        result = ad.detect("latency", 101)
        assert result["anomaly"] is False

    def test_anomaly_high_value(self):
        ad = AnomalyDetector(z_threshold=2.0, min_samples=5)
        ad.add_baseline("latency", [100, 102, 98, 101, 99, 100, 103, 97, 101, 100])
        result = ad.detect("latency", 200)
        assert result["anomaly"] is True
        assert result["direction"] == "high"

    def test_insufficient_data(self):
        ad = AnomalyDetector(min_samples=10)
        ad.add_baseline("cpu", [1, 2, 3])
        result = ad.detect("cpu", 5)
        assert result["anomaly"] is False
        assert result["reason"] == "insufficient_data"


# ── Incident Responder Tests ────────────────────────────────────────────
class TestIncidentResponder:
    def test_respond_with_runbook(self):
        ir = IncidentResponder()
        ir.add_runbook("high_cpu", [
            IncidentAction("scale_up", "high_cpu", "scale", "deployment/api"),
            IncidentAction("alert", "high_cpu", "alert", "oncall"),
        ])
        result = ir.respond("high_cpu")
        assert result["actions_taken"] == 2

    def test_no_runbook(self):
        ir = IncidentResponder()
        result = ir.respond("unknown_trigger")
        assert result["status"] == "no_runbook"

    def test_incident_log(self):
        ir = IncidentResponder()
        ir.add_runbook("disk_full", [IncidentAction("cleanup", "disk_full", "restart", "pod/cleaner")])
        ir.respond("disk_full")
        assert len(ir.incident_log) == 1


# ── DR Readiness Tests ──────────────────────────────────────────────────
class TestDRReadinessChecker:
    def test_all_ready(self):
        dr = DRReadinessChecker()
        dr.add_check(DRCheck("db_backup", "backup"))
        dr.add_check(DRCheck("failover", "failover"))
        result = dr.run_all({"db_backup": True, "failover": True})
        assert result["readiness_score"] == 1.0

    def test_partial_ready(self):
        dr = DRReadinessChecker()
        dr.add_check(DRCheck("backup", "backup"))
        dr.add_check(DRCheck("failover", "failover"))
        result = dr.run_all({"backup": True, "failover": False})
        assert result["readiness_score"] == 0.5


# ── Fault Injector Tests ────────────────────────────────────────────────
class TestFaultInjector:
    def test_create_experiment(self):
        fi = FaultInjector(dry_run=True)
        exp = fi.create_experiment("kill_pod", FaultType.POD_KILL, "ns/deploy")
        assert exp.status == "pending"

    def test_execute_dry_run(self):
        fi = FaultInjector(dry_run=True)
        exp = fi.create_experiment("net_split", FaultType.NETWORK_PARTITION, "svc/db")
        result = fi.execute(exp)
        assert result["status"] == "completed"
        assert result["observations"]["mode"] == "dry_run"

    def test_validate_resilience_pass(self):
        fi = FaultInjector()
        exp = fi.create_experiment("test", FaultType.LATENCY_INJECTION, "svc/api")
        fi.execute(exp)
        result = fi.validate_resilience(exp, recovery_time=30.0, max_acceptable_recovery=60.0)
        assert result["resilient"] is True

    def test_validate_resilience_fail(self):
        fi = FaultInjector()
        exp = fi.create_experiment("test", FaultType.STORAGE_FAILURE, "pvc/data")
        fi.execute(exp)
        result = fi.validate_resilience(exp, recovery_time=600.0, max_acceptable_recovery=300.0)
        assert result["resilient"] is False


class TestResilienceScorecard:
    def test_perfect_score(self):
        sc = ResilienceScorecard()
        sc.add_result({"resilient": True})
        sc.add_result({"resilient": True})
        assert sc.score()["score"] == 100.0

    def test_partial_score(self):
        sc = ResilienceScorecard()
        sc.add_result({"resilient": True})
        sc.add_result({"resilient": False})
        assert sc.score()["score"] == 50.0

    def test_empty_score(self):
        sc = ResilienceScorecard()
        assert sc.score()["score"] == 0


class TestInfraFaultInjector:
    def test_run_suite(self):
        ifi = InfraFaultInjector(dry_run=True)
        suite = [
            {"name": "e1", "fault_type": FaultType.POD_KILL, "target": "ns/d1",
             "recovery_time": 10.0, "max_recovery": 60.0},
            {"name": "e2", "fault_type": FaultType.DNS_FAILURE, "target": "svc/dns",
             "recovery_time": 120.0, "max_recovery": 60.0},
        ]
        result = ifi.run_suite(suite)
        assert result["scorecard"]["passed"] == 1
        assert result["scorecard"]["failed"] == 1


# ── Schema Validation Tests ──────────────────────────────────────────────
class TestDataSchema:
    def test_valid_record(self):
        schema = DataSchema("user", "1.0", [
            SchemaField("name", "string"),
            SchemaField("age", "int", min_value=0, max_value=150),
            SchemaField("email", "email"),
        ])
        result = schema.validate_record({"name": "Ram", "age": 30, "email": "ram@test.com"})
        assert result["valid"] is True

    def test_missing_required(self):
        schema = DataSchema("user", "1.0", [SchemaField("name", "string")])
        result = schema.validate_record({})
        assert result["valid"] is False

    def test_type_mismatch(self):
        schema = DataSchema("user", "1.0", [SchemaField("age", "int")])
        result = schema.validate_record({"age": "thirty"})
        assert result["valid"] is False

    def test_range_violation(self):
        schema = DataSchema("metric", "1.0", [SchemaField("value", "float", min_value=0, max_value=100)])
        result = schema.validate_record({"value": 150})
        assert result["valid"] is False

    def test_optional_field(self):
        schema = DataSchema("user", "1.0", [SchemaField("nickname", "string", required=False)])
        result = schema.validate_record({})
        assert result["valid"] is True

    def test_batch_validation(self):
        schema = DataSchema("event", "1.0", [SchemaField("id", "int")])
        records = [{"id": 1}, {"id": 2}, {"id": "bad"}, {"id": 4}]
        result = schema.validate_batch(records)
        assert result["valid"] == 3
        assert result["invalid"] == 1

    def test_email_validation(self):
        schema = DataSchema("contact", "1.0", [SchemaField("email", "email")])
        assert schema.validate_record({"email": "a@b.com"})["valid"] is True
        assert schema.validate_record({"email": "notanemail"})["valid"] is False

    def test_date_validation(self):
        schema = DataSchema("event", "1.0", [SchemaField("date", "date")])
        assert schema.validate_record({"date": "2026-04-17"})["valid"] is True
        assert schema.validate_record({"date": "April 17"})["valid"] is False


# ── Freshness Checker Tests ──────────────────────────────────────────────
class TestFreshnessChecker:
    def test_fresh_data(self):
        fc = FreshnessChecker()
        fc.set_threshold("events", 3600)
        result = fc.check("events", time.time() - 100)
        assert result["fresh"] is True

    def test_stale_data(self):
        fc = FreshnessChecker()
        fc.set_threshold("events", 60)
        result = fc.check("events", time.time() - 120)
        assert result["fresh"] is False


# ── Quarantine Tests ─────────────────────────────────────────────────────
class TestQuarantineManager:
    def test_quarantine_and_stats(self):
        qm = QuarantineManager()
        qm.quarantine({"id": 1}, "bad_type", "source1")
        stats = qm.stats()
        assert stats["total"] == 1
        assert stats["pending"] == 1

    def test_review_marks_reviewed(self):
        qm = QuarantineManager()
        qm.quarantine({"id": 1}, "err", "s")
        qm.review(0)
        assert qm.stats()["reviewed"] == 1

    def test_max_capacity(self):
        qm = QuarantineManager(max_size=1)
        qm.quarantine({"id": 1}, "e", "s")
        assert qm.quarantine({"id": 2}, "e", "s") is False


# ── Pipeline Health Scorer Tests ─────────────────────────────────────────
class TestPipelineHealthScorer:
    def test_perfect_health(self):
        hs = PipelineHealthScorer()
        hs.set_metric("quality", 1.0)
        hs.set_metric("freshness", 1.0)
        assert hs.score()["grade"] == "A"

    def test_low_health(self):
        hs = PipelineHealthScorer()
        hs.set_metric("quality", 0.3)
        assert hs.score()["grade"] == "F"

    def test_empty_score(self):
        hs = PipelineHealthScorer()
        assert hs.score()["score"] == 0


# ── Data Quality Gatekeeper Integration ──────────────────────────────────
class TestDataQualityGatekeeper:
    def test_validate_and_quarantine(self):
        gk = DataQualityGatekeeper()
        schema = DataSchema("order", "1.0", [
            SchemaField("id", "int"),
            SchemaField("amount", "float", min_value=0),
        ])
        gk.register_schema(schema)
        records = [
            {"id": 1, "amount": 99.9},
            {"id": 2, "amount": -5},
            {"id": "bad", "amount": 10},
        ]
        result = gk.validate_and_quarantine("order", records)
        assert result["passed"] == 1
        assert result["quarantined"] == 2

    def test_schema_not_found(self):
        gk = DataQualityGatekeeper()
        result = gk.validate_and_quarantine("ghost", [])
        assert "error" in result


# ── SecOps Hardening Layer Integration ───────────────────────────────────
class TestSecOpsHardeningLayer:
    def test_full_audit(self):
        layer = SecOpsHardeningLayer()
        layer.rbac.create_role(RBACRole("viewer", "default", ["pods"], ["get"]))
        layer.secrets.store_secret("db", "pass")
        layer.scanner.scan("app:v1")
        layer.policy_engine.add_policy(PolicyRule("test", "pod", "required", "labels"))
        audit = layer.full_audit()
        assert audit["rbac"]["total_roles"] == 1
        assert audit["secrets"]["total_secrets"] == 1
        assert audit["scan_history"] == 1
        assert audit["policy_count"] == 1


# ── Platform Observability Integration ───────────────────────────────────
class TestPlatformObservabilityStack:
    def test_platform_health(self):
        stack = PlatformObservabilityStack()
        stack.slo_monitor.add_slo(SLODefinition("avail", "up", 0.99))
        stack.slo_monitor.record("avail", 1.0)
        stack.dr_checker.add_check(DRCheck("backup", "backup"))
        stack.dr_checker.run_all({"backup": True})
        health = stack.platform_health()
        assert health["slo_count"] == 1
        assert health["slo_breached"] == 0
