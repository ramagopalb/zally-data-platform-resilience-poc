"""
PlatformObservabilityStack
SLO-driven monitoring, anomaly detection, automated incident
response, and disaster recovery readiness checks.
"""
import time
import statistics
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SLODefinition:
    """Service Level Objective definition."""
    name: str
    metric: str
    target: float  # e.g. 0.999 for 99.9%
    window_seconds: float = 3600.0
    burn_rate_threshold: float = 1.0

    def evaluate(self, measurements: list[float]) -> dict:
        if not measurements:
            return {"slo": self.name, "status": "no_data", "compliance": None}
        good = sum(1 for m in measurements if m >= self.target)
        compliance = good / len(measurements)
        error_budget_remaining = max(0, compliance - self.target) / (1 - self.target) if self.target < 1 else (1.0 if compliance >= 1.0 else 0.0)
        return {
            "slo": self.name,
            "target": self.target,
            "actual": round(compliance, 4),
            "status": "met" if compliance >= self.target else "breached",
            "error_budget_remaining": round(error_budget_remaining, 4),
            "sample_count": len(measurements),
        }


class SLOMonitor:
    """Monitors SLOs and tracks error budgets."""
    def __init__(self):
        self.slos: list[SLODefinition] = []
        self.measurements: dict[str, list[float]] = {}

    def add_slo(self, slo: SLODefinition):
        self.slos.append(slo)
        self.measurements[slo.name] = []

    def record(self, slo_name: str, value: float):
        if slo_name in self.measurements:
            self.measurements[slo_name].append(value)

    def evaluate_all(self) -> list[dict]:
        return [slo.evaluate(self.measurements.get(slo.name, []))
                for slo in self.slos]

    def get_breached(self) -> list[dict]:
        return [r for r in self.evaluate_all() if r["status"] == "breached"]


class AnomalyDetector:
    """Statistical anomaly detection for metrics."""
    def __init__(self, z_threshold: float = 2.0, min_samples: int = 10):
        self.z_threshold = z_threshold
        self.min_samples = min_samples
        self.baselines: dict[str, list[float]] = {}

    def add_baseline(self, metric: str, values: list[float]):
        self.baselines[metric] = values

    def detect(self, metric: str, value: float) -> dict:
        baseline = self.baselines.get(metric, [])
        if len(baseline) < self.min_samples:
            return {"metric": metric, "anomaly": False, "reason": "insufficient_data"}
        mean = statistics.mean(baseline)
        stdev = statistics.stdev(baseline)
        if stdev == 0:
            z_score = 0.0
        else:
            z_score = (value - mean) / stdev
        is_anomaly = abs(z_score) > self.z_threshold
        return {
            "metric": metric,
            "value": value,
            "mean": round(mean, 4),
            "stdev": round(stdev, 4),
            "z_score": round(z_score, 4),
            "anomaly": is_anomaly,
            "direction": "high" if z_score > 0 else "low",
        }


@dataclass
class IncidentAction:
    """An automated incident response action."""
    name: str
    trigger: str
    action_type: str  # "alert", "scale", "restart", "failover"
    target: str
    executed: bool = False
    executed_at: float = 0.0

    def execute(self) -> dict:
        self.executed = True
        self.executed_at = time.time()
        return {
            "action": self.name,
            "type": self.action_type,
            "target": self.target,
            "status": "executed",
        }


class IncidentResponder:
    """Automated incident response engine."""
    def __init__(self):
        self.runbooks: dict[str, list[IncidentAction]] = {}
        self.incident_log: list[dict] = []

    def add_runbook(self, trigger: str, actions: list[IncidentAction]):
        self.runbooks[trigger] = actions

    def respond(self, trigger: str, context: dict | None = None) -> dict:
        actions = self.runbooks.get(trigger, [])
        if not actions:
            return {"trigger": trigger, "status": "no_runbook", "actions": []}
        results = [a.execute() for a in actions]
        incident = {
            "trigger": trigger,
            "context": context or {},
            "actions_taken": len(results),
            "results": results,
            "timestamp": time.time(),
        }
        self.incident_log.append(incident)
        return incident


@dataclass
class DRCheck:
    """Disaster recovery readiness check."""
    name: str
    category: str  # "backup", "failover", "replication", "runbook"
    status: str = "unknown"  # "ready", "degraded", "not_ready", "unknown"
    last_tested: float = 0.0
    notes: str = ""

    def test(self, result: bool, notes: str = "") -> dict:
        self.status = "ready" if result else "not_ready"
        self.last_tested = time.time()
        self.notes = notes
        return {"check": self.name, "status": self.status, "notes": notes}


class DRReadinessChecker:
    """Assesses disaster recovery readiness."""
    def __init__(self):
        self.checks: list[DRCheck] = []

    def add_check(self, check: DRCheck):
        self.checks.append(check)

    def run_all(self, results: dict[str, bool] | None = None) -> dict:
        if results:
            for check in self.checks:
                if check.name in results:
                    check.test(results[check.name])
        ready = sum(1 for c in self.checks if c.status == "ready")
        total = len(self.checks)
        return {
            "total_checks": total,
            "ready": ready,
            "not_ready": total - ready,
            "readiness_score": round(ready / total, 3) if total > 0 else 0,
            "details": [
                {"name": c.name, "category": c.category, "status": c.status}
                for c in self.checks
            ],
        }


class PlatformObservabilityStack:
    """Unified observability for the platform."""
    def __init__(self):
        self.slo_monitor = SLOMonitor()
        self.anomaly_detector = AnomalyDetector()
        self.incident_responder = IncidentResponder()
        self.dr_checker = DRReadinessChecker()

    def platform_health(self) -> dict:
        slo_results = self.slo_monitor.evaluate_all()
        breached = [r for r in slo_results if r["status"] == "breached"]
        return {
            "slo_count": len(slo_results),
            "slo_breached": len(breached),
            "incidents_total": len(self.incident_responder.incident_log),
            "dr_readiness": self.dr_checker.run_all(),
        }
