"""
InfraFaultInjector
Chaos-engineering-inspired fault injection for Kubernetes workloads,
network partitions, and storage failures.
"""
import time
import random
from dataclasses import dataclass, field
from typing import Any
from enum import Enum


class FaultType(Enum):
    POD_KILL = "pod_kill"
    NETWORK_PARTITION = "network_partition"
    LATENCY_INJECTION = "latency_injection"
    STORAGE_FAILURE = "storage_failure"
    CPU_STRESS = "cpu_stress"
    MEMORY_PRESSURE = "memory_pressure"
    DNS_FAILURE = "dns_failure"


@dataclass
class FaultExperiment:
    """A single fault injection experiment."""
    name: str
    fault_type: FaultType
    target: str  # namespace/deployment or service name
    duration_seconds: float = 60.0
    parameters: dict = field(default_factory=dict)
    status: str = "pending"  # pending, running, completed, failed
    start_time: float = 0.0
    end_time: float = 0.0
    results: dict = field(default_factory=dict)

    def start(self) -> dict:
        self.status = "running"
        self.start_time = time.time()
        return {"experiment": self.name, "status": "started",
                "fault_type": self.fault_type.value, "target": self.target}

    def complete(self, success: bool, observations: dict | None = None) -> dict:
        self.status = "completed" if success else "failed"
        self.end_time = time.time()
        self.results = {
            "success": success,
            "duration": round(self.end_time - self.start_time, 3),
            "observations": observations or {},
        }
        return {"experiment": self.name, "status": self.status, **self.results}


class FaultInjector:
    """Executes fault injection experiments."""
    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self.experiments: list[FaultExperiment] = []
        self.execution_log: list[dict] = []

    def create_experiment(self, name: str, fault_type: FaultType,
                          target: str, **kwargs) -> FaultExperiment:
        exp = FaultExperiment(name=name, fault_type=fault_type,
                              target=target, **kwargs)
        self.experiments.append(exp)
        return exp

    def execute(self, experiment: FaultExperiment,
                system_response: dict | None = None) -> dict:
        start_result = experiment.start()
        self.execution_log.append(start_result)

        if self.dry_run:
            observations = {
                "mode": "dry_run",
                "fault_type": experiment.fault_type.value,
                "target": experiment.target,
                "simulated": True,
            }
            if system_response:
                observations["system_response"] = system_response
            result = experiment.complete(True, observations)
        else:
            result = experiment.complete(True, system_response or {})

        self.execution_log.append(result)
        return result

    def validate_resilience(self, experiment: FaultExperiment,
                            recovery_time: float,
                            max_acceptable_recovery: float = 300.0) -> dict:
        passed = recovery_time <= max_acceptable_recovery
        return {
            "experiment": experiment.name,
            "fault_type": experiment.fault_type.value,
            "recovery_time": recovery_time,
            "max_acceptable": max_acceptable_recovery,
            "resilient": passed,
        }


class ResilienceScorecard:
    """Aggregates fault injection results into a resilience score."""
    def __init__(self):
        self.results: list[dict] = []

    def add_result(self, validation: dict):
        self.results.append(validation)

    def score(self) -> dict:
        if not self.results:
            return {"score": 0, "total_tests": 0, "passed": 0, "failed": 0}
        passed = sum(1 for r in self.results if r.get("resilient", False))
        total = len(self.results)
        return {
            "score": round(passed / total * 100, 1),
            "total_tests": total,
            "passed": passed,
            "failed": total - passed,
            "details": self.results,
        }


class InfraFaultInjector:
    """Unified fault injection framework."""
    def __init__(self, dry_run: bool = True):
        self.injector = FaultInjector(dry_run=dry_run)
        self.scorecard = ResilienceScorecard()

    def run_suite(self, experiments: list[dict]) -> dict:
        results = []
        for exp_config in experiments:
            recovery = exp_config.pop("recovery_time", 30.0)
            max_recovery = exp_config.pop("max_recovery", 300.0)
            exp = self.injector.create_experiment(**exp_config)
            result = self.injector.execute(exp)
            validation = self.injector.validate_resilience(exp, recovery, max_recovery)
            self.scorecard.add_result(validation)
            results.append(validation)
        return {
            "suite_results": results,
            "scorecard": self.scorecard.score(),
        }
