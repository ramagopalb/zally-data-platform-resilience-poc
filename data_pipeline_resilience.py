"""
DataPipelineResilienceEngine
Circuit-breaker patterns, retry logic, dead-letter queues,
and self-healing pipeline orchestration for data platforms.
"""
import time
import enum
from dataclasses import dataclass, field
from typing import Any


class CircuitState(enum.Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class CircuitBreaker:
    """Circuit breaker for data pipeline stages."""
    failure_threshold: int = 3
    recovery_timeout: float = 30.0
    half_open_max_calls: int = 1
    state: CircuitState = CircuitState.CLOSED
    failure_count: int = 0
    last_failure_time: float = 0.0
    half_open_calls: int = 0

    def record_success(self):
        if self.state == CircuitState.HALF_OPEN:
            self.state = CircuitState.CLOSED
            self.failure_count = 0
            self.half_open_calls = 0
        elif self.state == CircuitState.CLOSED:
            self.failure_count = 0

    def record_failure(self):
        self.failure_count += 1
        self.last_failure_time = time.time()
        if self.state == CircuitState.HALF_OPEN:
            self.state = CircuitState.OPEN
        elif self.failure_count >= self.failure_threshold:
            self.state = CircuitState.OPEN

    def can_execute(self) -> bool:
        if self.state == CircuitState.CLOSED:
            return True
        if self.state == CircuitState.OPEN:
            if time.time() - self.last_failure_time >= self.recovery_timeout:
                self.state = CircuitState.HALF_OPEN
                self.half_open_calls = 0
                return True
            return False
        if self.state == CircuitState.HALF_OPEN:
            if self.half_open_calls < self.half_open_max_calls:
                self.half_open_calls += 1
                return True
            return False
        return False


@dataclass
class DeadLetterQueue:
    """Dead-letter queue for failed pipeline records."""
    items: list = field(default_factory=list)
    max_size: int = 10000

    def enqueue(self, record: dict, error: str, stage: str) -> bool:
        if len(self.items) >= self.max_size:
            return False
        self.items.append({
            "record": record,
            "error": error,
            "stage": stage,
            "timestamp": time.time(),
            "retry_count": 0,
        })
        return True

    def dequeue(self) -> dict | None:
        return self.items.pop(0) if self.items else None

    def size(self) -> int:
        return len(self.items)

    def peek(self) -> dict | None:
        return self.items[0] if self.items else None


class RetryPolicy:
    """Configurable retry policy with exponential backoff."""
    def __init__(self, max_retries: int = 3, base_delay: float = 1.0,
                 max_delay: float = 60.0, backoff_factor: float = 2.0):
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.backoff_factor = backoff_factor

    def get_delay(self, attempt: int) -> float:
        delay = self.base_delay * (self.backoff_factor ** attempt)
        return min(delay, self.max_delay)

    def should_retry(self, attempt: int) -> bool:
        return attempt < self.max_retries


@dataclass
class PipelineStage:
    """A single stage in a data pipeline."""
    name: str
    circuit_breaker: CircuitBreaker = field(default_factory=CircuitBreaker)
    retry_policy: RetryPolicy = field(default_factory=RetryPolicy)
    dlq: DeadLetterQueue = field(default_factory=DeadLetterQueue)
    processed_count: int = 0
    failed_count: int = 0
    status: str = "idle"

    def process(self, record: dict, processor: Any = None) -> dict:
        if not self.circuit_breaker.can_execute():
            self.dlq.enqueue(record, "circuit_open", self.name)
            self.failed_count += 1
            return {"status": "circuit_open", "stage": self.name}

        attempt = 0
        last_error = None
        while self.retry_policy.should_retry(attempt):
            try:
                if processor:
                    result = processor(record)
                else:
                    result = record
                self.circuit_breaker.record_success()
                self.processed_count += 1
                self.status = "running"
                return {"status": "success", "stage": self.name, "data": result}
            except Exception as e:
                last_error = str(e)
                attempt += 1

        self.circuit_breaker.record_failure()
        self.dlq.enqueue(record, last_error or "max_retries_exceeded", self.name)
        self.failed_count += 1
        return {"status": "failed", "stage": self.name, "error": last_error}


class DataPipelineResilienceEngine:
    """Orchestrates resilient multi-stage data pipelines."""
    def __init__(self, name: str):
        self.name = name
        self.stages: list[PipelineStage] = []
        self.health_score: float = 1.0

    def add_stage(self, stage: PipelineStage):
        self.stages.append(stage)

    def execute(self, records: list[dict], processors: dict | None = None) -> dict:
        results = {"processed": 0, "failed": 0, "dlq_total": 0, "stage_results": []}
        current_records = records

        for stage in self.stages:
            stage_output = []
            proc = processors.get(stage.name) if processors else None
            for record in current_records:
                result = stage.process(record, proc)
                if result["status"] == "success":
                    stage_output.append(result.get("data", record))
                else:
                    results["failed"] += 1
            results["stage_results"].append({
                "stage": stage.name,
                "input_count": len(current_records),
                "output_count": len(stage_output),
            })
            current_records = stage_output

        results["processed"] = len(current_records)
        results["dlq_total"] = sum(s.dlq.size() for s in self.stages)
        self._update_health()
        return results

    def _update_health(self):
        if not self.stages:
            self.health_score = 1.0
            return
        total = sum(s.processed_count + s.failed_count for s in self.stages)
        if total == 0:
            self.health_score = 1.0
            return
        success = sum(s.processed_count for s in self.stages)
        self.health_score = round(success / total, 3)

    def get_health(self) -> dict:
        return {
            "pipeline": self.name,
            "health_score": self.health_score,
            "stages": [
                {
                    "name": s.name,
                    "processed": s.processed_count,
                    "failed": s.failed_count,
                    "dlq_size": s.dlq.size(),
                    "circuit_state": s.circuit_breaker.state.value,
                }
                for s in self.stages
            ],
        }

    def self_heal(self) -> dict:
        """Attempt to recover degraded stages."""
        actions = []
        for stage in self.stages:
            if stage.circuit_breaker.state == CircuitState.OPEN:
                stage.circuit_breaker.state = CircuitState.HALF_OPEN
                stage.circuit_breaker.half_open_calls = 0
                actions.append({"stage": stage.name, "action": "reset_to_half_open"})
            if stage.dlq.size() > 0:
                actions.append({"stage": stage.name, "action": "dlq_retry_pending",
                                "count": stage.dlq.size()})
        return {"pipeline": self.name, "healing_actions": actions}
