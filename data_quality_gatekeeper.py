"""
DataQualityGatekeeper
Schema validation, data freshness checks, pipeline health scoring,
and automated quarantine for data quality enforcement.
"""
import time
import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SchemaField:
    """Definition of a single field in a data schema."""
    name: str
    field_type: str  # "string", "int", "float", "bool", "email", "date"
    required: bool = True
    min_value: Any = None
    max_value: Any = None
    pattern: str | None = None

    def validate(self, value: Any) -> dict:
        errors = []
        if value is None or value == "":
            if self.required:
                errors.append(f"{self.name}: required field is missing")
            return {"field": self.name, "valid": not self.required, "errors": errors}

        type_valid = True
        if self.field_type == "string":
            type_valid = isinstance(value, str)
        elif self.field_type == "int":
            type_valid = isinstance(value, int)
        elif self.field_type == "float":
            type_valid = isinstance(value, (int, float))
        elif self.field_type == "bool":
            type_valid = isinstance(value, bool)
        elif self.field_type == "email":
            type_valid = isinstance(value, str) and bool(re.match(r"^[^@]+@[^@]+\.[^@]+$", value))
        elif self.field_type == "date":
            type_valid = isinstance(value, str) and bool(re.match(r"^\d{4}-\d{2}-\d{2}$", value))

        if not type_valid:
            errors.append(f"{self.name}: expected {self.field_type}, got {type(value).__name__}")

        if self.min_value is not None and value is not None:
            if isinstance(value, (int, float)) and value < self.min_value:
                errors.append(f"{self.name}: {value} < min {self.min_value}")
        if self.max_value is not None and value is not None:
            if isinstance(value, (int, float)) and value > self.max_value:
                errors.append(f"{self.name}: {value} > max {self.max_value}")

        if self.pattern and isinstance(value, str):
            if not re.match(self.pattern, value):
                errors.append(f"{self.name}: does not match pattern {self.pattern}")

        return {"field": self.name, "valid": len(errors) == 0, "errors": errors}


@dataclass
class DataSchema:
    """Schema definition for data validation."""
    name: str
    version: str
    fields: list[SchemaField] = field(default_factory=list)

    def validate_record(self, record: dict) -> dict:
        results = [f.validate(record.get(f.name)) for f in self.fields]
        errors = [e for r in results for e in r["errors"]]
        return {
            "schema": self.name,
            "version": self.version,
            "valid": len(errors) == 0,
            "field_count": len(self.fields),
            "error_count": len(errors),
            "errors": errors,
        }

    def validate_batch(self, records: list[dict]) -> dict:
        valid_count = 0
        invalid_records = []
        for i, record in enumerate(records):
            result = self.validate_record(record)
            if result["valid"]:
                valid_count += 1
            else:
                invalid_records.append({"index": i, "errors": result["errors"]})
        return {
            "schema": self.name,
            "total_records": len(records),
            "valid": valid_count,
            "invalid": len(records) - valid_count,
            "pass_rate": round(valid_count / len(records), 4) if records else 0,
            "invalid_records": invalid_records[:10],  # first 10 for brevity
        }


class FreshnessChecker:
    """Checks data freshness against SLA thresholds."""
    def __init__(self):
        self.thresholds: dict[str, float] = {}  # dataset -> max_age_seconds

    def set_threshold(self, dataset: str, max_age_seconds: float):
        self.thresholds[dataset] = max_age_seconds

    def check(self, dataset: str, last_updated: float) -> dict:
        threshold = self.thresholds.get(dataset, 3600.0)
        age = time.time() - last_updated
        fresh = age <= threshold
        return {
            "dataset": dataset,
            "age_seconds": round(age, 1),
            "threshold_seconds": threshold,
            "fresh": fresh,
            "staleness_ratio": round(age / threshold, 3) if threshold > 0 else 0,
        }


@dataclass
class QuarantineEntry:
    """A quarantined record."""
    record: dict
    reason: str
    source: str
    quarantined_at: float = field(default_factory=time.time)
    reviewed: bool = False


class QuarantineManager:
    """Manages quarantined data records."""
    def __init__(self, max_size: int = 10000):
        self.entries: list[QuarantineEntry] = []
        self.max_size = max_size

    def quarantine(self, record: dict, reason: str, source: str) -> bool:
        if len(self.entries) >= self.max_size:
            return False
        self.entries.append(QuarantineEntry(record=record, reason=reason, source=source))
        return True

    def review(self, index: int) -> dict | None:
        if 0 <= index < len(self.entries):
            self.entries[index].reviewed = True
            return {"record": self.entries[index].record,
                    "reason": self.entries[index].reason}
        return None

    def stats(self) -> dict:
        reviewed = sum(1 for e in self.entries if e.reviewed)
        return {
            "total": len(self.entries),
            "reviewed": reviewed,
            "pending": len(self.entries) - reviewed,
            "capacity_used": round(len(self.entries) / self.max_size, 3),
        }


class PipelineHealthScorer:
    """Computes a composite health score for data pipelines."""
    def __init__(self):
        self.metrics: dict[str, float] = {}

    def set_metric(self, name: str, value: float):
        self.metrics[name] = max(0.0, min(1.0, value))

    def score(self) -> dict:
        if not self.metrics:
            return {"score": 0, "metrics": {}}
        avg = sum(self.metrics.values()) / len(self.metrics)
        return {
            "score": round(avg * 100, 1),
            "grade": "A" if avg >= 0.9 else "B" if avg >= 0.75 else "C" if avg >= 0.5 else "F",
            "metrics": {k: round(v, 3) for k, v in self.metrics.items()},
        }


class DataQualityGatekeeper:
    """Unified data quality enforcement."""
    def __init__(self):
        self.schemas: dict[str, DataSchema] = {}
        self.freshness = FreshnessChecker()
        self.quarantine = QuarantineManager()
        self.health = PipelineHealthScorer()

    def register_schema(self, schema: DataSchema):
        self.schemas[schema.name] = schema

    def validate_and_quarantine(self, schema_name: str, records: list[dict]) -> dict:
        schema = self.schemas.get(schema_name)
        if not schema:
            return {"error": f"schema '{schema_name}' not found"}
        good = []
        bad = 0
        for record in records:
            result = schema.validate_record(record)
            if result["valid"]:
                good.append(record)
            else:
                self.quarantine.quarantine(record, "; ".join(result["errors"]), schema_name)
                bad += 1
        pass_rate = len(good) / len(records) if records else 0
        self.health.set_metric(f"{schema_name}_quality", pass_rate)
        return {
            "schema": schema_name,
            "total": len(records),
            "passed": len(good),
            "quarantined": bad,
            "pass_rate": round(pass_rate, 4),
        }
