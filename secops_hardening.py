"""
SecOpsHardeningLayer
OPA policy enforcement, container vulnerability scanning,
RBAC automation, and secrets rotation for platform security.
"""
import hashlib
import time
import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PolicyRule:
    """A single OPA-style policy rule."""
    name: str
    resource_type: str
    condition: str  # "required", "forbidden", "regex", "range"
    field: str
    value: Any = None
    severity: str = "high"  # high, medium, low

    def evaluate(self, resource: dict) -> dict:
        actual = resource.get(self.field)
        if self.condition == "required":
            passed = actual is not None and actual != ""
        elif self.condition == "forbidden":
            passed = actual is None or actual == ""
        elif self.condition == "regex":
            passed = bool(re.match(self.value, str(actual))) if actual else False
        elif self.condition == "range":
            low, high = self.value
            passed = low <= (actual or 0) <= high
        else:
            passed = False
        return {
            "rule": self.name,
            "passed": passed,
            "severity": self.severity,
            "field": self.field,
            "expected": f"{self.condition}:{self.value}",
            "actual": actual,
        }


class OPAPolicyEngine:
    """Evaluates resources against OPA-style policies."""
    def __init__(self):
        self.policies: list[PolicyRule] = []

    def add_policy(self, rule: PolicyRule):
        self.policies.append(rule)

    def evaluate(self, resource: dict, resource_type: str) -> dict:
        applicable = [p for p in self.policies if p.resource_type == resource_type]
        results = [p.evaluate(resource) for p in applicable]
        violations = [r for r in results if not r["passed"]]
        high_violations = [v for v in violations if v["severity"] == "high"]
        return {
            "resource_type": resource_type,
            "total_rules": len(applicable),
            "passed": len(results) - len(violations),
            "violations": len(violations),
            "high_severity_violations": len(high_violations),
            "compliant": len(high_violations) == 0,
            "details": results,
        }


@dataclass
class VulnerabilityScanResult:
    """Result of a container image vulnerability scan."""
    image: str
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    scan_time: float = 0.0

    @property
    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low

    @property
    def passed(self) -> bool:
        return self.critical == 0 and self.high == 0


class ContainerScanner:
    """Simulates container vulnerability scanning (Trivy-style)."""
    def __init__(self, block_on_critical: bool = True, block_on_high: bool = True):
        self.block_on_critical = block_on_critical
        self.block_on_high = block_on_high
        self.scan_history: list[VulnerabilityScanResult] = []

    def scan(self, image: str, vulns: dict | None = None) -> VulnerabilityScanResult:
        if vulns is None:
            vulns = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        result = VulnerabilityScanResult(
            image=image,
            critical=vulns.get("critical", 0),
            high=vulns.get("high", 0),
            medium=vulns.get("medium", 0),
            low=vulns.get("low", 0),
            scan_time=time.time(),
        )
        self.scan_history.append(result)
        return result

    def should_block(self, result: VulnerabilityScanResult) -> bool:
        if self.block_on_critical and result.critical > 0:
            return True
        if self.block_on_high and result.high > 0:
            return True
        return False


@dataclass
class RBACRole:
    """Kubernetes-style RBAC role."""
    name: str
    namespace: str
    resources: list[str] = field(default_factory=list)
    verbs: list[str] = field(default_factory=list)

    def allows(self, resource: str, verb: str) -> bool:
        resource_match = resource in self.resources or "*" in self.resources
        verb_match = verb in self.verbs or "*" in self.verbs
        return resource_match and verb_match


class RBACManager:
    """Manages RBAC roles and bindings."""
    def __init__(self):
        self.roles: dict[str, RBACRole] = {}
        self.bindings: dict[str, list[str]] = {}  # user -> [role_names]

    def create_role(self, role: RBACRole):
        self.roles[role.name] = role

    def bind_role(self, user: str, role_name: str) -> bool:
        if role_name not in self.roles:
            return False
        self.bindings.setdefault(user, []).append(role_name)
        return True

    def check_access(self, user: str, resource: str, verb: str) -> dict:
        user_roles = self.bindings.get(user, [])
        for role_name in user_roles:
            role = self.roles.get(role_name)
            if role and role.allows(resource, verb):
                return {"allowed": True, "user": user, "role": role_name,
                        "resource": resource, "verb": verb}
        return {"allowed": False, "user": user, "role": None,
                "resource": resource, "verb": verb}

    def audit(self) -> dict:
        return {
            "total_roles": len(self.roles),
            "total_bindings": sum(len(v) for v in self.bindings.values()),
            "users": list(self.bindings.keys()),
            "roles": list(self.roles.keys()),
        }


class SecretsRotator:
    """Manages secret lifecycle and rotation (Vault-style)."""
    def __init__(self, rotation_interval: float = 86400.0):
        self.rotation_interval = rotation_interval
        self.secrets: dict[str, dict] = {}

    def store_secret(self, name: str, value: str) -> dict:
        hashed = hashlib.sha256(value.encode()).hexdigest()[:16]
        self.secrets[name] = {
            "hash": hashed,
            "created_at": time.time(),
            "rotated_at": time.time(),
            "version": self.secrets.get(name, {}).get("version", 0) + 1,
        }
        return {"name": name, "version": self.secrets[name]["version"],
                "hash": hashed}

    def needs_rotation(self, name: str) -> bool:
        secret = self.secrets.get(name)
        if not secret:
            return False
        age = time.time() - secret["rotated_at"]
        return age >= self.rotation_interval

    def rotate(self, name: str, new_value: str) -> dict:
        if name not in self.secrets:
            return {"error": "secret_not_found", "name": name}
        return self.store_secret(name, new_value)

    def audit(self) -> dict:
        stale = [n for n in self.secrets if self.needs_rotation(n)]
        return {
            "total_secrets": len(self.secrets),
            "stale_secrets": len(stale),
            "stale_names": stale,
        }


class SecOpsHardeningLayer:
    """Unified SecOps hardening for the platform."""
    def __init__(self):
        self.policy_engine = OPAPolicyEngine()
        self.scanner = ContainerScanner()
        self.rbac = RBACManager()
        self.secrets = SecretsRotator()

    def full_audit(self) -> dict:
        return {
            "rbac": self.rbac.audit(),
            "secrets": self.secrets.audit(),
            "scan_history": len(self.scanner.scan_history),
            "policy_count": len(self.policy_engine.policies),
        }
