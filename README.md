# Zally Data Platform Resilience POC

Proof-of-concept demonstrating **Data Platform Engineering**, **DevOps Automation**, and **SecOps Resilience** patterns — built for the Data Platform & DevOps/SecOps Resilience Engineer role at Zally.

## Components

| Module | Purpose |
|--------|---------|
| `DataPipelineResilienceEngine` | Circuit-breaker patterns, retry logic, dead-letter queues, and self-healing pipeline orchestration |
| `SecOpsHardeningLayer` | OPA policy enforcement, container vulnerability scanning, RBAC automation, secrets rotation |
| `PlatformObservabilityStack` | SLO-driven monitoring, anomaly detection, automated incident response, DR readiness checks |
| `InfraFaultInjector` | Chaos-engineering-inspired fault injection for Kubernetes workloads, network partitions, and storage failures |
| `DataQualityGatekeeper` | Schema validation, data freshness checks, pipeline health scoring, and automated quarantine |

## Tech Stack

- **Languages:** Python 3.11+
- **Infrastructure:** Kubernetes (EKS/AKS), Terraform, Helm
- **Security:** OPA/Rego, Trivy, HashiCorp Vault, RBAC
- **Observability:** Prometheus, Grafana, CloudWatch
- **Data:** Apache Kafka, Spark, ETL patterns
- **Testing:** pytest (70+ tests)

## Quick Start

```bash
pip install -r requirements.txt
pytest -v
```

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                 Data Platform Layer                   │
│  ┌─────────────┐  ┌──────────────┐  ┌────────────┐ │
│  │  Pipeline    │  │   Quality    │  │   Schema   │ │
│  │  Resilience  │──│  Gatekeeper  │──│  Registry  │ │
│  └──────┬───────┘  └──────────────┘  └────────────┘ │
├─────────┼───────────────────────────────────────────┤
│         │           DevOps Layer                     │
│  ┌──────▼───────┐  ┌──────────────┐  ┌────────────┐ │
│  │  CI/CD       │  │   IaC        │  │  GitOps    │ │
│  │  Pipeline    │──│  Modules     │──│  Delivery  │ │
│  └──────┬───────┘  └──────────────┘  └────────────┘ │
├─────────┼───────────────────────────────────────────┤
│         │          SecOps Layer                       │
│  ┌──────▼───────┐  ┌──────────────┐  ┌────────────┐ │
│  │  OPA Policy  │  │  Container   │  │  Secrets   │ │
│  │  Engine      │──│  Scanner     │──│  Rotation  │ │
│  └──────┬───────┘  └──────────────┘  └────────────┘ │
├─────────┼───────────────────────────────────────────┤
│         │        Observability Layer                  │
│  ┌──────▼───────┐  ┌──────────────┐  ┌────────────┐ │
│  │  SLO         │  │  Anomaly     │  │  Incident  │ │
│  │  Monitor     │──│  Detector    │──│  Responder │ │
│  └──────────────┘  └──────────────┘  └────────────┘ │
└─────────────────────────────────────────────────────┘
```

## Author

**Ram Gopal Reddy Basireddy**
- LinkedIn: [ram-ba-29b110261](https://www.linkedin.com/in/ram-ba-29b110261/)
- Email: Rambasir142@gmail.com
