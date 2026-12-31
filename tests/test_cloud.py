"""Unit and end-to-end tests for Phase 10 (Cloud & Container Security Auditor)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.orchestrator import OrchestratorAgent
from src.core.audit import AuditLogger
from src.main import run_cli
from src.tools.base import ToolResult
from src.tools.cloud_auditor import CloudContainerAuditor
from src.web.app import create_app


def _populate_sample_cloud_manifests(base_dir: Path) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)

    # 1. Insecure AWS IAM policy JSON
    iam_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "OverlyPermissivePolicy",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "*",
                "Resource": "*",
            }
        ],
    }
    (base_dir / "iam_policy.json").write_text(json.dumps(iam_policy, indent=2), encoding="utf-8")

    # 2. Insecure Docker Compose YAML
    compose_yaml = (
        "version: '3.9'\n"
        "services:\n"
        "  worker:\n"
        "    image: python:3.11-slim\n"
        "    privileged: true\n"
        "    network_mode: host\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n"
        "    environment:\n"
        "      DB_PASSWORD: PlaintextProdPassword123!\n"
        "      SAFE_VAR: ${EXTERNAL_SECRET}\n"
    )
    (base_dir / "docker-compose.yml").write_text(compose_yaml, encoding="utf-8")

    # 3. Insecure Kubernetes Deployment YAML
    k8s_yaml = (
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: web-api\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      hostNetwork: true\n"
        "      hostPID: true\n"
        "      containers:\n"
        "        - name: api\n"
        "          image: nginx:1.27\n"
        "          securityContext:\n"
        "            privileged: true\n"
        "            runAsUser: 0\n"
        "            allowPrivilegeEscalation: true\n"
    )
    (base_dir / "k8s_deployment.yaml").write_text(k8s_yaml, encoding="utf-8")

    return base_dir


class TestCloudContainerAuditor:
    """Unit tests for IAM JSON, Docker Compose, and Kubernetes auditing rules."""

    def test_detects_iam_compose_and_kubernetes_issues(self, tmp_path: Path) -> None:
        cloud_dir = _populate_sample_cloud_manifests(tmp_path / "cloud_infra")
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        auditor = CloudContainerAuditor(audit_logger=audit_logger)

        result = auditor.run(str(cloud_dir))

        assert isinstance(result, ToolResult)
        assert result.tool_name == "cloud_container_auditor"
        assert result.success is True
        assert result.error is None

        rule_ids = {f["rule_id"] for f in result.findings}
        # AWS IAM rules
        assert "CLOUD-IAM-WILDCARD-ACTION" in rule_ids
        assert "CLOUD-IAM-WILDCARD-RESOURCE" in rule_ids
        assert "CLOUD-IAM-WILDCARD-PRINCIPAL" in rule_ids
        # Docker Compose rules
        assert "CLOUD-COMPOSE-PRIVILEGED" in rule_ids
        assert "CLOUD-COMPOSE-HOST-NETWORK" in rule_ids
        assert "CLOUD-COMPOSE-DOCKER-SOCK" in rule_ids
        assert "CLOUD-COMPOSE-PLAINTEXT-SECRET" in rule_ids
        # Kubernetes rules
        assert "CLOUD-K8S-HOST-NETWORK" in rule_ids
        assert "CLOUD-K8S-HOST-PID" in rule_ids
        assert "CLOUD-K8S-PRIVILEGED" in rule_ids
        assert "CLOUD-K8S-RUN-AS-ROOT" in rule_ids
        assert "CLOUD-K8S-PRIV-ESCALATION" in rule_ids

        # Only DB_PASSWORD (not SAFE_VAR: ${EXTERNAL_SECRET}) should trigger plaintext secret
        secret_findings = [f for f in result.findings if f["rule_id"] == "CLOUD-COMPOSE-PLAINTEXT-SECRET"]
        assert len(secret_findings) == 1
        assert "DB_PASSWORD" in secret_findings[0]["message"]

        # Verify required keys on every finding
        for finding in result.findings:
            assert {"severity", "file", "rule_id", "message", "recommendation"}.issubset(
                finding.keys()
            )
            assert finding["severity"] in {"high", "medium", "low"}

        # AuditLogger recorded STARTED and COMPLETED
        events = audit_logger.get_events()
        assert any(e.action == "audit_cloud" and e.status == "COMPLETED" for e in events)


class TestCloudOrchestratorCliAndWeb:
    """End-to-end tests across OrchestratorAgent, CLI `--audit-cloud`, and Web `/api/run`."""

    def test_orchestrator_runs_cloud_audit_end_to_end(self, tmp_path: Path) -> None:
        cloud_dir = _populate_sample_cloud_manifests(tmp_path / "cloud_stack")
        audit_logger = AuditLogger(db_path=tmp_path / "logs" / "audit.db")
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Bulut ve konteyner güvenliği teknik yönetici özeti."

        orchestrator = OrchestratorAgent(
            llm_client=mock_llm,
            audit_logger=audit_logger,
        )
        result = orchestrator.run(
            {
                "cloud_path": str(cloud_dir),
                "task": "Cloud and container hardening review",
                "output_dir": str(tmp_path / "reports"),
            }
        )

        assert result.status == "SUCCESS"
        assert result.metadata["executed_agents"] == [
            "defensive_analysis_agent",
            "verification_agent",
            "reporting_agent",
        ]
        assert "source_code_analysis_agent" in result.metadata["skipped_agents"]
        assert result.metadata["verified_count"] >= 12

        report_text = Path(result.metadata["report_path"]).read_text(encoding="utf-8")
        assert "CLOUD-IAM-WILDCARD-ACTION" in report_text
        assert "CLOUD-COMPOSE-DOCKER-SOCK" in report_text
        assert "CLOUD-K8S-HOST-NETWORK" in report_text

    def test_cli_audit_cloud_with_multi_agent(self, tmp_path: Path) -> None:
        cloud_dir = _populate_sample_cloud_manifests(tmp_path / "cli_cloud")
        reports_dir = tmp_path / "reports"
        db_path = tmp_path / "logs" / "audit.db"

        with patch(
            "src.main.OmniRouteClient.chat",
            return_value="CLI bulut denetimi Türkçe yönetici özeti.",
        ):
            rc = run_cli(
                [
                    "--audit-cloud",
                    str(cloud_dir),
                    "--multi-agent",
                    "--output-dir",
                    str(reports_dir),
                    "--audit-db",
                    str(db_path),
                ]
            )

        assert rc == 0
        reports = list(reports_dir.glob("multi_agent_report_*.md"))
        assert len(reports) == 1
        content = reports[0].read_text(encoding="utf-8")
        assert "CLOUD-K8S-HOST-NETWORK" in content
        assert "CLOUD-COMPOSE-PRIVILEGED" in content

    def test_web_api_run_supports_audit_cloud_mode(self, tmp_path: Path) -> None:
        cloud_dir = _populate_sample_cloud_manifests(tmp_path / "web_cloud")
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Panel bulut denetimi özeti."

        web_app = create_app(
            reports_dir=reports_dir,
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            llm_client=mock_llm,
        )
        client = TestClient(web_app)

        # Verify UI dropdown includes audit-cloud option
        home = client.get("/")
        assert home.status_code == 200
        assert "audit-cloud" in home.text

        # Execute POST /api/run with mode="audit-cloud"
        res = client.post(
            "/api/run",
            json={
                "mode": "audit-cloud",
                "path": str(cloud_dir),
                "multi_agent": True,
            },
        )
        assert res.status_code == 200
        payload = res.json()
        assert payload["status"] == "SUCCESS"
        assert payload["mode"] == "audit-cloud"
        assert payload["verified_count"] >= 12
        assert payload["report_filename"].endswith(".md")

        rep = client.get(f"/api/reports/{payload['report_filename']}")
        assert rep.status_code == 200
        assert "CLOUD-IAM-WILDCARD-PRINCIPAL" in rep.json()["content"]
