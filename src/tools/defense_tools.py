"""Read-only registry of passive local DevSecOps (SAST, secret scanning, SCA) tools."""

from __future__ import annotations

import shutil
from typing import Any, Literal

from pydantic import BaseModel, Field


class DefenseToolProfile(BaseModel):
    """Metadata and fixed read-only command profile for a passive local audit tool."""

    id: str
    name: str
    category: Literal["SAST", "Secret Scanning", "SCA / Config"]
    executable: str
    description: str
    risk_level: Literal["passive"] = "passive"
    fixed_args_template: list[str] = Field(default_factory=list)
    manual_command_example: str
    install_hint: str

    def to_public_dict(
        self,
        *,
        installed: bool = False,
        resolved_path: str | None = None,
    ) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "executable": self.executable,
            "description": self.description,
            "risk_level": self.risk_level,
            "installed": bool(installed),
            "resolved_path": resolved_path,
            "manual_command_example": self.manual_command_example,
            "install_hint": self.install_hint,
        }


DEFENSE_TOOL_PROFILES: tuple[DefenseToolProfile, ...] = (
    DefenseToolProfile(
        id="semgrep",
        name="Semgrep (SAST)",
        category="SAST",
        executable="semgrep",
        description="Çoklu dil statik kaynak kodu güvenlik analizi (OWASP ve güvenli kodlama kuralları).",
        fixed_args_template=["scan", "--config", "auto", "--json", "{target}"],
        manual_command_example="semgrep scan --config auto --json ./src",
        install_hint="pip install semgrep",
    ),
    DefenseToolProfile(
        id="gitleaks",
        name="Gitleaks (Secret Scanning)",
        category="Secret Scanning",
        executable="gitleaks",
        description="Yerel kaynak kod ve yapılandırma dosyalarında gizli anahtar, API key ve token sızıntı taraması.",
        fixed_args_template=[
            "detect",
            "--source",
            "{target}",
            "--no-git",
            "--report-format",
            "json",
            "--report-path",
            "-",
        ],
        manual_command_example="gitleaks detect --source ./src --no-git --report-format json",
        install_hint="winget install Gitleaks.Gitleaks  (veya GitHub Releases)",
    ),
    DefenseToolProfile(
        id="trivy",
        name="Trivy (SCA & Misconfig)",
        category="SCA / Config",
        executable="trivy",
        description="Yerel dosya sistemi bağımlılık (CVE), IaC/Dockerfile yanlış yapılandırma ve gizli veri denetimi.",
        fixed_args_template=[
            "fs",
            "--format",
            "json",
            "--scanners",
            "vuln,misconfig,secret",
            "{target}",
        ],
        manual_command_example="trivy fs --format json --scanners vuln,misconfig,secret .",
        install_hint="winget install AquaSecurity.Trivy  (veya GitHub Releases)",
    ),
    DefenseToolProfile(
        id="bandit",
        name="Bandit (Python SAST)",
        category="SAST",
        executable="bandit",
        description="Python kaynak kodunda güvensiz AST kalıplarını tespit eden statik güvenlik denetleyicisi.",
        fixed_args_template=["-r", "{target}", "-f", "json"],
        manual_command_example="bandit -r ./src -f json",
        install_hint="pip install bandit",
    ),
    DefenseToolProfile(
        id="pip_audit",
        name="pip-audit (Python SCA)",
        category="SCA / Config",
        executable="pip-audit",
        description="requirements.txt içindeki Python paketlerini bilinen CVE/OSV zafiyet kayıtlarına karşı denetler.",
        fixed_args_template=["-r", "{target}", "-f", "json"],
        manual_command_example="pip-audit -r requirements.txt -f json",
        install_hint="pip install pip-audit",
    ),
)

_PROFILES_BY_ID: dict[str, DefenseToolProfile] = {p.id: p for p in DEFENSE_TOOL_PROFILES}


def get_defense_tool(tool_id: str) -> DefenseToolProfile | None:
    """Lookup a registered passive DevSecOps tool by its normalized ID."""
    return _PROFILES_BY_ID.get(str(tool_id or "").strip().lower())


def detect_installed_tools(
    *,
    which_fn: Any = shutil.which,
) -> list[dict[str, Any]]:
    """Read-only check via `shutil.which` reporting which passive tools are locally available.

    Never modifies system settings or performs automatic installations.
    """
    results: list[dict[str, Any]] = []
    for profile in DEFENSE_TOOL_PROFILES:
        resolved = which_fn(profile.executable)
        results.append(
            profile.to_public_dict(
                installed=bool(resolved),
                resolved_path=str(resolved) if resolved else None,
            )
        )
    return results
