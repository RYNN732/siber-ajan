"""Static source code security scanner (SAST) implementing BaseTool."""

from __future__ import annotations

import ast
import re
import time
from pathlib import Path
from typing import Any

from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard
from src.tools.base import BaseTool, ToolResult

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        ".idea",
        ".vscode",
    }
)

_SCANNABLE_EXTENSIONS = frozenset(
    {
        ".py",
        ".env",
        ".ini",
        ".cfg",
        ".conf",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".php",
        ".cs",
        ".sh",
        ".ps1",
        ".txt",
        ".properties",
        ".xml",
    }
)

_PLACEHOLDER_VALUES = frozenset(
    {
        "your_api_key_here",
        "your-api-key-here",
        "changeme",
        "change_me",
        "placeholder",
        "example",
        "none",
        "null",
    }
)

_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str, str], ...] = (
    (
        "SECRET-PRIVATE-KEY",
        "high",
        re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
        "Hardcoded private key block detected.",
        "Remove private keys from source control, rotate the key pair, and load secrets from a vault or environment.",
    ),
    (
        "SECRET-AWS-KEY",
        "high",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "Potential hardcoded AWS access key ID detected.",
        "Revoke and rotate the AWS key immediately; use IAM roles or environment-injected credentials.",
    ),
    (
        "SECRET-TOKEN-PREFIX",
        "high",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|"
            r"glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
        "Hardcoded API token or service key pattern detected.",
        "Revoke the exposed token and load API credentials from environment variables or a secret manager.",
    ),
    (
        "SECRET-HARDCODED-CREDENTIAL",
        "high",
        re.compile(
            r"""(?i)\b([a-z0-9_]*?(?:api[_-]?key|secret(?:[_-]?key)?|"""
            r"""(?:access|auth|admin|jwt|session|bearer|refresh)?[_-]?token|"""
            r"""private[_-]?key|password|passwd|pwd))\b"""
            r"""\s*[:=]\s*["']([^"'\s]{6,})["']"""
        ),
        "Hardcoded credential, secret, or token assignment detected.",
        "Move credentials out of source code into environment variables (.env) or a dedicated secret manager.",
    ),
)

_SQL_KEYWORD_RE = re.compile(
    r"\b(?:SELECT\b.+\bFROM|INSERT\s+INTO|UPDATE\b.+\bSET|DELETE\s+FROM|DROP\s+TABLE|UNION\s+SELECT)\b",
    re.IGNORECASE | re.DOTALL,
)
_EXECUTE_SQL_HINT_RE = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|UNION|WHERE)\b",
    re.IGNORECASE,
)

_FALLBACK_PY_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str, str], ...] = (
    (
        "PY-EVAL",
        "high",
        re.compile(r"\beval\s*\("),
        "Use of eval() allows arbitrary code execution.",
        "Replace eval() with ast.literal_eval() for data parsing or explicit logic.",
    ),
    (
        "PY-EXEC",
        "high",
        re.compile(r"\bexec\s*\("),
        "Use of exec() allows dynamic execution of arbitrary Python code.",
        "Avoid exec(); refactor to explicit function dispatch or safe configuration mappings.",
    ),
    (
        "PY-SHELL-TRUE",
        "high",
        re.compile(r"\bshell\s*=\s*True\b"),
        "Subprocess invocation with shell=True enables command injection.",
        "Use shell=False and pass command arguments as a list of strings.",
    ),
    (
        "PY-OS-POPEN",
        "high",
        re.compile(r"\bos\.popen\s*\("),
        "Use of os.popen() invokes a system shell and enables command injection.",
        "Replace os.popen() with subprocess.run([...], shell=False) using an explicit argument list.",
    ),
    (
        "PY-SQL-INJECTION",
        "high",
        re.compile(
            r"""(?:\.\s*execute(?:many|script)?\s*\(\s*f["']|\bf["'][^\r\n]*\b(?:SELECT\b.+\bFROM|INSERT\s+INTO|UPDATE\b.+\bSET|DELETE\s+FROM)\b[^\r\n]*\{)""",
            re.IGNORECASE,
        ),
        "Dynamic SQL query constructed with f-string interpolation enables SQL Injection.",
        "Use parameterized queries (e.g. cursor.execute('SELECT ... WHERE id = ?', (val,))).",
    ),
    (
        "PY-FLASK-DEBUG-TRUE",
        "high",
        re.compile(r"\.run\s*\([^)]*\bdebug\s*=\s*True\b"),
        "Web application runs with debug=True (interactive debugger / RCE risk).",
        "Disable debug mode in production (debug=False) and control via environment config.",
    ),
    (
        "PY-PICKLE-LOADS",
        "high",
        re.compile(r"\b(?:c?pickle)\.(?:loads?|Unpickler)\s*\("),
        "Deserializing untrusted data with pickle can lead to remote code execution.",
        "Use safe serialization formats such as JSON or Pydantic models instead of pickle.",
    ),
    (
        "PY-YAML-LOAD",
        "high",
        re.compile(r"\byaml\.load\s*\("),
        "Unsafe yaml.load() may execute arbitrary Python objects.",
        "Use yaml.safe_load() or pass Loader=yaml.SafeLoader explicitly.",
    ),
)

_SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})
_MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # 2 MB

_JS_TS_EXTENSIONS = frozenset({".js", ".ts", ".jsx", ".tsx"})
_SINGLE_LINE_COMMENT_RE = re.compile(r"^\s*(?://|/\*|\*|#)")

_JS_TS_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str, str], ...] = (
    (
        "JS-EVAL-FUNCTION",
        "high",
        re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        "Dynamic JavaScript code execution via eval() or new Function() detected (CWE-95).",
        "Remove eval() and new Function(); use JSON.parse() or explicit safe dispatch logic.",
    ),
    (
        "JS-DOM-XSS",
        "high",
        re.compile(r"(?:\.(?:innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b)"),
        "Unsafe DOM HTML injection sink (innerHTML / dangerouslySetInnerHTML) detected (CWE-79).",
        "Use textContent/innerText or sanitize untrusted HTML with DOMPurify before rendering.",
    ),
    (
        "JS-CHILD-PROCESS-EXEC",
        "high",
        re.compile(r"\b(?:child_process\s*\.\s*(?:exec|execSync)\s*\(|(?:exec|execSync)\s*\([^)]*(?:\$\{|\+))"),
        "OS command execution via child_process.exec() detected (CWE-78).",
        "Replace exec() with execFile() or spawn() passing an explicit argument array without a shell.",
    ),
    (
        "JS-INSECURE-CORS",
        "medium",
        re.compile(
            r"""(?i)(?:\borigin\s*:\s*["']\*["']|Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["'])"""
        ),
        "Wildcard CORS configuration (origin: '*') allows any external origin (CWE-942).",
        "Restrict CORS origin to an explicit allowlist of trusted application domains.",
    ),
)

_PHP_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str, str], ...] = (
    (
        "PHP-SQL-INJECTION",
        "high",
        re.compile(
            r"(?i)(?:(?:SELECT\b.+\bFROM|INSERT\s+INTO|UPDATE\b.+\bSET|DELETE\s+FROM)[^;\n]*(?:\$_(?:GET|POST|REQUEST|COOKIE)\b|\.\s*\$[A-Za-z_])|"
            r"\b(?:mysqli?_query|pg_query|->query)\s*\([^)]*(?:\$_(?:GET|POST|REQUEST|COOKIE)\b|\.\s*\$[A-Za-z_]))"
        ),
        "Dynamic PHP SQL query with superglobal or concatenated variable detected (CWE-89).",
        "Use PDO or mysqli prepared statements with bound parameters instead of interpolating user input.",
    ),
    (
        "PHP-CMD-INJECTION",
        "high",
        re.compile(
            r"\b(?:shell_exec|system|passthru|exec|proc_open|popen)\s*\([^)]*(?:\$_(?:GET|POST|REQUEST|COOKIE)\b|\$[A-Za-z_])"
        ),
        "PHP OS command execution function receives dynamic or user-controlled input (CWE-78).",
        "Avoid shell execution; if unavoidable, enforce strict allowlists and escapeshellarg().",
    ),
    (
        "PHP-UNSERIALIZE",
        "high",
        re.compile(r"\bunserialize\s*\("),
        "Unsafe PHP unserialize() call can lead to PHP Object Injection / RCE (CWE-502).",
        "Use json_decode() instead of unserialize(), or enforce ['allowed_classes' => false].",
    ),
    (
        "PHP-DYNAMIC-INCLUDE",
        "high",
        re.compile(
            r"\b(?:include|include_once|require|require_once)\b[^;\n]*(?:\$_(?:GET|POST|REQUEST|COOKIE)\b|\$[A-Za-z_])"
        ),
        "Dynamic PHP include/require with variable path risks LFI/RFI (CWE-98).",
        "Map page/template identifiers through a strict server-side allowlist instead of dynamic paths.",
    ),
)

_CSHARP_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str, str], ...] = (
    (
        "CS-SQL-INJECTION",
        "high",
        re.compile(
            r"""(?:\bnew\s+SqlCommand\s*\([^;\n]*(?:\+|\$["']|string\.Format)|\bCommandText\s*=\s*(?:\$["']|[^;\n]*\+))"""
        ),
        "C# SqlCommand constructed with string concatenation or interpolation detected (CWE-89).",
        "Use parameterized SqlCommand queries via cmd.Parameters.AddWithValue() or Entity Framework parameters.",
    ),
    (
        "CS-CMD-INJECTION",
        "high",
        re.compile(
            r"""\bProcess\.Start\s*\((?!\s*"[^"+$]*"\s*\))[^;\n]+"""
        ),
        "C# Process.Start() invoked with dynamic or unvalidated input (CWE-78).",
        "Use ProcessStartInfo with UseShellExecute = false, fixed executable path, and ArgumentList allowlisting.",
    ),
    (
        "CS-HARDCODED-CONNSTR",
        "high",
        re.compile(
            r"""(?i)(?:Server|Data Source)\s*=[^"\n]*?(?:Password|Pwd)\s*=\s*[^;"'\s]+"""
        ),
        "Hardcoded database connection string with embedded password detected in C# code (CWE-798).",
        "Store connection strings in Managed Identity, Azure Key Vault, or User Secrets / environment variables.",
    ),
    (
        "CS-SSL-BYPASS",
        "high",
        re.compile(
            r"(?:ServerCertificateValidationCallback[^;\n]*(?:=>\s*true|return\s+true)|DangerousAcceptAnyServerCertificateValidator)"
        ),
        "C# TLS/SSL certificate validation bypass (always returning true) detected (CWE-295).",
        "Remove certificate validation overrides and enforce default OS/CA certificate chain validation.",
    ),
)


def _get_dotted_name(node: ast.AST) -> str:
    """Resolve an AST Call.func node into a dotted name such as 'pickle.loads'."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


class _PythonSecurityVisitor(ast.NodeVisitor):
    """AST visitor detecting insecure Python function calls and arguments."""

    def __init__(self, rel_file: str) -> None:
        self.rel_file = rel_file
        self.findings: list[dict[str, Any]] = []
        self._imported_symbols: dict[str, str] = {}
        self._dynamic_sql_vars: dict[str, int] = {}
        self._reported_sql_lines: set[int] = set()

    @staticmethod
    def _extract_string_literals(node: ast.AST) -> str:
        """Collect constant string fragments inside an f-string, BinOp, or .format() expression."""
        parts: list[str] = []
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                parts.append(sub.value)
        return " ".join(parts)

    @classmethod
    def _is_dynamic_expr(cls, node: ast.AST) -> bool:
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
        ):
            return True
        return False

    @classmethod
    def _is_dynamic_sql_expr(cls, node: ast.AST, *, in_execute_call: bool = False) -> bool:
        """Return True if ``node`` constructs a SQL statement dynamically via f-string, concat, %, or .format."""
        if not cls._is_dynamic_expr(node):
            return False
        combined_text = cls._extract_string_literals(node)
        if _SQL_KEYWORD_RE.search(combined_text):
            return True
        if in_execute_call and _EXECUTE_SQL_HINT_RE.search(combined_text):
            return True
        return False

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        line_no = getattr(node, "lineno", 1)
        if isinstance(node.op, ast.Add) and isinstance(node.target, ast.Name):
            combined_text = self._extract_string_literals(node.value)
            if (
                node.target.id in self._dynamic_sql_vars
                or _SQL_KEYWORD_RE.search(combined_text)
                or _EXECUTE_SQL_HINT_RE.search(combined_text)
            ):
                self._dynamic_sql_vars[node.target.id] = line_no
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        line_no = getattr(node, "lineno", 1)
        if self._is_dynamic_sql_expr(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._dynamic_sql_vars[target.id] = line_no
            if line_no not in self._reported_sql_lines:
                self._reported_sql_lines.add(line_no)
                self._add_finding(
                    severity="high",
                    line=line_no,
                    rule_id="PY-SQL-INJECTION",
                    message="Dynamic SQL query constructed via string interpolation/concatenation (SQL Injection risk).",
                    recommendation="Use parameterized queries with placeholders (e.g. cursor.execute('SELECT ... WHERE id = ?', (val,))).",
                )
        # Detect app.debug = True
        for target in node.targets:
            if (
                isinstance(target, ast.Attribute)
                and target.attr == "debug"
                and isinstance(node.value, ast.Constant)
                and node.value.value is True
            ):
                self._add_finding(
                    severity="high",
                    line=line_no,
                    rule_id="PY-FLASK-DEBUG-TRUE",
                    message="Application debug mode explicitly enabled (debug = True).",
                    recommendation="Disable debug mode in production to prevent Werkzeug debugger exposure and information disclosure.",
                )
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound_name = alias.asname or alias.name
            self._imported_symbols[bound_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            bound_name = alias.asname or alias.name
            self._imported_symbols[bound_name] = f"{module}.{alias.name}" if module else alias.name
        self.generic_visit(node)

    def _resolve_call_name(self, node: ast.Call) -> str:
        raw_name = _get_dotted_name(node.func)
        if not raw_name:
            return ""
        parts = raw_name.split(".")
        root = parts[0]
        if root in self._imported_symbols:
            resolved_root = self._imported_symbols[root]
            return ".".join([resolved_root, *parts[1:]])
        return raw_name

    def _add_finding(
        self,
        *,
        severity: str,
        line: int,
        rule_id: str,
        message: str,
        recommendation: str,
    ) -> None:
        self.findings.append(
            {
                "severity": severity,
                "file": self.rel_file,
                "line": line,
                "rule_id": rule_id,
                "message": message,
                "recommendation": recommendation,
            }
        )

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node)
        line_no = getattr(node, "lineno", 1)

        # 1. eval()
        if call_name in ("eval", "builtins.eval"):
            self._add_finding(
                severity="high",
                line=line_no,
                rule_id="PY-EVAL",
                message="Insecure use of eval() detected.",
                recommendation="Replace eval() with ast.literal_eval() for literals or explicit parsing.",
            )

        # 2. exec()
        elif call_name in ("exec", "builtins.exec"):
            self._add_finding(
                severity="high",
                line=line_no,
                rule_id="PY-EXEC",
                message="Insecure use of exec() detected.",
                recommendation="Eliminate dynamic exec() calls and use structured function dispatch.",
            )

        # 3. pickle.loads / pickle.load
        elif call_name in (
            "pickle.loads",
            "pickle.load",
            "cPickle.loads",
            "cPickle.load",
            "_pickle.loads",
            "_pickle.load",
        ):
            self._add_finding(
                severity="high",
                line=line_no,
                rule_id="PY-PICKLE-LOADS",
                message=f"Unsafe deserialization call '{call_name}()' detected.",
                recommendation="Use JSON or schema-validated formats (e.g. Pydantic) instead of pickle.",
            )

        # 4. yaml.load without SafeLoader
        elif call_name == "yaml.load":
            loader_safe = False
            for kw in node.keywords:
                if kw.arg == "Loader":
                    loader_name = _get_dotted_name(kw.value).split(".")[-1]
                    if loader_name in _SAFE_YAML_LOADERS:
                        loader_safe = True
            if not loader_safe:
                self._add_finding(
                    severity="high",
                    line=line_no,
                    rule_id="PY-YAML-LOAD",
                    message="Unsafe yaml.load() call without SafeLoader detected.",
                    recommendation="Replace with yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                )

        # 5. os.system / os.popen (Command Injection)
        elif call_name == "os.system":
            self._add_finding(
                severity="medium",
                line=line_no,
                rule_id="PY-OS-SYSTEM",
                message="Use of os.system() invokes a shell and risks command injection.",
                recommendation="Use subprocess.run([...], shell=False) with an argument list.",
            )

        elif call_name in ("os.popen", "os.popen2", "os.popen3", "os.popen4"):
            self._add_finding(
                severity="high",
                line=line_no,
                rule_id="PY-OS-POPEN",
                message=f"Use of '{call_name}()' invokes a system shell and risks OS command injection.",
                recommendation="Replace os.popen() with subprocess.run([...], shell=False) and strictly validate/allowlist arguments.",
            )

        # 6. Weak hash algorithms (MD5 / SHA1)
        elif call_name in ("hashlib.md5", "hashlib.sha1"):
            self._add_finding(
                severity="low",
                line=line_no,
                rule_id="PY-WEAK-HASH",
                message=f"Weak cryptographic hash function '{call_name}()' detected.",
                recommendation="Use SHA-256 or stronger (e.g. hashlib.sha256) for security-sensitive hashing.",
            )

        # 7. Dynamic SQL passed directly to .execute() / .executemany() / .executescript()
        if isinstance(node.func, ast.Attribute) and node.func.attr in (
            "execute",
            "executemany",
            "executescript",
        ):
            sql_arg: ast.AST | None = node.args[0] if node.args else None
            if sql_arg is None:
                for kw in node.keywords:
                    if kw.arg in ("sql", "query", "statement"):
                        sql_arg = kw.value
                        break
            if sql_arg is not None:
                is_vuln_direct = self._is_dynamic_sql_expr(sql_arg, in_execute_call=True)
                is_vuln_var = (
                    isinstance(sql_arg, ast.Name)
                    and sql_arg.id in self._dynamic_sql_vars
                    and self._dynamic_sql_vars[sql_arg.id] not in self._reported_sql_lines
                )
                if (is_vuln_direct or is_vuln_var) and line_no not in self._reported_sql_lines:
                    self._reported_sql_lines.add(line_no)
                    self._add_finding(
                        severity="high",
                        line=line_no,
                        rule_id="PY-SQL-INJECTION",
                        message=f"Dynamic SQL query passed directly to '.{node.func.attr}()' (SQL Injection risk).",
                        recommendation="Use parameterized SQL queries instead of f-strings, %, .format(), or string concatenation.",
                    )

        # 8. Keyword checks: shell=True, Flask/web debug=True, host='0.0.0.0'
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self._add_finding(
                    severity="high",
                    line=line_no,
                    rule_id="PY-SHELL-TRUE",
                    message=f"Call '{call_name or 'subprocess'}' uses shell=True.",
                    recommendation="Set shell=False and pass command arguments as a list.",
                )
            elif (
                kw.arg == "debug"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                and (call_name.endswith(".run") or call_name == "run")
            ):
                self._add_finding(
                    severity="high",
                    line=line_no,
                    rule_id="PY-FLASK-DEBUG-TRUE",
                    message=f"Web server call '{call_name}()' runs with debug=True (interactive debugger / RCE risk).",
                    recommendation="Set debug=False in production and never expose the Werkzeug debugger.",
                )
            elif (
                kw.arg == "host"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value == "0.0.0.0"
                and (call_name.endswith(".run") or call_name == "run")
            ):
                self._add_finding(
                    severity="medium",
                    line=line_no,
                    rule_id="PY-BIND-ALL-INTERFACES",
                    message=f"Web server '{call_name}()' binds to all interfaces (host='0.0.0.0').",
                    recommendation="Bind to '127.0.0.1' locally or place behind a hardened reverse proxy.",
                )

        self.generic_visit(node)


class CodeSecurityScanner(BaseTool):
    """Static analysis scanner for hardcoded secrets and insecure Python patterns."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        audit_db: str | Path = "logs/audit.db",
        allowed_root: str | Path | None = None,
        security_guard: SecurityGuard | None = None,
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger(db_path=audit_db)
        self._allowed_root = Path(allowed_root).resolve() if allowed_root else None
        self._security_guard = security_guard or SecurityGuard()

    @property
    def name(self) -> str:
        return "code_security_scanner"

    @property
    def description(self) -> str:
        return (
            "Performs multi-language local static security analysis (SAST) across Python, "
            "JavaScript/TypeScript, PHP, and C# to detect hardcoded secrets, SQLi, XSS, "
            "command injection, unsafe deserialization, and misconfigurations."
        )

    def _iter_files(self, root_path: Path) -> list[Path]:
        if root_path.is_file():
            return [root_path]

        files: list[Path] = []
        for path in sorted(root_path.rglob("*")):
            if not path.is_file():
                continue
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            if path.suffix.lower() not in _SCANNABLE_EXTENSIONS and not path.name.startswith(".env"):
                continue
            if path.stat().st_size > _MAX_FILE_SIZE_BYTES:
                continue
            files.append(path)
        return files

    def _scan_secrets(self, content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, line in enumerate(content.splitlines(), start=1):
            for rule_id, severity, pattern, message, recommendation in _SECRET_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue

                if rule_id == "SECRET-HARDCODED-CREDENTIAL":
                    matched_secret = match.group(2).strip().lower()
                    if matched_secret in _PLACEHOLDER_VALUES or matched_secret.startswith("<"):
                        continue

                findings.append(
                    {
                        "severity": severity,
                        "file": rel_file,
                        "line": line_no,
                        "rule_id": rule_id,
                        "message": message,
                        "recommendation": recommendation,
                    }
                )
                # Report the highest-priority secret rule once per line to avoid duplicate noise.
                break
        return findings

    def _scan_python_patterns(self, content: str, rel_file: str) -> list[dict[str, Any]]:
        clean_content = content.lstrip("\ufeff")
        try:
            tree = ast.parse(clean_content, filename=rel_file)
        except SyntaxError:
            # Safe line-based fallback for files with syntax errors
            fallback_findings: list[dict[str, Any]] = []
            for line_no, line in enumerate(clean_content.splitlines(), start=1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                for rule_id, severity, pattern, message, recommendation in _FALLBACK_PY_PATTERNS:
                    if pattern.search(line):
                        fallback_findings.append(
                            {
                                "severity": severity,
                                "file": rel_file,
                                "line": line_no,
                                "rule_id": rule_id,
                                "message": message,
                                "recommendation": recommendation,
                            }
                        )
            return fallback_findings

        visitor = _PythonSecurityVisitor(rel_file)
        visitor.visit(tree)
        return visitor.findings

    @staticmethod
    def _scan_regex_language(
        content: str,
        rel_file: str,
        patterns: tuple[tuple[str, str, re.Pattern[str], str, str], ...],
        *,
        js_has_child_process: bool = False,
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        direct_exec_re = re.compile(r"\b(?:exec|execSync)\s*\(")
        for line_no, line in enumerate(content.splitlines(), start=1):
            if _SINGLE_LINE_COMMENT_RE.match(line):
                continue
            matched_exec = False
            for rule_id, severity, pattern, message, recommendation in patterns:
                if pattern.search(line):
                    if rule_id == "JS-CHILD-PROCESS-EXEC":
                        matched_exec = True
                    findings.append(
                        {
                            "severity": severity,
                            "file": rel_file,
                            "line": line_no,
                            "rule_id": rule_id,
                            "message": message,
                            "recommendation": recommendation,
                        }
                    )
            if js_has_child_process and not matched_exec and direct_exec_re.search(line):
                if "require(" not in line and "import " not in line:
                    findings.append(
                        {
                            "severity": "high",
                            "file": rel_file,
                            "line": line_no,
                            "rule_id": "JS-CHILD-PROCESS-EXEC",
                            "message": "OS command execution via imported child_process exec/execSync() detected (CWE-78).",
                            "recommendation": "Use execFile() or spawn() with shell: false and an explicit argument array.",
                        }
                    )
        return findings

    def _scan_js_ts_patterns(self, content: str, rel_file: str) -> list[dict[str, Any]]:
        has_cp = "child_process" in content
        return self._scan_regex_language(
            content, rel_file, _JS_TS_PATTERNS, js_has_child_process=has_cp
        )

    def _scan_php_patterns(self, content: str, rel_file: str) -> list[dict[str, Any]]:
        return self._scan_regex_language(content, rel_file, _PHP_PATTERNS)

    def _scan_csharp_patterns(self, content: str, rel_file: str) -> list[dict[str, Any]]:
        return self._scan_regex_language(content, rel_file, _CSHARP_PATTERNS)

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Scan a local project directory (or file) and log the scan to AuditLogger."""
        start_time = time.perf_counter()
        target_path = Path(target).resolve()

        self._audit_logger.log_event(
            agent_name=self.name,
            action="code_scan",
            target=str(target),
            status="STARTED",
            details={"resolved_path": str(target_path)},
        )

        if self._allowed_root is not None:
            try:
                target_path.relative_to(self._allowed_root)
            except ValueError:
                duration_ms = int((time.perf_counter() - start_time) * 1000)
                error_msg = (
                    f"Target path '{target_path}' is outside allowed root '{self._allowed_root}'."
                )
                self._audit_logger.log_event(
                    agent_name=self.name,
                    action="code_scan",
                    target=str(target),
                    status="BLOCKED",
                    details={"error": error_msg},
                )
                return ToolResult(
                    tool_name=self.name,
                    target=str(target),
                    success=False,
                    findings=[],
                    raw_output="",
                    error=error_msg,
                    duration_ms=duration_ms,
                )

        if not target_path.exists():
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"Target path does not exist: '{target}'"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="code_scan",
                target=str(target),
                status="FAILED",
                details={"error": error_msg},
            )
            return ToolResult(
                tool_name=self.name,
                target=str(target),
                success=False,
                findings=[],
                raw_output="",
                error=error_msg,
                duration_ms=duration_ms,
            )

        base_dir = target_path.parent if target_path.is_file() else target_path
        scanned_files = self._iter_files(target_path)
        findings: list[dict[str, Any]] = []

        for file_path in scanned_files:
            rel_file = file_path.relative_to(base_dir).as_posix()
            try:
                content = file_path.read_text(encoding="utf-8-sig", errors="ignore").lstrip("\ufeff")
            except OSError:
                continue

            findings.extend(self._scan_secrets(content, rel_file))
            suffix = file_path.suffix.lower()
            if suffix == ".py":
                findings.extend(self._scan_python_patterns(content, rel_file))
            elif suffix in _JS_TS_EXTENSIONS:
                findings.extend(self._scan_js_ts_patterns(content, rel_file))
            elif suffix == ".php":
                findings.extend(self._scan_php_patterns(content, rel_file))
            elif suffix == ".cs":
                findings.extend(self._scan_csharp_patterns(content, rel_file))

        # Apply SecurityGuard redaction to every finding message so no secret ever leaks
        for finding in findings:
            finding["message"] = self._security_guard.redact_secrets(str(finding.get("message", "")))

        # Sort findings deterministically by severity priority, then file and line
        severity_rank = {"high": 0, "medium": 1, "low": 2}
        findings.sort(
            key=lambda item: (
                severity_rank.get(item.get("severity", "low"), 3),
                item.get("file", ""),
                int(item.get("line", 0)),
                item.get("rule_id", ""),
            )
        )

        duration_ms = int((time.perf_counter() - start_time) * 1000)
        summary_lines = [
            f"Scanned {len(scanned_files)} file(s) under '{target_path}'.",
            f"Total findings: {len(findings)}",
        ]
        for finding in findings:
            summary_lines.append(
                f"[{finding['severity'].upper()}] {finding['rule_id']} "
                f"{finding['file']}:{finding['line']} - {finding['message']}"
            )
        raw_output = "\n".join(summary_lines)

        self._audit_logger.log_event(
            agent_name=self.name,
            action="code_scan",
            target=str(target),
            status="COMPLETED",
            details={
                "files_scanned": len(scanned_files),
                "findings_count": len(findings),
                "duration_ms": duration_ms,
            },
        )

        return ToolResult(
            tool_name=self.name,
            target=str(target),
            success=True,
            findings=findings,
            raw_output=raw_output,
            error=None,
            duration_ms=duration_ms,
        )
