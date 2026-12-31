"""Base abstractions and registry for modular security tools."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional

from pydantic import BaseModel, Field


class ToolResult(BaseModel):
    """Standardized result payload returned by every security tool."""

    tool_name: str
    target: str
    success: bool
    findings: list[dict[str, Any]] = Field(default_factory=list)
    raw_output: str = ""
    error: Optional[str] = None
    duration_ms: int = Field(default=0, ge=0)


class BaseTool(ABC):
    """Abstract base class implemented by all modular agent tools."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique identifier name for the tool."""

    @property
    @abstractmethod
    def description(self) -> str:
        """Short human-readable summary of what the tool does."""

    @abstractmethod
    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Execute the tool against ``target`` and return a :class:`ToolResult`."""


class ToolRegistry:
    """Central registry for discovering, registering, and retrieving tools."""

    def __init__(self) -> None:
        self._tools: dict[str, BaseTool] = {}

    def register(self, tool: BaseTool, *, overwrite: bool = False) -> None:
        """Register a :class:`BaseTool` instance under its ``name``."""
        if not isinstance(tool, BaseTool):
            raise TypeError("Only BaseTool instances can be registered.")
        if not overwrite and tool.name in self._tools:
            raise ValueError(f"Tool '{tool.name}' is already registered.")
        self._tools[tool.name] = tool

    def get_tool(self, name: str) -> BaseTool:
        """Retrieve a registered tool by name or raise KeyError."""
        if name not in self._tools:
            raise KeyError(f"Tool '{name}' is not registered.")
        return self._tools[name]

    def list_tools(self) -> list[dict[str, str]]:
        """Return a summary list of all registered tools."""
        return [
            {"name": tool.name, "description": tool.description}
            for tool in self._tools.values()
        ]
