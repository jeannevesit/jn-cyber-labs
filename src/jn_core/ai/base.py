"""Base abstractions for pluggable AI security analysts."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field


class AIAnalysisRequest(BaseModel):
    """Structured prompt payload sent to an AI provider."""

    task: str = Field(..., description="Analysis goal, e.g. 'Explain this network packet'.")
    context: dict[str, Any] = Field(default_factory=dict)
    system_prompt: str = Field(
        default=(
            "You are JN Cortex, an offensive security engineering tutor and packet analyst. "
            "Explain technical behavior clearly, identify potential security risks, and recommend "
            "safe lab-only verification steps."
        )
    )


class AIAnalysisResponse(BaseModel):
    """Normalized AI output independent of the underlying model provider."""

    provider: str
    model: str
    content: str


class AIProvider(ABC):
    """Abstract base class implemented by Gemini, Ollama, and OpenAI adapters."""

    @abstractmethod
    def analyze(self, request: AIAnalysisRequest) -> AIAnalysisResponse:
        """Run security analysis on the provided technical context."""
