"""API schemas for the engagement's permitted execution classes (ADR-020 section 28)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class PermittedClassesUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classes: list[str] = Field(min_length=1, max_length=4)
    confirm_real_network_actions: bool = False


class PermittedClassesRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    classes: list[str]
    real_permitted: bool
    warning: str
