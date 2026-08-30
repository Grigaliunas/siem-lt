from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, HttpUrl, field_validator


class EnabledIds(BaseModel):
    ids: list[str] = Field(default_factory=list)


class CustomFeed(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    provider: str = Field(default="Pasirinktinis", max_length=100)
    url: HttpUrl
    format: Literal["misp", "csv", "freetext"] = "misp"

    @field_validator("name", "provider")
    @classmethod
    def strip_text(cls, value: str) -> str:
        return value.strip()


class RssFeedInput(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    url: HttpUrl
    category: str = Field(default="Pasaulis", max_length=60)

    @field_validator("name", "category")
    @classmethod
    def strip_text(cls, value: str) -> str:
        return value.strip()


class OpmlImport(BaseModel):
    content: str = Field(min_length=20, max_length=2_000_000)


class AiSettings(BaseModel):
    provider: Literal["none", "openai", "anthropic"] = "none"
    api_key: str | None = Field(default=None, max_length=300)
    model: str = Field(default="", max_length=120)

    @field_validator("model")
    @classmethod
    def strip_model(cls, value: str) -> str:
        return value.strip()


class AiKeySettings(BaseModel):
    key_name: str = Field(min_length=2, max_length=80)
    api_key: str = Field(min_length=12, max_length=300)

    @field_validator("key_name", "api_key")
    @classmethod
    def strip_ai_key_fields(cls, value: str) -> str:
        return value.strip()


class AiModelSettings(BaseModel):
    model: str = Field(min_length=1, max_length=120)

    @field_validator("model")
    @classmethod
    def strip_ai_model(cls, value: str) -> str:
        return value.strip()


class RssIntervalSettings(BaseModel):
    minutes: int = Field(ge=1, le=10_080)


class TranslateRequest(BaseModel):
    text: str = Field(min_length=1, max_length=12_000)
