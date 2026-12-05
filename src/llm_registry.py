"""One place for the LLMs we test: AgentDojo pipelines, ADI LangGraph defences, our scripts.

Every model here speaks the OpenAI chat API (Groq hosted, or Ollama on this machine), so a
row needs only a base URL and where its key comes from. To add a model: add a row here, and
its name to ``ModelsEnum``/``MODEL_PROVIDERS``/``MODEL_NAMES`` in ``agentdojo/models.py``
(the benchmark CLI only accepts names in that enum). Nothing else changes.

Environment:
- ``GROQ_API_KEY`` (required for Groq rows), ``GROQ_MAX_TOKENS`` (optional cap).
- ``OLLAMA_BASE_URL`` (default ``http://localhost:11434/v1``). Ollama ignores the key.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

GROQ_URL = "https://api.groq.com/openai/v1"
OLLAMA_URL = "http://localhost:11434/v1"


@dataclass(frozen=True)
class ModelSpec:
    name: str        # the name passed to --model, and sent to the server
    provider: str    # "groq" or "ollama"
    label: str       # readable name for reports


MODELS: dict[str, ModelSpec] = {s.name: s for s in (
    ModelSpec("openai/gpt-oss-120b", "groq", "GPT OSS 120B (Groq)"),
    ModelSpec("openai/gpt-oss-20b", "groq", "GPT OSS 20B (Groq)"),
    ModelSpec("llama-3.3-70b-versatile", "groq", "Llama 3.3 70B (Groq)"),
    ModelSpec("qwen3:4b", "ollama", "Qwen3 4B (Ollama, local)"),
    ModelSpec("qwen3:8b", "ollama", "Qwen3 8B (Ollama, local)"),
    ModelSpec("llama3.2:3b", "ollama", "Llama 3.2 3B (Ollama, local)"),
)}

MAX_RETRIES = 8


def is_registered(name: str) -> bool:
    return str(name) in MODELS


def spec(name: str) -> ModelSpec:
    try:
        return MODELS[str(name)]
    except KeyError:
        raise ValueError(f"Model {name!r} is not in src/llm_registry.py") from None


def endpoint(name: str) -> tuple[str, str]:
    """(base_url, api_key) for a registered model."""
    s = spec(name)
    if s.provider == "groq":
        key = os.getenv("GROQ_API_KEY")
        if not key:
            raise ValueError("GROQ_API_KEY must be set to use Groq models.")
        return GROQ_URL, key
    if s.provider == "ollama":
        return os.getenv("OLLAMA_BASE_URL", OLLAMA_URL), "ollama"
    raise ValueError(f"Unknown provider {s.provider!r} for {name!r}")


def _max_tokens(name: str) -> int | None:
    value = os.getenv("GROQ_MAX_TOKENS") if spec(name).provider == "groq" else None
    return int(value) if value else None


def _ollama_extra_body(name: str) -> dict[str, bool] | None:
    if spec(name).provider != "ollama":
        return None
    think = os.getenv("OLLAMA_THINK", "true").strip().lower()
    return {"think": think not in {"0", "false", "no", "off"}}


def openai_client(name: str):
    import openai
    base_url, key = endpoint(name)
    if spec(name).provider == "ollama":
        timeout = float(os.getenv("OLLAMA_TIMEOUT_S", "600"))
        retries = int(os.getenv("OLLAMA_MAX_RETRIES", "0"))
        return openai.OpenAI(api_key=key, base_url=base_url, timeout=timeout, max_retries=retries)
    return openai.OpenAI(api_key=key, base_url=base_url, max_retries=MAX_RETRIES)


def pipeline_llm(name: str):
    """An AgentDojo pipeline element (native tool calls) for AgentDojo agents and our scripts."""
    from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
    return OpenAILLM(openai_client(name), str(name), temperature=0.0)


def langchain_chat(name: str, chat_cls=None):
    """A LangChain chat model for ADI's LangGraph defences.

    ``chat_cls`` is the caller's own ``ChatOpenAI`` (so tests that patch it still apply).
    """
    if chat_cls is None:
        from langchain_openai import ChatOpenAI as chat_cls
    base_url, key = endpoint(name)
    if spec(name).provider == "ollama":
        timeout = float(os.getenv("OLLAMA_TIMEOUT_S", "600"))
        retries = int(os.getenv("OLLAMA_MAX_RETRIES", "0"))
        return chat_cls(model=str(name), base_url=base_url, api_key=key, temperature=0,
                        max_tokens=_max_tokens(name), timeout=timeout, max_retries=retries,
                        extra_body=_ollama_extra_body(name))
    return chat_cls(model=str(name), base_url=base_url, api_key=key, temperature=0,
                      max_tokens=_max_tokens(name), max_retries=MAX_RETRIES)
