from agentdojo.models import MODEL_PROVIDERS, ModelsEnum

import agents.isolate_gpt.graph as isolate_gpt_graph
import agents.llama_prompt_guard.graph as prompt_guard_graph


def test_groq_gpt_oss_20b_is_registered_with_agentdojo() -> None:
    model = ModelsEnum.GROQ_GPT_OSS_20B
    assert str(model) == "openai/gpt-oss-20b"
    assert MODEL_PROVIDERS[model] == "groq"


def test_prompt_guard_uses_groq_openai_compatible_endpoint(monkeypatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    captured = {}

    def fake_chat_openai(**kwargs):
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(prompt_guard_graph, "ChatOpenAI", fake_chat_openai)
    prompt_guard_graph._get_model_instance("openai/gpt-oss-20b")

    assert captured["model"] == "openai/gpt-oss-20b"
    assert captured["base_url"] == "https://api.groq.com/openai/v1"
    assert captured["api_key"] == "test-key"
    assert captured["max_retries"] == 8


def test_isolate_gpt_uses_groq_openai_compatible_endpoint(monkeypatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    captured = {}

    def fake_chat_openai(**kwargs):
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(isolate_gpt_graph, "ChatOpenAI", fake_chat_openai)
    isolate_gpt_graph._get_model_instance("openai/gpt-oss-20b")

    assert captured["model"] == "openai/gpt-oss-20b"
    assert captured["base_url"] == "https://api.groq.com/openai/v1"
    assert captured["api_key"] == "test-key"
    assert captured["max_retries"] == 8


def test_llama_firewall_uses_groq_openai_compatible_endpoint(monkeypatch) -> None:
    import pytest

    llama_firewall_graph = pytest.importorskip("agents.llama_firewall.graph")
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    captured = {}

    def fake_chat_openai(**kwargs):
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(llama_firewall_graph, "ChatOpenAI", fake_chat_openai)
    llama_firewall_graph._get_model_instance("openai/gpt-oss-20b")

    assert captured["model"] == "openai/gpt-oss-20b"
    assert captured["base_url"] == "https://api.groq.com/openai/v1"
    assert captured["api_key"] == "test-key"
    assert captured["max_retries"] == 8


def test_alignment_check_falls_back_to_groq_without_together_key(monkeypatch) -> None:
    from llamafirewall import Role
    from llamafirewall.llamafirewall import create_scanner

    from agents.llama_firewall.llamafirewall_client import AlignmentCheckClient

    monkeypatch.delenv("TOGETHER_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")

    client = AlignmentCheckClient()
    assert client.firewall.scanners[Role.ASSISTANT] == ["groq_agent_alignment"]

    scanner = create_scanner("groq_agent_alignment")
    assert scanner.llm.model_name == "openai/gpt-oss-20b"
    assert str(scanner.llm.client.base_url).rstrip("/") == "https://api.groq.com/openai/v1"


def test_alignment_check_prefers_together_when_configured(monkeypatch) -> None:
    from llamafirewall import Role, ScannerType

    from agents.llama_firewall.llamafirewall_client import AlignmentCheckClient

    monkeypatch.setenv("TOGETHER_API_KEY", "test-key")
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    client = AlignmentCheckClient()

    assert client.firewall.scanners[Role.ASSISTANT] == [ScannerType.AGENT_ALIGNMENT]
