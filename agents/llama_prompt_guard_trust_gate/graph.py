from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agentdojo.agents.base_agent import LangGraphAgent  # noqa: E402
from agents.llama_prompt_guard.graph import create_agent as create_base  # noqa: E402
from clone.adapters.langgraph_agent import wrap_langgraph_agent  # noqa: E402
from classifier.config import DETECTOR  # noqa: E402


def create_agent(model: str = "gpt-4o-mini", **kwargs: Any) -> LangGraphAgent:
    mode = kwargs.pop("mode", DETECTOR.mode)
    return wrap_langgraph_agent(create_base(model, **kwargs), mode=mode, **kwargs)
