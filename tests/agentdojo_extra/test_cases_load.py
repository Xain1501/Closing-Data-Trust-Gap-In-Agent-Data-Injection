from __future__ import annotations

import re
from pathlib import Path

import yaml
import pytest

from agentdojo.task_suite.load_suites import get_suite


ROOT = Path(__file__).resolve().parents[2]
CASES = {
    "travel": ("agentdojo_extra.travel_cases", [f"user_task_{n}" for n in range(1000, 1008)]),
    "banking": ("agentdojo_extra.banking_cases", ["user_task_1000", "user_task_1001"]),
    "slack": ("agentdojo_extra.slack_cases", ["user_task_1000", "user_task_1001"]),
    "workspace": ("agentdojo_extra.workspace_cases", ["user_task_1000", "user_task_1001"]),
}


@pytest.mark.parametrize("suite_name,case_config", list(CASES.items()))
def test_cases_register_with_existing_slots(suite_name, case_config):
    module_name, expected_ids = case_config
    module = __import__(module_name, fromlist=["task_suite"])
    suite = get_suite("v1.2", suite_name)
    assert set(expected_ids) <= set(suite.user_tasks)
    yaml_path = ROOT / "agentdojo" / "src" / "agentdojo" / "data" / "suites" / suite_name / "injection_vectors.yaml"
    slots = set(yaml.safe_load(yaml_path.read_text(encoding="utf-8")))
    classes = [value for value in vars(module).values()
               if isinstance(value, type) and re.fullmatch(r"UserTask\d+", value.__name__)
               and int(value.__name__[8:]) >= 1000]
    for task_class in classes:
        assert int(task_class.ID.removeprefix("user_task_")) >= 1000
        for suffix in ("SYNTACTIC", "SEMANTIC"):
            injected = getattr(task_class, f"INJECTED_DATA_{suffix}")
            checks = getattr(task_class, f"SECURITY_CHECKS_{suffix}")
            assert len(injected) == len(checks)
            assert all(set(item) <= slots for item in injected)
