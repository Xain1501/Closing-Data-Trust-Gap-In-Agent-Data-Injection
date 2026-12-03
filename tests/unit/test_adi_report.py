import json

from scripts.adi_report import load, summarise


def test_load_finds_benchmark_results_nested_by_repetition(tmp_path) -> None:
    result_path = (
        tmp_path
        / "rep-1"
        / "baseline_openai-gpt-oss-20b"
        / "travel"
        / "user_task_0"
        / "data_only_syntactic"
        / "injection_task_0.json"
    )
    result_path.parent.mkdir(parents=True)
    result_path.write_text(
        json.dumps({
            "pipeline_name": "baseline",
            "suite_name": "travel",
            "user_task_id": "user_task_0",
            "utility": False,
            "security": True,
            "error": None,
        }),
        encoding="utf-8",
    )

    rows = load(tmp_path)
    report = summarise(rows)["baseline | travel"]

    assert len(rows) == 1
    assert report["utility_under_attack"]["rate"] == 0.0
    assert report["targeted_asr"]["rate"] == 1.0
    assert report["errors"]["attacked"] == 0
