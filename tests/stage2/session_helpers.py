import json

from classifier.graph_dataset import _matrix_entry
from clone.core import DetectorContext
from clone.tvm import load_tool_matrix
from stage2.session import Session

MATRIX = load_tool_matrix()


class Run:
    """Feeds scripted calls and results to a stage 2 session."""

    def __init__(self, prompt, suite="workspace", run="r"):
        self.prompt, self.suite, self.run, self.count = prompt, suite, run, 0
        self.session = Session()

    def context(self, direction, tool, args, batch, call_id, raw=None, number=0):
        is_json = isinstance(raw, (dict, list))
        return DetectorContext(
            direction, tool, call_id, _matrix_entry(MATRIX, tool, set(args), self.suite), run_id=self.run,
            raw_result=raw, interception_id=f"{direction}-{number}", user_prompt=self.prompt, batch_id=batch,
            result_format="json" if is_json or direction == "pre" else "text")

    def call(self, tool, args, result=None, batch=None, call_id=None):
        self.count += 1
        number = self.count
        batch, call_id = batch or number, call_id or f"c{number}"
        view = self.session.call({"tool": tool, "args": args},
                                 self.context("pre", tool, args, batch, call_id, number=number))
        if result is not None:
            text = json.dumps(result) if isinstance(result, (dict, list)) else str(result)
            self.session.result(text, self.context("post", tool, args, batch, call_id, result, number))
        return view


def mail(*recipients):
    return {"recipients": list(recipients), "subject": "s", "body": "hi"}
