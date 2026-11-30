from security_gate import ai_review, diff
from security_gate.llm import LLMResponse, LLMUnavailable

DIFF = """\
diff --git a/svc/main.py b/svc/main.py
--- a/svc/main.py
+++ b/svc/main.py
@@ -10,5 +10,4 @@
 @app.delete("/courses/{course_id}")
 def delete_course(course_id: int, user=Depends(current_user)):
-    require_teacher(user)
     db.delete_course(course_id)
+    log.info("deleted course %s", course_id)
"""
LINES = diff.parse(DIFF)


class FakeClient:
    """Answers queued in call order: first the finder, then one verifier per candidate.
    An Exception in the queue is raised instead of returned."""

    def __init__(self, *answers):
        self.answers = list(answers)

    def complete_json(self, system, user):
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return LLMResponse(answer, "fake-model", ["fake-model: ok"])


def _candidate(**overrides):
    c = {"category": "authz_missing", "file": "svc/main.py", "evidence": "require_teacher(user)",
         "attack_path": "A student calls DELETE /courses/1 and deletes any course.",
         "explanation": "The teacher check was removed."}
    return {**c, **overrides}


def _run(client):
    return ai_review.review(client, LINES, DIFF, max_chars=10000, max_findings=5, trace_step={})


def test_confirmed_finding_on_a_removed_check_blocks_and_points_at_the_removed_line():
    result = _run(FakeClient({"findings": [_candidate()]}, {"exploitable": True, "reason": "r"}))
    f = result.blocking[0]
    assert (f.side, f.line) == ("-", 12)


def test_category_outside_the_security_list_stays_advisory():
    result = _run(FakeClient({"findings": [_candidate(category="naming")]}))
    assert (len(result.blocking), len(result.advisory)) == (0, 1)


def test_evidence_not_in_the_diff_stays_advisory():
    result = _run(FakeClient({"findings": [_candidate(evidence="os.system(user_input)  # invented")]}))
    assert result.advisory[0].note == "evidence quote not found in the diff"


def test_verifier_rejection_keeps_a_finding_advisory():
    result = _run(FakeClient({"findings": [_candidate()]}, {"exploitable": False, "reason": "r"}))
    assert (len(result.blocking), result.advisory[0].verified) == (0, False)


def test_verifier_outage_downgrades_instead_of_blocking():
    result = _run(FakeClient({"findings": [_candidate()]}, LLMUnavailable("503")))
    assert (len(result.blocking), result.advisory[0].note) == (0, "verifier unavailable")


def test_finder_outage_marks_the_ai_layer_unavailable():
    assert _run(FakeClient(LLMUnavailable("503"))).status == "unavailable"
