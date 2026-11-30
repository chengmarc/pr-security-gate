from security_gate import diff

TWO_HUNKS = """\
diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,3 +1,3 @@
 one
-two
+TWO
 three
@@ -20,2 +20,3 @@
 twenty
+new
 twenty-one
"""


def test_added_lines_carry_new_file_numbers_across_hunks():
    assert diff.added(diff.parse(TWO_HUNKS)) == {("a.py", 2), ("a.py", 21)}


def test_removed_line_that_looks_like_a_file_header_stays_a_removed_line():
    text = "diff --git a/s.sql b/s.sql\n--- a/s.sql\n+++ b/s.sql\n@@ -1,2 +1,1 @@\n--- old comment\n keep\n"
    lines = diff.parse(text)
    assert [(d.kind, d.text, d.path) for d in lines] == [("-", "-- old comment", "s.sql")]


def test_quote_too_short_to_identify_a_line_is_not_evidence():
    assert diff.locate(diff.parse(TWO_HUNKS), "TWO") is None


def test_quote_copied_with_its_diff_marker_still_matches():
    # Regression: gemini-3.5-flash-lite quoted "-    require_teacher(user)" on 2026-11-30.
    lines = diff.parse(TWO_HUNKS.replace("two", "require_teacher(user)"))
    assert diff.locate(lines, "-    require_teacher(user)").kind == "-"


def test_quote_matches_its_line_despite_whitespace_differences():
    lines = diff.parse(TWO_HUNKS.replace("TWO", "token = load()"))
    assert diff.locate(lines, "  token  =  load()").line == 2
