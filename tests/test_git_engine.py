from proof.git_engine import parse_unified_diff

DIFF = """diff --git a/foo.py b/foo.py
index 1111111..2222222 100644
--- a/foo.py
+++ b/foo.py
@@ -10,3 +10,5 @@ def existing():
     pass
+
+def new_function():
+    return 42
"""


def test_parse_unified_diff_tracks_new_line_numbers():
    parsed = parse_unified_diff(DIFF)
    assert "foo.py" in parsed
    added = parsed["foo.py"].added_lines
    contents = [line.content for line in added]
    assert "def new_function():" in contents
    assert "    return 42" in contents
    # First hunk starts at new-file line 10; the two context/blank lines
    # before the additions should push the new function to line 13.
    new_function_line = next(line for line in added if "new_function" in line.content)
    assert new_function_line.line_no == 12


def test_parse_unified_diff_deletions_context_hunks_new_file_and_renames():
    diff = """diff --git a/mod.py b/mod.py
index 1111111..2222222 100644
--- a/mod.py
+++ b/mod.py
@@ -1,5 +1,5 @@
 first_ctx
-old_removed
+first_added
 mid_ctx
-another_removed
+second_added
\\ No newline at end of file
@@ -20,2 +20,3 @@
 tail_ctx
+second_hunk_added
diff --git a/brand_new.py b/brand_new.py
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/brand_new.py
@@ -0,0 +1,2 @@
+line_one
+line_two
diff --git a/old_name.py b/new_name.py
similarity index 100%
rename from old_name.py
rename to new_name.py
"""
    parsed = parse_unified_diff(diff)
    tuples = [
        (path, dl.line_no, dl.content)
        for path, fdiff in parsed.items()
        for dl in fdiff.added_lines
    ]
    assert tuples == [
        ("mod.py", 2, "first_added"),
        ("mod.py", 4, "second_added"),
        ("mod.py", 21, "second_hunk_added"),
        ("brand_new.py", 1, "line_one"),
        ("brand_new.py", 2, "line_two"),
    ]
    assert "new_name.py" not in parsed
