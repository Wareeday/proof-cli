import json

from proof.dependency_engine import discover_dependencies


def test_prefers_package_lock_over_package_json(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "^4.0.0"}}))
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.15"}}}
        )
    )
    deps = discover_dependencies(str(tmp_path))
    assert ("npm", "lodash", "4.17.15") in deps
    # package.json's range should not also be reported once the lockfile is present
    assert len(deps) == 1


def test_prefers_pipfile_lock_over_requirements_txt(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==1.0.0\n")
    (tmp_path / "Pipfile.lock").write_text(
        json.dumps({"default": {"flask": {"version": "==2.0.0"}}, "develop": {}})
    )
    deps = discover_dependencies(str(tmp_path))
    assert ("PyPI", "flask", "2.0.0") in deps
    assert len(deps) == 1


def test_no_manifests_returns_empty(tmp_path):
    assert discover_dependencies(str(tmp_path)) == []


def test_dependencies_are_deduplicated(tmp_path):
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/lodash": {"version": "4.17.15"},
                    "node_modules/foo/node_modules/lodash": {"version": "4.17.15"},
                },
            }
        )
    )
    deps = discover_dependencies(str(tmp_path))
    assert deps.count(("npm", "lodash", "4.17.15")) == 1


def test_requirements_txt_parses_extras_and_environment_markers(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "\n".join(
            [
                "requests[security]==2.31.0",
                "uvicorn[standard, websockets]==0.30.1 ; python_version >= '3.10'",
                "urllib3==1.26.5; python_version < '3.12'",
                "click==8.1.7 # inline comment",
            ]
        )
        + "\n"
    )
    deps = discover_dependencies(str(tmp_path))
    assert deps == [
        ("PyPI", "requests", "2.31.0"),
        ("PyPI", "uvicorn", "0.30.1"),
        ("PyPI", "urllib3", "1.26.5"),
        ("PyPI", "click", "8.1.7"),
    ]
