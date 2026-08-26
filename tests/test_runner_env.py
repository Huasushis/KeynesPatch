import os

import runner_env


def test_load_env_supports_quotes_export_and_no_override(tmp_path, monkeypatch):
    source = tmp_path / ".env"
    source.write_text(
        "# comment\nexport KP_FIRST='one'\nKP_SECOND=two\nBAD-NAME=nope\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("KP_SECOND", "existing")
    monkeypatch.delenv("KP_FIRST", raising=False)
    runner_env.load_env(source)
    assert os.environ["KP_FIRST"] == "one"
    assert os.environ["KP_SECOND"] == "existing"
    assert "BAD-NAME" not in os.environ
