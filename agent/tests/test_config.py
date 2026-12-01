"""Startup checks: secrets come from files only, and unsafe settings stop the agent."""

from app.config import Settings, read_secret

OK = {"llm_api_key": "CANARY-k", "client_secret": "CANARY-s", "lab_env": "local"}


def test_safe_defaults_pass():
    assert Settings(**OK).problems() == []


def test_missing_secret_files_are_refused():
    found = Settings(**{**OK, "llm_api_key": None, "client_secret": None}).problems()
    assert any("llm_api_key" in p for p in found) and any("kc_client_secret" in p for p in found)


def test_key_in_url_is_refused():
    for url in ("https://api.example/v1?key=abc", "https://user:pw@api.example/v1", "ftp://x/v1"):
        assert Settings(**OK, llm_base_url=url).problems(), url


def test_seed_override_needs_local_env():
    assert Settings(**{**OK, "lab_env": ""}, allow_seed_override=True).problems()
    assert Settings(**{**OK, "lab_env": "demo"}, allow_seed_override=True).problems()
    assert Settings(**OK, allow_seed_override=True).problems() == []
    assert Settings(**{**OK, "lab_env": ""}, allow_seed_override=False).problems() == []


def test_read_secret_has_no_env_fallback(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("llm_api_key", "from-env")
    assert read_secret("llm_api_key") is None
    (tmp_path / "llm_api_key").write_text("CANARY-file\n")
    assert read_secret("llm_api_key") == "CANARY-file"


def test_provider_is_a_closed_list():
    assert Settings(**OK, llm_provider="anything").problems()
    assert Settings(**OK).llm_provider == "ollama" and Settings(**OK).reproducible


def test_external_provider_needs_https_and_is_not_reproducible():
    assert Settings(**OK, llm_provider="openai_compatible", llm_base_url="http://api.example/v1").problems()
    ext = Settings(**OK, llm_provider="openai_compatible", llm_base_url="https://api.example/v1")
    assert ext.problems() == [] and not ext.reproducible
