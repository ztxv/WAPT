import pytest
from fastapi.testclient import TestClient
from helpers import settings_for

from wapt import storage
from wapt.api.app import create_app
from wapt.cli import main


def test_wapt_finds_nothing_wrong_with_its_own_dashboard(tmp_path, monkeypatch):
    settings = settings_for(tmp_path, extra="[limits]\nrequests_per_second = 10\n")
    monkeypatch.chdir(tmp_path)
    assert main(["self-scan", "--port", "0"]) == 0
    [item] = storage.list_scans(settings.scans_dir)
    result = storage.load_scan(settings.scans_dir, item["scan"]["id"])
    assert result["findings"] == [] and result["scan"]["status"] == "complete"
    # The dashboard runs over plain HTTP on this computer and sets no cookies, so some checks can't do everything.
    assert {c["id"]: c["status"] for c in result["checks"]} == {
        "headers": "partly_checked", "files": "passed", "cookies": "nothing_to_check",
        "https": "not_applicable", "secrets": "passed", "cors": "passed",
    }  # fmt: skip
    assert any("/assets/" in script for script in result["coverage"]["scripts"])


@pytest.mark.parametrize("path", ["/", "/plain", "/api/session", "/api/nothing", "/reports/nothing"])
@pytest.mark.parametrize("host", ["127.0.0.1:8787", "evil.test"])
def test_every_answer_has_the_security_headers_even_errors(tmp_path, path, host):
    api = TestClient(create_app(settings_for(tmp_path)), base_url="http://127.0.0.1:8787")
    headers = api.get(path, headers={"Host": host}, follow_redirects=False).headers
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff" and headers["referrer-policy"] == "same-origin"
    assert headers.get("cache-control") == ("no-store" if path.startswith("/api/") else "no-cache")
