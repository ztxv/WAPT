import json

import pytest
from helpers import client_for, scan

from wapt.cli import main
from wapt.demo.server import ADDRESS, DEFAULT_PORTS, run_demo
from wapt.errors import FetchError, WaptError
from wapt.urls import parse_url


def without_ids_and_times(result):
    copy = json.loads(json.dumps(result))
    for key in ("id", "started_at", "finished_at"):
        del copy["scan"][key]
    return copy


@pytest.mark.parametrize("version", ["insecure", "fixed"])
def test_two_scans_of_an_unchanged_app_match_exactly(tmp_path, demos, demo_results, version):
    demo = demos[version]
    again = scan(tmp_path, demo.https_url, http_port=demo.http_port, local_ca_file=demo.ca_file)
    assert without_ids_and_times(again) == without_ids_and_times(demo_results[version])
    assert again["scan"]["id"] != demo_results[version]["scan"]["id"]


@pytest.mark.parametrize("version", ["insecure", "fixed"])
def test_the_whole_demo_can_be_scanned(demo_results, version):
    result = demo_results[version]
    assert result["scan"]["status"] == "complete", result["checks"]
    assert [url.rsplit("/", 1)[1] for url in result["coverage"]["pages"]] == ["", "about", "login"]


def test_the_demo_listens_on_this_computer_only(demos):
    assert ADDRESS == "127.0.0.1"


def test_the_demo_certificate_is_only_trusted_when_asked(tmp_path, demos):
    client = client_for(tmp_path, demos["fixed"].https_url)
    with pytest.raises(FetchError, match="isn't trusted") as caught:
        client.fetch(client.target)
    assert caught.value.kind == "tls"


def test_the_fixed_app_answers_every_address_like_many_single_page_apps(tmp_path, demos):
    demo = demos["fixed"]
    client = client_for(tmp_path, demo.https_url, local_ca_file=demo.ca_file)
    assert client.fetch(parse_url(demo.https_url).with_path("/.env")).status == 200


def test_a_busy_port_is_a_clear_error(demos):
    with pytest.raises(WaptError, match="already in use"):
        with run_demo("fixed", (demos["insecure"].http_port, 0)):
            pass


def test_the_demo_can_be_started_again_straight_away(tmp_path):
    ports = (0, 0)
    for _ in range(2):
        with run_demo("insecure", ports) as demo:
            client = client_for(tmp_path, demo.http_url)
            assert client.fetch(client.target).status == 200
            ports = (demo.http_port, demo.https_port)


def test_the_demo_command_scans_and_saves_a_report(tmp_path, monkeypatch, capsys):
    from helpers import settings_for

    settings_for(tmp_path, extra="[limits]\nrequests_per_second = 10\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(DEFAULT_PORTS, "insecure", (0, 0))
    assert main(["demo"]) == 0
    assert "Report:" in capsys.readouterr().out and list((tmp_path / "scans").glob("*/report.html"))
