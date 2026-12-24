"""The scans folder: the list of reports, links back to it, and deleting."""

import json
import re

import pytest
from helpers import HTML, scan, serve

from wapt import storage
from wapt.errors import WaptError
from wapt.report import REPORT_MARK


@pytest.fixture
def saved(tmp_path):
    with serve({"/": (200, HTML, "<html>")}) as site:
        scan_id = scan(tmp_path, site.url)["scan"]["id"]
    return tmp_path / "scans", scan_id


def links(path):
    return [link for link in re.findall(r'href="([^"]+)"', path.read_text("utf-8")) if not link.startswith(("http", "#"))]


def test_reports_and_their_list_link_to_each_other_in_the_folder(saved):
    folder, scan_id = saved
    report, index = folder / scan_id / "report.html", folder / "index.html"
    assert [(report.parent / link).resolve() for link in links(report)] == [index.resolve()]
    assert [(folder / link).resolve() for link in links(index)] == [report.resolve()]


def test_a_report_from_an_older_version_gets_a_way_back(saved):
    folder, scan_id = saved
    report = folder / scan_id / "report.html"
    report.write_text("<html>old", "utf-8")
    data = json.loads((report.parent / "result.json").read_text("utf-8"))
    del data["scan"]["kind"]
    data["format_version"] = "2.0"
    (report.parent / "result.json").write_text(json.dumps(data), "utf-8")
    storage.update_index(folder)
    assert REPORT_MARK in report.read_text("utf-8") and "Standard scan" in report.read_text("utf-8")


def test_deleting_leaves_files_wapt_did_not_write(saved):
    folder, scan_id = saved
    note = folder / scan_id / "my-notes.txt"
    note.write_text("keep me", "utf-8")
    storage.delete_scan(folder, scan_id)
    storage.empty_bin(folder)
    assert note.read_text("utf-8") == "keep me" and [p.name for p in note.parent.iterdir()] == ["my-notes.txt"]
    assert not (folder / ".deleted").exists()


@pytest.mark.parametrize("where", ["folder", "bin", "file"])
def test_deleting_does_not_follow_links_out_of_the_scans_folder(saved, tmp_path, where):
    folder, scan_id = saved
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "result.json").write_text((folder / scan_id / "result.json").read_text("utf-8"), "utf-8")
    (outside / "report.html").write_text("mine", "utf-8")
    (outside / scan_id).mkdir()
    (outside / scan_id / "report.html").write_text("mine", "utf-8")
    try:
        if where == "folder":
            other = "20260101-000000-abcdef"
            (folder / other).symlink_to(outside, target_is_directory=True)
            with pytest.raises(WaptError):
                storage.delete_scan(folder, other)
        elif where == "bin":
            (folder / ".deleted").symlink_to(outside, target_is_directory=True)
            with pytest.raises(WaptError):
                storage.delete_scan(folder, scan_id)
        else:
            (folder / scan_id / "report.html").unlink()
            (folder / scan_id / "report.html").symlink_to(outside / "report.html")
            storage.delete_scan(folder, scan_id)
    except OSError:
        pytest.skip("this computer doesn't allow links")
    storage.empty_bin(folder)
    assert (outside / "report.html").read_text("utf-8") == "mine" and (outside / "result.json").exists()
    assert (outside / scan_id / "report.html").read_text("utf-8") == "mine"


@pytest.mark.parametrize("scan_id", ["..", ".deleted", "a/b", "20260101-000000-abcdef/.."])
def test_odd_ids_are_refused(saved, scan_id):
    for action in (storage.delete_scan, storage.restore_scan):
        with pytest.raises(WaptError):
            action(saved[0], scan_id)
