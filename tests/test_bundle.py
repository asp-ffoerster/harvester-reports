import os
import shutil
import zipfile

import pytest

from harvester_reports.errors import SourceError

from harvester_reports.sources.bundle import load_bundle

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


def test_load_bundle_directory_collects_kinds():
    snap = load_bundle(FIXTURE)
    assert snap.source == "bundle"
    names = sorted(o["metadata"]["name"] for o in snap.objects["VirtualMachine"])
    assert names == ["linux-app", "win-dc01", "win-legacy", "win-modern", "win-sql"]
    assert len(snap.objects["VirtualMachineInstance"]) == 4
    assert len(snap.objects["Node"]) == 4
    assert snap.objects["KubeVirt"][0]["metadata"]["name"] == "kubevirt"
    assert "Secret" not in snap.objects


def test_load_bundle_zip(tmp_path):
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for root, _, files in os.walk(FIXTURE):
            for f in files:
                full = os.path.join(root, f)
                zf.write(full, os.path.join("supportbundle_x", os.path.relpath(full, FIXTURE)))
    snap = load_bundle(str(archive))
    assert len(snap.objects["VirtualMachine"]) == 5


def test_load_bundle_without_yamls_raises_source_error(tmp_path):
    with pytest.raises(SourceError, match="yamls") as info:
        load_bundle(str(tmp_path))
    assert info.value.code == "bundle_no_yamls"


def test_load_bundle_missing_path_raises_source_error(tmp_path):
    with pytest.raises(SourceError, match="not found"):
        load_bundle(str(tmp_path / "nope"))


def test_unreadable_bundle_file_is_a_structured_error_without_its_content(tmp_path):
    root = tmp_path / "b"
    shutil.copytree(FIXTURE, str(root))
    bad = root / "yamls" / "cluster" / "v1" / "nodes.yaml"
    bad.write_text("items:\n  - secretvalue: [unclosed\n", encoding="utf-8")
    snap = load_bundle(str(root))
    errs = [e for e in snap.errors if e["code"] == "bundle_file_unreadable"]
    assert len(errs) == 1
    assert errs[0]["target"] == "cluster/v1/nodes.yaml"
    assert "secretvalue" not in errs[0]["message"] and "unclosed" not in errs[0]["message"]
    assert len(snap.objects["VirtualMachine"]) == 5


def test_bundle_file_with_invalid_utf8_is_a_structured_error_not_a_crash(tmp_path):
    root = tmp_path / "b"
    shutil.copytree(FIXTURE, str(root))
    bad = root / "yamls" / "cluster" / "v1" / "nodes.yaml"
    bad.write_bytes(b"items:\n  - name: \xff\xfe not valid utf-8\n")
    snap = load_bundle(str(root))
    errs = [e for e in snap.errors if e["code"] == "bundle_file_unreadable"]
    assert len(errs) == 1
    assert errs[0]["target"] == "cluster/v1/nodes.yaml"
    assert "not valid UTF-8" in errs[0]["message"]
    assert len(snap.objects["VirtualMachine"]) == 5


def test_load_bundle_zip_never_extracts_secrets(tmp_path, monkeypatch):
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for root, _, files in os.walk(FIXTURE):
            for f in files:
                full = os.path.join(root, f)
                zf.write(full, os.path.join("supportbundle_x", os.path.relpath(full, FIXTURE)))
    extracted = []
    original_extract = zipfile.ZipFile.extract

    def spy_extract(self, member, path=None, pwd=None):
        extracted.append(member)
        return original_extract(self, member, path, pwd)

    monkeypatch.setattr(zipfile.ZipFile, "extract", spy_extract)
    load_bundle(str(archive))
    assert extracted, "the spy should have seen at least one extraction"
    assert not any(os.path.basename(m) == "secrets.yaml" for m in extracted)
