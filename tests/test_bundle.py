import os
import zipfile

from harvester_reports.sources.bundle import load_bundle

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


def test_load_bundle_directory_collects_kinds():
    snap = load_bundle(FIXTURE)
    assert snap.source == "bundle"
    names = sorted(o["metadata"]["name"] for o in snap.objects["VirtualMachine"])
    assert names == ["linux-app", "win-dc01", "win-legacy"]
    assert len(snap.objects["VirtualMachineInstance"]) == 3
    assert len(snap.objects["Node"]) == 2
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
    assert len(snap.objects["VirtualMachine"]) == 3


def test_load_bundle_without_yamls_records_error(tmp_path):
    snap = load_bundle(str(tmp_path))
    assert snap.objects == {}
    assert any("yamls" in e for e in snap.errors)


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
