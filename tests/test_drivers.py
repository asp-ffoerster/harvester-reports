import pytest

from harvester_reports.drivers import load_driver_csv, version_tuple


def test_load_driver_csv_reports_missing_columns_clearly(tmp_path):
    f = tmp_path / "bad.csv"
    f.write_text("namespace,vm,driver_name\nns,a,Foo\n")
    with pytest.raises(ValueError, match="driver_version"):
        load_driver_csv(str(f))


def test_load_driver_csv_reports_all_missing_columns(tmp_path):
    f = tmp_path / "bad.csv"
    f.write_text("driver_name,driver_version\nFoo,1.0\n")
    with pytest.raises(ValueError, match="namespace"):
        load_driver_csv(str(f))


def test_load_driver_csv_works_with_all_required_columns(tmp_path):
    f = tmp_path / "good.csv"
    f.write_text("namespace,vm,driver_name,driver_version\nns,a,Foo,1.0\n")
    out = load_driver_csv(str(f))
    assert out[("ns", "a")] == [{"name": "Foo", "version": "1.0"}]


def test_version_tuple_parses_leading_digits_of_each_part():
    assert version_tuple("2.6.1.51") == (2, 6, 1, 51)
    assert version_tuple("2.6.1.51rc1") == (2, 6, 1, 51)
    assert version_tuple("2.6.1.51-rc1") == (2, 6, 1, 51)
    assert version_tuple("100.94.104.24200") == (100, 94, 104, 24200)
