import gzip
import io
import math
from pathlib import Path

import pytest

import PyLog

LOG = b'1.2.3.4 - - [10/Oct/2000:13:55:36 -0700] "GET /api/items/1 HTTP/1.1" 200 10 "-" "ua" rt=0.1\n'
LOG_UNTIMED = b'1.2.3.4 - - [10/10/2000:20:55:36 +0000] "GET / HTTP/1.1" 200 10 "-" "ua"\n'


def rec(mn, path, status=200, secs=0.1, ip="1.1.1.1", size=100):
    return PyLog.Rec(mn * 60.0, ip, "GET", path, status, size, secs, "ua")


def test_readme_and_requirements_match_app():
    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    reqs = (root / "requirements.txt").read_text(encoding="utf-8")
    assert "logdetective_web.py" not in readme
    assert "PyLog.py" in readme
    assert "Deploy on Render" not in readme
    assert "reportlab" in reqs.lower()


def test_timestamp_offsets_are_converted_to_utc():
    expected = PyLog.parse_time("2026-01-01T00:00:00Z")
    assert PyLog.parse_time("2026-01-01T05:30:00+05:30") == expected
    assert PyLog.parse_time("10/Oct/2000:13:55:36 -0700") == PyLog.parse_time("2000-10-10T20:55:36Z")
    assert PyLog.parse_time("10/Oct/2000:20:55:36") == PyLog.parse_time("2000-10-10T20:55:36Z")
    assert PyLog.parse_time("1767225600000") == expected


def test_percentile_uses_nearest_rank():
    vals = list(range(1, 101))
    assert PyLog.pct(vals, 50) == 50
    assert PyLog.pct(vals, 95) == 95
    assert PyLog.pct(vals, 99) == 99
    assert PyLog.pct([7], 50) == 7
    assert PyLog.pct([], 50) is None


def test_json_parsing_edge_cases_are_handled_without_crashing(monkeypatch):
    base = '{"time":"2026-01-01T00:00:00Z","status":200'
    dash = PyLog.parse_line(base + ',"bytes":"-","request_time":0.2}', 1.0)
    assert dash is not None and dash.size == 0 and dash.secs == 0.2
    assert PyLog.parse_line(base + ',"bytes":1e999}', 1.0) is None
    assert PyLog.parse_line(base + ',"request_time":-1}', 1.0) is None
    assert PyLog.parse_line(base + ',"request_time":NaN}', 1.0) is None
    assert PyLog.parse_line('{"time":"2026-01-01T00:00:00Z","status":999}', 1.0) is None
    with monkeypatch.context() as patch:
        patch.setattr(PyLog.json, "loads", lambda _: (_ for _ in ()).throw(RecursionError("deep")))
        assert PyLog.parse_line('{"status":200}', 1.0) is None


def test_text_timing_must_be_finite():
    line = '1.2.3.4 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.1" 200 10 "-" "ua" rt=' + "9" * 400
    assert PyLog.parse_line(line, 1.0) is None


def test_status_code_counts_are_not_multiplied():
    m = PyLog.Model(None)
    for mn in range(5):
        m.add(rec(mn, "/x", status=200, secs=None))
    m.add(rec(5, "/x", status=500, secs=None))
    m.add(rec(5, "/x", status=404, secs=None))
    assert m.codes[200] == 5
    assert m.codes[500] == 1 and m.codes[404] == 1


def test_path_normalization_handles_extensions_trailing_slashes_and_tokens():
    assert PyLog.normalize("/img/123.jpg") == "/img/:id.jpg"
    assert PyLog.normalize("/api/1/") == "/api/:id"
    assert PyLog.normalize("/api/1?x=2") == "/api/:id"
    assert PyLog.normalize("/u/550e8400-e29b-41d4-a716-446655440000") == "/u/:key"
    assert PyLog.normalize("/") == "/"
    assert PyLog.normalize("-") == "-"


def test_slo_validation_rejects_bad_values():
    assert PyLog.seconds("500ms") == 0.5
    assert PyLog.seconds("1.5s") == 1.5
    for bad in ("nan", "inf", "-1s", "0s", "0ms", "abc", "ms"):
        with pytest.raises(ValueError):
            PyLog.seconds(bad)
    for bad in (0, -1.0, math.nan, math.inf):
        with pytest.raises(ValueError):
            PyLog.Model(bad)


def test_truncated_gzip_exits_with_friendly_message(tmp_path):
    path = tmp_path / "broken.gz"
    with gzip.open(path, "wb") as fh:
        fh.write(LOG * 10)
    path.write_bytes(path.read_bytes()[:-8])
    with pytest.raises(SystemExit) as exc:
        PyLog.analyze(str(path), 1.0, None)
    assert "cannot read" in str(exc.value)


def test_decompressed_size_limit_is_enforced(tmp_path, monkeypatch):
    monkeypatch.setattr(PyLog, "MAX_LOG", 500)
    path = tmp_path / "big.gz"
    with gzip.open(path, "wb") as fh:
        fh.write(LOG * 20)
    with pytest.raises(SystemExit) as exc:
        PyLog.analyze(str(path), 1.0, None)
    assert "size limit" in str(exc.value)


def test_explain_does_not_blame_a_non_erroring_slow_endpoint():
    m = PyLog.Model(None)
    for mn in range(30):
        for _ in range(3):
            m.add(rec(mn, "/api/slow", secs=1.0 if mn in (18, 19) else 0.1))
        for i in range(10):
            m.add(rec(mn, "/api/err", status=500 if mn in (20, 24) and i < 5 else 200, ip="2.2.2.2"))
    result = PyLog.explain(m, [20, 21, 22, 23, 24])
    assert "/api/err" in result["worst"]
    assert "/api/slow" not in result["cause"]
    assert "no earlier slowdown" in result["cause"]


def test_explain_keeps_same_endpoint_preceding_slowdown():
    m = PyLog.Model(None)
    for mn in range(30):
        for i in range(10):
            secs = 1.0 if mn in (18, 19) else 0.1
            status = 500 if mn in (20, 24) and i < 5 else 200
            m.add(rec(mn, "/api/err", status=status, secs=secs))
    result = PyLog.explain(m, [20, 21, 22, 23, 24])
    assert "/api/err slowed" in result["cause"]
    assert "2 min before its errors" in result["cause"]


def test_headlines_report_slo_failure_instead_of_all_clear():
    m = PyLog.Model(0.1)
    for mn in range(5):
        for _ in range(4):
            m.add(rec(mn, "/ok", secs=1.0))
    d = PyLog.diagnose(m, 1)
    assert d["slo"]["within"] == 0.0
    joined = " ".join(d["headlines"])
    assert "SLO" in joined
    assert "nothing alarming found" not in joined


def test_headlines_without_timing_correctly_explain_missing_field():
    m = PyLog.Model(None)
    for mn in range(3):
        m.add(rec(mn, "/ok", secs=None))
    d = PyLog.diagnose(m, 1)
    joined = " ".join(d["headlines"])
    assert "response-time" in joined
    assert "--unit" not in joined


def test_headlines_include_contracts_and_dead_links():
    m = PyLog.Model(None)
    for mn in range(4):
        for _ in range(3):
            m.add(rec(mn, "/bad", status=400, secs=None, ip=f"10.0.0.{mn}"))
            m.add(rec(mn, "/gone", status=404, secs=None, ip=f"10.0.1.{mn}"))
    d = PyLog.diagnose(m, 1)
    joined = " ".join(d["headlines"])
    assert "contract" in joined.lower()
    assert "broken links" in joined.lower()


def test_worst_requests_are_global_top_five():
    m = PyLog.Model(None)
    for t, (a, b) in enumerate([(5.0, 4.5), (4.0, 3.5), (3.0, 2.5), (2.0, 1.5), (1.0, 0.5)]):
        m.add(PyLog.Rec(t, "9.9.9.9", "GET", "/a", 200, 100, a, "ua"))
        m.add(PyLog.Rec(t + 10, "9.9.9.9", "GET", "/b", 200, 100, b, "ua"))
    worst = PyLog.diagnose(m, 1)["worst"]
    assert [x["took"] for x in worst] == [5.0, 4.5, 4.0, 3.5, 3.0]
    assert [x["path"] for x in worst] == ["/a", "/b", "/a", "/b", "/a"]


def test_display_formatter_shows_units_and_dashes():
    assert PyLog.fmt(None, "p50") == "-"
    assert PyLog.fmt(0.123, "p95") == "123ms"
    assert PyLog.fmt(0.25, "5xx") == "25.0%"
    assert PyLog.fmt(0.4, "change") == "+40%"
    assert PyLog.fmt(0.3, "time") == "30%"
    assert PyLog.fmt(1536, "sent") == "1.5KB"


def test_storm_requires_burst_in_one_minute():
    m = PyLog.Model(None)
    for mn in range(10):
        m.add(rec(mn, "/slow-errors", status=500, ip="1.1.1.1"))
    for _ in range(10):
        m.add(rec(20, "/burst", status=500, ip="2.2.2.2"))
    storms = PyLog.diagnose(m, 1)["storms"]
    assert len(storms) == 1
    assert storms[0]["ip"] == "2.2.2.2"
    assert storms[0]["errors"] == 10
    assert storms[0]["when"] == "00:20"


def test_error_spike_detects_low_rate_minute_with_three_errors():
    m = PyLog.Model(None)
    for mn in range(4):
        for _ in range(100):
            m.add(rec(mn, "/x", status=200, secs=None))
    for i in range(100):
        m.add(rec(4, "/x", status=500 if i < 3 else 200, secs=None))
    spikes = PyLog.error_spikes(m)
    assert len(spikes) == 1
    assert spikes[0]["errors"] == 3


def test_error_spikes_explains_only_top_five_runs(monkeypatch):
    m = PyLog.Model(None)
    for mn in range(40):
        for i in range(10):
            status = 500 if mn >= 4 and mn % 4 == 0 and i < 5 else 200
            m.add(rec(mn, "/x", status=status, secs=None, ip=f"3.3.{mn}.{i}"))
    calls = []
    real = PyLog.explain

    def counted(model, run):
        calls.append(run)
        return real(model, run)

    monkeypatch.setattr(PyLog, "explain", counted)
    spikes = PyLog.error_spikes(m)
    assert len(spikes) == 5
    assert len(calls) == 5


def test_negative_latency_cannot_crash_explain():
    m = PyLog.Model(None)
    for mn, secs in ((5, -1.0), (6, 1.0)):
        for _ in range(3):
            m.add(rec(mn, "/neg", secs=secs))
    for _ in range(6):
        m.add(rec(25, "/err", status=500, ip="4.4.4.4"))
    result = PyLog.explain(m, [25])
    assert "worst" in result and "cause" in result


def test_pdf_report_generation_sanitizes_content():
    m = PyLog.Model(None)
    m.add(rec(1, "/café/<tag>", status=404, secs=None))
    for _ in range(2):
        m.add(rec(1, "/café/<tag>", status=404, secs=None))
    report = PyLog.pdf_report(PyLog.diagnose(m, 1))
    assert report.startswith(b"%PDF")
    assert len(report) > 500


def test_web_pdf_download_option():
    client = PyLog.app.test_client()
    data = {"unit": "s", "slo": "500ms", "pdf": "1", "log": (io.BytesIO(LOG), "access.log")}
    response = client.post("/", data=data, content_type="multipart/form-data")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert "attachment" in response.headers["Content-Disposition"]
    assert response.data.startswith(b"%PDF")


def test_web_html_report_has_utc_timeline_and_no_none_cells():
    client = PyLog.app.test_client()
    data = {"unit": "s", "log": (io.BytesIO(LOG + LOG_UNTIMED), "access.log")}
    response = client.post("/", data=data, content_type="multipart/form-data")
    text = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "UTC" in text
    assert "1 char = 1 min" in text
    assert ">None<" not in text


def test_web_bad_slo_shows_error_not_report():
    client = PyLog.app.test_client()
    data = {"unit": "s", "slo": "nan", "log": (io.BytesIO(LOG), "access.log")}
    response = client.post("/", data=data, content_type="multipart/form-data")
    text = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "SLO" in text
    assert "Requests analyzed" not in text


def test_web_truncated_gzip_shows_error_not_500(tmp_path):
    path = tmp_path / "broken.gz"
    with gzip.open(path, "wb") as fh:
        fh.write(LOG * 10)
    broken = path.read_bytes()[:-8]
    client = PyLog.app.test_client()
    data = {"unit": "s", "log": (io.BytesIO(broken), "broken.gz")}
    response = client.post("/", data=data, content_type="multipart/form-data")
    text = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "cannot read" in text
