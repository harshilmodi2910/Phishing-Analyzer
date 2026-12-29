import json
import socket
import threading
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from phishing_analyzer import signals, web
from phishing_analyzer.scorer import DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS

SAMPLES_DIR = Path(__file__).parent / "sample_emails"
PHISHING = "obvious_multi_signal_phishing.eml"
NEWSLETTER = "legit_newsletter.eml"


@pytest.fixture(autouse=True)
def no_whois(monkeypatch):
    # CI installs python-whois, and these tests should not depend on what a
    # WHOIS server says that day
    monkeypatch.setattr(signals, "whois_lib", None)


@pytest.fixture
def client():
    return web.app.test_client()


def upload(*files):
    return [(BytesIO(data), name) for name, data in files]


def sample_bytes(name):
    return (SAMPLES_DIR / name).read_bytes()


def analyze(client, **data):
    return client.post("/api/analyze", data=data, content_type="multipart/form-data")


def test_index_returns_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"phishnet" in response.data


@pytest.mark.parametrize("path", ["/", "/api/status", "/static/app.js", "/api/nope"])
def test_security_headers_on_every_response(client, path):
    headers = client.get(path).headers
    assert headers["Content-Security-Policy"] == "default-src 'self'"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"


def test_status_reports_whois_mode(client, monkeypatch):
    assert client.get("/api/status").json["whois_installed"] is False
    monkeypatch.setattr(signals, "whois_lib", SimpleNamespace())
    assert client.get("/api/status").json["whois_installed"] is True


def test_status_covers_every_signal(client):
    listed = {s["key"]: s["default_weight"] for s in client.get("/api/status").json["signals"]}
    assert listed == DEFAULT_WEIGHTS


def test_samples_lists_the_folder(client):
    names = [s["name"] for s in client.get("/api/samples").json["samples"]]
    assert names == sorted(p.name for p in SAMPLES_DIR.glob("*.eml"))


def test_samples_empty_when_folder_is_missing(client, monkeypatch, tmp_path):
    monkeypatch.setattr(web, "SAMPLES_DIR", tmp_path / "gone")
    assert client.get("/api/samples").json == {"samples": []}


def test_phishing_sample_scores_high_with_extra_fields(client):
    response = analyze(client, sample=PHISHING)
    assert response.status_code == 200
    [result] = response.json["results"]

    assert result["risk_label"] == "high"
    assert result["score"] == 83.2
    assert result["weights"] == DEFAULT_WEIGHTS
    assert result["thresholds"] == DEFAULT_THRESHOLDS
    assert "spf=fail" in result["authentication_results"]
    assert result["reply_to_address"] == "security@totally-different-domain.net"

    [link] = result["links"]
    assert link["href"] == "https://bit.ly/appleVerify"
    assert "appleid.apple.com" in link["display_text"]
    assert link["flagged"] is True

    [attachment] = result["attachments"]
    assert attachment["filename"] == "AppleID_Security_Report.pdf.exe"
    assert attachment["content_type"] == "application/octet-stream"
    assert attachment["size_bytes"] > 0
    assert attachment["flagged"] is True

    auth = next(s for s in result["signals"] if s["key"] == "authentication")
    assert auth["label"] == "SPF / DKIM / DMARC"
    assert auth["max_weight"] == 22


def test_newsletter_upload_scores_low(client):
    response = analyze(client, files=upload((NEWSLETTER, sample_bytes(NEWSLETTER))))
    [result] = response.json["results"]
    assert result["file"] == NEWSLETTER
    assert result["risk_label"] == "low"
    assert not any(link["flagged"] for link in result["links"])


def test_pasted_source_with_leading_blank_line(client):
    response = analyze(client, raw="\n" + sample_bytes(PHISHING).decode())
    [result] = response.json["results"]
    assert result["score"] == 83.2


def test_bad_files_do_not_break_the_batch(client):
    response = analyze(client, files=upload(
        ("empty.eml", b""),
        (PHISHING, sample_bytes(PHISHING)),
        ("notes.eml", b"no headers in here"),
    ))
    assert response.status_code == 200
    empty, good, notes = response.json["results"]
    assert empty == {
        "file": "empty.eml",
        "error": "Could not read that file as an email: file is empty",
    }
    assert good["risk_label"] == "high"
    assert "no headers found" in notes["error"]


def test_unexpected_parser_crash_stays_with_its_file(client, monkeypatch):
    real_parse = web.parse_eml_bytes

    def parse(data):
        if data == b"boom":
            raise IndexError("string index out of range")
        return real_parse(data)

    monkeypatch.setattr(web, "parse_eml_bytes", parse)
    response = analyze(client, files=upload(
        ("boom.eml", b"boom"), (NEWSLETTER, sample_bytes(NEWSLETTER)),
    ))
    broken, good = response.json["results"]
    assert "IndexError" in broken["error"]
    assert good["risk_label"] == "low"


def test_custom_weights_change_the_score(client):
    response = analyze(client, sample=PHISHING, weights=json.dumps({"authentication": 0}))
    [result] = response.json["results"]
    assert result["score"] == 61.2
    assert result["weights"] == {**DEFAULT_WEIGHTS, "authentication": 0}


def test_custom_thresholds_change_the_label(client):
    response = analyze(client, sample=PHISHING, thresholds=json.dumps({"medium": 50, "high": 90}))
    assert response.json["results"][0]["risk_label"] == "medium"


@pytest.mark.parametrize("weights", [
    '{"not_a_signal": 5}',
    '{"authentication": -1}',
    '{"authentication": 101}',
    '{"authentication": "22"}',
    '{"authentication": true}',
    '{"authentication": NaN}',
    '[1, 2]',
    'not json',
])
def test_bad_weights_return_400(client, weights):
    response = analyze(client, sample=PHISHING, weights=weights)
    assert response.status_code == 400
    assert response.json["error"]


@pytest.mark.parametrize("thresholds", [
    '{"medium": 60, "high": 60}',
    '{"medium": 70, "high": 40}',
    '{"medium": 80}',
    '{"high": 101}',
    '{"low": 5}',
])
def test_bad_thresholds_return_400(client, thresholds):
    response = analyze(client, sample=PHISHING, thresholds=thresholds)
    assert response.status_code == 400
    assert response.json["error"]


def test_no_input_or_two_inputs_return_400(client):
    assert analyze(client).status_code == 400
    assert analyze(client, sample=PHISHING, raw="From: a@example.com").status_code == 400


@pytest.mark.parametrize("name", [
    "nope.eml",
    "",
    "../test_web.py",
    "../sample_emails/" + PHISHING,
    "..\\sample_emails\\" + PHISHING,
    str(SAMPLES_DIR / PHISHING),
])
def test_unknown_sample_and_path_traversal_return_404(client, name):
    assert analyze(client, sample=name).status_code == 404


def test_oversized_file_returns_413(client):
    data = b"Subject: big\r\n\r\n" + b"a" * web.MAX_FILE_BYTES
    response = analyze(client, files=upload(("big.eml", data)))
    assert response.status_code == 413
    assert "5 MB" in response.json["error"]


def test_oversized_paste_returns_413(client):
    assert analyze(client, raw="a" * (web.MAX_FILE_BYTES + 1)).status_code == 413


def test_too_many_files_returns_413(client):
    files = upload(*[(f"{i}.eml", b"Subject: x\r\n\r\n") for i in range(web.MAX_FILES + 1)])
    assert analyze(client, files=files).status_code == 413


def test_large_uploads_stay_in_memory(client, monkeypatch):
    # werkzeug normally moves anything above 500 KB to a temp file
    def no_temp_files(*args, **kwargs):
        raise AssertionError("tried to write an upload to disk")

    monkeypatch.setattr("tempfile.SpooledTemporaryFile", no_temp_files)
    monkeypatch.setattr("werkzeug.formparser.SpooledTemporaryFile", no_temp_files)
    # built by hand because the test client uses temp files for big bodies too
    body = (
        b'--X\r\nContent-Disposition: form-data; name="files"; filename="a.eml"\r\n\r\n'
        b"Subject: big\r\n\r\n" + b"a" * 1_000_000 + b"\r\n--X--\r\n"
    )
    response = client.post(
        "/api/analyze", data=body, content_type="multipart/form-data; boundary=X"
    )
    assert response.status_code == 200
    assert response.json["results"][0]["subject"] == "big"


def test_hanging_whois_lookup_only_fails_that_email(client, monkeypatch):
    release = threading.Event()

    def lookup(domain):
        if domain == "app1e.com":
            release.wait(10)
        return SimpleNamespace(creation_date=None)

    monkeypatch.setattr(signals, "whois_lib", SimpleNamespace(whois=lookup))
    monkeypatch.setattr(web, "ANALYSIS_TIMEOUT_SECONDS", 0.5)
    try:
        response = analyze(client, files=upload(
            (PHISHING, sample_bytes(PHISHING)), (NEWSLETTER, sample_bytes(NEWSLETTER)),
        ))
    finally:
        release.set()
    slow, fine = response.json["results"]
    assert "WHOIS" in slow["error"]
    assert fine["risk_label"] == "low"


def test_taken_port_prints_a_plain_message(capsys, monkeypatch):
    monkeypatch.setattr(web.app, "run", lambda **kwargs: pytest.fail("the server was started"))
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        assert web.main(["--port", str(port)]) == 1
    assert f"Port {port} is already in use" in capsys.readouterr().err


def test_server_only_listens_on_localhost(monkeypatch):
    called = {}
    monkeypatch.setattr(web.app, "run", lambda **kwargs: called.update(kwargs))
    monkeypatch.setattr(web, "_port_is_free", lambda port: True)
    assert web.main([]) == 0
    assert called["host"] == "127.0.0.1"
    assert called["port"] == 5050
    assert called["debug"] is False
