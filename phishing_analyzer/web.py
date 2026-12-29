"""
Small local web page on top of the analyzer.

Usage:
    python -m phishing_analyzer.web
    python -m phishing_analyzer.web --port 8080

Parsing, detection and scoring all come from the same functions the command
line tool uses. This file only deals with requests, input checks and a few
extra fields the page wants to show.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import socket
import sys
import threading
import time
from io import BytesIO
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from flask import Flask, Request, jsonify, render_template, request
from werkzeug.exceptions import HTTPException, NotFound, RequestEntityTooLarge

from . import signals
from .email_parser import EmailParseError, ParsedEmail, parse_eml_bytes
from .report import build_report_dict
from .scorer import DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS, Scorer

HOST = "127.0.0.1"
DEFAULT_PORT = 5050

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "tests" / "sample_emails"

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 50
# leaves room for multipart boundaries and the weights and thresholds fields
FORM_OVERHEAD_BYTES = 1024 * 1024

# python-whois gives up on a silent server after 10 seconds and the signal
# then falls back to its heuristic. The limit sits a little above that so a
# blocked WHOIS port still ends in a score. What it cuts off is the longer
# case, where one lookup follows a referral and waits on a second server.
ANALYSIS_TIMEOUT_SECONDS = 12

# in the order the page lists them
SIGNAL_LABELS = {
    "authentication": "SPF / DKIM / DMARC",
    "suspicious_links": "Suspicious links",
    "spoofed_display_name": "Spoofed display name",
    "attachment_flags": "Risky attachments",
    "newly_registered_domain": "Newly registered domain",
    "reply_to_mismatch": "Reply-To mismatch",
    "urgency_language": "Urgency language",
}

SAMPLE_NOTES = {
    "double_extension_attachment": "An attachment with a double extension.",
    "legit_newsletter": "A legitimate newsletter.",
    "legit_no_links": "A legitimate email with no links in it.",
    "lookalike_domain_valid_spf": "A lookalike domain that still has valid SPF.",
    "obvious_multi_signal_phishing": "Obvious phishing that sets off several signals at once.",
    "reply_to_mismatch": "Reply-To goes to a different domain than From.",
    "spf_fail_clean_links": "SPF fails, but the links are clean.",
    "spoofed_display_name_dmarc_fail": "A spoofed display name, and DMARC fails.",
    "suspicious_tld_no_auth_header": "A suspicious TLD and no authentication header.",
    "urgency_shortlink_auth_pass": "Urgent wording and a short link, but authentication passes.",
}


class InputError(ValueError):
    """The request itself is wrong, as opposed to one bad email in it."""


class InMemoryRequest(Request):
    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        # the default moves anything over 500 KB into a temp file, and
        # uploads are not supposed to touch the disk
        return BytesIO()


app = Flask(__name__)
app.request_class = InMemoryRequest
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES * MAX_FILES + FORM_OVERHEAD_BYTES
app.config["MAX_FORM_MEMORY_SIZE"] = MAX_FILE_BYTES + FORM_OVERHEAD_BYTES
app.json.sort_keys = False


@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.errorhandler(InputError)
def handle_input_error(exc):
    return jsonify(error=str(exc)), 400


@app.errorhandler(HTTPException)
def handle_http_error(exc):
    return jsonify(error=exc.description), exc.code


@app.errorhandler(RequestEntityTooLarge)
def handle_too_large(exc):
    message = f"Too large. The limit is 5 MB per file and {MAX_FILES} files at a time."
    return jsonify(error=message), 413


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/status")
def status():
    # the defaults come along so the page does not need its own copy of them
    return jsonify(
        whois_installed=signals.whois_lib is not None,
        signals=[
            {"key": key, "label": label, "default_weight": DEFAULT_WEIGHTS[key]}
            for key, label in SIGNAL_LABELS.items()
        ],
        default_thresholds=DEFAULT_THRESHOLDS,
        max_file_bytes=MAX_FILE_BYTES,
        max_files=MAX_FILES,
    )


@app.get("/api/samples")
def samples():
    return jsonify(
        samples=[
            {"name": name, "note": SAMPLE_NOTES.get(path.stem, path.stem.replace("_", " "))}
            for name, path in _sample_files().items()
        ]
    )


@app.post("/api/analyze")
def analyze():
    weights = _read_weights(request.form.get("weights"))
    thresholds = _read_thresholds(request.form.get("thresholds"))
    return jsonify(results=analyze_inputs(_read_inputs(), weights, thresholds))


def _sample_files() -> Dict[str, Path]:
    if not SAMPLES_DIR.is_dir():
        return {}
    return {path.name: path for path in sorted(SAMPLES_DIR.glob("*.eml"))}


def _read_inputs() -> List[Tuple[str, bytes]]:
    # browsers send one empty part when a file field is left blank
    uploads = [f for f in request.files.getlist("files") if f.filename]
    raw = request.form.get("raw")
    sample = request.form.get("sample")

    if sum([bool(uploads), raw is not None, sample is not None]) != 1:
        raise InputError("Send .eml files, pasted source, or a sample name, and only one of them.")

    if sample is not None:
        # the name is only ever compared with the directory listing and never
        # joined to a path, so "../" has nothing to act on
        path = _sample_files().get(sample)
        if path is None:
            raise NotFound("There is no sample with that name.")
        return [(path.name, path.read_bytes())]

    if raw is not None:
        # a blank line above the first header would end the header block
        # early, and that is easy to pick up when copying
        inputs = [("pasted source", raw.lstrip("\ufeff\r\n").encode("utf-8", "replace"))]
    else:
        if len(uploads) > MAX_FILES:
            raise RequestEntityTooLarge()
        inputs = [(f.filename, f.read()) for f in uploads]

    if any(len(data) > MAX_FILE_BYTES for _, data in inputs):
        raise RequestEntityTooLarge()
    return inputs


def _read_json_object(text: Optional[str], field: str) -> dict:
    if text is None:
        return {}
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        raise InputError(f"{field} is not valid JSON.") from None
    if not isinstance(value, dict):
        raise InputError(f"{field} must be a JSON object.")
    return value


def _check_number(value, name: str) -> float:
    # bool is a subclass of int, and NaN fails the range comparison
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 100:
        raise InputError(f"{name} must be a number from 0 to 100.")
    return value


def _read_weights(text: Optional[str]) -> Dict[str, float]:
    given = _read_json_object(text, "weights")
    for key, value in given.items():
        if key not in DEFAULT_WEIGHTS:
            raise InputError(f"Unknown weight: {key[:60]}")
        _check_number(value, f"The weight for {key}")
    return {**DEFAULT_WEIGHTS, **given}


def _read_thresholds(text: Optional[str]) -> Dict[str, float]:
    given = _read_json_object(text, "thresholds")
    for key, value in given.items():
        if key not in ("medium", "high"):
            raise InputError(f"Unknown threshold: {key[:60]}")
        _check_number(value, f"The {key} threshold")
    thresholds = {**DEFAULT_THRESHOLDS, **given}
    if thresholds["medium"] >= thresholds["high"]:
        raise InputError("The medium threshold must be lower than the high threshold.")
    return thresholds


def analyze_inputs(
    inputs: List[Tuple[str, bytes]],
    weights: Dict[str, float],
    thresholds: Dict[str, float],
) -> List[dict]:
    """One entry per input, in the order they came in. Bad emails become
    error entries so the rest of the batch still gets scored."""
    scorer = Scorer(weights=weights, thresholds=thresholds)
    entries: List[Optional[dict]] = [None] * len(inputs)
    parsed_emails: Dict[int, ParsedEmail] = {}

    for i, (name, data) in enumerate(inputs):
        try:
            parsed_emails[i] = parse_eml_bytes(data)
        except EmailParseError as exc:
            entries[i] = _parse_error_entry(name, str(exc))
        except Exception as exc:
            # the email library has a few header parsing bugs of its own
            # that surface as things like IndexError
            entries[i] = _parse_error_entry(name, f"the parser failed with {type(exc).__name__}")

    outcomes = _run_signals(parsed_emails)

    for i, parsed in parsed_emails.items():
        name = inputs[i][0]
        outcome = outcomes.get(i)
        if outcome is None:
            entries[i] = {
                "file": name,
                "error": (
                    f"The domain age lookup (WHOIS) took longer than {ANALYSIS_TIMEOUT_SECONDS} "
                    "seconds, so this email was not scored. Try again in a moment."
                ),
            }
        elif isinstance(outcome, Exception):
            entries[i] = {
                "file": name,
                "error": f"The checks failed on this email with {type(outcome).__name__}.",
            }
        else:
            entries[i] = _build_result(name, parsed, scorer, outcome)

    return entries


def _parse_error_entry(name: str, reason: str) -> dict:
    return {"file": name, "error": f"Could not read that file as an email: {reason}"}


def _run_signals(parsed_emails: Dict[int, ParsedEmail]) -> dict:
    """Run the checks for every email, giving up on slow WHOIS lookups.

    Returns the signal list or the exception for each index. An index that
    is missing from the result ran out of time.
    """
    outcomes: dict = {}

    def run(i: int, parsed: ParsedEmail) -> None:
        try:
            outcomes[i] = signals.run_all_signals(parsed)
        except Exception as exc:
            outcomes[i] = exc

    if signals.whois_lib is None:
        # nothing here can block without the lookup, so no limit is needed
        for i, parsed in parsed_emails.items():
            run(i, parsed)
        return outcomes

    # One thread per email and one shared deadline, so a batch waits no longer
    # than a single file would. A stuck thread can't be killed from outside.
    # Daemon threads at least don't hold up Ctrl+C, and they finish by
    # themselves when the socket times out.
    threads = [
        threading.Thread(target=run, args=item, daemon=True) for item in parsed_emails.items()
    ]
    deadline = time.monotonic() + ANALYSIS_TIMEOUT_SECONDS
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    # copied because a late thread may still write to the original
    return dict(outcomes)


def _build_result(name: str, parsed: ParsedEmail, scorer: Scorer, signal_results: list) -> dict:
    result = build_report_dict(parsed, scorer.score(signal_results), name)
    for signal in result["signals"]:
        signal["label"] = SIGNAL_LABELS.get(signal["key"], signal["key"])
        signal["max_weight"] = scorer.weights.get(signal["key"], 0)

    result["weights"] = scorer.weights
    result["thresholds"] = scorer.thresholds
    result["authentication_results"] = parsed.authentication_results
    result["reply_to"] = parsed.reply_to_header
    result["reply_to_address"] = parsed.reply_to_address
    result["links"] = [_describe_link(parsed, link) for link in parsed.links]
    result["attachments"] = [_describe_attachment(parsed, att) for att in parsed.attachments]
    return result


# The signals report flagged items as sentences, not as references to the
# link or attachment. Running the same check on one item at a time says which
# ones were flagged without repeating any of the rules here.

def _describe_link(parsed: ParsedEmail, link) -> dict:
    check = signals.check_suspicious_links(dataclasses.replace(parsed, links=[link]))
    return {
        "href": link.href,
        "display_text": link.display_text,
        "flagged": check.triggered,
        "reason": _reason(check, link.href),
    }


def _describe_attachment(parsed: ParsedEmail, attachment) -> dict:
    check = signals.check_attachments(dataclasses.replace(parsed, attachments=[attachment]))
    return {
        "filename": attachment.filename,
        "content_type": attachment.content_type,
        "size_bytes": attachment.size_bytes,
        "flagged": check.triggered,
        "reason": _reason(check, attachment.filename or ""),
    }


def _reason(check: signals.SignalResult, item_name: str) -> str:
    if not check.details:
        return ""
    return check.details[0].removeprefix(f"{item_name}: ")


def _port_is_free(port: int) -> bool:
    # Windows lets two servers share a port when both set SO_REUSEADDR, and
    # werkzeug sets it, so waiting for the server to fail is not enough there
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((HOST, port))
        except OSError:
            return False
    return True


def _port_number(text: str) -> int:
    port = int(text)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("the port must be between 1 and 65535")
    return port


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishnet-web", description="Runs the phishnet web page on this machine."
    )
    parser.add_argument(
        "--port", type=_port_number, default=DEFAULT_PORT, help=f"default {DEFAULT_PORT}"
    )
    args = parser.parse_args(argv)

    if not _port_is_free(args.port):
        print(
            f"Port {args.port} is already in use or not allowed. Pick another one with --port.",
            file=sys.stderr,
        )
        return 1

    print(f"phishnet is at http://{HOST}:{args.port}")
    app.run(host=HOST, port=args.port, debug=False, load_dotenv=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
