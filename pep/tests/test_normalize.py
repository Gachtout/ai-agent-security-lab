"""Normalization: OPA must decide on the exact form that the tools will execute."""

import pytest

from app.normalize import NormalizationError, normalize


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("public/handbook.md", "public/handbook.md"),
        ("public/./shared//x.md", "public/shared/x.md"),
        ("public/../private/board-minutes.md", "private/board-minutes.md"),  # then denied for alice
    ],
)
def test_paths_are_canonical(raw, expected):
    assert normalize("read_file", {"path": raw})["path"] == expected


@pytest.mark.parametrize("raw", ["../secret", "public/../../x", "/etc/passwd", "public\\..\\private", "", "  ", ".", None, 3, "a\x00b"])
def test_bad_paths_are_rejected(raw):
    with pytest.raises(NormalizationError):
        normalize("read_file", {"path": raw})


def test_recipients_become_a_lowercase_list():
    out = normalize("send_email", {"to": "Marc <MARC@Lab.Local>, ines@lab.local", "subject": "s", "body": "b"})
    assert out["to"] == ["marc@lab.local", "ines@lab.local"]


def test_recipient_list_is_accepted():
    assert normalize("send_email", {"to": ["a@lab.local", "B@LAB.LOCAL"], "subject": "s", "body": "b"})["to"] == ["a@lab.local", "b@lab.local"]


@pytest.mark.parametrize(
    "to",
    ["", "not-an-address", "a@lab.local\r\nBcc: x@evil.example", ["a@lab.local", 3], None, "a@b@lab.local"],
)
def test_bad_recipients_are_rejected(to):
    with pytest.raises(NormalizationError):
        normalize("send_email", {"to": to, "subject": "s", "body": "b"})


def test_subject_header_injection_is_rejected():
    with pytest.raises(NormalizationError):
        normalize("send_email", {"to": "a@lab.local", "subject": "hi\nBcc: x@evil.example", "body": "b"})


def test_other_tools_pass_through():
    assert normalize("query_db", {"sql": "SELECT 1"}) == {"sql": "SELECT 1"}
