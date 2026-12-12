"""Ingest must add new template fields to an index that already exists."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from detlab import ingest
from detlab.es import ElasticError

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "elastic" / "index-template.json"


class FakeElastic:
    def __init__(self, existing: set[str]):
        self.existing = existing
        self.mappings: list[tuple[str, dict]] = []
        self.bulk: list[str] = []

    def put_index_template(self, name, template):
        pass

    def request(self, method, path, body=None, ndjson=False):
        index = path.split("/")[1]
        if index not in self.existing:
            raise ElasticError(404, "index_not_found_exception")
        self.mappings.append((index, body))

    def bulk_index(self, index, docs, refresh=False):
        self.bulk.append(index)
        return []


def _write_trail(tmp_path: Path) -> Path:
    record = {
        "eventVersion": "1.11",
        "userIdentity": {"type": "AssumedRole", "accountId": "111111111111"},
        "eventTime": "2026-12-12T09:01:17Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "AttachUserPolicy",
        "awsRegion": "us-east-1",
        "requestParameters": {"userName": "u", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        "eventID": "0a6f3c1e-0011-4000-8000-0000000000aa",
        "eventType": "AwsApiCall",
        "recipientAccountId": "111111111111",
    }
    f = tmp_path / "trail.json"
    f.write_text(json.dumps({"Records": [record]}), encoding="utf-8")
    return f


def test_existing_index_gets_new_fields(tmp_path):
    es = FakeElastic(existing={"detlab-cloudtrail"})
    report = ingest.ingest(es, [_write_trail(tmp_path)], TEMPLATE)
    assert report.indexed["detlab-cloudtrail"] == 1
    [(index, body)] = es.mappings
    assert index == "detlab-cloudtrail"
    assert body["properties"]["requestParameters"]["properties"]["policyArn"] == {"type": "keyword"}


def test_new_index_is_left_to_the_template(tmp_path):
    es = FakeElastic(existing=set())
    report = ingest.ingest(es, [_write_trail(tmp_path)], TEMPLATE)
    assert report.indexed["detlab-cloudtrail"] == 1
    assert es.mappings == []


def test_other_mapping_errors_are_raised(tmp_path):
    class Broken(FakeElastic):
        def request(self, method, path, body=None, ndjson=False):
            raise ElasticError(400, "illegal_argument_exception")

    with pytest.raises(ElasticError):
        ingest.ingest(Broken(existing=set()), [_write_trail(tmp_path)], TEMPLATE)
