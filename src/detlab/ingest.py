"""Load CloudTrail and Entra log files into Elasticsearch."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from detlab import normalize
from detlab.es import Elastic, ElasticError

TEMPLATE_NAME = "detlab"
BATCH = 500


@dataclass
class IngestReport:
    # Documents sent per index. Any that Elasticsearch rejected are listed in errors.
    indexed: Counter[str] = field(default_factory=Counter)
    skipped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def install_template(es: Elastic, template_file: Path) -> dict:
    template = json.loads(template_file.read_text(encoding="utf-8"))
    es.put_index_template(TEMPLATE_NAME, template)
    return template


def update_mapping(es: Elastic, index: str, template: dict) -> None:
    """Add fields the template gained since the index was created.

    A template only applies when an index is created, so a field added later (such as
    requestParameters.policyArn) would stay unsearchable in an existing index. Adding a
    field to a mapping is always allowed; re-ingesting the same files then indexes it,
    because documents keep their ids.
    """
    try:
        es.request("PUT", f"/{index}/_mapping", template["template"]["mappings"])
    except ElasticError as exc:
        if exc.status != 404:  # index not created yet: the template covers it
            raise


def ingest(es: Elastic, paths: list[Path], template_file: Path, index_prefix: str = "detlab") -> IngestReport:
    template = install_template(es, template_file)
    report = IngestReport()
    batches: dict[str, list[tuple[str | None, dict]]] = {}
    mapped: set[str] = set()

    def flush(index: str) -> None:
        if index not in mapped:
            update_mapping(es, index, template)
            mapped.add(index)
        docs = batches.pop(index, [])
        report.errors.extend(es.bulk_index(index, docs))
        report.indexed[index] += len(docs)

    for file, record in normalize.iter_records(paths):
        try:
            source, doc = normalize.normalize(record)
        except normalize.UnknownRecordError as exc:
            report.skipped.append(f"{file.name}: {exc}")
            continue
        index = normalize.INDEX[source].replace("detlab", index_prefix, 1)
        batches.setdefault(index, []).append((normalize.document_id(source, record), doc))
        if len(batches[index]) >= BATCH:
            flush(index)
    for index in list(batches):
        flush(index)
    return report
