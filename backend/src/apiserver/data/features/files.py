"""File metadata registry.

Table:
  files[file_id] -> JSON { file_id, display_name, file_name, kind, upload_date }

``kind`` is a free-form category ("newsletter", "rules", "archive", ...).
``upload_date`` is an ISO 8601 datetime string ("YYYY-MM-DDTHH:MM:SSZ").
"""

import json
import secrets
from dataclasses import dataclass

from freetser import Storage

FILES_TABLE = "files"


@dataclass
class FileRow:
    file_id: str
    display_name: str
    file_name: str
    kind: str
    upload_date: str


def generate_file_id() -> str:
    return secrets.token_urlsafe(16)


def serialize_file(row: FileRow) -> bytes:
    return json.dumps(
        {
            "file_id": row.file_id,
            "display_name": row.display_name,
            "file_name": row.file_name,
            "kind": row.kind,
            "upload_date": row.upload_date,
        }
    ).encode("utf-8")


def deserialize_file(data: bytes) -> FileRow:
    d = json.loads(data.decode("utf-8"))
    return FileRow(
        file_id=d["file_id"],
        display_name=d["display_name"],
        file_name=d["file_name"],
        kind=d["kind"],
        upload_date=d["upload_date"],
    )


def upsert_file(store: Storage, row: FileRow) -> None:
    store.overwrite(FILES_TABLE, row.file_id, serialize_file(row), expires_at=0)


def get_file(store: Storage, file_id: str) -> FileRow | None:
    result = store.get(FILES_TABLE, file_id)
    if result is None:
        return None
    return deserialize_file(result[0])


def list_files(store: Storage) -> list[FileRow]:
    rows = []
    for key in store.list_keys(FILES_TABLE):
        result = store.get(FILES_TABLE, key)
        if result is not None:
            rows.append(deserialize_file(result[0]))
    return rows


def delete_file(store: Storage, file_id: str) -> bool:
    return store.delete(FILES_TABLE, file_id)
