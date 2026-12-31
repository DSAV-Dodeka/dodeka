"""File metadata handlers.

The backend currently only tracks file metadata (display_name, file_name, kind,
upload_date). Actual file bytes — upload and download — are not handled here;
how to store and serve them (disk directory, static hosting, S3, ...) is a
separate design decision. These endpoints let the board curate the metadata
catalog in the meantime.
"""

import json
import logging

from freetser import Request, Response, Storage
from freetser.server import StorageQueue

from apiserver.data.features.files import (
    FileRow,
    delete_file,
    generate_file_id,
    get_file,
    list_files,
    upsert_file,
)

logger = logging.getLogger("apiserver.handlers.features.files")


def serialize(row: FileRow) -> dict:
    return {
        "file_id": row.file_id,
        "display_name": row.display_name,
        "file_name": row.file_name,
        "kind": row.kind,
        "upload_date": row.upload_date,
    }


def list_files_handler(store_queue: StorageQueue) -> Response:
    rows = store_queue.execute(list_files)
    rows.sort(key=lambda r: r.upload_date, reverse=True)
    return Response.json([serialize(r) for r in rows])


def add_file_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        display_name = body["display_name"]
        file_name = body["file_name"]
        kind = body["kind"]
        upload_date = body["upload_date"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    row = FileRow(
        file_id=generate_file_id(),
        display_name=display_name,
        file_name=file_name,
        kind=kind,
        upload_date=upload_date,
    )

    def write(store: Storage) -> None:
        upsert_file(store, row)

    store_queue.execute(write)
    logger.info(f"file added: {row.file_id} ({row.display_name})")
    return Response.json(serialize(row))


def update_file_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        file_id = body["file_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    updates = {k: body[k] for k in ("display_name", "file_name", "kind") if k in body}

    def mutate(store: Storage) -> FileRow | None:
        existing = get_file(store, file_id)
        if existing is None:
            return None
        updated = FileRow(
            file_id=existing.file_id,
            display_name=updates.get("display_name", existing.display_name),
            file_name=updates.get("file_name", existing.file_name),
            kind=updates.get("kind", existing.kind),
            upload_date=existing.upload_date,
        )
        upsert_file(store, updated)
        return updated

    updated = store_queue.execute(mutate)
    if updated is None:
        return Response.json({"error": "file_not_found"}, status_code=404)
    return Response.json(serialize(updated))


def delete_file_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        file_id = body["file_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    deleted = store_queue.execute(lambda store: delete_file(store, file_id))
    if not deleted:
        return Response.json({"error": "file_not_found"}, status_code=404)
    logger.info(f"file deleted: {file_id}")
    return Response.json({"success": True})
