"""Focus (training camps / competition weekends) handlers.

Links are treated as focus-owned: the focus body always carries full link
objects ({name, link}) and the server owns the link_ids. On update we wipe the
focus's existing links and re-create them from the body, so callers never need
to manage link_ids directly. Delete cascades to all referenced links via the
data layer.

``image`` is a foreign key into the ``files`` table (a ``file_id``). The
handler validates that the referenced file exists on add/update and returns a
400 ``image_file_not_found`` otherwise. The list response inlines the file
metadata as ``image_file`` so the frontend does not need a second round trip.
Files are shared board-managed assets, so deleting a focus does NOT delete
the referenced file.
"""

import json
import logging
from dataclasses import dataclass
from typing import Any

from freetser import Request, Response, Storage
from freetser.server import StorageQueue

from apiserver.data.features.files import FileRow, get_file
from apiserver.data.features.focus import (
    FocusRow,
    delete_focus,
    generate_focus_id,
    get_focus,
    list_focus,
    upsert_focus,
)
from apiserver.data.features.links import (
    LinkRow,
    delete_link,
    generate_link_id,
    get_link,
    upsert_link,
)

logger = logging.getLogger("apiserver.handlers.features.focus")


@dataclass
class ImageFileNotFound:
    file_id: str


@dataclass
class FocusNotFound:
    focus_id: str


def serialize_link_obj(link: LinkRow | None) -> dict | None:
    if link is None:
        return None
    return {"link_id": link.link_id, "name": link.name, "link": link.link}


def serialize_file_obj(file: FileRow | None) -> dict | None:
    if file is None:
        return None
    return {
        "file_id": file.file_id,
        "display_name": file.display_name,
        "file_name": file.file_name,
        "kind": file.kind,
        "upload_date": file.upload_date,
    }


def serialize_focus_response(store: Storage, row: FocusRow) -> dict:
    """Return the focus row with linked files/links resolved inline."""
    photo = get_link(store, row.photo_link) if row.photo_link else None
    dump = get_link(store, row.dump_link) if row.dump_link else None
    more = []
    for link_id in row.more_links:
        link = get_link(store, link_id)
        if link is not None:
            more.append(serialize_link_obj(link))
    image_file = get_file(store, row.image) if row.image else None
    return {
        "focus_id": row.focus_id,
        "display_name": row.display_name,
        "image": row.image,
        "image_file": serialize_file_obj(image_file),
        "kind": row.kind,
        "season": row.season,
        "start_date": row.start_date,
        "end_date": row.end_date,
        "work_in_progress": row.work_in_progress,
        "photo_link": serialize_link_obj(photo),
        "dump_link": serialize_link_obj(dump),
        "more_links": more,
    }


def parse_link_input(data: Any) -> tuple[str, str] | None:
    """Return (name, link) from a link object input, or None if omitted/invalid."""
    if data is None:
        return None
    if not isinstance(data, dict):
        return None
    name = data.get("name")
    link = data.get("link")
    if not isinstance(name, str) or not isinstance(link, str):
        return None
    return name, link


def create_link(store: Storage, name: str, link: str) -> str:
    row = LinkRow(link_id=generate_link_id(), name=name, link=link)
    upsert_link(store, row)
    return row.link_id


def wipe_focus_links(store: Storage, row: FocusRow) -> None:
    if row.photo_link:
        delete_link(store, row.photo_link)
    if row.dump_link:
        delete_link(store, row.dump_link)
    for link_id in row.more_links:
        delete_link(store, link_id)


def build_focus_row(
    focus_id: str,
    body: dict,
    store: Storage,
) -> FocusRow | ImageFileNotFound:
    """Materialize a FocusRow from request body, creating link rows as needed.

    Returns ``ImageFileNotFound`` if the ``image`` file_id does not resolve to
    a row in the files table.
    """
    image_file_id = body["image"]
    if get_file(store, image_file_id) is None:
        return ImageFileNotFound(file_id=image_file_id)

    photo_link_id: str | None = None
    photo = parse_link_input(body.get("photo_link"))
    if photo is not None:
        photo_link_id = create_link(store, photo[0], photo[1])

    dump_link_id: str | None = None
    dump = parse_link_input(body.get("dump_link"))
    if dump is not None:
        dump_link_id = create_link(store, dump[0], dump[1])

    more_link_ids: list[str] = []
    for item in body.get("more_links", []) or []:
        parsed = parse_link_input(item)
        if parsed is not None:
            more_link_ids.append(create_link(store, parsed[0], parsed[1]))

    return FocusRow(
        focus_id=focus_id,
        display_name=body["display_name"],
        image=image_file_id,
        kind=body["kind"],
        season=body["season"],
        start_date=body["start_date"],
        end_date=body.get("end_date"),
        work_in_progress=bool(body.get("work_in_progress", False)),
        photo_link=photo_link_id,
        dump_link=dump_link_id,
        more_links=more_link_ids,
    )


def list_focus_handler(store_queue: StorageQueue) -> Response:
    def read(store: Storage) -> list[dict]:
        rows = list_focus(store)
        rows.sort(key=lambda r: r.start_date, reverse=True)
        return [serialize_focus_response(store, r) for r in rows]

    return Response.json(store_queue.execute(read))


def add_focus_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
    except (json.JSONDecodeError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    focus_id = generate_focus_id()

    def write(store: Storage) -> dict | ImageFileNotFound:
        row = build_focus_row(focus_id, body, store)
        if isinstance(row, ImageFileNotFound):
            return row
        upsert_focus(store, row)
        return serialize_focus_response(store, row)

    try:
        result = store_queue.execute(write)
    except KeyError as e:
        return Response.text(f"Missing required field: {e}", status_code=400)

    if isinstance(result, ImageFileNotFound):
        return Response.json(
            {"error": "image_file_not_found", "file_id": result.file_id},
            status_code=400,
        )

    logger.info(f"focus added: {focus_id} ({result['display_name']})")
    return Response.json(result)


def update_focus_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        focus_id = body["focus_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    def mutate(store: Storage) -> dict | FocusNotFound | ImageFileNotFound:
        existing = get_focus(store, focus_id)
        if existing is None:
            return FocusNotFound(focus_id=focus_id)
        new_row = build_focus_row(focus_id, body, store)
        if isinstance(new_row, ImageFileNotFound):
            return new_row
        wipe_focus_links(store, existing)
        upsert_focus(store, new_row)
        return serialize_focus_response(store, new_row)

    try:
        result = store_queue.execute(mutate)
    except KeyError as e:
        return Response.text(f"Missing required field: {e}", status_code=400)
    if isinstance(result, FocusNotFound):
        return Response.json({"error": "focus_not_found"}, status_code=404)
    if isinstance(result, ImageFileNotFound):
        return Response.json(
            {"error": "image_file_not_found", "file_id": result.file_id},
            status_code=400,
        )
    return Response.json(result)


def delete_focus_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        focus_id = body["focus_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    deleted = store_queue.execute(lambda store: delete_focus(store, focus_id))
    if not deleted:
        return Response.json({"error": "focus_not_found"}, status_code=404)
    logger.info(f"focus deleted: {focus_id}")
    return Response.json({"success": True})
