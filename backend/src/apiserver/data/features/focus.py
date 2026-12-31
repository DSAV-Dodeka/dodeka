"""Focussen (training camps / competition weekends).

Table:
  focus[focus_id] -> JSON of FocusRow

``kind`` is a semicolon-delimited category string (e.g. "competition;training").
``image`` is a ``file_id`` that refers to the shared ``files`` table — the file
is a board-managed asset, not owned by the focus, so ``delete_focus`` does not
cascade to the files table.
``photo_link``, ``dump_link``, and entries in ``more_links`` are link_ids that
refer to the ``links`` table; links are focus-owned, so ``delete_focus`` does
cascade-delete them. The data layer does not validate reference integrity —
callers (handlers) are expected to check that referenced ids exist.
"""

import json
import secrets
from dataclasses import dataclass, field

from freetser import Storage

from apiserver.data.features.links import delete_link

FOCUS_TABLE = "focus"


@dataclass
class FocusRow:
    focus_id: str
    display_name: str
    image: str
    kind: str
    season: str
    start_date: str
    work_in_progress: bool
    end_date: str | None = None
    photo_link: str | None = None
    dump_link: str | None = None
    more_links: list[str] = field(default_factory=list)


def generate_focus_id() -> str:
    return secrets.token_urlsafe(16)


def serialize_focus(row: FocusRow) -> bytes:
    return json.dumps(
        {
            "focus_id": row.focus_id,
            "display_name": row.display_name,
            "image": row.image,
            "kind": row.kind,
            "season": row.season,
            "start_date": row.start_date,
            "end_date": row.end_date,
            "photo_link": row.photo_link,
            "dump_link": row.dump_link,
            "work_in_progress": row.work_in_progress,
            "more_links": row.more_links,
        }
    ).encode("utf-8")


def deserialize_focus(data: bytes) -> FocusRow:
    d = json.loads(data.decode("utf-8"))
    return FocusRow(
        focus_id=d["focus_id"],
        display_name=d["display_name"],
        image=d["image"],
        kind=d["kind"],
        season=d["season"],
        start_date=d["start_date"],
        end_date=d.get("end_date"),
        photo_link=d.get("photo_link"),
        dump_link=d.get("dump_link"),
        work_in_progress=d["work_in_progress"],
        more_links=d.get("more_links", []),
    )


def upsert_focus(store: Storage, row: FocusRow) -> None:
    store.overwrite(FOCUS_TABLE, row.focus_id, serialize_focus(row), expires_at=0)


def get_focus(store: Storage, focus_id: str) -> FocusRow | None:
    result = store.get(FOCUS_TABLE, focus_id)
    if result is None:
        return None
    return deserialize_focus(result[0])


def list_focus(store: Storage) -> list[FocusRow]:
    rows = []
    for key in store.list_keys(FOCUS_TABLE):
        result = store.get(FOCUS_TABLE, key)
        if result is not None:
            rows.append(deserialize_focus(result[0]))
    return rows


def delete_focus(store: Storage, focus_id: str) -> bool:
    """Delete the focus and cascade-delete every link it references."""
    row = get_focus(store, focus_id)
    if row is None:
        return False
    if row.photo_link is not None:
        delete_link(store, row.photo_link)
    if row.dump_link is not None:
        delete_link(store, row.dump_link)
    for link_id in row.more_links:
        delete_link(store, link_id)
    store.delete(FOCUS_TABLE, focus_id)
    return True
