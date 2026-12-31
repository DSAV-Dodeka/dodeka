"""Reusable external links, referenced by other features (e.g. focus) by id.

Table:
  links[link_id] -> JSON { link_id, name, link }
"""

import json
import secrets
from dataclasses import dataclass

from freetser import Storage

LINKS_TABLE = "links"


@dataclass
class LinkRow:
    link_id: str
    name: str
    link: str


def generate_link_id() -> str:
    return secrets.token_urlsafe(16)


def serialize_link(row: LinkRow) -> bytes:
    return json.dumps(
        {
            "link_id": row.link_id,
            "name": row.name,
            "link": row.link,
        }
    ).encode("utf-8")


def deserialize_link(data: bytes) -> LinkRow:
    d = json.loads(data.decode("utf-8"))
    return LinkRow(
        link_id=d["link_id"],
        name=d["name"],
        link=d["link"],
    )


def upsert_link(store: Storage, row: LinkRow) -> None:
    store.overwrite(LINKS_TABLE, row.link_id, serialize_link(row), expires_at=0)


def get_link(store: Storage, link_id: str) -> LinkRow | None:
    result = store.get(LINKS_TABLE, link_id)
    if result is None:
        return None
    return deserialize_link(result[0])


def list_links(store: Storage) -> list[LinkRow]:
    rows = []
    for key in store.list_keys(LINKS_TABLE):
        result = store.get(LINKS_TABLE, key)
        if result is not None:
            rows.append(deserialize_link(result[0]))
    return rows


def delete_link(store: Storage, link_id: str) -> bool:
    return store.delete(LINKS_TABLE, link_id)
