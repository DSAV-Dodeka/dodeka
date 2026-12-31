# Feature API Reference

Endpoints added for files, focus, events, and trainings. All bodies are JSON
unless noted. Permissions in the table refer to the route-level
`PermissionConfig.require(...)`; handlers may apply further checks (noted
inline).

Path conventions:

- `/members/*` — any authenticated website user (`member`).
- `/admin/*` — site admins or role holders (`admin`, `bestuur`, `trainers`).
- `/manage/*` — event management; route requires `member`, handler enforces
  board/committee-tag.

## Files

File metadata only — actual file-byte upload/download is not implemented yet.

| Method | Path | Permission | Body |
|---|---|---|---|
| GET | `/members/files/` | `member` | — |
| POST | `/admin/files/add/` | `admin` | `{display_name, file_name, kind, upload_date}` |
| POST | `/admin/files/update/` | `admin` | `{file_id, display_name?, file_name?, kind?}` |
| POST | `/admin/files/delete/` | `admin` | `{file_id}` |

## Focus

`image` is a `file_id` referencing the files table. The list response inlines
`image_file` so the frontend doesn't need a second call. Delete cascades to
the focus's links but **not** to the image file.

| Method | Path | Permission | Body |
|---|---|---|---|
| GET | `/members/focus/` | `member` | — |
| POST | `/admin/focus/add/` | `admin` | `{display_name, image, kind, season, start_date, end_date?, work_in_progress, photo_link?, dump_link?, more_links[]}` |
| POST | `/admin/focus/update/` | `admin` | Same shape + `focus_id`; wipes and recreates links |
| POST | `/admin/focus/delete/` | `admin` | `{focus_id}` |

Link inputs are `{name, link}` objects — the server owns link_ids, so clients
never pass them. `image` is validated on add/update; a bad id returns
`400 {"error": "image_file_not_found", "file_id": ...}`.

## Events

### Member view & signup

| Method | Path | Permission | Body |
|---|---|---|---|
| GET | `/members/events/` | `member` | — |
| POST | `/members/events/signups/` | `member` | `{event_id}` |
| GET | `/members/events/my_signups/` | `member` | — |
| POST | `/members/events/is_signed_up/` | `member` | `{event_id}` |
| POST | `/members/events/signup/` | `member` | `{event_id}` (idempotent) |
| POST | `/members/events/unsign/` | `member` | `{event_id}` (blocked at/after `unsigning_until`) |

`unsigning_until = "2000-01-01"` is the convention for "unsigning never allowed".

### Management (board + committees)

Route requires `member`; handler calls `can_manage_event`:

- `admin` or `bestuur` → may manage any event.
- Committee members → may manage only events whose `committee_tag` matches
  one of their role permissions.

Reassigning `committee_tag` additionally requires permission on the **new**
tag.

| Method | Path | Permission | Body |
|---|---|---|---|
| POST | `/manage/events/add/` | `member` + handler check | `{title, unsigning_until, committee_tag?, description?}` |
| POST | `/manage/events/update/` | `member` + handler check | `{event_id, ...partial}` |
| POST | `/manage/events/delete/` | `member` + handler check | `{event_id}` (cascades event_signups) |

## Trainings

### Member view & signup

| Method | Path | Permission | Body |
|---|---|---|---|
| GET | `/members/trainings/` | `member` | not-deleted, sorted by date |
| GET | `/members/trainings/disciplines/` | `member` | — |
| POST | `/members/trainings/signups/` | `member` | `{training_id}` |
| GET | `/members/trainings/my_signups/` | `member` | — |
| POST | `/members/trainings/signup/` | `member` | `{training_id, discipline_id}` (idempotent; resurrects an `unsigned=true` row) |
| POST | `/members/trainings/unsign_self/` | `member` | `{signup_id}` (own signups only) |
| POST | `/members/trainings/resign_self/` | `member` | `{signup_id}` (own signups only) |

The signups response includes a resolved `display_name` for each row;
proeftrainer slots (`user_id = "-1"`) display as `"Proeftrainer"`.

### Trainer management

| Method | Path | Permission | Body |
|---|---|---|---|
| POST | `/admin/trainings/upload_csv/` | `trainers` | Raw CSV: `date,dik_trainer,cursief_trainer` (upsert by date; no deletes) |
| POST | `/admin/trainings/update/` | `trainers` | `{training_id, dik_trainer?, cursief_trainer?, cancelled?, deleted?, announcement?}` |
| POST | `/admin/trainings/delete/` | `trainers` | `{training_id}` (hard delete — use `update` with `deleted=true` for soft) |
| POST | `/admin/trainings/set_signup_unsigned/` | `trainers` | `{signup_id, unsigned}` |
| POST | `/admin/trainings/disciplines/upsert/` | `trainers` | `{name, trainer}` (idempotent `get_or_create`) |
| POST | `/admin/trainings/disciplines/delete/` | `trainers` | `{discipline_id}` |

### Board (proeftraining slots)

| Method | Path | Permission | Body |
|---|---|---|---|
| POST | `/admin/trainings/proeftraining/set/` | `bestuur` | `{training_id, discipline_id, count}` — replaces all `user_id="-1"` rows for that pair with `count` fresh ones |

## Permission summary

| Role tag | Used for |
|---|---|
| `member` | All logged-in-user routes; also the base gate for `/manage/events/*` (handler does the fine check). |
| `admin` | Files and focus management. |
| `bestuur` (board) | Proeftraining slot management; special-cased in `can_manage_event`. |
| `trainers` | Training schedule, disciplines, signup flag flipping. |
| `focus`, `sax`, `comcom`, ... | Committee tags used by the event handler to match `event.committee_tag`. |

## Not yet implemented

- **File bytes.** Only metadata is persisted. Upload/download need a storage
  decision (disk directory + new setting, object store, static hosting).
- **Event notifications.** The `events` row has no `notify_on_save`/text
  field; when the notifications table lands, hook it into
  `add_event_handler` / `update_event_handler`.
