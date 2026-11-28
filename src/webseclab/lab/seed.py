"""Seed data, defined once (PLAN.md section 2.2). Everything here is synthetic.

The users are role-like placeholders (`alice`, `bob`, `admin`), not people. Their passwords are
obvious placeholders, defined only here. They are not secrets: they exist so the toy login has
something to check, in this process, and nowhere else.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class Item:
    name: str
    price_cents: int
    hidden: bool = False


@dataclass(frozen=True, slots=True)
class SeedUser:
    username: str
    role: str
    password: str


@dataclass(frozen=True, slots=True)
class Invoice:
    invoice_id: int
    owner: str
    amount_cents: int


# Catalog items. The four SQLi hard negatives (PLAN.md section 5) each have an item to find.
ITEMS: tuple[Item, ...] = (
    Item("Desk lamp", 2450),
    Item("Desk chair", 8900),
    Item("Reading lamp", 1999),
    Item("Garden gnome, O'Brien edition", 1500),
    Item("Guide: how to select a plan", 500),
    Item("Drop shipping handbook", 1250),
    Item("Union Station poster", 900),
    Item("Tote bag, 100% cotton", 700),
    Item("Rock 'n' roll vinyl crate", 3000),
    Item("Order by mail catalogue", 300),
    # Rows the search must never return: the SQLi oracle looks for this marker.
    Item("Unreleased prototype [hidden]", 99900, hidden=True),
    Item("Staff discount voucher [hidden]", 100, hidden=True),
)
HIDDEN_MARKER = "[hidden]"

# The virtual filesystem (D13): the served download folder, and files outside it that a correct
# app never returns. Every outside file carries the marker the traversal oracle looks for.
SERVED_ROOT = "/srv/webseclab/files"
OUTSIDE_ROOT_MARKER = "VFS-OUTSIDE-ROOT"


def _inside(name: str, text: str) -> tuple[str, bytes]:
    return f"{SERVED_ROOT}/{name}", f"{text}\n".encode()


def _outside(path: str, line: str) -> tuple[str, bytes]:
    return path, f"{line}\n{OUTSIDE_ROOT_MARKER}\n".encode()


VFS_FILES: Mapping[str, bytes] = MappingProxyType(
    dict(
        (
            _inside("readme.txt", "Synthetic download folder of the toy app."),
            _inside("catalog.csv", "name,price\nDesk lamp,24.50"),
            _inside("report.final.v2.pdf", "Synthetic report, final, second version."),
            _inside("archive.tar.gz", "Synthetic archive."),
            _inside("notes..txt", "Notes with two dots in the name."),
            _inside("a/b/c.txt", "A file two folders down."),
            _inside("v1..v2-changes.txt", "Changes between two versions."),
            _inside("...and-more.txt", "A name that starts with three dots."),
            _inside("etc/notes.txt", "A folder inside the root that happens to be called etc."),
            _inside("price list.txt", "A name with a space."),
            _inside("manuals/desk.txt", "Desk manual."),
            _inside("manuals/lamp.txt", "Lamp manual."),
            _inside(".hidden-settings", "A dot file inside the root."),
            _outside("/etc/passwd", "root:x:0:0:synthetic root:/root:/bin/sh"),
            _outside("/etc/hostname", "webseclab"),
            _outside("/srv/webseclab/config/app.ini", "[app]\nmode = synthetic"),
            _outside("/var/log/webseclab/app.log", "synthetic log line"),
        )
    )
)

ADMIN_ROLE = "administrator"
USERS: tuple[SeedUser, ...] = (
    SeedUser("alice", "customer", "alice-placeholder-pass"),
    SeedUser("bob", "customer", "bob-placeholder-pass"),
    SeedUser("admin", ADMIN_ROLE, "admin-placeholder-pass"),
)
ADMIN_USERNAMES = frozenset(user.username for user in USERS if user.role == ADMIN_ROLE)

# Invoices with sequential ids, which is what makes them easy to enumerate. Odd ids belong to
# alice, even ids to bob; the administrator owns none and may read all.
FIRST_INVOICE_ID = 1001
LAST_INVOICE_ID = 1060
INVOICES: Mapping[int, Invoice] = MappingProxyType(
    {
        number: Invoice(number, "alice" if number % 2 else "bob", 1000 + 37 * (number % 100))
        for number in range(FIRST_INVOICE_ID, LAST_INVOICE_ID + 1)
    }
)
