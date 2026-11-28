"""Seed data, defined once (PLAN.md section 2.2). Everything here is synthetic.

The users are role-like placeholders (`alice`, `bob`, `admin`), not people. Their passwords arrive
with the brute-force class (P4); the SQLi class only needs names and roles.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Item:
    name: str
    price_cents: int
    hidden: bool = False


@dataclass(frozen=True, slots=True)
class SeedUser:
    username: str
    role: str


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
    # Rows the search must never return: the SQLi oracle looks for this marker.
    Item("Unreleased prototype [hidden]", 99900, hidden=True),
    Item("Staff discount voucher [hidden]", 100, hidden=True),
)
HIDDEN_MARKER = "[hidden]"

USERS: tuple[SeedUser, ...] = (
    SeedUser("alice", "customer"),
    SeedUser("bob", "customer"),
    SeedUser("admin", "administrator"),
)
ADMIN_ROLE = "administrator"
