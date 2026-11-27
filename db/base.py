"""Declarative base and shared naming conventions.

Constraint/index names are declared explicitly so the ORM metadata matches the
Phase 1 baseline SQL byte-for-byte where names are concerned. That lets
``alembic check`` stay quiet on a stamped, live database.
"""

from __future__ import annotations

from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "%(table_name)s_%(column_0_name)s_key",
    "ck": "%(constraint_name)s",
    "fk": "%(table_name)s_%(column_0_name)s_fkey",
    "pk": "%(table_name)s_pkey",
}


class Base(DeclarativeBase):
    """Base class for all compliance-schema models.

    Tables are intentionally unqualified. Every application/migration role has
    ``search_path=compliance,public`` set at the role level, so an accidental
    cross-schema write is not possible through settings alone.
    """

    metadata = MetaData(naming_convention=NAMING_CONVENTION)
