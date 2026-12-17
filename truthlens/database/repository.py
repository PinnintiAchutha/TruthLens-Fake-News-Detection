"""Generic Repository Pattern & Pagination helpers over SQLAlchemy 2.0."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from truthlens.database.extensions import Base, db


@dataclass(frozen=True, slots=True)
class PageResult[ModelT: Base]:
    """Consistent pagination slice returned by repository queries."""

    items: list[ModelT]
    page: int
    per_page: int
    total: int

    @property
    def pages(self) -> int:
        if self.per_page <= 0:
            return 1
        return max(1, (self.total + self.per_page - 1) // self.per_page)

    @property
    def has_prev(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.pages


class BaseRepository[ModelT: Base]:
    """Base CRUD & query repository encapsulating SQLAlchemy session access."""

    def __init__(self, model: type[ModelT], session: Session | None = None) -> None:
        self.model = model
        self._session = session

    @property
    def session(self) -> Session:
        return self._session if self._session is not None else db.session

    def get(self, entity_id: int) -> ModelT | None:
        return self.session.get(self.model, entity_id)

    def list_all(self, *, order_by: Any = None, limit: int | None = None) -> list[ModelT]:
        stmt = select(self.model)
        if order_by is not None:
            stmt = stmt.order_by(order_by)
        if limit is not None:
            stmt = stmt.limit(limit)
        return list(self.session.scalars(stmt).all())

    def count(self) -> int:
        stmt = select(func.count()).select_from(self.model)
        return int(self.session.scalar(stmt) or 0)

    def paginate(
        self,
        stmt: Any,
        *,
        page: int = 1,
        per_page: int = 20,
    ) -> PageResult[ModelT]:
        safe_page = max(1, page)
        safe_per_page = max(1, min(per_page, 100))
        count_stmt = select(func.count()).select_from(stmt.order_by(None).subquery())
        total = int(self.session.scalar(count_stmt) or 0)
        paged_stmt = stmt.offset((safe_page - 1) * safe_per_page).limit(safe_per_page)
        items = list(self.session.scalars(paged_stmt).all())
        return PageResult(items=items, page=safe_page, per_page=safe_per_page, total=total)

    def add(self, entity: ModelT, *, commit: bool = True) -> ModelT:
        self.session.add(entity)
        if commit:
            self.session.commit()
        else:
            self.session.flush()
        return entity

    def delete(self, entity: ModelT, *, commit: bool = True) -> None:
        self.session.delete(entity)
        if commit:
            self.session.commit()
        else:
            self.session.flush()

    def commit(self) -> None:
        self.session.commit()

    def rollback(self) -> None:
        self.session.rollback()
