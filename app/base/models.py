"""
Copyright (c) 2019 - present AppSeed.us
Copyright (c) 2021 - present Orange Cyberdefense
"""

from typing import TYPE_CHECKING, Any

from flask import Request
from flask_login import UserMixin
from sqlalchemy import Column, ForeignKey, Integer, LargeBinary, Table
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import db, login_manager
from app.base.util import hash_pass
from app.constants import AUTH_LOCAL, ROLE_USER

if TYPE_CHECKING:
    from app.projects.models import Project

team_members_association = Table(
    "team_members",
    db.metadata,
    Column("team_id", Integer, ForeignKey("Team.id", name="fk_team_members_team_id")),
    Column("user_id", Integer, ForeignKey("User.id", name="fk_team_members_user_id")),
)

team_projet_association = Table(
    "team_projets",
    db.metadata,
    Column("team_id", Integer, ForeignKey("Team.id", name="fk_team_projets_team_id")),
    Column("project_id", Integer, ForeignKey("Project.id", name="fk_team_projets_project_id")),
)


class User(db.Model, UserMixin):
    __tablename__ = "User"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str | None]
    first_name: Mapped[str | None]
    last_name: Mapped[str | None]
    role: Mapped[str | None] = mapped_column(default=ROLE_USER)
    local: Mapped[bool | None] = mapped_column(default=AUTH_LOCAL)
    email: Mapped[str | None] = mapped_column(unique=True)
    password: Mapped[bytes | None] = mapped_column(LargeBinary)
    dark_theme: Mapped[bool | None] = mapped_column(default=False)
    # Projects created by the user, and teams the user belongs to
    projects: Mapped[list[Project]] = relationship(back_populates="creator")
    teams: Mapped[list[Team]] = relationship(
        secondary=team_members_association, back_populates="members"
    )

    def __init__(self, **kwargs: Any) -> None:
        for property, value in kwargs.items():
            # depending on whether value is an iterable or not, we must
            # unpack it's value (when **kwargs is request.form, some values
            # will be a 1-element list)
            if hasattr(value, "__iter__") and not isinstance(value, str):
                # the ,= unpack of a singleton fails PEP8 (travis flake8 test)
                value = value[0]

            if property == "password":
                value = hash_pass(value)  # we need bytes here (not plain str)

            setattr(self, property, value)

    def __repr__(self) -> str:
        return f"<User(username={self.username})>"


class Team(db.Model):
    __tablename__ = "Team"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str | None]
    creator: Mapped[str | None]
    user_id: Mapped[int | None] = mapped_column(ForeignKey("User.id"))
    members: Mapped[list[User]] = relationship(
        secondary=team_members_association, back_populates="teams"
    )
    projects: Mapped[list[Project]] = relationship(
        secondary=team_projet_association, back_populates="teams"
    )


@login_manager.user_loader
def user_loader(id: str) -> User | None:
    return User.query.filter_by(id=id).first()


@login_manager.request_loader
def request_loader(request: Request) -> User | None:
    username = request.form.get("username")
    user = User.query.filter_by(username=username).first()
    return user if user else None
