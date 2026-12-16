"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

from sqlalchemy.orm import Mapped, mapped_column

from app import db


class LdapConfiguration(db.Model):
    __tablename__ = "LdapConfiguration"

    id: Mapped[int] = mapped_column(primary_key=True)
    ldap_activated: Mapped[bool]
    server_host: Mapped[str | None]
    server_port: Mapped[int | None]
    use_tls: Mapped[bool | None]
    cacert_path: Mapped[str | None]
    users_approval: Mapped[bool | None]
    bind_dn: Mapped[str | None]
    bind_password: Mapped[str | None]
    base_dn: Mapped[str | None]
    users_dn: Mapped[str | None]
    groups_dn: Mapped[str | None]
    user_rdn_attr: Mapped[str | None]
    user_login_attr: Mapped[str | None]
    user_object_filter: Mapped[str | None]
    group_object_filter: Mapped[str | None]
