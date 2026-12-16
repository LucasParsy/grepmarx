"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Column, ForeignKey, Integer, Table
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import db

if TYPE_CHECKING:
    from app.analysis.models import Analysis

rule_to_supported_language_association_table = Table(
    "RuleToSupportedLanguageAssociation",
    db.metadata,
    Column("rule_id", Integer, ForeignKey("Rule.id")),
    Column("supported_language_id", Integer, ForeignKey("SupportedLanguage.id")),
)

rule_to_rule_pack_association_table = Table(
    "RuleToRulePackAssociation",
    db.metadata,
    Column("rule_id", Integer, ForeignKey("Rule.id")),
    Column("rule_pack_id", Integer, ForeignKey("RulePack.id")),
)

analysis_to_rule_pack_association_table = Table(
    "AnalysisToRulePackAssociation",
    db.metadata,
    Column("analysis_id", Integer, ForeignKey("Analysis.id")),
    Column("rule_pack_id", Integer, ForeignKey("RulePack.id")),
)

rule_pack_to_supported_language_association_table = Table(
    "RulePackToSupportedLanguageAssociation",
    db.metadata,
    Column("rule_pack_id", Integer, ForeignKey("RulePack.id")),
    Column("supported_language_id", Integer, ForeignKey("SupportedLanguage.id")),
)


class Rule(db.Model):
    __tablename__ = "Rule"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str | None]
    category: Mapped[str | None]
    severity: Mapped[str | None]
    likelihood: Mapped[str | None]
    impact: Mapped[str | None]
    confidence: Mapped[str | None]
    file_path: Mapped[str | None]
    cwe: Mapped[str | None]
    owasp: Mapped[str | None]
    repository_id: Mapped[int | None] = mapped_column(ForeignKey("RuleRepository.id"))
    repository: Mapped[RuleRepository | None] = relationship(back_populates="rules")
    languages: Mapped[list[SupportedLanguage]] = relationship(
        secondary=rule_to_supported_language_association_table, back_populates="rules"
    )
    rule_packs: Mapped[list[RulePack]] = relationship(
        secondary=rule_to_rule_pack_association_table, back_populates="rules"
    )


class RulePack(db.Model):
    __tablename__ = "RulePack"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str | None] = mapped_column(unique=True)
    description: Mapped[str | None]
    analyzes: Mapped[list[Analysis]] = relationship(
        secondary=analysis_to_rule_pack_association_table, back_populates="rule_packs"
    )
    languages: Mapped[list[SupportedLanguage]] = relationship(
        secondary=rule_pack_to_supported_language_association_table, back_populates="rule_packs"
    )
    rules: Mapped[list[Rule]] = relationship(
        secondary=rule_to_rule_pack_association_table, back_populates="rule_packs"
    )


class RuleRepository(db.Model):
    __tablename__ = "RuleRepository"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str | None] = mapped_column(unique=True)
    description: Mapped[str | None]
    uri: Mapped[str | None]
    last_update_on: Mapped[datetime | None]
    username: Mapped[str | None]
    token: Mapped[str | None]
    rules: Mapped[list[Rule]] = relationship(
        back_populates="repository", cascade="all, delete-orphan"
    )


class SupportedLanguage(db.Model):
    __tablename__ = "SupportedLanguage"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str | None] = mapped_column(unique=True)
    shortname: Mapped[str | None] = mapped_column(unique=True)
    extensions: Mapped[str | None]
    rule_packs: Mapped[list[RulePack]] = relationship(
        secondary=rule_pack_to_supported_language_association_table, back_populates="languages"
    )
    rules: Mapped[list[Rule]] = relationship(
        secondary=rule_to_supported_language_association_table, back_populates="languages"
    )
