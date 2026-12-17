"""SQLAlchemy 2.0 ORM models for persisted flow predictions."""

from __future__ import annotations

from sqlalchemy import Boolean, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


class FlowPredictionORM(Base):
    """Persisted multi-model prediction and telemetry for a single network flow."""

    __tablename__ = "flow_predictions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    flow_id: Mapped[str] = mapped_column(String(255), index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    src_port: Mapped[int] = mapped_column(Integer)
    dst_port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(16), index=True)
    start_time: Mapped[float] = mapped_column(Float)
    end_time: Mapped[float] = mapped_column(Float)
    packet_count: Mapped[int] = mapped_column(Integer)
    total_bytes: Mapped[float] = mapped_column(Float)

    anonymity_label: Mapped[str] = mapped_column(String(64), index=True)
    anonymity_confidence: Mapped[float] = mapped_column(Float)
    behavior_label: Mapped[str] = mapped_column(String(64), index=True)
    behavior_confidence: Mapped[float] = mapped_column(Float)

    is_anomaly: Mapped[bool] = mapped_column(Boolean, index=True)
    anomaly_severity: Mapped[str] = mapped_column(String(32))
    anomaly_score: Mapped[float] = mapped_column(Float)
    risk_score: Mapped[float] = mapped_column(Float)

    alert_level: Mapped[str] = mapped_column(String(32), index=True)
    alert_reasons_json: Mapped[str] = mapped_column(Text)

    inference_latency_ms: Mapped[float] = mapped_column(Float)
    predicted_at_utc: Mapped[str] = mapped_column(String(64), index=True)
    payload_json: Mapped[str] = mapped_column(Text)
