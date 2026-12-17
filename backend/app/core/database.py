"""SQLite database manager (WAL mode) and flow prediction repository helpers."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, delete, event, func, or_, select, text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.inference.predictor import InferenceResult
from backend.app.models.db_models import Base, FlowPredictionORM

logger = logging.getLogger("netprism.backend.database")


class DatabaseManager:
    """Manages SQLite engine, WAL pragmas, sessions, and clean Windows disposal."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.engine = create_engine(
            f"sqlite:///{self.db_path.as_posix()}",
            connect_args={"check_same_thread": False},
            future=True,
        )

        @event.listens_for(self.engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.close()

        self.SessionLocal = sessionmaker(
            bind=self.engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )

    def init_db(self) -> None:
        """Create database tables if they do not exist."""
        Base.metadata.create_all(bind=self.engine)

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        """Provide a transactional SQLAlchemy session scope."""
        session = self.SessionLocal()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_session(self) -> Session:
        """Return a new SQLAlchemy session (caller is responsible for closing)."""
        return self.SessionLocal()

    def ping(self) -> bool:
        """Verify database connectivity."""
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        except Exception as exc:
            logger.error("Database ping failed: %s", exc)
            return False

    def dispose(self) -> None:
        """Dispose connection pool so SQLite file handles are released cleanly."""
        self.engine.dispose()


def save_inference_result(session: Session, result: InferenceResult) -> FlowPredictionORM:
    """Persist an InferenceResult into the flow_predictions table."""
    payload = result.to_dict()
    record = FlowPredictionORM(
        flow_id=result.flow_id,
        src_ip=result.src_ip,
        dst_ip=result.dst_ip,
        src_port=result.src_port,
        dst_port=result.dst_port,
        protocol=result.protocol,
        start_time=result.start_time,
        end_time=result.end_time,
        packet_count=result.packet_count,
        total_bytes=result.total_bytes,
        anonymity_label=str(result.anonymity["label"]),
        anonymity_confidence=float(result.anonymity["confidence"]),
        behavior_label=str(result.behavior["label"]),
        behavior_confidence=float(result.behavior["confidence"]),
        is_anomaly=bool(result.anomaly["is_anomaly"]),
        anomaly_severity=str(result.anomaly["severity"]),
        anomaly_score=float(result.anomaly["anomaly_score"]),
        risk_score=float(result.anomaly["risk_score"]),
        alert_level=result.alert_level,
        alert_reasons_json=json.dumps(result.alert_reasons),
        inference_latency_ms=result.inference_latency_ms,
        predicted_at_utc=result.predicted_at_utc,
        payload_json=json.dumps(payload),
    )
    session.add(record)
    session.flush()
    return record


def query_flows(
    session: Session,
    limit: int = 50,
    offset: int = 0,
    alert_level: str | None = None,
    anonymity_label: str | None = None,
    behavior_label: str | None = None,
    protocol: str | None = None,
    search: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Query persisted flow predictions newest-first with filters and pagination."""
    conditions = []
    if alert_level:
        conditions.append(FlowPredictionORM.alert_level == alert_level)
    if anonymity_label:
        conditions.append(FlowPredictionORM.anonymity_label == anonymity_label)
    if behavior_label:
        conditions.append(FlowPredictionORM.behavior_label == behavior_label)
    if protocol:
        conditions.append(FlowPredictionORM.protocol == protocol.upper())
    if search:
        pattern = f"%{search.strip()}%"
        conditions.append(
            or_(
                FlowPredictionORM.flow_id.ilike(pattern),
                FlowPredictionORM.src_ip.ilike(pattern),
                FlowPredictionORM.dst_ip.ilike(pattern),
                FlowPredictionORM.anonymity_label.ilike(pattern),
                FlowPredictionORM.behavior_label.ilike(pattern),
            )
        )

    count_stmt = select(func.count(FlowPredictionORM.id))
    data_stmt = select(FlowPredictionORM.payload_json)
    if conditions:
        count_stmt = count_stmt.where(*conditions)
        data_stmt = data_stmt.where(*conditions)

    total = int(session.scalar(count_stmt) or 0)
    rows = session.scalars(
        data_stmt.order_by(FlowPredictionORM.id.desc()).offset(offset).limit(limit)
    ).all()

    items = [json.loads(payload_str) for payload_str in rows]
    return items, total


def query_alerts(
    session: Session,
    limit: int = 50,
    offset: int = 0,
    level: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Query suspicious/high alert predictions newest-first."""
    conditions = [FlowPredictionORM.alert_level.in_(["suspicious", "high"])]
    if level:
        conditions.append(FlowPredictionORM.alert_level == level)

    total = int(
        session.scalar(select(func.count(FlowPredictionORM.id)).where(*conditions)) or 0
    )
    rows = session.scalars(
        select(FlowPredictionORM.payload_json)
        .where(*conditions)
        .order_by(FlowPredictionORM.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    items = [json.loads(payload_str) for payload_str in rows]
    return items, total


def compute_dashboard_stats(session: Session) -> dict[str, Any]:
    """Compute aggregate dashboard KPIs and class distributions from SQLite."""
    agg_row = session.execute(
        select(
            func.count(FlowPredictionORM.id),
            func.coalesce(func.sum(FlowPredictionORM.total_bytes), 0.0),
            func.coalesce(func.avg(FlowPredictionORM.inference_latency_ms), 0.0),
        )
    ).one()

    total_flows = int(agg_row[0] or 0)
    total_bytes = float(agg_row[1] or 0.0)
    avg_latency = float(agg_row[2] or 0.0)

    alert_counts = {"normal": 0, "suspicious": 0, "high": 0}
    for lvl, cnt in session.execute(
        select(FlowPredictionORM.alert_level, func.count(FlowPredictionORM.id)).group_by(
            FlowPredictionORM.alert_level
        )
    ).all():
        alert_counts[str(lvl)] = int(cnt)

    anon_dist = {
        str(k): int(v)
        for k, v in session.execute(
            select(
                FlowPredictionORM.anonymity_label, func.count(FlowPredictionORM.id)
            ).group_by(FlowPredictionORM.anonymity_label)
        ).all()
    }

    behav_dist = {
        str(k): int(v)
        for k, v in session.execute(
            select(
                FlowPredictionORM.behavior_label, func.count(FlowPredictionORM.id)
            ).group_by(FlowPredictionORM.behavior_label)
        ).all()
    }

    proto_dist = {
        str(k): int(v)
        for k, v in session.execute(
            select(FlowPredictionORM.protocol, func.count(FlowPredictionORM.id)).group_by(
                FlowPredictionORM.protocol
            )
        ).all()
    }

    return {
        "total_flows": total_flows,
        "total_bytes": total_bytes,
        "avg_inference_latency_ms": avg_latency,
        "alert_counts": alert_counts,
        "anonymity_distribution": anon_dist,
        "behavior_distribution": behav_dist,
        "protocol_distribution": proto_dist,
    }


def clear_flows(session: Session) -> int:
    """Delete all rows from flow_predictions and return deleted row count."""
    result = session.execute(delete(FlowPredictionORM))
    return int(result.rowcount or 0)
