from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship
from .database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_code = Column(String(50), unique=True, index=True, nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, default="")
    severity = Column(String(20), default="medium")
    status = Column(String(20), default="open")
    created_at = Column(DateTime, default=utcnow)

    evidences = relationship("Evidence", back_populates="case", cascade="all, delete-orphan")
    events = relationship("TimelineEvent", back_populates="case", cascade="all, delete-orphan")
    findings = relationship("HuntFinding", back_populates="case", cascade="all, delete-orphan")
    custody_logs = relationship("CustodyLog", back_populates="case", cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidences"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    filename = Column(String(255), nullable=False)
    stored_path = Column(String(500), nullable=False)
    sha256_hash = Column(String(64), nullable=False)
    collector_id = Column(String(100), default="unknown-agent")
    collected_at = Column(DateTime, default=utcnow)

    case = relationship("Case", back_populates="evidences")


class TimelineEvent(Base):
    __tablename__ = "timeline_events"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    timestamp = Column(String(64), nullable=False)
    host = Column(String(120), default="unknown-host")
    source = Column(String(50), nullable=False)
    summary = Column(Text, nullable=False)
    flagged = Column(Boolean, default=False)

    case = relationship("Case", back_populates="events")


class HuntFinding(Base):
    __tablename__ = "hunt_findings"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    timestamp = Column(String(64), nullable=False)
    host = Column(String(120), default="unknown-host")
    rule_name = Column(String(150), nullable=False)
    severity = Column(String(20), default="high")
    reason = Column(Text, nullable=False)

    case = relationship("Case", back_populates="findings")


class CustodyLog(Base):
    __tablename__ = "custody_logs"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    actor = Column(String(120), nullable=False)
    action = Column(String(100), nullable=False)
    details = Column(Text, default="")
    created_at = Column(DateTime, default=utcnow)

    case = relationship("Case", back_populates="custody_logs")