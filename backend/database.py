from sqlalchemy import create_engine, Column, String, Text, DateTime
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import datetime
import uuid
import json

DATABASE_URL = "sqlite:///./scanner.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class ScanSession(Base):
    __tablename__ = "scan_sessions"

    id = Column(String, primary_key=True, index=True)
    target_url = Column(String, index=True)
    scan_data = Column(Text) # Storing JSON as text
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

Base.metadata.create_all(bind=engine)

def create_scan_session(target_url: str, scan_data: dict) -> str:
    session_id = str(uuid.uuid4())
    db = SessionLocal()
    db_session = ScanSession(
        id=session_id, 
        target_url=target_url, 
        scan_data=json.dumps(scan_data)
    )
    db.add(db_session)
    db.commit()
    db.refresh(db_session)
    db.close()
    return session_id

def get_scan_session(session_id: str):
    db = SessionLocal()
    db_session = db.query(ScanSession).filter(ScanSession.id == session_id).first()
    db.close()
    if db_session:
        return {
            "id": db_session.id,
            "target_url": db_session.target_url,
            "scan_data": json.loads(db_session.scan_data),
            "created_at": db_session.created_at
        }
    return None
