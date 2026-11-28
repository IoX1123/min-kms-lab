from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker

# 1. 設定 SQLite 資料庫連線（執行後會自動在資料夾產生一個 kms.db 檔案）
SQLALCHEMY_DATABASE_URL = "sqlite:///./kms.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# 2. 定義資料表 1：金鑰資訊表 (只存公鑰與狀態，絕不存私鑰！)
class KeyRecord(Base):
    __tablename__ = "keys"

    id = Column(Integer, primary_key=True, index=True)
    key_id = Column(String, unique=True, index=True, nullable=False)  # 例如: router-fw-key-2026
    public_key = Column(Text, nullable=False)                         # 給研發的 PEM 公鑰
    status = Column(String, default="ACTIVE")                         # 狀態: ACTIVE 或 REVOKED
    created_at = Column(DateTime, default=datetime.utcnow)


# 3. 定義資料表 2：資安稽核日誌表 (Audit Log)
class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    action = Column(String, nullable=False)       # 動作: CREATE_KEY, SIGN, REVOKE_KEY
    key_id = Column(String, nullable=False)       # 操作的金鑰代號
    status = Column(String, nullable=False)       # 結果: SUCCESS 或 FAILED
    detail = Column(String, nullable=True)        # 備註或失敗原因
    timestamp = Column(DateTime, default=datetime.utcnow)

# 資料表 3：非同步簽章任務表 (Request Dispatcher 核心)
class SigningTask(Base):
    __tablename__ = "signing_tasks"

    task_id = Column(String, primary_key=True, index=True)  # UUID 任務編號
    key_id = Column(String, nullable=False)
    firmware_hash = Column(String, nullable=False)
    status = Column(String, default="PENDING")             # PENDING -> PROCESSING -> COMPLETED / FAILED
    retry_count = Column(Integer, default=0)                # 記錄重試了幾次
    signature_base64 = Column(Text, nullable=True)          # 成功後的簽章結果
    error_message = Column(Text, nullable=True)             # 失敗時的錯誤原因
    created_at = Column(DateTime, default=datetime.utcnow)

# 4. 自動建立資料表（如果還沒建立的話）
def init_db():
    Base.metadata.create_all(bind=engine)
