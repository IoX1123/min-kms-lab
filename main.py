import base64
import hashlib
import random
import time
import uuid
from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import SessionLocal, KeyRecord, AuditLog, SigningTask, init_db
from mock_hsm import MockHSM

init_db()
app = FastAPI(title="Mini-KMS 金鑰管理與韌體簽章系統", version="2.0.0")
hsm = MockHSM()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class CreateKeyRequest(BaseModel):
    key_id: str


class SignRequest(BaseModel):
    key_id: str
    firmware_content: str


# ================= 背景任務 Worker（含重試機制） =================
def process_signing_task(task_id: str):
    """
    Request Dispatcher 背景工作函式：
    1. 獨立開啟一個資料庫 Session（因為在背景執行，不能共用 API 的 db 連線）
    2. 模擬 HSM 耗時運算與偶發忙碌，實作最多 3 次重試 (Retry)
    """
    db = SessionLocal()
    try:
        task = db.query(SigningTask).filter(SigningTask.task_id == task_id).first()
        if not task:
            return

        # 1. 更新狀態為「處理中」
        task.status = "PROCESSING"
        db.commit()

        max_retries = 3
        digest_bytes = bytes.fromhex(task.firmware_hash)

        for attempt in range(1, max_retries + 1):
            try:
                print(f"[Dispatcher] 任務 {task_id[:8]} 開始第 {attempt} 次嘗試呼叫 HSM...")
                time.sleep(2)  # 模擬大檔案與硬體簽章耗時 2 秒

                # 模擬 HSM 有 30% 機率發生短暫連線逾時（用來測試你的重試機制！）
                if random.random() < 0.3:
                    raise TimeoutError("HSM hardware busy / connection timeout")

                # 呼叫 HSM 完成簽章
                sig_bytes = hsm.sign_digest(task.key_id, digest_bytes)
                sig_b64 = base64.b64encode(sig_bytes).decode("utf-8")

                # 成功！更新任務狀態並寫入 Audit Log
                task.status = "COMPLETED"
                task.signature_base64 = sig_b64
                db.add(AuditLog(action="ASYNC_SIGN", key_id=task.key_id, status="SUCCESS", detail=f"Task {task_id[:8]} succeeded on attempt {attempt}"))
                db.commit()
                print(f"[Dispatcher] 任務 {task_id[:8]} 簽章成功！")
                return

            except Exception as e:
                task.retry_count = attempt
                task.error_message = str(e)
                db.commit()
                print(f"[Dispatcher] 任務 {task_id[:8]} 第 {attempt} 次失敗 ({e})，準備重試...")
                time.sleep(1)  # 退避等待 1 秒再重試

        # 若重試 3 次都失敗，標記為最終失敗
        task.status = "FAILED"
        db.add(AuditLog(action="ASYNC_SIGN", key_id=task.key_id, status="FAILED", detail=f"Task {task_id[:8]} failed after {max_retries} retries"))
        db.commit()
        print(f"[Dispatcher] 任務 {task_id[:8]} 已達最大重試次數，標記為 FAILED。")

    finally:
        db.close()


# ================= API 路由區 =================
@app.get("/")
def root():
    return {"message": "Mini-KMS v2.0 運作中，請前往 /docs 測試 API"}


@app.post("/keys")
def create_key(req: CreateKeyRequest, db: Session = Depends(get_db)):
    if db.query(KeyRecord).filter(KeyRecord.key_id == req.key_id).first():
        raise HTTPException(status_code=400, detail="Key ID already exists")

    pub_key_pem = hsm.generate_key_pair(req.key_id)
    db.add(KeyRecord(key_id=req.key_id, public_key=pub_key_pem, status="ACTIVE"))
    db.add(AuditLog(action="CREATE_KEY", key_id=req.key_id, status="SUCCESS", detail="Key generated in HSM"))
    db.commit()
    return {"message": "Key created", "key_id": req.key_id, "public_key": pub_key_pem}


@app.post("/keys/{key_id}/revoke")
def revoke_key(key_id: str, db: Session = Depends(get_db)):
    key_record = db.query(KeyRecord).filter(KeyRecord.key_id == key_id).first()
    if not key_record:
        raise HTTPException(status_code=404, detail="Key not found")

    key_record.status = "REVOKED"
    db.add(AuditLog(action="REVOKE_KEY", key_id=key_id, status="SUCCESS", detail="Key revoked"))
    db.commit()
    return {"message": f"Key '{key_id}' has been REVOKED."}


# --- 新增 API：非同步派送簽章任務 ---
@app.post("/sign-async")
def submit_signing_task(req: SignRequest, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    # 1. 檢查金鑰存在與狀態
    key_record = db.query(KeyRecord).filter(KeyRecord.key_id == req.key_id).first()
    if not key_record:
        raise HTTPException(status_code=404, detail="Key not found")
    if key_record.status != "ACTIVE":
        raise HTTPException(status_code=403, detail=f"Key is {key_record.status}, signing denied!")

    # 2. 計算 Hash 並建立 PENDING 任務紀錄
    task_id = str(uuid.uuid4())
    fw_hash_hex = hashlib.sha256(req.firmware_content.encode("utf-8")).hexdigest()

    new_task = SigningTask(
        task_id=task_id,
        key_id=req.key_id,
        firmware_hash=fw_hash_hex,
        status="PENDING",
    )
    db.add(new_task)
    db.commit()

    # 3. 派送給背景任務執行，API 立刻回傳 task_id 不阻塞！
    background_tasks.add_task(process_signing_task, task_id)

    return {"message": "Signing task submitted", "task_id": task_id, "status": "PENDING"}


# --- 新增 API：查詢簽章任務進度與結果 ---
@app.get("/tasks/{task_id}")
def get_task_status(task_id: str, db: Session = Depends(get_db)):
    task = db.query(SigningTask).filter(SigningTask.task_id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return task


@app.get("/audit-logs")
def get_audit_logs(db: Session = Depends(get_db)):
    return db.query(AuditLog).order_by(AuditLog.id.desc()).all()
