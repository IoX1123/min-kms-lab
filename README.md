# Mini-KMS: Firmware Digital Signing & Key Management System

一個專為網通設備韌體安全發行（Firmware Signing）設計的輕量級金鑰管理系統（KMS）後端實作，展示 **HSM 安全隔離、非同步任務派送（Request Dispatcher）、金鑰生命週期控管與資安稽核（Audit Log）** 之核心架構。

## 系統架構與流程 (Architecture)

```text
[ CI/CD / 研發端 ] 
       │  POST /sign-async (帶入 Key ID 與韌體內容)
       ▼
[ FastAPI KMS Core ] ──(1. 驗證金鑰狀態 ACTIVE)──► [ SQLite / SQLAlchemy ]
       │                                              ├── keys (僅存公鑰與狀態)
       │  (2. 建立 PENDING 任務，立即回傳 task_id)      ├── signing_tasks (狀態追蹤/重試)
       ▼                                              └── audit_logs (不可竄改稽核紀錄)
[ Request Dispatcher (Background Worker) ]
       │  (3. 計算 SHA-256 Hash 並派送，含 Retry 容錯)
       ▼
[ MockHSM (安全隔離區) ]
       └── 使用內部鎖定之 ECDSA 私鑰進行 Prehashed 簽章（私鑰永不離開安全邊界）
```

## 核心技術亮點
* **私鑰安全隔離（HSM Simulation）**：模擬硬體安全模組運作原則，私鑰產生後即鎖定於私有記憶體空間，僅提供公鑰匯出與摘要簽章介面。
* **非同步簽章派送（Async Request Dispatcher）**：將耗時的簽章作業與 HTTP 請求解耦，支援任務進度查詢（`GET /tasks/{task_id}`）與針對硬體忙碌逾時的自動重試機制（Max Retries = 3）。
* **完整資安稽核與狀態機**：支援金鑰啟用（`ACTIVE`）與撤銷（`REVOKED`）控管，任何企圖使用已撤銷金鑰之簽章請求皆會被即時攔截（`403 Forbidden`）並寫入稽核日誌。

## 快速啟動 (Quick Start)

1. 安裝相依套件：
   ```bash
   pip install cryptography fastapi uvicorn sqlalchemy
   ```
2. 啟動 API 伺服器：
   ```bash
   uvicorn main:app --reload
   ```
3. 開啟瀏覽器前往 Swagger UI 進行互動測試：`http://127.0.0`
