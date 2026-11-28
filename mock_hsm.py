import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.exceptions import InvalidSignature


class MockHSM:
    """
    模擬硬體安全模組 (HSM)：
    1. 私鑰永遠留在 __private_keys 內部隔離區，絕不提供匯出介面。
    2. 外部系統只能透過 key_id 請求簽章，並只能取得公鑰做驗證。
    """

    def __init__(self):
        self.__private_keys = {}

    def generate_key_pair(self, key_id: str) -> str:
        """在 HSM 內部產生 ECDSA 金鑰對，僅回傳 PEM 格式的公鑰"""
        if key_id in self.__private_keys:
            raise ValueError(f"Key ID '{key_id}' already exists in HSM.")

        # 產生私鑰並直接鎖進 HSM 內部
        private_key = ec.generate_private_key(ec.SECP256R1())
        self.__private_keys[key_id] = private_key

        # 萃取出公鑰回傳給外部系統（交給研發單位包進設備）
        public_key_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        print(f"[HSM] 金鑰對 '{key_id}' 已在安全邊界內產生（私鑰已鎖定，無法匯出）。")
        return public_key_pem.decode("utf-8")

    def sign_digest(self, key_id: str, digest: bytes) -> bytes:
        """接收外部算好的 SHA-256 Hash，在 HSM 內部完成簽章"""
        if key_id not in self.__private_keys:
            raise KeyError(f"Key ID '{key_id}' not found in HSM.")

        private_key = self.__private_keys[key_id]
        signature = private_key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
        print(f"[HSM] 已使用 '{key_id}' 完成摘要簽章。")
        return signature


# ================= 測試流程 =================
if __name__ == "__main__":
    hsm = MockHSM()

    # 1. KMS 請求 HSM 產生一把名為 'router-fw-key-2026' 的金鑰
    pub_key_pem = hsm.generate_key_pair("router-fw-key-2026")
    print("\n--- 取得的公鑰 (交給研發單位) ---")
    print(pub_key_pem)

    # 2. 模擬韌體檔案，先在外部計算 SHA-256 Hash
    firmware_data = b"Gemtek WiFi-7 Router Firmware v2.0.0"
    fw_digest = hashlib.sha256(firmware_data).digest()

    # 3. 將 Hash 送進 HSM 進行簽章（私鑰完全沒離開 HSM）
    signature = hsm.sign_digest("router-fw-key-2026", fw_digest)
    print(f"--- 產生的數位簽章 (Hex) ---\n{signature.hex()}\n")

    # === 模擬駭客中途竄改韌體（把 v2.0.0 改成 v2.0.1） ===
    # tampered_firmware = b"Gemtek WiFi-7 Router Firmware v2.0.1"
    # fw_digest = hashlib.sha256(tampered_firmware).digest()  # 設備端收到被改過的檔案，算出來的指紋變了！

    # 4. 模擬設備端使用公鑰驗證簽章
    public_key = serialization.load_pem_public_key(pub_key_pem.encode("utf-8"))
    try:
        public_key.verify(signature, fw_digest, ec.ECDSA(Prehashed(hashes.SHA256())))
        print("✅ 設備端驗章結果：Verified OK! 韌體安全可信。")
    except InvalidSignature:
        print("❌ 設備端驗章結果：Verification Failure!")
