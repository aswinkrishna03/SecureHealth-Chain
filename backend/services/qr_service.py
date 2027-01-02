import json
import os
from typing import Any, Dict


def generate_ehr_qr_code(record_data: Dict[str, Any], output_dir: str = None) -> str:
    """
    Generates a genuine scannable PNG QR code containing ONLY:
    - record_uuid
    - record_hash
    - blockchain_tx_hash
    No sensitive patient PHI (diagnosis, name, vitals) is embedded inside the QR image.
    """
    if output_dir is None:
        output_dir = os.path.join(os.path.dirname(__file__), "..", "static", "qrcodes")
    os.makedirs(output_dir, exist_ok=True)
    record_uuid = str(record_data.get("record_uuid", "record")).strip()
    file_path = os.path.join(output_dir, f"{record_uuid}.png")

    image = render_ehr_qr(record_data)
    image.save(file_path)
    return f"/static/qrcodes/{record_uuid}.png"


def render_ehr_qr(record_data):
    record_uuid = str(record_data.get("record_uuid", "record")).strip()
    qr_payload = {
        "record_uuid": record_uuid,
        "record_hash": record_data.get("record_hash"),
        "blockchain_tx_hash": record_data.get("blockchain_tx_hash"),
    }

    import qrcode
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=8,
        border=4,
    )
    qr.add_data(json.dumps(qr_payload, separators=(",", ":")))
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    return img
