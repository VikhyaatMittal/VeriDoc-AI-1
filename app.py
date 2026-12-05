import base64
import os
import tempfile
import uuid
from datetime import datetime, timezone

import pymupdf
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename

from config import UPLOAD_FOLDER, MAX_CONTENT_LENGTH, allowed_file
from database import initialize_database
from models import (
    add_verification_history,
    get_verification_history,
)
from modules.hashing import calculate_hash
from modules.issuer import issue_document
from modules.verifier import verify_document

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GENERATED_FOLDER = os.path.join(BASE_DIR, "generated")

app = Flask(__name__)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(GENERATED_FOLDER, exist_ok=True)
initialize_database()


def _save_upload(upload, suffix):
    """Save an uploaded file under a random name; never trust its supplied name."""
    fd, path = tempfile.mkstemp(
        prefix=f"veridoc_{uuid.uuid4().hex}_",
        suffix=suffix,
        dir=app.config["UPLOAD_FOLDER"],
    )
    os.close(fd)
    upload.save(path)
    return path


def _is_valid_pdf(path):
    try:
        with pymupdf.open(path) as document:
            return document.is_pdf and document.page_count > 0
    except Exception:
        return False


def _issue_response(result):
    qr_path = result.get("qr_path")
    if not qr_path:
        raise RuntimeError("Issuer did not return a QR image path.")

    if not os.path.isabs(qr_path):
        qr_path = os.path.join(BASE_DIR, qr_path)

    with open(qr_path, "rb") as image_file:
        qr_data = base64.b64encode(image_file.read()).decode("ascii")

    issued_at = result.get("issued_at") or datetime.now(timezone.utc).isoformat()

    return {
        "doc_id": result["document_id"],
        "sha256": result["file_hash"],
        "issued_at": issued_at,
        "qr": f"data:image/png;base64,{qr_data}",
        "filename": result.get("filename"),
        "message": result.get("message", "Document issued successfully."),
    }


@app.route("/", methods=["GET"])
def home():
    # Serve the integrated single-file frontend from the project root.
    return index.html


@app.route("/issue", methods=["POST"])
@app.route("/api/issue", methods=["POST"])
def issue():
    # Accept the frontend's "file" field and the older backend's "document" field.
    uploaded = request.files.get("file") or request.files.get("document")
    if uploaded is None:
        return jsonify({"error": "Upload a PDF using the 'file' field."}), 400

    if not uploaded.filename:
        return jsonify({"error": "No file selected."}), 400

    if not allowed_file(uploaded.filename):
        return jsonify({"error": "Only PDF files are allowed."}), 400

    safe_name = secure_filename(uploaded.filename)
    if not safe_name:
        return jsonify({"error": "Invalid filename."}), 400

    saved_path = _save_upload(uploaded, ".pdf")
    try:
        if not _is_valid_pdf(saved_path):
            return jsonify({"error": "The uploaded file is not a valid, readable PDF."}), 400

        result = issue_document(saved_path, safe_name)
        return jsonify(_issue_response(result)), 201

    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except Exception:
        app.logger.exception("Document issuance failed")
        return jsonify({"error": "An unexpected error occurred while issuing the document."}), 500
    finally:
        if os.path.exists(saved_path):
            os.remove(saved_path)


@app.route("/verify", methods=["POST"])
@app.route("/api/verify", methods=["POST"])
def verify():
    # PDF field name matches the frontend contract. QR remains a separate upload.
    document_file = request.files.get("file") or request.files.get("document")
    qr_file = request.files.get("qr_code")

    if document_file is None or qr_file is None:
        return jsonify({
            "error": "Upload both the PDF ('file') and its QR image ('qr_code')."
        }), 400

    if not document_file.filename or not allowed_file(document_file.filename):
        return jsonify({"error": "Only PDF documents are allowed."}), 400

    if not qr_file.filename:
        return jsonify({"error": "Select the QR image."}), 400

    qr_extension = os.path.splitext(secure_filename(qr_file.filename))[1].lower()
    if qr_extension not in {".png", ".jpg", ".jpeg", ".bmp", ".webp"}:
        return jsonify({"error": "QR code must be a PNG, JPG, JPEG, BMP or WEBP image."}), 400

    document_path = _save_upload(document_file, ".pdf")
    qr_path = _save_upload(qr_file, qr_extension)

    try:
        if not _is_valid_pdf(document_path):
            return jsonify({"error": "The uploaded document is not a valid, readable PDF."}), 400

        result = verify_document(document_path, qr_path)
        actual_hash = calculate_hash(document_path)

        status_map = {
            "AUTHENTIC": "VERIFIED",
            "ALTERED": "TAMPERED",
            "CONTENT_MATCH_FILE_CHANGED": "TAMPERED",
            "INVALID": "UNKNOWN",
            "INCONCLUSIVE": "UNKNOWN",
        }
        frontend_status = status_map.get(result.get("status"), "UNKNOWN")

        semantic = result.get("semantic_analysis") or {}
        changes = semantic.get("changes") or []

        severity_map = {"HIGH": "Critical", "MEDIUM": "Medium", "LOW": "Low"}
        severities = [severity_map.get(str(change.get("severity", "")).upper(), "Low")
                      for change in changes]
        severity = (
            "Critical" if "Critical" in severities else
            "Medium" if "Medium" in severities else
            "Low" if "Low" in severities else
            "None" if frontend_status == "VERIFIED" else "Medium"
        )
        score_map = {"None": 0, "Low": 20, "Medium": 55, "Critical": 95}

        original_text = ""
        suspect_text = ""
        document_id = result.get("document_id") or "-"
        expected_hash = ""

        # The verifier has already checked the signed database record. Read
        # presentation fields from that same record for the frontend report.
        if document_id != "-":
            from models import get_document_by_id
            record = get_document_by_id(document_id)
            if record:
                original_text = record.get("extracted_text", "")
                expected_hash = record.get("file_hash", "")

        from modules.text_extractor import extract_text, extract_text_ocr
        suspect_text = extract_text(document_path)
        if not suspect_text:
            try:
                suspect_text = extract_text_ocr(document_path)
            except Exception:
                suspect_text = ""

        diffs = []
        for change in changes:
            diffs.append({
                "field": change.get("field", "Unspecified field"),
                "original": change.get("original", ""),
                "tampered": change.get("submitted", ""),
                "risk_level": severity_map.get(str(change.get("severity", "")).upper(), "Low"),
                "explanation": change.get("explanation", ""),
            })

        summary = result.get("message") or semantic.get("summary") or "Verification completed."
        if semantic.get("summary") and result.get("status") in {"ALTERED", "CONTENT_MATCH_FILE_CHANGED"}:
            summary = semantic["summary"]

        response = {
            "status": frontend_status,
            "doc_id": document_id,
            "sha256_expected": expected_hash,
            "sha256_actual": actual_hash,
            "severity": severity,
            "score": score_map[severity],
            "summary": summary,
            "original_text": original_text,
            "suspect_text": suspect_text,
            "diffs": diffs,
            "signature_valid": result.get("signature_valid", False),
            "hash_matches": result.get("hash_matches", False),
        }

        add_verification_history(
            filename=secure_filename(document_file.filename) or "uploaded.pdf",
            document_id=document_id,
            status=frontend_status,
            severity=severity,
            sha256_actual=actual_hash,
        )
        return jsonify(response), 200

    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except Exception:
        app.logger.exception("Document verification failed")
        return jsonify({"error": "An unexpected error occurred during verification."}), 500
    finally:
        for path in (document_path, qr_path):
            if os.path.exists(path):
                os.remove(path)


@app.route("/history", methods=["GET"])
def history():
    try:
        return jsonify(get_verification_history(limit=100)), 200
    except Exception:
        app.logger.exception("Could not retrieve verification history")
        return jsonify({"error": "Could not retrieve verification history."}), 500


if __name__ == "__main__":
    # Keep debug off by default. Enable it locally only while actively developing.
    app.run(host="127.0.0.1", port=5000, debug=False)
