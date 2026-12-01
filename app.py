
from flask import (
    Flask, render_template, request,
    jsonify, send_file, Response
)

from pathlib import Path
from zipfile import ZipFile, BadZipFile
from secrets import compare_digest

import os
import uuid
import stat
import shutil

from scanner.file_scanner import (
    scan_file,
    SUPPORTED_TEXT_FILES,
    SUPPORTED_DOCUMENTS,
    SUPPORTED_IMAGES,
    MAX_FILE_SIZE
)

from werkzeug.utils import secure_filename
from scanner.git_history_scanner import scan_git_history
from scanner.report_generator import generate_pdf_report


# ==========================================
# LEAKLENS - FLASK APPLICATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"

UPLOAD_DIR.mkdir(exist_ok=True)

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024

IGNORED_DIRS = {
    ".venv", "venv", "__pycache__",
    "node_modules", ".idea"
}

SUPPORTED_EXTENSIONS = (
    SUPPORTED_TEXT_FILES |
    SUPPORTED_DOCUMENTS |
    SUPPORTED_IMAGES
)


# ==========================================
# LEAKLENS ACCESS PROTECTION
# ==========================================

@app.before_request
def protect_application():

    if (
        request.path == "/healthz"
        and request.method in ("GET", "HEAD")
    ):
        return None

    username = os.environ.get("LEAKLENS_USERNAME")
    password = os.environ.get("LEAKLENS_PASSWORD")

    # Allow local development without credentials
    if not username or not password:

        if (
            os.environ.get("RENDER") == "true"
            or username
            or password
        ):
            return Response(
                "Access protection is not configured.",
                status=503
            )

        return None

    auth = request.authorization

    if (
        auth
        and auth.type == "basic"
        and compare_digest(
            (auth.username or "").encode(),
            username.encode()
        )
        and compare_digest(
            (auth.password or "").encode(),
            password.encode()
        )
    ):
        return None

    return Response(
        "Authentication required.",
        status=401,
        headers={
            "WWW-Authenticate":
                'Basic realm="LeakLens", charset="UTF-8"'
        }
    )


# ==========================================
# RENDER HEALTH CHECK
# ==========================================

@app.route("/healthz")
def health_check():

    return Response(
        "OK",
        status=200,
        mimetype="text/plain"
    )


# ==========================================
# SAFE ZIP EXTRACTION
# ==========================================

def safe_extract_zip(zip_path, destination):

    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)

    with ZipFile(zip_path, "r") as archive:

        members = archive.infolist()

        if len(members) > 2000:
            raise ValueError("ZIP contains too many files.")

        total_size = sum(
            item.file_size for item in members
        )

        if total_size > 100 * 1024 * 1024:
            raise ValueError(
                "Extracted ZIP size exceeds 100 MB."
            )

        for item in members:

            name = item.filename.replace("\\", "/")
            parts = Path(name).parts

            if (
                not name
                or name.startswith("/")
                or ".." in parts
                or (parts and ":" in parts[0])
            ):
                raise ValueError(
                    "Unsafe ZIP file path detected."
                )

            if stat.S_ISLNK(item.external_attr >> 16):
                raise ValueError(
                    "ZIP symbolic links are not allowed."
                )

            target = (
                destination / Path(*parts)
            ).resolve()

            if os.path.commonpath(
                [str(destination), str(target)]
            ) != str(destination):

                raise ValueError(
                    "Unsafe ZIP extraction path."
                )

            if item.is_dir():

                target.mkdir(
                    parents=True,
                    exist_ok=True
                )

                continue

            target.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            with archive.open(item) as source:

                with open(target, "wb") as output:

                    while True:

                        chunk = source.read(
                            1024 * 1024
                        )

                        if not chunk:
                            break

                        output.write(chunk)


# ==========================================
# FIND GIT REPOSITORY
# ==========================================

def find_git_repository(root):

    for current, dirs, files in os.walk(root):

        dirs[:] = [
            directory for directory in dirs
            if directory not in IGNORED_DIRS
        ]

        if ".git" in dirs:
            return Path(current)

    return None


# ==========================================
# SECURITY RISK SUMMARY
# ==========================================

def calculate_risk(findings):

    severity_points = {
        "critical": 40,
        "high": 25,
        "medium": 15,
        "low": 5
    }

    severity_count = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    total_points = 0

    for finding in findings:

        severity = finding.get(
            "severity", "Low"
        ).lower()

        severity_count[severity.capitalize()] += 1

        total_points += severity_points.get(
            severity, 0
        )

    score = min(total_points, 100)

    if score >= 75:
        risk_level = "Critical"

    elif score >= 50:
        risk_level = "High"

    elif score >= 25:
        risk_level = "Medium"

    else:
        risk_level = "Low"

    return {
        "total_findings": len(findings),
        "severity_count": severity_count,
        "total_score": total_points,
        "security_score": score,
        "overall_risk": risk_level
    }


# ==========================================
# SCAN PROJECT DIRECTORY
# ==========================================

def scan_project(root):

    findings = []
    scanned_files = 0

    for current, dirs, files in os.walk(root):

        dirs[:] = [
            directory for directory in dirs
            if directory not in IGNORED_DIRS
            and directory != ".git"
        ]

        for filename in files:

            file_path = Path(current) / filename

            if (
                file_path.suffix.lower()
                not in SUPPORTED_EXTENSIONS
            ):
                continue

            try:

                if file_path.stat().st_size > MAX_FILE_SIZE:
                    continue

                scanned_files += 1

                results = scan_file(file_path)

                if results:
                    findings.extend(results)

            except Exception as error:

                print(
                    f"Could not scan {filename}: {error}"
                )

    return findings, scanned_files


# ==========================================
# DASHBOARD HOME
# ==========================================

@app.route("/")
def index():

    return render_template("index.html")


# ==========================================
# SCAN API
# ==========================================

@app.route("/scan", methods=["POST"])
def start_scan():

    job_id = str(uuid.uuid4())
    job_folder = UPLOAD_DIR / job_id

    job_folder.mkdir(parents=True)

    try:

        uploaded_files = request.files.getlist(
            "project_zip"
        )

        if not uploaded_files:

            return jsonify({
                "error": "Please select at least one file."
            }), 400

        if len(uploaded_files) > 20:

            return jsonify({
                "error": "Maximum 20 files allowed."
            }), 400

        all_findings = []
        scanned_files = 0
        total_git_findings = 0
        git_history_scanned = False
        total_size = 0

        for index, uploaded_file in enumerate(
            uploaded_files
        ):

            original_name = uploaded_file.filename

            if not original_name:

                return jsonify({
                    "error": "Invalid filename."
                }), 400

            filename = secure_filename(original_name)

            extension = Path(
                original_name
            ).suffix.lower()

            if original_name.lower() == ".env":

                extension = ".env"
                filename = "config.env"

            if extension not in (
                SUPPORTED_EXTENSIONS | {".zip"}
            ):

                return jsonify({
                    "error":
                        "Unsupported file: " + original_name
                }), 400

            if not filename:

                return jsonify({
                    "error": "Invalid filename."
                }), 400

            # Separate folder for every uploaded file

            file_folder = job_folder / str(index)

            file_folder.mkdir()

            file_path = file_folder / filename

            uploaded_file.save(file_path)

            file_size = file_path.stat().st_size

            total_size += file_size

            if total_size > 25 * 1024 * 1024:

                return jsonify({
                    "error": "Total upload exceeds 25 MB."
                }), 400

            findings = []
            git_findings = []

            # ==========================================
            # ZIP PROJECT SCANNING
            # ==========================================

            if extension == ".zip":

                extracted_path = (
                    file_folder / "extracted"
                )

                safe_extract_zip(
                    file_path,
                    extracted_path
                )

                findings, count = scan_project(
                    extracted_path
                )

                scanned_files += count

                git_repository = find_git_repository(
                    extracted_path
                )

                if git_repository:

                    git_history_scanned = True

                    git_findings = scan_git_history(
                        git_repository
                    )

                    total_git_findings += len(
                        git_findings
                    )

                # Preserve relative project paths

                for finding in findings:

                    location = finding.get("file")

                    if location:

                        path = Path(location)

                        try:

                            relative = path.relative_to(
                                extracted_path
                            ).as_posix()

                        except ValueError:

                            relative = path.name

                        finding["file"] = (
                            filename + "/" + relative
                        )

                for finding in git_findings:

                    location = finding.get("file", "")

                    finding["file"] = (
                        filename + "/" +
                        Path(location).name
                    )

            # ==========================================
            # INDIVIDUAL FILE SCANNING
            # ==========================================

            else:

                if file_size > MAX_FILE_SIZE:

                    return jsonify({
                        "error":
                            "File exceeds 5 MB: " + filename
                    }), 400

                findings = scan_file(file_path)

                scanned_files += 1

                for finding in findings:

                    finding["file"] = original_name

            all_findings.extend(findings)

            all_findings.extend(git_findings)

        # ==========================================
        # COMBINED SECURITY REPORT
        # ==========================================

        report = calculate_risk(all_findings)

        response = jsonify({

            "success": True,

            "scanned_files": scanned_files,

            "git_history_scanned": git_history_scanned,

            "git_findings": total_git_findings,

            "findings": all_findings,

            "report": report

        })

        response.headers["Cache-Control"] = "no-store"

        return response

    except (BadZipFile, ValueError):

        return jsonify({
            "error": "Invalid or unsafe file."
        }), 400

    except Exception as error:

        print("Scanning error:", error)

        return jsonify({
            "error": "Scanning failed. Check the terminal."
        }), 500

    finally:

        shutil.rmtree(
            job_folder,
            ignore_errors=True
        )


# ==========================================
# DOWNLOAD PDF SECURITY REPORT
# ==========================================

@app.route("/download-report", methods=["POST"])
def download_report():

    try:

        scan_data = request.get_json(silent=True)

        if not isinstance(scan_data, dict):

            return jsonify({
                "success": False,
                "error": "No valid scan data provided"
            }), 400

        if not isinstance(
            scan_data.get("findings"), list
        ):

            return jsonify({
                "success": False,
                "error": "Invalid security findings"
            }), 400

        pdf_buffer = generate_pdf_report(scan_data)

        response = send_file(

            pdf_buffer,

            mimetype="application/pdf",

            as_attachment=True,

            download_name="LeakLens_Security_Report.pdf"

        )

        response.headers["Cache-Control"] = "no-store"

        return response

    except Exception as error:

        print(
            f"PDF report generation error: {error}"
        )

        return jsonify({
            "success": False,
            "error": "Failed to generate PDF report"
        }), 500


# ==========================================
# RUN APPLICATION
# LOCAL AND CLOUD COMPATIBLE
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
