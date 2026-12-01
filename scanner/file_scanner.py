
import os
from pathlib import Path

import pymupdf
from docx import Document
from openpyxl import load_workbook
from pptx import Presentation
import pytesseract
from PIL import Image, ImageOps


# ==========================================
# TESSERACT OCR CONFIGURATION
# WINDOWS AND LINUX COMPATIBLE
# ==========================================

if os.environ.get("TESSERACT_CMD"):

    pytesseract.pytesseract.tesseract_cmd = (
        os.environ["TESSERACT_CMD"]
    )

elif os.name == "nt":

    windows_path = (
        r"C:\Program Files\Tesseract-OCR\tesseract.exe"
    )

    if Path(windows_path).is_file():

        pytesseract.pytesseract.tesseract_cmd = (
            windows_path
        )

else:

    pytesseract.pytesseract.tesseract_cmd = "tesseract"


# ==========================================
# IMPORT DETECTION ENGINES
# ==========================================

from scanner.secret_detector import detect_secrets
from scanner.entropy_analyzer import analyze_entropy
from scanner.pii_detector import detect_pii

from security.risk_analyzer import analyze_risks

from scanner.metadata_scanner import (
    scan_metadata,
    scan_image_metadata
)

from security.masking import mask_value


# ==========================================
# LEAKLENS - FILE SCANNING ENGINE
# ==========================================

SUPPORTED_TEXT_FILES = {

    # Existing formats
    ".py", ".txt", ".env",
    ".json", ".yaml", ".yml",
    ".js", ".html", ".css",
    ".csv", ".ini", ".cfg",
    ".xml", ".md", ".sql",
    ".sh", ".ps1", ".toml",

    # Programming languages
    ".c", ".h",
    ".cpp", ".hpp", ".cc",
    ".java",
    ".ts", ".tsx", ".jsx",
    ".php",
    ".cs",
    ".rb",
    ".go",
    ".rs",
    ".kt",
    ".swift",
    ".dart",
    ".lua",
    ".r",

    # Scripts and configuration
    ".bat", ".cmd", ".bash",
    ".log", ".conf", ".config",
    ".properties", ".gradle"
}


SUPPORTED_DOCUMENTS = {
    ".pdf", ".docx", ".xlsx", ".pptx"
}


SUPPORTED_IMAGES = {
    ".png", ".jpg", ".jpeg",
    ".bmp", ".tiff", ".tif", ".webp"
}


MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB


IGNORED_DIRECTORIES = {
    ".git", "venv", ".venv",
    "__pycache__", "node_modules"
}


# ==========================================
# REMOVE DUPLICATE FINDINGS
# ==========================================

def remove_duplicate_findings(findings):

    unique_findings = {}

    for finding in findings:

        key = (
            finding["file"],
            finding["line"],
            finding["masked_value"],
            finding.get("metadata_field")
        )

        if key not in unique_findings:

            unique_findings[key] = finding

        else:

            existing = unique_findings[key]

            # Prefer specific detections over
            # generic entropy warnings.

            if (
                existing["type"]
                == "Suspicious High-Entropy String"

                and finding["type"]
                != "Suspicious High-Entropy String"
            ):

                unique_findings[key] = finding

    return list(unique_findings.values())


# ==========================================
# IMAGE TEXT EXTRACTION USING OCR
# ==========================================

def extract_image_text(file_path):

    """Extract readable text from images using OCR."""

    with Image.open(file_path) as image:

        if image.width * image.height > 25000000:

            raise ValueError(
                "Image dimensions too large"
            )

        image = ImageOps.exif_transpose(image)

        # Convert image to grayscale
        image = image.convert("L")

        # Improve image contrast
        image = ImageOps.autocontrast(image)

        # Extract text using Tesseract OCR
        text = pytesseract.image_to_string(
            image,
            lang="eng",
            config="--psm 6",
            timeout=30
        )

        return text


# ==========================================
# PDF TEXT EXTRACTION WITH OCR SUPPORT
# ==========================================

def extract_pdf_text_with_ocr(file_path):

    """Extract text from normal and scanned PDFs."""

    extracted_text = []

    with pymupdf.open(str(file_path)) as document:

        if document.is_encrypted:

            raise ValueError(
                "Encrypted PDF is not supported"
            )

        if len(document) > 50:

            raise ValueError(
                "PDF exceeds 50-page limit"
            )

        for page_number, page in enumerate(document):

            # Extract normal embedded text
            page_text = page.get_text("text")

            # Use OCR if page has very little text
            if len(page_text.strip()) < 30:

                print(
                    f"Running OCR on PDF page "
                    f"{page_number + 1}"
                )

                # Limit rendered image dimensions
                zoom = min(
                    2.5,
                    4000 / max(
                        page.rect.width,
                        page.rect.height
                    )
                )

                pixmap = page.get_pixmap(
                    matrix=pymupdf.Matrix(
                        zoom, zoom
                    ),
                    colorspace=pymupdf.csRGB,
                    alpha=False
                )

                image = Image.frombytes(
                    "RGB",
                    (
                        pixmap.width,
                        pixmap.height
                    ),
                    pixmap.samples
                )

                image = image.convert("L")

                image = ImageOps.autocontrast(
                    image
                )

                ocr_text = pytesseract.image_to_string(
                    image,
                    lang="eng",
                    config="--psm 6",
                    timeout=30
                )

                if ocr_text.strip():

                    page_text = ocr_text

            extracted_text.append(page_text)

    return "\n\n".join(extracted_text)


# ==========================================
# UNIVERSAL FILE CONTENT EXTRACTION
# ==========================================

def extract_file_content(file_path):

    """Extract readable text from supported files."""

    path = Path(file_path)

    extension = path.suffix.lower()

    # ======================================
    # TEXT AND SOURCE CODE
    # ======================================

    if extension in SUPPORTED_TEXT_FILES:

        return path.read_text(
            encoding="utf-8",
            errors="replace"
        )

    # ======================================
    # PDF DOCUMENT WITH OCR
    # ======================================

    elif extension == ".pdf":

        return extract_pdf_text_with_ocr(path)

    # ======================================
    # WORD DOCUMENT
    # ======================================

    elif extension == ".docx":

        document = Document(str(path))

        return "\n".join(
            paragraph.text
            for paragraph in document.paragraphs
        )

    # ======================================
    # EXCEL SPREADSHEET
    # ======================================

    elif extension == ".xlsx":

        workbook = load_workbook(
            str(path),
            read_only=True,
            data_only=False
        )

        text = []

        try:

            for sheet in workbook.worksheets:

                for row in sheet.iter_rows(
                    values_only=True
                ):

                    values = [
                        str(cell)
                        for cell in row
                        if cell is not None
                    ]

                    text.append(
                        " ".join(values)
                    )

                    # Support key-value spreadsheet rows
                    if len(values) == 2:

                        text.append(
                            f'{values[0]} = "{values[1]}"'
                        )

        finally:

            workbook.close()

        return "\n".join(text)

    # ======================================
    # POWERPOINT PRESENTATION
    # ======================================

    elif extension == ".pptx":

        presentation = Presentation(str(path))

        text = []

        def extract_shapes(shapes):

            for shape in shapes:

                if shape.has_text_frame:

                    text.append(shape.text)

                if shape.has_table:

                    for row in shape.table.rows:

                        text.append(
                            " ".join(
                                cell.text
                                for cell in row.cells
                            )
                        )

                if hasattr(shape, "shapes"):

                    extract_shapes(shape.shapes)

        for slide in presentation.slides:

            extract_shapes(slide.shapes)

        return "\n".join(text)

    # ======================================
    # IMAGE SCANNING USING OCR
    # ======================================

    elif extension in SUPPORTED_IMAGES:

        return extract_image_text(path)

    return None


# ==========================================
# MAIN FILE SCANNING FUNCTION
# ==========================================

def scan_file(file_path):

    """Scan a file using all four detection engines."""

    path = Path(file_path)

    # Check whether file exists
    if not path.is_file():

        print(f"File not found: {path}")

        return []

    # Check supported file extensions
    if path.suffix.lower() not in (

        SUPPORTED_TEXT_FILES |
        SUPPORTED_DOCUMENTS |
        SUPPORTED_IMAGES

    ):

        return []

    # Check maximum file size
    if path.stat().st_size > MAX_FILE_SIZE:

        print(
            f"Skipped (file too large): "
            f"{path.name}"
        )

        return []

    try:

        # Extract file content
        content = extract_file_content(path) or ""

        if path.suffix.lower() in SUPPORTED_IMAGES:

            print(
                "OCR extracted characters:",
                len(content)
            )

        # ==================================
        # ENGINE 1: SECRET DETECTION
        # ==================================

        secret_findings = detect_secrets(
            content,
            file_path=str(path)
        )

        # ==================================
        # ENGINE 2: ENTROPY ANALYSIS
        # ==================================

        entropy_findings = analyze_entropy(
            content,
            file_path=str(path)
        )

        # ==================================
        # ENGINE 3: METADATA ANALYSIS
        # ==================================

        metadata_findings = []

        raw_metadata = []

        if path.suffix.lower() in SUPPORTED_DOCUMENTS:

            raw_metadata = scan_metadata(path)

        elif path.suffix.lower() in SUPPORTED_IMAGES:

            raw_metadata = scan_image_metadata(path)

        for item in raw_metadata:

            metadata_findings.append({

                "type": item["type"],

                "severity": item["severity"],

                "file": str(path),

                "line": None,

                "masked_value": mask_value(
                    item["value"]
                ),

                "metadata_field": item["field"],

                "recommendation":
                    item["recommendation"]

            })

        # ==================================
        # ENGINE 4: PII DETECTION
        # ==================================

        pii_findings = detect_pii(
            content,
            file_path=str(path)
        )

        # ==================================
        # COMBINE ALL DETECTION ENGINES
        # ==================================

        all_findings = (

            secret_findings

            + entropy_findings

            + metadata_findings

            + pii_findings

        )

        # Remove duplicate findings
        all_findings = remove_duplicate_findings(
            all_findings
        )

        return all_findings

    except Exception as error:

        print(
            f"Error scanning {path.name}: "
            f"{error}"
        )

        return []


# ==========================================
# FOLDER AND PROJECT SCANNING
# ==========================================

def scan_folder(folder_path):

    """Scan a folder and generate a security report."""

    root = Path(folder_path)

    if not root.is_dir():

        print("Invalid folder path!")

        return []

    all_findings = []

    scanned_files = 0

    # Scan all supported files
    for current_root, directories, files in os.walk(root):

        directories[:] = [

            directory

            for directory in directories

            if directory.lower()
            not in IGNORED_DIRECTORIES

        ]

        for filename in files:

            file_path = Path(current_root) / filename

            # Check supported file formats
            if file_path.suffix.lower() not in (

                SUPPORTED_TEXT_FILES |
                SUPPORTED_DOCUMENTS |
                SUPPORTED_IMAGES

            ):

                continue

            scanned_files += 1

            findings = scan_file(file_path)

            all_findings.extend(findings)

    # ======================================
    # DISPLAY FILE SCANNING RESULTS
    # ======================================

    print(
        "\n========== LEAKLENS FILE SCAN =========="
    )

    print("Folder:", root.resolve())

    print("Files scanned:", scanned_files)

    print("Total findings:", len(all_findings))

    for finding in all_findings:

        print("\nType:", finding["type"])

        print("Severity:", finding["severity"])

        print("File:", finding["file"])

        print(
            "Line:",
            finding.get("line", "N/A")
        )

        print(
            "Detected:",
            finding.get("masked_value", "N/A")
        )

        print("-" * 40)

    # ======================================
    # RISK ANALYSIS
    # ======================================

    risk_report = analyze_risks(all_findings)

    print(
        "\n========== LEAKLENS SECURITY SUMMARY =========="
    )

    print(
        "Total Findings:",
        risk_report["total_findings"]
    )

    print("\nSeverity Analysis:")

    for severity, count in (
        risk_report["severity_count"].items()
    ):

        print(f"{severity}: {count}")

    print(
        "\nTotal Risk Points:",
        risk_report["total_score"]
    )

    print(
        "\nSecurity Risk Score:",
        risk_report["security_score"],
        "/ 100"
    )

    print(
        "\nOverall Risk Level:",
        risk_report["overall_risk"]
    )

    print(
        "=============================================="
    )

    return all_findings


# ==========================================
# TEST THE FILE SCANNER
# ==========================================

if __name__ == "__main__":

    folder = input(
        "Enter folder path to scan: "
    ).strip().strip('"')

    scan_folder(folder)
