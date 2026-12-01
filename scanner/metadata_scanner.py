
import pymupdf
from docx import Document
from pathlib import Path

from openpyxl import load_workbook
from pptx import Presentation

from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS


# ==========================================
# LEAKLENS - METADATA SCANNER
# ==========================================


def scan_image_metadata(file_path):
    """Detect sensitive EXIF metadata in images."""

    findings = []

    sensitive_fields = {
        "Make": "Low",
        "Model": "Low",
        "Software": "Low",
        "DateTime": "Low",
        "DateTimeOriginal": "Low",
        "Artist": "Low",
        "Copyright": "Low",
        "CameraOwnerName": "Medium",
        "BodySerialNumber": "Medium",
        "LensSerialNumber": "Medium"
    }

    with Image.open(file_path) as image:

        if image.width * image.height > 25000000:
            raise ValueError("Image dimensions too large")

        exif = image.getexif()

        if not exif:
            return []

        metadata = dict(exif)

        # Include fields stored in the EXIF subdirectory
        metadata.update(exif.get_ifd(34665))

        for tag_id, value in metadata.items():

            field = TAGS.get(tag_id, tag_id)

            if field in sensitive_fields and value:

                findings.append({
                    "type": "Exposed Image Metadata",
                    "severity": sensitive_fields[field],
                    "field": field,
                    "value": str(value),
                    "recommendation":
                        "Remove unnecessary EXIF metadata "
                        "before sharing the image."
                })

        # Detect hidden GPS information
        gps_data = exif.get_ifd(34853)

        gps = {
            GPSTAGS.get(key, key): value
            for key, value in gps_data.items()
        }

        if "GPSLatitude" in gps and "GPSLongitude" in gps:

            findings.append({
                "type": "Exposed GPS Location",
                "severity": "High",
                "field": "GPSInfo",
                "value": (
                    str(gps["GPSLatitude"]) + " " +
                    str(gps.get("GPSLatitudeRef", "")) +
                    ", " +
                    str(gps["GPSLongitude"]) + " " +
                    str(gps.get("GPSLongitudeRef", ""))
                ),
                "recommendation":
                    "Remove GPS metadata before "
                    "sharing the image publicly."
            })

    return findings


def scan_metadata(file_path):
    """Extract metadata from PDF and DOCX files."""

    path = Path(file_path)

    if not path.is_file():
        print("File not found!")
        return []

    extension = path.suffix.lower()

    metadata = {}

    try:

        # PDF METADATA
        if extension == ".pdf":

            with pymupdf.open(str(path)) as pdf:

                metadata = pdf.metadata or {}

        # DOCX METADATA
        elif extension == ".docx":

            document = Document(str(path))
            properties = document.core_properties

            metadata = {
                "title": properties.title,
                "author": properties.author,
                "subject": properties.subject,
                "keywords": properties.keywords,
                "creator": properties.last_modified_by,
                "created": str(properties.created),
                "modified": str(properties.modified)
            }

        
        # EXCEL METADATA
        elif extension == ".xlsx":

            workbook = load_workbook(
                str(path),
                read_only=True
            )

            try:
                properties = workbook.properties

                metadata = {
                    "author": properties.creator,
                    "lastModifiedBy":
                        properties.lastModifiedBy
                }

            finally:
                workbook.close()

        # POWERPOINT METADATA
        elif extension == ".pptx":

            presentation = Presentation(str(path))
            properties = presentation.core_properties

            metadata = {
                "author": properties.author,
                "creator": properties.last_modified_by
            }

        else:
            print("Unsupported file type!")
            return []


        findings = []

        # Check for potentially sensitive metadata
        sensitive_fields = [
            "author",
            "creator",
            "lastModifiedBy"
        ]

        for field in sensitive_fields:

            value = metadata.get(field)

            if value and str(value).strip():

                findings.append({
                    "type": "Exposed Document Metadata",
                    "field": field,
                    "value": str(value),
                    "file": str(path),
                    "severity": "Low",
                    "recommendation": (
                        "Review this metadata and remove "
                        "personal or internal information "
                        "if it is not required."
                    )
                })

        return findings

    except Exception as error:

        print("Metadata scanning error:", error)
        return []


# ==========================================
# TEST METADATA SCANNER
# ==========================================

if __name__ == "__main__":

    file_path = input(
        "Enter PDF or DOCX file path: "
    ).strip().strip('"')

    results = scan_metadata(file_path)

    print("\n===== LEAKLENS METADATA REPORT =====")

    if results:

        for finding in results:

            print("\nType:", finding["type"])
            print("Field:", finding["field"])
            print("Value:", finding["value"])
            print("File:", finding["file"])
            print("Severity:", finding["severity"])
            print("Recommendation:", finding["recommendation"])

    else:
        print("No potentially sensitive metadata found.")

    print("\nTotal metadata findings:", len(results))
