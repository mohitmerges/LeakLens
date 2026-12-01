
# LeakLens — Cybersecurity Analysis Platform

LeakLens is a cybersecurity analysis platform designed to
detect sensitive information, exposed credentials,
personal information and hidden metadata in digital
documents and software projects.

The platform helps developers, security professionals
and organizations identify potential data exposure
before sharing files or publishing source code.

## Features

- Hardcoded password detection
- API key and secret detection
- Entropy-based secret analysis
- Personally Identifiable Information (PII) detection
- Aadhaar and PAN number detection
- Credit and debit card detection
- Bank account information detection
- Email and mobile number detection
- Document metadata analysis
- Image EXIF and GPS metadata detection
- Git repository history scanning
- OCR-based image and scanned PDF analysis
- Multiple file uploads
- ZIP archive scanning
- Security risk scoring
- Severity classification
- Sensitive value masking
- Security recommendations
- Downloadable PDF security reports
- Responsive security dashboard

## Supported File Formats

| Category | Formats |
|----------|---------|
| Documents | PDF, DOCX, TXT |
| Spreadsheets | XLSX |
| Presentations | PPTX |
| Images | PNG, JPG, JPEG |
| Archives | ZIP |
| Source Code | Python, JavaScript and other text-based code |
| Configuration | JSON, XML, YAML, ENV |

## Technology Stack

### Frontend

- HTML5
- CSS3
- JavaScript

### Backend

- Python
- Flask

### Python Libraries

- GitPython
- PyMuPDF
- python-docx
- openpyxl
- python-pptx
- Pillow
- pytesseract
- ReportLab
- Werkzeug

### External Tools

- Git
- Tesseract OCR

## System Architecture

User Interface
    |
    v
Flask Backend
    |
    v
File Processing Engine
    |
    +-- Secret Detector
    +-- Entropy Analyzer
    +-- PII Detector
    +-- Metadata Scanner
    +-- OCR Engine
    +-- Git History Scanner
    |
    v
Risk Analysis Engine
    |
    v
Security Dashboard and PDF Report

## Project Structure

```text
LeakLens/
├── scanner/
│   ├── __init__.py
│   ├── entropy_analyzer.py
│   ├── file_scanner.py
│   ├── git_history_scanner.py
│   ├── metadata_scanner.py
│   ├── pii_detector.py
│   ├── report_generator.py
│   ├── secret_detector.py
│   └── test_pii.py
├── security/
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── script.js
├── templates/
│   └── index.html
├── .gitignore
├── app.py
├── config.py
├── requirements.txt
└── README.md
```

## Installation

### 1. Prerequisites

Install Python, Git and Tesseract OCR on your system.

### 2. Download the Project

Download or clone the LeakLens repository and open
the project folder in a terminal.

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Virtual Environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Linux or macOS:

```bash
source venv/bin/activate
```

### 5. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 6. Configure Tesseract OCR

Install Tesseract OCR and ensure its executable is
available through the system PATH or configure its
location in the application if required.

### 7. Run the Application

```bash
python app.py
```

Open the following address in your browser:

http://127.0.0.1:5000

## How to Use

1. Open the LeakLens dashboard.
2. Select files or a ZIP project archive.
3. Click Start Security Scan.
4. Review the detected security findings.
5. Check the security risk score and severity levels.
6. Review the security recommendations.
7. Download the PDF security report.

## Severity Classification

| Severity | Description |
|----------|-------------|
| Critical | Highly sensitive security exposure |
| High | Significant sensitive information exposure |
| Medium | Potential security concern |
| Low | Lower-risk information exposure |

## Real-World Applications

- Source code security auditing
- Pre-publication document inspection
- Sensitive information detection
- Git repository security analysis
- Organizational data exposure assessment
- Developer security awareness
- Cybersecurity education and research

## Testing

Run the PII detector tests using:

```bash
python -m scanner.test_pii
```

## Limitations

LeakLens uses pattern matching, entropy analysis,
metadata extraction and OCR-based detection.

False positives and false negatives are possible.
Password-protected, unsupported or damaged files
may not be fully analyzed.

LeakLens is a security assessment prototype and
does not replace a complete enterprise security
solution.

## Security and Privacy

- Sensitive values are masked in displayed findings.
- Uploaded files should not be committed to GitHub.
- Only scan files and repositories you are authorized
  to inspect.
- Use synthetic data for public demonstrations.
- Review security controls before public deployment.

## Disclaimer

This project is intended for educational purposes
and authorized cybersecurity assessments.

The developer is not responsible for unauthorized
or unlawful use of this application.

## Project Status

Core development completed.
Deployment and final verification pending.
