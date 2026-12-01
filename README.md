
# LeakLens — Security Scanning Platform

LeakLens is a cybersecurity scanning platform designed to detect sensitive information, exposed credentials, personally identifiable information (PII), and security risks in source code, documents, images, and software projects.

The platform combines automated security scanning, metadata analysis, OCR, Git history inspection, and risk assessment into a unified web-based dashboard.

## Live Application

https://leaklens-4pz4.onrender.com

The application is hosted on Render using Docker and Gunicorn.

Access is currently password-protected for controlled testing and demonstrations.

## Project Objectives

- Detect exposed credentials and sensitive information.
- Identify hardcoded passwords, API keys, and tokens.
- Detect personally identifiable information.
- Analyse document and image metadata.
- Identify historical credential exposures in Git repositories.
- Automate security risk assessment.
- Generate downloadable security reports.
- Reduce manual security inspection efforts.

## Key Features

### 1. Secret Detection

- Hardcoded passwords
- API keys
- Access tokens
- Private keys
- Sensitive configuration values
- Entropy-based secret detection

### 2. PII Detection

- Aadhaar numbers with checksum validation
- PAN numbers
- Payment card numbers with Luhn validation
- Passport numbers
- Bank account numbers
- Email addresses
- Mobile numbers
- Context-aware detection
- Sensitive information masking

### 3. Metadata Analysis

Extracts and analyses metadata from supported documents and images to identify potentially sensitive information.

### 4. Optical Character Recognition (OCR)

Uses Tesseract OCR to extract and analyse text from images and scanned PDF documents.

### 5. Git History Scanning

Inspects Git repository history to identify sensitive information exposed in previous commits.

### 6. Multiple File and ZIP Scanning

Supports individual files, multiple file uploads, and compressed software projects.

### 7. Security Risk Assessment

Classifies detected findings into four severity levels:

| Severity | Risk Points |
|----------|-------------|
| Critical | 40 |
| High | 25 |
| Medium | 15 |
| Low | 5 |

The combined risk score is capped at 100.

### 8. PDF Security Reports

Generates downloadable PDF reports containing:

- Security summary
- Risk assessment
- Severity distribution
- Detected security findings
- Masked sensitive information
- Security recommendations

## Supported File Formats

| Category | Formats |
|----------|---------|
| Source Code | Python, JavaScript, Java, C, C++, HTML, CSS and other supported formats |
| Text Files | TXT, JSON, XML, CSV, ENV |
| Documents | PDF, DOCX |
| Spreadsheets | XLSX |
| Presentations | PPTX |
| Images | PNG, JPG, JPEG and other supported image formats |
| Archives | ZIP |
| Repositories | Git repository history |

## Technology Stack

| Component | Technology |
|-----------|------------|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask |
| Secret Detection | Regular Expressions, Shannon Entropy |
| PII Detection | Pattern Matching, Checksum Validation |
| PDF Processing | PyMuPDF |
| Word Processing | python-docx |
| Excel Processing | openpyxl |
| PowerPoint Processing | python-pptx |
| Image Processing | Pillow |
| OCR | Tesseract, pytesseract |
| Git Analysis | GitPython |
| Report Generation | ReportLab |
| Production Server | Gunicorn |
| Containerization | Docker |
| Cloud Hosting | Render |
| Version Control | Git and GitHub |

## System Architecture

```mermaid
flowchart TD
    A[User] --> B[Authentication]
    B --> C[Web Dashboard]
    C --> D[File Upload API]
    D --> E[File Validation]
    E --> F[File Processing Engine]

    F --> G[Secret Detection]
    F --> H[PII Detection]
    F --> I[Metadata Analysis]
    F --> J[OCR Analysis]
    F --> K[Git History Analysis]

    G --> L[Security Findings]
    H --> L
    I --> L
    J --> L
    K --> L

    L --> M[Risk Assessment]
    M --> N[Results Dashboard]
    N --> O[PDF Security Report]
```

## Project Structure

```text
LeakLens/
|
|-- app.py
|-- config.py
|-- requirements.txt
|-- Dockerfile
|-- .dockerignore
|-- .gitignore
|-- README.md
|
|-- scanner/
|   |-- file_scanner.py
|   |-- secret_detector.py
|   |-- entropy_analyzer.py
|   |-- metadata_scanner.py
|   |-- pii_detector.py
|   |-- git_history_scanner.py
|   |-- report_generator.py
|   |-- test_pii.py
|
|-- security/
|   |-- masking.py
|   |-- risk_analyzer.py
|
|-- templates/
|   |-- index.html
|
|-- static/
|   |-- css/
|   |   |-- style.css
|   |-- js/
|       |-- script.js
|
|-- uploads/
```

The uploads directory is created at runtime and excluded from version control.

## Application Workflow

1. The user accesses the authenticated dashboard.
2. The user uploads a file or ZIP project.
3. The application validates the uploaded files.
4. The scanning engine extracts supported content.
5. Security modules analyse the extracted information.
6. Sensitive values are masked for presentation.
7. Findings are classified according to severity.
8. The risk assessment is calculated.
9. Results are displayed on the dashboard.
10. The user can download a PDF security report.

## Local Installation

### Prerequisites

- Python 3
- Git
- Tesseract OCR
- pip

### Clone Repository

```bash
git clone https://github.com/mohitmerges/LeakLens.git
cd LeakLens
```

Repository access is required if the repository is private.

### Create Virtual Environment

```bash
python -m venv .venv
```

### Activate Virtual Environment

Windows:

```powershell
.venv\Scripts\Activate.ps1
```

Linux or macOS:

```bash
source .venv/bin/activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

Install Tesseract OCR separately and ensure it is available to the application.

### Run Application

```bash
python app.py
```

Open the following address:

```text
http://127.0.0.1:5000
```

## Docker Deployment

Build the Docker image:

```bash
docker build -t leaklens .
```

Run the container for local testing:

```bash
docker run --rm -p 127.0.0.1:10000:10000 -e PORT=10000 leaklens
```

Open:

```text
http://127.0.0.1:10000
```

## Cloud Deployment

LeakLens is deployed on Render using a Docker-based web service.

| Configuration | Value |
|---------------|-------|
| Runtime | Docker |
| Branch | main |
| Production Server | Gunicorn |
| Application Port | 10000 |
| Health Check | /healthz |
| Hosting Platform | Render |

### Environment Variables

| Variable | Description |
|----------|-------------|
| LEAKLENS_USERNAME | Authorized username |
| LEAKLENS_PASSWORD | Strong authentication password |
| PORT | Application port |

Credentials must be configured securely through the hosting environment and must never be committed to GitHub.

## Testing and Evaluation

### PII Unit Testing

Run:

```bash
python -m scanner.test_pii
```

| Parameter | Result |
|-----------|--------|
| Total Test Cases | 17 |
| Passed | 17 |
| Failed | 0 |
| Test Pass Rate | 100% |

### Multi-Format Dataset Testing

The application was evaluated using synthetic test files containing intentionally introduced security findings.

| Parameter | Local Result | Cloud Result |
|-----------|--------------|--------------|
| Files Scanned | 8 | 8 |
| Total Findings | 63 | 63 |
| Critical Findings | 7 | 7 |
| High Findings | 35 | 35 |
| Medium Findings | 0 | 0 |
| Low Findings | 21 | 21 |
| Risk Score | 100/100 | 100/100 |

The cloud deployment reproduced the local dataset results.

The reported pass rate applies only to the defined unit tests and does not represent overall detection accuracy.

## Security and Privacy

The application implements:

- HTTP Basic Authentication
- Environment-based credential management
- Secure credential comparison
- File upload size restrictions
- File extension validation
- ZIP path traversal checks
- ZIP symbolic link rejection
- Temporary upload directories
- Temporary file cleanup
- Sensitive information masking
- Cache prevention for scan results and PDF reports
- Dedicated health check endpoint

## Limitations

- Pattern-based detection may produce false positives and false negatives.
- OCR accuracy depends on image quality.
- Large projects may require additional processing resources.
- The free hosting instance has limited CPU and memory.
- Password protection is intended for controlled demonstrations.
- Untrusted file and Git repository processing requires additional security hardening.
- Temporary file cleanup is not a guarantee of secure data erasure.
- The application has not undergone an independent production security audit.

## Future Scope

- Role-based access control
- Advanced scanning isolation
- Request rate limiting
- CI/CD pipeline integration
- Enterprise security policy management
- Automated remediation workflows
- Centralized security monitoring
- Advanced machine learning-based detection

## Project Status

- Core Development: Completed
- Local Testing: Completed
- GitHub Integration: Completed
- Cloud Deployment: Completed
- Authentication: Implemented
- Live Functionality Testing: Completed
- Production Security Hardening: Pending

## Disclaimer

LeakLens is developed for educational purposes, authorized security assessments, and controlled demonstrations.

Only scan files and repositories that you own or have explicit permission to analyse.

Do not upload real confidential documents, production credentials, or sensitive personal information to the demonstration instance.

## Developer

Developed by Vishal

Computer Science and Engineering

Guru Nanak Dev Engineering College, Ludhiana

## Acknowledgements

This project uses open-source technologies including Python, Flask, Tesseract OCR, GitPython, PyMuPDF, ReportLab, Docker, and other supporting libraries.
