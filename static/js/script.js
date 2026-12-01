
// ==========================================
// LEAKLENS - DASHBOARD JAVASCRIPT
// ==========================================
let latestScanData = null;
const scanForm = document.getElementById("scanForm");
const projectZip = document.getElementById("projectZip");

const scanButton = document.getElementById("scanButton");
const scanStatus = document.getElementById("scanStatus");
const errorMessage = document.getElementById("errorMessage");

const resultsSection = document.getElementById("results");

scanStatus.hidden = true;
// ==========================================
// DISPLAY SELECTED FILE
// ==========================================


projectZip.addEventListener("change", function () {

    const files = Array.from(this.files);

    const fileNameDisplay =
        document.getElementById("fileName");

    if (files.length === 0) {

        fileNameDisplay.textContent =
            "No files selected";

    } else if (files.length === 1) {

        fileNameDisplay.textContent =
            files[0].name;

    } else {

        fileNameDisplay.textContent =
            files.length + " files selected: " +
            files.map(file => file.name).join(", ");

    }

    errorMessage.hidden = true;

});



// ==========================================
// START SECURITY SCAN
// ==========================================

scanForm.addEventListener("submit", async function (event) {

    event.preventDefault();


    const files = Array.from(projectZip.files);

    if (files.length === 0) {
        showError("Please select at least one file.");
        return;
    }

    if (files.length > 20) {
        showError("Select a maximum of 20 files.");
        return;
    }

    
  const supportedExtensions = [
    ".zip", ".pdf", ".docx", ".xlsx", ".pptx",

    ".py", ".txt", ".env",
    ".json", ".yaml", ".yml",
    ".js", ".html", ".css",
    ".csv", ".ini", ".cfg",
    ".xml", ".md", ".sql",
    ".sh", ".ps1", ".toml",

    ".c", ".h", ".cpp", ".hpp", ".cc",
    ".java", ".ts", ".tsx", ".jsx",
    ".php", ".cs", ".rb",
    ".go", ".rs", ".kt",
    ".swift", ".dart", ".lua", ".r",

    ".bat", ".cmd", ".bash",
    ".log", ".conf", ".config",
    ".properties", ".gradle",

    // Image formats
    ".png", ".jpg", ".jpeg",
    ".bmp", ".tiff", ".tif", ".webp"
  ];


    let totalSize = 0;

    const formData = new FormData();

    for (const file of files) {

        const fileName = file.name.toLowerCase();

        const isSupported = supportedExtensions.some(
            ext => fileName.endsWith(ext)
        );

        if (!isSupported) {
            showError("Unsupported file: " + file.name);
            return;
        }

        const maxSize = fileName.endsWith(".zip")
            ? 25 * 1024 * 1024
            : 5 * 1024 * 1024;

        if (file.size > maxSize) {
            showError("File too large: " + file.name);
            return;
        }

        totalSize += file.size;

        formData.append("project_zip", file);
    }

    if (totalSize > 25 * 1024 * 1024) {
        showError("Total upload exceeds 25 MB.");
        return;
    }


    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";

    scanStatus.hidden = false;
    errorMessage.hidden = true;

    resultsSection.hidden = true;

    latestScanData = null;

   document.getElementById("downloadReportBtn").style.display = "none";

    try {

        const response = await fetch("/scan", {
            method: "POST",
            body: formData
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Scanning failed.");
        }

        displayResults(data);

          latestScanData = data;

          document.getElementById("downloadReportBtn").style.display = "inline-flex";

    } catch (error) {

        showError(error.message);

    } finally {

        scanButton.disabled = false;
        scanButton.innerHTML = "<span>⌕</span> Start Security Scan";

        scanStatus.hidden = true;

      }
     
 });

// ==========================================
// DISPLAY SCAN RESULTS
// ==========================================

function displayResults(data) {

    const report = data.report;
    const findings = data.findings;

    resultsSection.hidden = false;

    document.getElementById("totalFindings").textContent =
        report.total_findings;

    document.getElementById("filesScanned").textContent =
        data.scanned_files;

    document.getElementById("criticalCount").textContent =
        report.severity_count.Critical;

    document.getElementById("gitFindings").textContent =
        data.git_findings;

    document.getElementById("criticalSeverity").textContent =
        report.severity_count.Critical;

    document.getElementById("highSeverity").textContent =
        report.severity_count.High;

    document.getElementById("mediumSeverity").textContent =
        report.severity_count.Medium;

    document.getElementById("lowSeverity").textContent =
        report.severity_count.Low;


    // RISK SCORE

    const score = report.security_score;

    document.getElementById("riskScore").textContent =
        score;

    document.getElementById("riskLevel").textContent =
        report.overall_risk + " Risk";

    const gauge = document.getElementById("riskGauge");

    let gaugeColor = "#29c78b";

    if (score >= 75) {
        gaugeColor = "#ff626d";
    } else if (score >= 50) {
        gaugeColor = "#ff9c53";
    } else if (score >= 25) {
        gaugeColor = "#e9c65b";
    }

    gauge.style.background = `
        conic-gradient(
            ${gaugeColor} ${score}%,
            #293950 ${score}%
        )
    `;

    document.getElementById("riskLevel").style.color =
        gaugeColor;


    // GIT STATUS

    document.getElementById("gitStatus").textContent =
        data.git_history_scanned
            ? "GIT HISTORY ANALYSED"
            : "GIT HISTORY NOT INCLUDED";


    // FINDINGS TABLE

    const findingsBody = document.getElementById("findingsBody");

    findingsBody.replaceChildren();

    if (findings.length === 0) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 4;
        cell.textContent = "No security findings detected.";

        row.appendChild(cell);
        findingsBody.appendChild(row);

    } else {

        findings.forEach(function (finding) {

            const row = document.createElement("tr");

            const name = document.createElement("td");
            name.textContent = finding.type || "Security Finding";

            const severity = document.createElement("td");

            const badge = document.createElement("span");

            badge.className =
                "severity-badge " +
                (finding.severity || "low").toLowerCase();

            badge.textContent = finding.severity || "Low";

            severity.appendChild(badge);

            const file = document.createElement("td");
            file.textContent = finding.file || "Unknown";

            const detected = document.createElement("td");
            detected.textContent =
                finding.masked_value || "Not available";

            row.append(name, severity, file, detected);

            findingsBody.appendChild(row);

        });

    }


    // RECOMMENDATIONS

    const recommendations =
        document.getElementById("recommendations");

    recommendations.replaceChildren();

    const uniqueRecommendations = [
        ...new Set(
            findings.map(item => item.recommendation)
                .filter(Boolean)
        )
    ];

    if (uniqueRecommendations.length === 0) {

        const item = document.createElement("div");

        item.className = "recommendation-item";

        item.textContent =
            "No immediate security issues were identified. " +
            "Continue following secure coding practices.";

        recommendations.appendChild(item);

    } else {

        uniqueRecommendations.forEach(function (recommendation) {

            const item = document.createElement("div");

            item.className = "recommendation-item";

            item.textContent = "• " + recommendation;

            recommendations.appendChild(item);

        });

    }

    // Scroll to results

    resultsSection.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });

}


// ==========================================
// DISPLAY ERRORS
// ==========================================

function showError(message) {

    errorMessage.textContent = message;
    errorMessage.hidden = false;

}


/* =========================================
   DOWNLOAD PDF SECURITY REPORT
========================================= */

document.getElementById("downloadReportBtn")
    .addEventListener("click", async function () {

        if (!latestScanData) {
            alert("Please complete a security scan first.");
            return;
        }

        const button = this;
        const originalText = button.innerHTML;

        try {

            button.disabled = true;
            button.innerText = "Generating Report...";

            const response = await fetch("/download-report", {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify(latestScanData)
            });

            if (!response.ok) {
                throw new Error("Report generation failed.");
            }

            const blob = await response.blob();

            const url = URL.createObjectURL(blob);

            const link = document.createElement("a");

            link.href = url;
            link.download = "LeakLens_Security_Report.pdf";

            document.body.appendChild(link);

            link.click();

            link.remove();

            setTimeout(() => {
                URL.revokeObjectURL(url);
            }, 1000);

        } catch (error) {

            console.error(error);

            alert("Unable to download the security report.");

        } finally {

            button.disabled = false;
            button.innerHTML = originalText;

        }

    });
