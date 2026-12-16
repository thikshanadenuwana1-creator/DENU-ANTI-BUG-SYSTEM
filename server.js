
const express = require("express");
const app = express();

app.use(express.json());

const API_KEY = process.env.VIRUSTOTAL_API_KEY;

app.get("/", (req, res) => {
  res.json({
    name: "DENU Anti-Bug Protection",
    status: "ONLINE",
    scanner: "Multi-Engine Scanner"
  });
});

app.get("/api/scan/:hash", async (req, res) => {
  try {
    const hash = req.params.hash;

    if (!/^[a-fA-F0-9]{64}$/.test(hash)) {
      return res.status(400).json({
        error: "Invalid SHA-256 hash"
      });
    }

    if (!API_KEY) {
      return res.status(500).json({
        error: "API key is not configured"
      });
    }

    const response = await fetch(
      `https://www.virustotal.com/api/v3/files/${hash}`,
      {
        headers: {
          "x-apikey": API_KEY
        }
      }
    );

    if (response.status === 404) {
      return res.json({
        status: "NOT_FOUND",
        message: "No scan report found for this file."
      });
    }

    if (!response.ok) {
      return res.status(response.status).json({
        error: "VirusTotal service error"
      });
    }

    const result = await response.json();
    const attributes = result.data.attributes;
    const stats = attributes.last_analysis_stats || {};

    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const harmless = stats.harmless || 0;
    const undetected = stats.undetected || 0;

    let risk = "UNKNOWN";

    if (malicious > 0) {
      risk = "MALICIOUS";
    } else if (suspicious > 0) {
      risk = "SUSPICIOUS";
    } else if (malicious === 0 && suspicious === 0) {
      risk = "NO_DETECTION_REPORTED";
    }

    res.json({
      system: "DENU",
      status: "REPORT_FOUND",
      risk: risk,
      engines: {
        malicious,
        suspicious,
        harmless,
        undetected
      },
      total_engines:
        malicious + suspicious + harmless + undetected,
      last_analysis_date:
        attributes.last_analysis_date || null,
      note: "A clean report does not guarantee a file is safe."
    });

  } catch (error) {
    res.status(500).json({
      error: "Internal server error"
    });
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log("DENU Server running on port " + PORT);
});
