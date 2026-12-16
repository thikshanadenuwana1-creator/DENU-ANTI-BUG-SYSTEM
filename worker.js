
const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Content-Type": "application/json; charset=utf-8"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: corsHeaders
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders
      });
    }

    if (request.method !== "GET") {
      return json({ error: "Method not allowed" }, 405);
    }

    if (url.pathname === "/") {
      return json({
        system: "DENU",
        name: "DENU Anti-Bug Protection",
        status: "ONLINE",
        scanner: env.VIRUSTOTAL_API_KEY
          ? "CONFIGURED"
          : "NOT_CONFIGURED",
        version: "1.0.0"
      });
    }

    const match = url.pathname.match(
      /^\/api\/scan\/([a-fA-F0-9]{64})$/
    );

    if (!match) {
      return json({
        error: "Invalid endpoint or SHA-256 hash"
      }, 400);
    }

    const apiKey = env.VIRUSTOTAL_API_KEY;

    if (!apiKey) {
      return json({
        error: "VirusTotal API key is not configured"
      }, 503);
    }

    const hash = match[1].toLowerCase();

    try {
      const response = await fetch(
        `https://www.virustotal.com/api/v3/files/${hash}`,
        {
          headers: { "x-apikey": apiKey }
        }
      );

      if (response.status === 404) {
        return json({ status: "NOT_FOUND" }, 404);
      }

      if (response.status === 429) {
        return json({ error: "Rate limit reached" }, 429);
      }

      if (!response.ok) {
        return json({ error: "VirusTotal service error" }, 502);
      }

      const result = await response.json();
      const attributes = result.data?.attributes || {};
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
      } else {
        risk = "NO_DETECTION_REPORTED";
      }

      return json({
        system: "DENU",
        status: "REPORT_FOUND",
        hash,
        risk,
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
        note: "A clean report does not guarantee safety."
      });

    } catch (error) {
      return json({ error: "Internal server error" }, 500);
    }
  }
};
