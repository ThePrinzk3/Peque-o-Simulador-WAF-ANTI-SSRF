from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(parents=True, exist_ok=True)
AUDIT_LOG_PATH = LOGS_DIR / "firewall_audit.log"

HOST = "127.0.0.1"
WAF_PORT = 8080
VULN_APP_PORT = 8081
CLOUD_BACKEND_PORT = 8082

WAF_URL = f"http://{HOST}:{WAF_PORT}"
VULN_APP_URL = f"http://{HOST}:{VULN_APP_PORT}"
CLOUD_BACKEND_URL = f"http://{HOST}:{CLOUD_BACKEND_PORT}"

# Lista blanca de dominios externos autorizados para /fetch?url=...
ALLOWED_EXTERNAL_HOSTS = {
    "example.com",
    "www.example.com",
    "httpbin.org",
}

# Patrones y destinos prohibidos (SSRF, metadatos cloud, loopback, esquemas peligrosos)
BLOCKED_SIGNATURES = [
    "169.254.169.254",
    "metadata.google.internal",
    "latest/meta-data",
    "meta-data",
    "security-credentials",
    "waf-role",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
    "file://",
    "gopher://",
    "dict://",
]

# Control de tasa (Rate Limiting)
RATE_LIMIT_WINDOW_SEC = 10
RATE_LIMIT_MAX_REQUESTS = 15