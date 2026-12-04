from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from urllib.parse import parse_qs, urlparse
import urllib.error
import urllib.request
from config.settings import HOST, VULN_APP_PORT
from core.audit_logger import AuditLogger


class VulnerableAppHandler(BaseHTTPRequestHandler):
    def __init__(self, *args, logger: AuditLogger, **kwargs):
        self.logger = logger
        super().__init__(*args, **kwargs)

    def _send_json(self, status_code: int, payload: dict):
        body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        client_ip = self.client_address[0]
        parsed = urlparse(self.path)

        if parsed.path == "/health":
            self._send_json(200, {"status": "UP", "component": "App Web Simulada"})
            return

        if parsed.path == "/fetch":
            params = parse_qs(parsed.query)
            target_url = params.get("url", [None])[0]
            if not target_url:
                self._send_json(400, {"error": "Parámetro 'url' requerido"})
                return

            # Intencionalmente vulnerable a SSRF para evidenciar el fallo sin WAF
            try:
                with urllib.request.urlopen(target_url, timeout=3) as resp:
                    content = resp.read().decode("utf-8", errors="replace")
                    self.logger.emit(
                        source="APP-VULN",
                        client_ip=client_ip,
                        method="GET",
                        path=self.path,
                        action="VULN-SSRF",
                        rule_id="NO-WAF-FILTER",
                        detail=f"App reenvió petición SSRF hacia {target_url}",
                    )
                    self._send_json(
                        200,
                        {
                            "solicitado": target_url,
                            "respuesta_backend": content,
                        },
                    )
            except urllib.error.HTTPError as exc:
                self._send_json(exc.code, {"error": f"Error HTTP backend: {exc.code}"})
            except Exception as exc:
                self._send_json(502, {"error": f"Fallo al consultar destino: {exc}"})
            return

        self._send_json(404, {"error": "Ruta no encontrada"})

    def log_message(self, format, *args):
        return


def create_vulnerable_app_server(logger: AuditLogger) -> ThreadingHTTPServer:
    handler = partial(VulnerableAppHandler, logger=logger)
    return ThreadingHTTPServer((HOST, VULN_APP_PORT), handler)