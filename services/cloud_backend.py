from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from config.settings import CLOUD_BACKEND_PORT, HOST
from core.audit_logger import AuditLogger


class CloudBackendHandler(BaseHTTPRequestHandler):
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

        if self.path == "/latest/meta-data/iam/security-credentials/WAF-Role":
            self.logger.emit(
                source="CLOUD-IMDS",
                client_ip=client_ip,
                method="GET",
                path=self.path,
                action="EXPOSED",
                rule_id="IMDSv1-SIM",
                detail="Credenciales temporales de rol WAF-Role entregadas (simulación)",
            )
            self._send_json(
                200,
                {
                    "Code": "Success",
                    "Type": "AWS-HMAC",
                    "AccessKeyId": "ASIA_SIM_CAPITALONE_DEMO_KEY",
                    "SecretAccessKey": "SIM_SECRET_KEY_NO_REAL_DATA",
                    "Token": "SIM_SESSION_TOKEN_WAF_ROLE",
                    "Note": "DATOS FICTICIOS PARA SIMULACIÓN ACADÉMICA",
                },
            )
            return

        if self.path == "/s3/clientes-simulados":
            self.logger.emit(
                source="CLOUD-S3",
                client_ip=client_ip,
                method="GET",
                path=self.path,
                action="EXPOSED",
                rule_id="S3-SIM",
                detail="Listado simulado de bucket consultado",
            )
            self._send_json(
                200,
                {
                    "bucket": "sim-capitalone-records",
                    "total_muestra": 2,
                    "registros": [
                        {"id": 101, "titular": "Cliente Simulado 1", "score": 735},
                        {"id": 102, "titular": "Cliente Simulado 2", "score": 688},
                    ],
                },
            )
            return

        self._send_json(404, {"error": "Endpoint interno no encontrado"})

    def log_message(self, format, *args):
        return


def create_cloud_backend_server(logger: AuditLogger) -> ThreadingHTTPServer:
    handler = partial(CloudBackendHandler, logger=logger)
    return ThreadingHTTPServer((HOST, CLOUD_BACKEND_PORT), handler)