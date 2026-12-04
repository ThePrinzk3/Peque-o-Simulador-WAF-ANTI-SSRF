from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import urllib.error
import urllib.request
from config.settings import HOST, VULN_APP_URL, WAF_PORT
from core.audit_logger import AuditLogger
from core.rules_engine import WAFRulesEngine


class WAFProxyHandler(BaseHTTPRequestHandler):
    def __init__(self, *args, logger: AuditLogger, rules_engine: WAFRulesEngine, **kwargs):
        self.logger = logger
        self.rules_engine = rules_engine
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
        allowed, rule_id, detail = self.rules_engine.evaluate_request(client_ip, self.path)

        if not allowed:
            self.logger.emit(
                source="WAF-PROXY",
                client_ip=client_ip,
                method="GET",
                path=self.path,
                action="BLOCK",
                rule_id=rule_id,
                detail=detail,
            )
            self._send_json(
                403,
                {
                    "firewall": "WAF Anti-SSRF Simulado",
                    "decision": "BLOCK",
                    "rule_id": rule_id,
                    "reason": detail,
                },
            )
            return

        self.logger.emit(
            source="WAF-PROXY",
            client_ip=client_ip,
            method="GET",
            path=self.path,
            action="ALLOW",
            rule_id=rule_id,
            detail=detail,
        )

        try:
            with urllib.request.urlopen(f"{VULN_APP_URL}{self.path}", timeout=4) as resp:
                raw_body = resp.read()
                self.send_response(resp.status)
                self.send_header(
                    "Content-Type",
                    resp.headers.get("Content-Type", "application/json; charset=utf-8"),
                )
                self.send_header("Content-Length", str(len(raw_body)))
                self.end_headers()
                self.wfile.write(raw_body)
        except urllib.error.HTTPError as exc:
            err_body = exc.read()
            self.send_response(exc.code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(err_body)))
            self.end_headers()
            self.wfile.write(err_body)
        except Exception as exc:
            self._send_json(502, {"error": f"Error en proxy WAF: {exc}"})

    def log_message(self, format, *args):
        return


def create_waf_proxy_server(logger: AuditLogger, rules_engine: WAFRulesEngine) -> ThreadingHTTPServer:
    handler = partial(WAFProxyHandler, logger=logger, rules_engine=rules_engine)
    return ThreadingHTTPServer((HOST, WAF_PORT), handler)