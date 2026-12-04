import queue
import threading
import tkinter as tk
from core.audit_logger import AuditLogger
from core.rules_engine import WAFRulesEngine
from services.cloud_backend import create_cloud_backend_server
from services.vulnerable_app import create_vulnerable_app_server
from services.waf_proxy import create_waf_proxy_server
from ui.app_gui import FirewallSimulatorGUI


def start_servers(logger: AuditLogger, rules_engine: WAFRulesEngine):
    servers = [
        create_cloud_backend_server(logger),
        create_vulnerable_app_server(logger),
        create_waf_proxy_server(logger, rules_engine),
    ]
    for srv in servers:
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
    return servers


def main():
    ui_queue: queue.Queue = queue.Queue()
    logger = AuditLogger(ui_queue=ui_queue)
    rules_engine = WAFRulesEngine()

    start_servers(logger, rules_engine)

    ui_queue.put(
        (
            "terminal",
            "Servicios iniciados: Cloud Backend (:8082), App Vulnerable (:8081), WAF Proxy (:8080).",
            "INFO",
        )
    )

    root = tk.Tk()
    FirewallSimulatorGUI(root, ui_queue)
    root.mainloop()


if __name__ == "__main__":
    main()