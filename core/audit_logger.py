from datetime import datetime
import json
import queue
import threading
from config.settings import AUDIT_LOG_PATH

_log_lock = threading.Lock()


class AuditLogger:
    """Escribe eventos en JSON en disco y envía líneas formateadas a la consola de la GUI."""

    def __init__(self, ui_queue: queue.Queue | None = None):
        self.ui_queue = ui_queue

    def emit(
        self,
        source: str,
        client_ip: str,
        method: str,
        path: str,
        action: str,
        rule_id: str,
        detail: str,
    ) -> dict:
        record = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "source": source,
            "client_ip": client_ip,
            "method": method,
            "path": path,
            "action": action,
            "rule_id": rule_id,
            "detail": detail,
        }

        with _log_lock:
            with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")

        terminal_line = (
            f"[{record['timestamp']}] [{source}] [{action}] "
            f"IP={client_ip} | {method} {path} | Regla={rule_id} -> {detail}"
        )

        if self.ui_queue is not None:
            self.ui_queue.put(("terminal", terminal_line, action))
        else:
            print(terminal_line)

        return record