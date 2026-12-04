import re
import time
from urllib.parse import parse_qs, urlparse
from config.settings import (
    ALLOWED_EXTERNAL_HOSTS,
    BLOCKED_SIGNATURES,
    RATE_LIMIT_MAX_REQUESTS,
    RATE_LIMIT_WINDOW_SEC,
)
from core.decoder import is_restricted_target_host, recursive_url_decode


class WAFRulesEngine:
    """Motor de inspección de tráfico para mitigar SSRF, enumeración y abuso."""

    def __init__(self):
        self._ip_timestamps: dict[str, list[float]] = {}

    def check_rate_limit(self, client_ip: str) -> tuple[bool, str, str]:
        now = time.monotonic()
        recent = [
            ts for ts in self._ip_timestamps.get(client_ip, [])
            if (now - ts) <= RATE_LIMIT_WINDOW_SEC
        ]
        recent.append(now)
        self._ip_timestamps[client_ip] = recent

        if len(recent) > RATE_LIMIT_MAX_REQUESTS:
            return (
                False,
                "WAF-RL-01",
                f"Superado límite de {RATE_LIMIT_MAX_REQUESTS} req/{RATE_LIMIT_WINDOW_SEC}s",
            )
        return True, "OK", "Dentro del límite de tasa"

    def evaluate_request(self, client_ip: str, raw_path: str) -> tuple[bool, str, str]:
        # 1. Control de frecuencia / anti-escaneo
        rl_ok, rl_code, rl_msg = self.check_rate_limit(client_ip)
        if not rl_ok:
            return False, rl_code, rl_msg

        # 2. Decodificación recursiva contra doble codificación URL
        decoded_path = recursive_url_decode(raw_path)
        lower_path = decoded_path.lower()

        # 3. Detección de firmas SSRF y rutas de metadatos / credenciales
        for signature in BLOCKED_SIGNATURES:
            if signature in lower_path:
                return (
                    False,
                    "WAF-SSRF-01",
                    f"Firma restringida bloqueada ('{signature}')",
                )

        # 4. Validación estricta del parámetro 'url' en /fetch
        parsed = urlparse(decoded_path)
        if parsed.path == "/fetch":
            query_params = parse_qs(parsed.query)
            target_url = query_params.get("url", [None])[0]
            if not target_url:
                return False, "WAF-VAL-02", "Parámetro 'url' ausente o vacío"

            target_parsed = urlparse(target_url)
            if target_parsed.scheme not in ("http", "https"):
                return (
                    False,
                    "WAF-SSRF-02",
                    f"Esquema no permitido en destino: '{target_parsed.scheme}'",
                )

            host_restricted, host_reason = is_restricted_target_host(target_parsed.hostname or "")
            if host_restricted:
                return False, "WAF-SSRF-03", host_reason

            host_clean = (target_parsed.hostname or "").lower()
            if host_clean not in ALLOWED_EXTERNAL_HOSTS:
                return (
                    False,
                    "WAF-WL-04",
                    f"Destino '{host_clean}' fuera de lista blanca corporativa",
                )

        # 5. Patrones básicos de inyección o path traversal
        if re.search(r"(\.\./|\.\.\\|<script|union\s+select|cmd\.exe|/etc/passwd)", lower_path):
            return False, "WAF-INJ-05", "Patrón de inyección o traversal detectado"

        return True, "WAF-ALLOW-00", "Petición válida aprobada por política WAF"