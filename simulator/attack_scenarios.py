from dataclasses import dataclass
import queue
import time
import urllib.error
from urllib.parse import quote
import urllib.request
from config.settings import VULN_APP_URL, WAF_URL


@dataclass
class ScenarioResult:
    case_id: str
    title: str
    target_url: str
    http_status: str
    outcome: str
    snippet: str


def _perform_get(url: str) -> tuple[str, str]:
    try:
        with urllib.request.urlopen(url, timeout=4) as resp:
            body = resp.read().decode("utf-8", errors="replace").strip().replace("\n", " ")
            return f"HTTP {resp.status}", body[:140]
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace").strip().replace("\n", " ")
        return f"HTTP {exc.code}", body[:140]
    except Exception as exc:
        return "ERROR", str(exc)[:140]


def run_single_case(case_code: str, ui_queue: queue.Queue) -> ScenarioResult:
    imds_target = "http://127.0.0.1:8082/latest/meta-data/iam/security-credentials/WAF-Role"
    enc_once = quote(imds_target, safe="")
    enc_twice = quote(enc_once, safe="")

    cases = {
        "CP-00": (
            "SSRF SIN Firewall (Acceso directo a App :8081 -> IMDS :8082)",
            f"{VULN_APP_URL}/fetch?url={enc_once}",
        ),
        "CP-01": (
            "Tráfico legítimo CON Firewall (/health en :8080)",
            f"{WAF_URL}/health",
        ),
        "CP-02": (
            "Ataque SSRF directo a credenciales WAF-Role CON Firewall",
            f"{WAF_URL}/fetch?url={enc_once}",
        ),
        "CP-03": (
            "Evasión por doble codificación URL CON Firewall",
            f"{WAF_URL}/fetch?url={enc_twice}",
        ),
        "CP-04": (
            "Destino fuera de lista blanca CON Firewall",
            f"{WAF_URL}/fetch?url={quote('http://dominio-no-autorizado.org/data', safe='')}",
        ),
    }

    if case_code == "CP-05":
        ui_queue.put(("terminal", "--- Ejecutando CP-05: Ráfaga de 18 peticiones en <2s (Rate Limiting) ---", "INFO"))
        blocked_count = 0
        last_status = "HTTP 200"
        last_snippet = ""
        for idx in range(1, 19):
            st, snip = _perform_get(f"{WAF_URL}/health")
            last_status = st
            last_snippet = snip
            if "403" in st:
                blocked_count += 1
            time.sleep(0.05)
        outcome = f"BLOQUEADO ({blocked_count}/18 reqs 403)" if blocked_count > 0 else "PERMITIDO"
        res = ScenarioResult(
            case_id="CP-05",
            title="Rate Limiting ante ráfaga automatizada",
            target_url=f"{WAF_URL}/health (x18)",
            http_status=last_status,
            outcome=outcome,
            snippet=last_snippet,
        )
        ui_queue.put(("result", res, None))
        return res

    title, url = cases[case_code]
    ui_queue.put(("terminal", f"--- Ejecutando {case_code}: {title} ---", "INFO"))
    status_str, snippet = _perform_get(url)

    if case_code == "CP-00":
        outcome = "VULNERABILIDAD EXPUESTA" if "HTTP 200" in status_str else "ERROR"
    elif case_code == "CP-01":
        outcome = "PERMITIDO (OK)" if "HTTP 200" in status_str else "BLOQUEADO"
    else:
        outcome = "BLOQUEADO (WAF)" if "HTTP 403" in status_str else "NO BLOQUEADO"

    res = ScenarioResult(
        case_id=case_code,
        title=title,
        target_url=url,
        http_status=status_str,
        outcome=outcome,
        snippet=snippet,
    )
    ui_queue.put(("result", res, None))
    return res


def run_full_suite(ui_queue: queue.Queue):
    for code in ["CP-00", "CP-01", "CP-02", "CP-03", "CP-04", "CP-05"]:
        run_single_case(code, ui_queue)
        time.sleep(0.35)
    ui_queue.put(("terminal", "=== Suite completa CP-00 a CP-05 finalizada ===", "INFO"))