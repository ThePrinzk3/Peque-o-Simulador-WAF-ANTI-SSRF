import ipaddress
import socket
from urllib.parse import unquote


def recursive_url_decode(raw_text: str, max_iterations: int = 5) -> str:
    """Decodifica cadenas codificadas una o múltiples veces en URL (%25 -> %)."""
    current = raw_text
    for _ in range(max_iterations):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def is_restricted_target_host(hostname: str) -> tuple[bool, str]:
    """Verifica si el host apunta a IP privada, loopback, link-local o reservada."""
    if not hostname:
        return True, "Host vacío o inválido"

    clean_host = hostname.strip("[]").lower()

    if clean_host in {"localhost", "ip6-localhost", "ip6-loopback"}:
        return True, f"Host local restringido: {clean_host}"

    try:
        ip_obj = ipaddress.ip_address(clean_host)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            return True, f"IP restringida detectada ({ip_obj})"
        return False, f"IP pública válida ({ip_obj})"
    except ValueError:
        # Resolución DNS para detectar alias hacia redes internas/link-local
        try:
            resolved_ip = socket.gethostbyname(clean_host)
            ip_resolved = ipaddress.ip_address(resolved_ip)
            if (
                ip_resolved.is_private
                or ip_resolved.is_loopback
                or ip_resolved.is_link_local
            ):
                return True, f"Dominio '{clean_host}' resuelve a IP interna/link-local ({resolved_ip})"
            return False, f"Dominio '{clean_host}' resuelto a {resolved_ip}"
        except socket.gaierror:
            # En simulaciones locales con dominios ficticios no resolubles, se deja pasar
            # a la validación de lista blanca de hosts
            return False, f"Host no resuelto por DNS local ({clean_host})"