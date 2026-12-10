"""
PhishGuard AI - Network, DNS, and SSL/TLS Certificate Inspector
Performs live network probes to inspect DNS resolution and SSL security attributes.
"""

import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, Any, List


def inspect_dns(hostname: str) -> Dict[str, Any]:
    """
    Resolves DNS records using standard socket library.
    Checks whether host has valid IP bindings.
    """
    hostname = (hostname or "").strip()
    if not hostname:
        return {"resolves": False, "ips": [], "error": "Empty hostname"}

    try:
        # Resolve A records
        _, _, ip_addresses = socket.gethostbyname_ex(hostname)
        return {
            "resolves": True,
            "ips": ip_addresses,
            "ip_count": len(ip_addresses),
            "primary_ip": ip_addresses[0] if ip_addresses else None,
            "error": None
        }
    except socket.gaierror as e:
        return {
            "resolves": False,
            "ips": [],
            "ip_count": 0,
            "primary_ip": None,
            "error": f"DNS resolution failed (Non-existent domain or DNS failure: {e.strerror})"
        }
    except Exception as e:
        return {
            "resolves": False,
            "ips": [],
            "ip_count": 0,
            "primary_ip": None,
            "error": str(e)
        }


def inspect_ssl(hostname: str, port: int = 443, timeout: float = 3.0) -> Dict[str, Any]:
    """
    Connects to the server over SSL/TLS and inspects certificate properties.
    """
    hostname = (hostname or "").strip()
    if not hostname:
        return {"has_ssl": False, "error": "Empty hostname"}

    context = ssl.create_default_context()
    # Allow inspection even if certificate has verification quirks
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                # Now test strict verification
                strict_context = ssl.create_default_context()
                is_valid = True
                verification_error = None
                try:
                    with socket.create_connection((hostname, port), timeout=timeout) as strict_sock:
                        with strict_context.wrap_socket(strict_sock, server_hostname=hostname) as strict_ssock:
                            strict_cert = strict_ssock.getpeercert()
                            cert = strict_cert or cert
                except ssl.SSLError as ssl_err:
                    is_valid = False
                    verification_error = str(ssl_err)
                except Exception:
                    is_valid = False
                    verification_error = "Strict certificate verification failed"

                issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                subject_dict = dict(x[0] for x in cert.get("subject", ()))

                issuer_org = issuer_dict.get("organizationName", issuer_dict.get("commonName", "Unknown"))
                subject_cn = subject_dict.get("commonName", "Unknown")

                # Expiration calculation
                not_after_str = cert.get("notAfter")
                days_left = None
                if not_after_str:
                    try:
                        # e.g. "May  5 12:00:00 2026 GMT"
                        expire_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        now_dt = datetime.now(timezone.utc)
                        days_left = (expire_dt - now_dt).days
                    except Exception:
                        pass

                is_self_signed = (issuer_dict == subject_dict) and (issuer_dict != {})
                is_free_ca = any(ca in issuer_org.lower() for ca in ["let's encrypt", "zerossl", "cpanel", "cloudflare", "free"])

                return {
                    "has_ssl": True,
                    "ssl_valid": is_valid,
                    "issuer": issuer_org,
                    "subject": subject_cn,
                    "days_until_expiration": days_left,
                    "is_self_signed": is_self_signed,
                    "is_free_ca": is_free_ca,
                    "verification_error": verification_error
                }
    except (socket.timeout, TimeoutError):
        return {
            "has_ssl": False,
            "ssl_valid": False,
            "error": "Connection timed out during SSL handshake"
        }
    except (ConnectionRefusedError, socket.error) as e:
        return {
            "has_ssl": False,
            "ssl_valid": False,
            "error": f"SSL port unreachable: {str(e)}"
        }
    except Exception as e:
        return {
            "has_ssl": False,
            "ssl_valid": False,
            "error": f"SSL inspection error: {str(e)}"
        }
