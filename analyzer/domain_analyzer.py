import socket
import ssl
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
import requests


def normalize_domain(value):
    value = value.strip()
    parsed = urlsplit(value if '://' in value else '//' + value)
    if parsed.scheme not in ('', 'http', 'https') or parsed.username or parsed.password or parsed.port not in (None, 80, 443):
        raise ValueError('Enter an HTTP/HTTPS domain without credentials or custom port')
    host = (parsed.hostname or '').rstrip('.').encode('idna').decode('ascii').lower()
    if len(host) > 253 or '.' not in host or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in host.split('.')) or host.split('.')[-1].isdigit():
        raise ValueError('Invalid domain name')
    return host


def validate_domain(domain):
    try:
        normalize_domain(domain)
        return True
    except (ValueError, UnicodeError, AttributeError):
        return False


def resolve_domain(domain):
    try:
        ips = list(dict.fromkeys(x[4][0] for x in socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)))
        return {'success': True, 'domain': domain, 'ip_address': ips[0], 'ip_addresses': ips}
    except (OSError, IndexError) as e:
        return {'success': False, 'error': str(e)}


def check_web_service(domain, protocol):
    url = f'{protocol}://{domain}'
    try:
        # Do not follow redirects to potentially out-of-scope hosts.
        with requests.Session() as session:
            session.trust_env = False
            with session.get(url, timeout=(5, 8), allow_redirects=False, stream=True) as response:
                return {'success': True, 'url': url, 'final_url': response.url, 'status_code': response.status_code, 'headers': dict(response.headers), 'redirect_location': response.headers.get('Location')}
    except requests.RequestException as e:
        return {'success': False, 'url': url, 'error': str(e), 'error_type': type(e).__name__}


def scan_web_services(domain):
    return {p: check_web_service(domain, p) for p in ('http', 'https')}


def format_certificate_name(data):
    return dict(pair for group in data for pair in group)


def analyze_ssl_certificate(domain):
    result = {'success': False, 'certificate_valid': None, 'days_remaining': None, 'tls_version': None}
    try:
        with socket.create_connection((domain, 443), timeout=8) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
                expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert['notAfter']), timezone.utc)
                result.update(success=True, certificate_valid=True, tls_version=tls.version(), subject=format_certificate_name(cert.get('subject', [])), issuer=format_certificate_name(cert.get('issuer', [])), expiry_date=expiry.isoformat(), days_remaining=(expiry-datetime.now(timezone.utc)).days)
    except ssl.SSLCertVerificationError as e:
        result.update(success=True, certificate_valid=False, error=str(e), verify_code=e.verify_code, verify_message=e.verify_message)
    except (OSError, ValueError, KeyError) as e:
        result['error'] = str(e)
    return result


def analyze_domain(domain):
    try:
        domain = normalize_domain(domain)
    except (ValueError, UnicodeError, AttributeError) as e:
        return {'success': False, 'error': str(e)}
    dns = resolve_domain(domain)
    if not dns['success']:
        return dns
    web = scan_web_services(domain)
    tls = analyze_ssl_certificate(domain)
    if not any(x['success'] for x in web.values()) and not tls['success']:
        return {'success': False, 'error': 'No web or TLS evidence obtained: ' + '; '.join(str(x.get('error', '')) for x in [*web.values(), tls])}
    # Only assess headers on a successful HTML response, not redirects/errors.
    selected = None
    for protocol in ('https', 'http'):
        r = web[protocol]
        h = {k.lower(): v for k,v in r.get('headers', {}).items()}
        if r.get('success') and 200 <= r['status_code'] < 300 and 'text/html' in h.get('content-type', '').lower():
            selected = (protocol, r)
            break
    headers = {'success': selected is not None, 'headers': selected[1]['headers'] if selected else {}, 'protocol': selected[0] if selected else None, 'findings': []}
    return {**dns, **web, 'ssl_tls': tls, 'security_headers': headers}
