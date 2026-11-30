"""Admin panel discovery.

Probes a small, curated set of well-known administrative and
management endpoints and reports what each one looks like:

- HTTP status (including redirect targets),
- whether the response contains a login form (a ``<form>`` with a
  password input),
- whether the response leaks a version string in the title, a
  ``generator`` meta tag, or a known framework banner.

The module never submits credentials and never attempts default
logins. It is purely identification: does the path exist, what is
it, and does it disclose anything useful.
"""

from __future__ import annotations

import html
import logging
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin

import requests

from janissary.recon.admin_struct import (
    SPA_CATCHALL_REASON,
    compute_root_state,
    should_discard_admin_hit,
)

log = logging.getLogger(__name__)

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# ---------------------------------------------------------------------------
# Admin path table
# ---------------------------------------------------------------------------

ADMIN_PATHS: dict[str, tuple[str, ...]] = {
    "wordpress": (
        "/wp-admin/",
        "/wp-login.php",
        "/wp-admin/install.php",
    ),
    "drupal": (
        "/user/login",
        "/admin/",
        "/admin/config",
    ),
    "joomla": (
        "/administrator/",
        "/administrator/index.php",
    ),
    "magento": (
        "/admin/",
        "/admin/admin/",
        "/downloader/",
    ),
    "ghost": (
        "/ghost/",
        "/ghost/#/signin",
    ),
    "typo3": (
        "/typo3/",
        "/typo3/login",
    ),
    "tomcat": (
        "/manager/html",
        "/host-manager/html",
        "/manager/status",
    ),
    "jenkins": (
        "/manage",
        "/login",
        "/script",
    ),
    "grafana": (
        "/login",
        "/admin",
    ),
    "kibana": (
        "/app/kibana",
        "/app/monitoring",
    ),
    "prometheus": (
        "/graph",
        "/targets",
    ),
    "kubernetes": (
        "/api/v1/namespaces",
        "/apis",
        "/healthz",
    ),
    "phpmyadmin": (
        "/phpmyadmin/",
        "/pma/",
        "/mysql/",
    ),
    "cpanel": (
        "/cpanel",
        "/webmail",
    ),
    "plesk": (
        "/plesk/",
        "/login_up.php",
    ),
    "webmin": (
        "/webmin/",
        "/webmin/login.cgi",
    ),
    "rabbitmq": (
        "/rabbitmq/",
        "/rabbitmq/#/",
    ),
    "elasticsearch": (
        "/_cluster/health",
        "/_cat/indices",
    ),
}

# Technologies where a 401/403 response is itself an admin signal.
PROTECTED_IS_HIT = frozenset(
    {"tomcat", "jenkins", "kubernetes", "phpmyadmin", "grafana"}
)

# ADR-042 (D-21): a host that answers a random nonexistent path the same way
# it answers an admin path, once both paths are masked in both responses, is
# a catch-all, and the hit is discarded.
CONTROL_REASON = "spa_catchall_control"
K8S_REASON = "kubernetes_without_api_object"
_PATH_MASK = "\x00PATH\x00"

# Kubernetes answers its API paths with JSON objects carrying apiVersion and
# kind. A 200 without them (a plain "ok" on /healthz) is not evidence of it.
_K8S_API_VERSION_RE = re.compile(r'"apiVersion"\s*:')
_K8S_KIND_RE = re.compile(r'"kind"\s*:')

# ---------------------------------------------------------------------------
# Detection regexes
# ---------------------------------------------------------------------------

PASSWORD_INPUT_RE = re.compile(r'<input[^>]+type=["\']password["\']', re.IGNORECASE)
FORM_RE = re.compile(r"<form\b", re.IGNORECASE)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
VERSION_HINT_RE = re.compile(
    r"(?:version|v)\s*[:=]?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
    re.IGNORECASE,
)
SERVER_BANNER_RE = re.compile(
    r"^(?:Apache|nginx|IIS|Tomcat|Jetty|Grafana|Kibana)\b.*",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


@dataclass
class AdminHit:
    platform: str
    path: str
    status: int | None
    location: str = ""
    is_login_form: bool = False
    title: str = ""
    version_hint: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "platform": self.platform,
            "path": self.path,
            "status": self.status,
            "location": self.location,
            "is_login_form": self.is_login_form,
            "title": self.title,
            "version_hint": self.version_hint,
            "notes": list(self.notes),
        }


@dataclass
class AdminProfile:
    target: str
    reachable: bool = False
    hits: list[AdminHit] = field(default_factory=list)
    paths_probed: int = 0
    notes: list[str] = field(default_factory=list)
    arming: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "reachable": self.reachable,
            "paths_probed": self.paths_probed,
            "hits": [h.to_dict() for h in self.hits],
            "notes": list(self.notes),
            "arming": dict(self.arming),
        }


# ---------------------------------------------------------------------------
# Probing
# ---------------------------------------------------------------------------


def _control_path() -> str:
    """A path no real application serves, fresh for each probe run (ADR-042)."""
    return "/janissary-control-" + secrets.token_hex(8) + "/"


def _mask_paths(text: str, paths: tuple[str, ...]) -> str:
    """Replace every form in which a response can echo any of these paths.

    The fragment is dropped (it never reaches the server), and each path is
    masked as sent, HTML-escaped and percent-encoded, with and without its
    trailing slash. Both responses of a comparison are masked with the same
    paths, so a path that also occurs in ordinary markup (/script in
    </script>) is masked on both sides alike.
    """
    forms = set()
    for path in paths:
        for p in {path, path.split("#", 1)[0]}:
            for q in {p, p.rstrip("/") if len(p) > 1 else p}:
                forms.update({q, html.escape(q, quote=True), quote(q, safe="/")})
                forms.add(quote(q, safe=""))
    for form in sorted((f for f in forms if f), key=len, reverse=True):
        text = text.replace(form, _PATH_MASK)
    return text


def _same_response(a: requests.Response, b: requests.Response, paths) -> bool:
    """Status, Location and body equal once both paths are masked in both."""
    if a.status_code != b.status_code:
        return False
    for x, y in (
        (a.headers.get("Location", "") or "", b.headers.get("Location", "") or ""),
        (a.text or "", b.text or ""),
    ):
        if _mask_paths(x, paths) != _mask_paths(y, paths):
            return False
    return True


def _kubernetes_evidence(platform: str, r: requests.Response) -> bool:
    """False for a Kubernetes 200 whose body is not a Kubernetes API object."""
    if platform != "kubernetes" or r.status_code not in (200, 201):
        return True
    body = r.text or ""
    return bool(_K8S_API_VERSION_RE.search(body) and _K8S_KIND_RE.search(body))


class AdminProbe:
    def __init__(
        self,
        target: str,
        timeout: float = 10.0,
        proxies: dict | None = None,
        session: requests.Session | None = None,
        user_agent: str | None = None,
        custom_paths: dict[str, tuple[str, ...]] | None = None,
    ) -> None:
        self.target = target
        self.timeout = timeout
        self.proxies = proxies
        self.session = session or requests.Session()
        self.user_agent = user_agent or DEFAULT_UA
        self.paths = custom_paths if custom_paths is not None else ADMIN_PATHS

    def _headers(self) -> dict:
        return {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/json,*/*;q=0.8",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }

    def _get(self, url: str) -> requests.Response | None:
        try:
            return self.session.get(
                url,
                headers=self._headers(),
                timeout=self.timeout,
                allow_redirects=False,
                proxies=self.proxies,
            )
        except requests.RequestException:
            return None

    def run(self) -> AdminProfile:
        profile = AdminProfile(target=self.target)

        # Baseline request to confirm the target is alive.
        home = self._get(self.target)
        if home is None:
            profile.notes.append("baseline request failed")
            return profile
        profile.reachable = True

        root_fp, root_sig, arming_reason = compute_root_state(home)
        # ADR-042: one random nonexistent path, answered the way the host
        # answers any path it does not serve.
        control_path = _control_path()
        control = self._get(urljoin(self.target, control_path))
        profile.arming = {
            "enabled": root_fp is not None,
            "reason": arming_reason,
            "control": "enabled" if control is not None else "no_response",
            "discarded_count": 0,
            "discarded_by_reason": {},
        }

        for platform, paths in self.paths.items():
            for path in paths:
                url = urljoin(self.target, path)
                r = self._get(url)
                profile.paths_probed += 1
                if r is None:
                    continue
                hit = self._classify(platform, path, r)
                if hit is None:
                    continue
                reason = None
                if profile.arming["enabled"]:
                    ct = (r.headers.get("content-type") or "").lower()
                    verdict = should_discard_admin_hit(
                        response_text=r.text or "",
                        response_content_type=ct,
                        root_fingerprint=root_fp,
                        root_signature_hex=root_sig,
                    )
                    if verdict.discard:
                        reason = SPA_CATCHALL_REASON
                        log.debug(
                            "discarded admin hit platform=%s path=%s hamming=%s sig_match=%s",
                            platform,
                            path,
                            verdict.hamming,
                            verdict.root_signature_match,
                        )
                if (
                    reason is None
                    and control is not None
                    and _same_response(r, control, (path, control_path))
                ):
                    reason = CONTROL_REASON
                if reason is None and not _kubernetes_evidence(platform, r):
                    reason = K8S_REASON
                if reason is not None:
                    profile.arming["discarded_count"] += 1
                    by = profile.arming["discarded_by_reason"]
                    by[reason] = by.get(reason, 0) + 1
                    continue
                profile.hits.append(hit)

        return profile

    def _classify(
        self, platform: str, path: str, r: requests.Response
    ) -> AdminHit | None:
        status = r.status_code
        location = r.headers.get("Location", "")
        body = r.text or ""

        # ---- Decide whether this is a hit at all ----
        is_hit = False
        if status in (200, 201):
            is_hit = True
        elif status in (301, 302, 303, 307, 308):
            # A redirect to a login path is a hit; a redirect to a
            # generic "not found" page is not.
            lowered = location.lower()
            if (
                path.lower().rstrip("/") in lowered
                or "login" in lowered
                or "signin" in lowered
            ):
                is_hit = True
        elif status in (401, 403) and platform in PROTECTED_IS_HIT:
            is_hit = True

        if not is_hit:
            return None

        # ---- Extract details ----
        title = ""
        m = TITLE_RE.search(body)
        if m:
            title = m.group(1).strip()[:120]

        version_hint = ""
        gm = GENERATOR_RE.search(body)
        if gm:
            version_hint = gm.group(1).strip()
        else:
            vm = VERSION_HINT_RE.search(body[:4096])
            if vm:
                version_hint = vm.group(1)
        if not version_hint:
            sb = SERVER_BANNER_RE.search(r.headers.get("Server", "") or "")
            if sb:
                server = r.headers.get("Server", "")
                vm = re.search(r"[\d.]+", server)
                if vm:
                    version_hint = vm.group(0)

        is_login_form = bool(PASSWORD_INPUT_RE.search(body) and FORM_RE.search(body))

        notes: list[str] = []
        if status in (401, 403):
            notes.append("access protected")
        if "X-Powered-By" in r.headers:
            notes.append(f"X-Powered-By: {r.headers['X-Powered-By']}")

        return AdminHit(
            platform=platform,
            path=path,
            status=status,
            location=location,
            is_login_form=is_login_form,
            title=title,
            version_hint=version_hint,
            notes=notes,
        )


# ---------------------------------------------------------------------------
# Convenience entry point
# ---------------------------------------------------------------------------


def probe_admin(
    target: str,
    timeout: float = 10.0,
    proxies: dict | None = None,
    session: requests.Session | None = None,
    custom_paths: dict[str, tuple[str, ...]] | None = None,
) -> AdminProfile:
    return AdminProbe(
        target=target,
        timeout=timeout,
        proxies=proxies,
        session=session,
        custom_paths=custom_paths,
    ).run()
