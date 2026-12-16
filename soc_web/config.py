from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from dotenv import load_dotenv

from soc_bot.config import (
    ConfigError,
    _bool,
    _int_default,
    reject_unresolved_references,
    secret,
)

LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
WILDCARD_HOSTS = ("", "0.0.0.0", "::")


def default_hosts(bind_host: str, configured: str) -> tuple[str, ...]:
    """The accepted Host names: the configured list, else loopback plus the address it listens on (any, if it listens on all)."""
    names = tuple(h.strip().lower() for h in configured.split(",") if h.strip())
    if names:
        return names
    if bind_host in WILDCARD_HOSTS:
        return ()
    return tuple(dict.fromkeys((*LOOPBACK_HOSTS, bind_host.lower())))


def check_relay_host(ai_backend: str, host: str) -> None:
    """The real assistant sends data to Anthropic through the owner's login, so the console may only offer it on loopback."""
    if ai_backend == "claude_code" and host.strip().lower() not in LOOPBACK_HOSTS:
        raise ConfigError(
            "AI_BACKEND=claude_code needs SOC_WEB_HOST to be 127.0.0.1, ::1 or localhost: the real assistant is only "
            f"for the owner's own PC. SOC_WEB_HOST is {host!r}. Use AI_BACKEND=mock or off, or listen on loopback."
        )


@dataclass(frozen=True)
class WebSettings:
    secret_key: str = field(repr=False)
    host: str = "127.0.0.1"
    port: int = 8080
    users_db: str = "web_users.db"
    session_hours: int = 8
    # Cookies are marked Secure by default, so a plain-HTTP lab address needs SOC_WEB_SECURE_COOKIES=false.
    secure_cookies: bool = True
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    # Host names the console answers to (a Host header outside the list is refused). Empty means any, which is only
    # the default when it listens on every address and no list was given.
    allowed_hosts: tuple[str, ...] = ()
    # How many reverse proxies sit in front. 0 means none, so X-Forwarded-* headers are ignored and cannot be forged.
    trusted_proxies: int = 0
    # The bot's read-only incident API on soc-siem. Both set: the console shows live incidents and cannot change them.
    bot_api_url: str = ""
    bot_api_secret: str = field(default="", repr=False)
    # Demo mode (off by default): a button that sends five fixed commands to the lab victim, see soc_web/demo.py.
    demo: bool = False
    demo_host: str = "soc-victim"  # the name Splunk and the incidents use for the victim
    demo_ssh_host: str = "192.168.56.20"
    demo_ssh_user: str = "mus"
    demo_ssh_key: str = ""  # a path to the private key; the key is limited on the victim to one script
    # Optional second button: start a Caldera operation. Needs the red API key (never stored; see start-console.ps1).
    demo_caldera_url: str = ""
    demo_caldera_key: str = ""
    demo_caldera_adversary: str = "SOC demo discovery"
    demo_caldera_adversary_all: str = "SOC full coverage"
    demo_caldera_group: str = "red"
    # Where the lab's other machines are, for the "start the lab" button (same demo key; each VM limits it to one script).
    demo_siem_ssh_host: str = "192.168.56.10"
    demo_siem_ssh_user: str = "soc-siem"
    demo_attacker_ssh_host: str = "192.168.56.30"
    demo_attacker_ssh_user: str = "mus"
    demo_start_lab: bool = False

    @property
    def remote(self) -> tuple[str, str] | None:
        return (self.bot_api_url, self.bot_api_secret) if self.bot_api_url and self.bot_api_secret else None

    @classmethod
    def from_env(cls, *, mock_mode: bool = False) -> WebSettings:
        load_dotenv()
        reject_unresolved_references()
        key = secret("SOC_WEB_SECRET_KEY")
        if not key and mock_mode:
            key = secrets.token_hex(32)  # demo only: sessions end when the process restarts
        host = os.getenv("SOC_WEB_HOST", "127.0.0.1").strip()
        settings = cls(
            secret_key=key,
            host=host,
            port=_int_default("SOC_WEB_PORT", 8080),
            users_db=os.getenv("SOC_WEB_USERS_DB", "web_users.db").strip(),
            session_hours=_int_default("SOC_WEB_SESSION_HOURS", 8),
            secure_cookies=_bool(os.getenv("SOC_WEB_SECURE_COOKIES", "true")),
            max_failed_logins=_int_default("SOC_WEB_MAX_FAILED_LOGINS", 5),
            lockout_minutes=_int_default("SOC_WEB_LOCKOUT_MINUTES", 15),
            allowed_hosts=default_hosts(host, os.getenv("SOC_WEB_ALLOWED_HOSTS", "")),
            trusted_proxies=_int_default("SOC_WEB_TRUSTED_PROXIES", 0),
            bot_api_url=os.getenv("SOC_BOT_API_URL", "").strip(),
            bot_api_secret=secret("SOC_BOT_API_SECRET"),
            demo=_bool(os.getenv("SOC_WEB_DEMO", "false")),
            demo_host=os.getenv("DEMO_HOST", "soc-victim").strip(),
            demo_ssh_host=os.getenv("DEMO_SSH_HOST", "192.168.56.20").strip(),
            demo_ssh_user=os.getenv("DEMO_SSH_USER", "mus").strip(),
            demo_ssh_key=os.getenv("DEMO_SSH_KEY", "").strip(),
            demo_caldera_url=os.getenv("DEMO_CALDERA_URL", "").strip(),
            demo_caldera_key=os.getenv("DEMO_CALDERA_KEY", "").strip(),
            demo_caldera_adversary=os.getenv("DEMO_CALDERA_ADVERSARY", "SOC demo discovery").strip(),
            demo_caldera_adversary_all=os.getenv("DEMO_CALDERA_ADVERSARY_ALL", "SOC full coverage").strip(),
            demo_caldera_group=os.getenv("DEMO_CALDERA_GROUP", "red").strip(),
            demo_siem_ssh_host=os.getenv("DEMO_SIEM_SSH_HOST", "192.168.56.10").strip(),
            demo_siem_ssh_user=os.getenv("DEMO_SIEM_SSH_USER", "soc-siem").strip(),
            demo_attacker_ssh_host=os.getenv("DEMO_ATTACKER_SSH_HOST", "192.168.56.30").strip(),
            demo_attacker_ssh_user=os.getenv("DEMO_ATTACKER_SSH_USER", "mus").strip(),
            demo_start_lab=_bool(os.getenv("DEMO_START_LAB", "false")),
        )
        settings.validate(mock_mode=mock_mode)
        return settings

    def validate(self, *, mock_mode: bool = False) -> None:
        if len(self.secret_key) < 32:
            raise ConfigError(
                "SOC_WEB_SECRET_KEY must be at least 32 characters. Generate one with: "
                'python -c "import secrets; print(secrets.token_hex(32))"'
            )
        if not 1 <= self.port <= 65535:
            raise ConfigError("SOC_WEB_PORT must be between 1 and 65535.")
        if not 0 <= self.trusted_proxies <= 5:
            raise ConfigError("SOC_WEB_TRUSTED_PROXIES must be between 0 and 5.")
        if bool(self.bot_api_url) != bool(self.bot_api_secret):
            raise ConfigError("SOC_BOT_API_URL and SOC_BOT_API_SECRET must be set together, or both left empty.")
        if self.bot_api_url:
            if urlsplit(self.bot_api_url).scheme not in ("http", "https") or not urlsplit(self.bot_api_url).hostname:
                raise ConfigError("SOC_BOT_API_URL must look like http://192.168.56.10:8765")
            if len(self.bot_api_secret) < 32:
                raise ConfigError("SOC_BOT_API_SECRET must be at least 32 characters (the bot's API_SECRET).")
        if self.demo:
            if self.host.strip().lower() not in LOOPBACK_HOSTS:
                raise ConfigError(
                    "SOC_WEB_DEMO=true needs SOC_WEB_HOST to be 127.0.0.1, ::1 or localhost: the demo button runs "
                    f"commands on the lab victim, so it is only for the owner's own PC. SOC_WEB_HOST is {self.host!r}."
                )
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", self.demo_host):
                raise ConfigError("DEMO_HOST must be the victim's host name, for example soc-victim.")
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", self.demo_ssh_user) or not self.demo_ssh_host:
                raise ConfigError("DEMO_SSH_USER and DEMO_SSH_HOST must be set to the victim's login and address.")
            if not mock_mode and not self.demo_ssh_key:
                raise ConfigError("SOC_WEB_DEMO=true needs DEMO_SSH_KEY: the path to the demo private key (see docs/demo-mode.md).")
            if self.demo_start_lab:
                if not self.demo_caldera_url:
                    raise ConfigError("DEMO_START_LAB=true needs DEMO_CALDERA_URL: the lab start-up leads into the Caldera attack.")
                for who in (self.demo_siem_ssh_user, self.demo_attacker_ssh_user):
                    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", who):
                        raise ConfigError("DEMO_SIEM_SSH_USER and DEMO_ATTACKER_SSH_USER must be plain login names.")
                if not self.demo_siem_ssh_host or not self.demo_attacker_ssh_host:
                    raise ConfigError("DEMO_SIEM_SSH_HOST and DEMO_ATTACKER_SSH_HOST must be set.")
            if self.demo_caldera_url:
                parts = urlsplit(self.demo_caldera_url)
                if parts.scheme not in ("http", "https") or not parts.hostname:
                    raise ConfigError("DEMO_CALDERA_URL must look like http://192.168.56.30:8888")
                if not mock_mode and not self.demo_caldera_key:
                    raise ConfigError("DEMO_CALDERA_URL needs DEMO_CALDERA_KEY: Caldera's red API key (see docs/demo-mode.md).")
                if not self.demo_caldera_adversary or not self.demo_caldera_adversary_all or not re.fullmatch(r"[A-Za-z0-9._ -]{1,64}", self.demo_caldera_group):
                    raise ConfigError("DEMO_CALDERA_ADVERSARY, DEMO_CALDERA_ADVERSARY_ALL and DEMO_CALDERA_GROUP must be set (group: letters, digits, . _ -).")
        if min(self.session_hours, self.max_failed_logins, self.lockout_minutes) < 1:
            raise ConfigError(
                "SOC_WEB_SESSION_HOURS, SOC_WEB_MAX_FAILED_LOGINS and SOC_WEB_LOCKOUT_MINUTES must be at least 1."
            )
