from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv


class ConfigError(RuntimeError):
    pass


def reject_unresolved_references() -> None:
    """Stop when a setting still holds a 1Password reference (op://vault/item/field) instead of the secret.

    `op run --env-file=.env -- <command>` swaps the references for the real values before the program starts. Started
    any other way, the reference text itself would be used as the token, and every call with it would fail confusingly.
    """
    names = sorted(name for name, value in os.environ.items() if value.strip().startswith("op://"))
    if names:
        raise ConfigError(
            f"{', '.join(names)} still hold 1Password references (op://...) instead of values. Start the program "
            "through the 1Password CLI so they are filled in, e.g.: op run --env-file=.env -- python -m soc_bot"
        )


_CREDENTIAL_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")


def secret(name: str) -> str:
    """A secret setting: the environment variable if it is set (how `op run` on Windows hands it over), else the
    systemd credential of the same name in lower case ($CREDENTIALS_DIRECTORY/discord_token for DISCORD_TOKEN).

    The credential is read when asked for and never copied into the environment, so it does not show up in
    `systemctl show` or a process listing. Empty string when neither exists.
    """
    value = os.getenv(name, "").strip()
    directory = os.getenv("CREDENTIALS_DIRECTORY", "").strip()
    if value or not directory or not _CREDENTIAL_NAME.match(name):
        return value
    try:
        return (Path(directory) / name.lower()).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _bool(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _int_or_none(name: str) -> int | None:
    value = os.getenv(name, "").strip()
    if not value:
        return None
    try:
        return int(value)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer ID") from exc


def _int_default(name: str, default: int) -> int:
    value = _int_or_none(name)
    return default if value is None else value


def _severity_list(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None:
        return default
    wanted = {p.strip().lower() for p in raw.split(",") if p.strip()}
    known = {s.lower(): s for s in ("High", "Medium", "Low", "Informational")}
    unknown = wanted - known.keys()
    if unknown:
        raise ConfigError(f"{name} has unknown severities: {', '.join(sorted(unknown))}. Use High, Medium, Low, Informational.")
    return tuple(s for k, s in known.items() if k in wanted)


def _id_set(name: str) -> frozenset[int]:
    raw = os.getenv(name, "")
    try:
        return frozenset(int(part) for part in raw.split(",") if part.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be a comma-separated list of integer IDs") from exc


def _str_list(name: str) -> tuple[str, ...]:
    return tuple(p.strip().lower() for p in os.getenv(name, "").split(",") if p.strip())


def _host_map(name: str) -> dict[str, str]:
    hosts: dict[str, str] = {}
    for part in os.getenv(name, "").split(","):
        if not part.strip():
            continue
        host, _, address = part.partition("=")
        host = host.strip().lower()
        try:
            if not host:
                raise ValueError(host)
            hosts[host] = str(ipaddress.ip_address(address.strip()))
        except ValueError as exc:
            raise ConfigError(f"{name} must look like host=ip,host=ip") from exc
    return hosts


@dataclass(frozen=True)
class Settings:
    discord_token: str = field(repr=False)
    guild_id: int | None
    allowed_channel_ids: frozenset[int]
    audit_channel_id: int | None
    read_role_ids: frozenset[int]
    triage_role_ids: frozenset[int]
    response_role_ids: frozenset[int]
    isolation_denylist: tuple[str, ...]
    mock_mode: bool
    alert_channel_id: int | None = None
    db_path: str = "incidents.db"
    webhook_host: str = "127.0.0.1"
    webhook_port: int = 8765
    webhook_secret: str = field(default="", repr=False)
    webhook_rate_limit: int = 30
    webhook_dedup_seconds: int = 3600  # repeats of an open incident inside this window are folded in; 0 turns it off
    first_response_severities: tuple[str, ...] = ("High", "Medium")  # new alerts of these severities get automatic read-only lookups; empty turns it off
    api_secret: str = field(default="", repr=False)  # read-only incident API; its routes exist only when this is set
    webhook_link_hosts: tuple[str, ...] = ()
    splunk_url: str = ""
    splunk_token: str = field(default="", repr=False)
    splunk_verify_tls: bool = True
    splunk_hec_url: str = ""
    splunk_hec_token: str = field(default="", repr=False)
    responder_user: str = "responder"
    responder_ssh_key: str = ""
    responder_known_hosts: str = ""
    responder_hosts: dict[str, str] = field(default_factory=dict)
    abuseipdb_api_key: str | None = field(default=None, repr=False)
    virustotal_api_key: str | None = field(default=None, repr=False)
    nvd_api_key: str | None = field(default=None, repr=False)
    opencti_url: str = ""  # the threat-intelligence platform, for example http://192.168.56.40:8080
    opencti_token: str = field(default="", repr=False)  # a read-only user's token, never the admin token
    audit_log_path: str = "audit.jsonl"
    log_level: str = "INFO"
    viewer_role_ids: frozenset[int] = frozenset()
    admin_role_ids: frozenset[int] = frozenset()
    ai_backend: str = "off"  # "off", "mock" (needs SOC_BOT_MOCK) or "claude_code"
    ai_command: str = "claude"
    ai_model: str = ""
    ai_timeout: float = 90.0
    ai_user_questions_per_hour: int = 12
    ai_auto_notes_per_hour: int = 6
    ai_daily_calls: int = 150
    ai_max_rows: int = 20

    @classmethod
    def from_env(cls, *, require_discord: bool = True, console: bool = False) -> Settings:
        load_dotenv()
        reject_unresolved_references()
        settings = cls(
            discord_token=secret("DISCORD_TOKEN"),
            guild_id=_int_or_none("DISCORD_GUILD_ID"),
            allowed_channel_ids=_id_set("ALLOWED_CHANNEL_IDS"),
            audit_channel_id=_int_or_none("AUDIT_CHANNEL_ID"),
            read_role_ids=_id_set("RBAC_READ_ROLE_IDS"),
            triage_role_ids=_id_set("RBAC_TRIAGE_ROLE_IDS"),
            response_role_ids=_id_set("RBAC_RESPONSE_ROLE_IDS"),
            isolation_denylist=_str_list("ISOLATION_DENYLIST"),
            mock_mode=_bool(os.getenv("SOC_BOT_MOCK")),
            alert_channel_id=_int_or_none("ALERT_CHANNEL_ID"),
            db_path=os.getenv("DB_PATH", "incidents.db").strip(),
            webhook_host=os.getenv("WEBHOOK_HOST", "127.0.0.1").strip(),
            webhook_port=_int_default("WEBHOOK_PORT", 8765),
            webhook_secret=secret("WEBHOOK_SECRET"),
            api_secret=secret("API_SECRET"),
            first_response_severities=_severity_list("FIRST_RESPONSE_SEVERITIES", ("High", "Medium")),
            webhook_rate_limit=_int_default("WEBHOOK_RATE_LIMIT", 30),
            webhook_dedup_seconds=_int_default("WEBHOOK_DEDUP_SECONDS", 3600),
            webhook_link_hosts=_str_list("WEBHOOK_LINK_HOSTS"),
            splunk_url=os.getenv("SPLUNK_URL", "").strip().rstrip("/"),
            splunk_token=secret("SPLUNK_TOKEN"),
            splunk_verify_tls=_bool(os.getenv("SPLUNK_VERIFY_TLS", "true")),
            splunk_hec_url=os.getenv("SPLUNK_HEC_URL", "").strip(),
            splunk_hec_token=secret("SPLUNK_HEC_TOKEN"),
            responder_user=os.getenv("RESPONDER_USER", "responder").strip(),
            responder_ssh_key=os.getenv("RESPONDER_SSH_KEY", "").strip(),
            responder_known_hosts=os.getenv("RESPONDER_KNOWN_HOSTS", "").strip(),
            responder_hosts=_host_map("RESPONDER_HOSTS"),
            abuseipdb_api_key=secret("ABUSEIPDB_API_KEY") or None,
            virustotal_api_key=secret("VIRUSTOTAL_API_KEY") or None,
            nvd_api_key=secret("NVD_API_KEY") or None,
            opencti_url=os.getenv("OPENCTI_URL", "").strip().rstrip("/"),
            opencti_token=secret("OPENCTI_TOKEN"),
            audit_log_path=os.getenv("AUDIT_LOG_PATH", "audit.jsonl"),
            log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
            viewer_role_ids=_id_set("RBAC_VIEWER_ROLE_IDS"),
            admin_role_ids=_id_set("RBAC_ADMIN_ROLE_IDS"),
            ai_backend=(os.getenv("AI_BACKEND", "").strip().lower() or ("mock" if _bool(os.getenv("SOC_BOT_MOCK")) else "off")),
            ai_command=os.getenv("AI_COMMAND", "claude").strip() or "claude",
            ai_model=os.getenv("AI_MODEL", "").strip(),
            ai_timeout=float(_int_default("AI_TIMEOUT_SECONDS", 90)),
            ai_user_questions_per_hour=_int_default("AI_USER_QUESTIONS_PER_HOUR", 12),
            ai_auto_notes_per_hour=_int_default("AI_AUTO_NOTES_PER_HOUR", 6),
            ai_daily_calls=_int_default("AI_DAILY_CALLS", 150),
            ai_max_rows=_int_default("AI_MAX_ROWS", 20),
        )
        settings.validate(require_discord=require_discord, console=console)
        return settings

    @property
    def alert_link_hosts(self) -> frozenset[str]:
        """Hostnames (any port) that alert links may point at: SPLUNK_URL's host plus WEBHOOK_LINK_HOSTS."""
        hosts = set(self.webhook_link_hosts)
        if self.splunk_url and (host := urlsplit(self.splunk_url).hostname):
            hosts.add(host.lower())
        return frozenset(hosts)

    def validate(self, *, require_discord: bool = True, console: bool = False) -> None:
        """`require_discord=False` is for the web console: its own logins, no Discord connection, no alert webhook.

        Strict by default: only the web console passes `console=True`, which is the one place AI_BACKEND=claude_code is allowed.
        """
        missing = []
        if require_discord and not self.discord_token:
            missing.append("DISCORD_TOKEN")
        if require_discord and not self.mock_mode and not self.webhook_secret:
            missing.append("WEBHOOK_SECRET")
        # Each backend is optional, but a half-configured one is an error.
        pairs = (
            (("SPLUNK_URL", "SPLUNK_TOKEN"), (self.splunk_url, self.splunk_token)),
            (("SPLUNK_HEC_URL", "SPLUNK_HEC_TOKEN"), (self.splunk_hec_url, self.splunk_hec_token)),
            (("OPENCTI_URL", "OPENCTI_TOKEN"), (self.opencti_url, self.opencti_token)),
            (("RESPONDER_HOSTS", "RESPONDER_SSH_KEY"), (self.responder_hosts, self.responder_ssh_key)),
        )
        if not self.mock_mode:
            for names, values in pairs:
                if any(values) and not all(values):
                    missing.extend(n for n, v in zip(names, values) if not v)
        if missing:
            raise ConfigError("Missing required settings: " + ", ".join(missing))
        if self.mock_mode:
            # Mock mode fakes isolation and hunts, so it must never run next to real backend settings.
            real = [n for names, values in pairs for n, v in zip(names, values) if v]
            if real:
                raise ConfigError(
                    "SOC_BOT_MOCK=true but real backend settings are present (" + ", ".join(real)
                    + "). Unset them or set SOC_BOT_MOCK=false."
                )
        if self.api_secret:
            if len(self.api_secret) < 32:
                raise ConfigError("API_SECRET must be at least 32 characters.")
            if self.api_secret == self.webhook_secret:
                raise ConfigError("API_SECRET must be a different secret from WEBHOOK_SECRET.")
        if self.webhook_rate_limit < 1:
            raise ConfigError("WEBHOOK_RATE_LIMIT must be at least 1.")
        if self.webhook_dedup_seconds < 0:
            raise ConfigError("WEBHOOK_DEDUP_SECONDS must be 0 (off) or more.")
        if not 1 <= self.webhook_port <= 65535:
            raise ConfigError("WEBHOOK_PORT must be between 1 and 65535.")
        if any("/" in h or ":" in h or " " in h for h in self.webhook_link_hosts):
            raise ConfigError("WEBHOOK_LINK_HOSTS must be bare hostnames, without scheme, port or path.")
        if require_discord and not (
            self.read_role_ids or self.triage_role_ids or self.response_role_ids
            or self.viewer_role_ids or self.admin_role_ids
        ):
            raise ConfigError(
                "No RBAC roles configured. Set RBAC_READ_ROLE_IDS / RBAC_TRIAGE_ROLE_IDS / "
                "RBAC_RESPONSE_ROLE_IDS (or the VIEWER / ADMIN variants) so the bot is not open to everyone."
            )
        if self.ai_backend not in {"off", "mock", "claude_code"}:
            raise ConfigError("AI_BACKEND must be off, mock or claude_code.")
        if self.ai_backend == "claude_code" and not console:
            raise ConfigError(
                "AI_BACKEND=claude_code is not allowed for the Discord bot. The real assistant is only for the owner's "
                "own PC, through the web console. Set AI_BACKEND=mock (with SOC_BOT_MOCK=true) or AI_BACKEND=off for the bot."
            )
        if self.ai_backend == "mock" and not self.mock_mode:
            raise ConfigError("AI_BACKEND=mock is only allowed together with SOC_BOT_MOCK=true.")
        if self.ai_timeout < 5:
            raise ConfigError("AI_TIMEOUT_SECONDS must be at least 5.")
        if min(self.ai_user_questions_per_hour, self.ai_auto_notes_per_hour, self.ai_daily_calls, self.ai_max_rows) < 1:
            raise ConfigError("The AI_* limits must each be at least 1.")
        if require_discord and not self.allowed_channel_ids:
            raise ConfigError(
                "No channels configured. Set ALLOWED_CHANNEL_IDS so commands are not accepted everywhere."
            )
