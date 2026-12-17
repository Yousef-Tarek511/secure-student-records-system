"""Loads application settings from gui/config.ini (never hardcoded in source)."""
import configparser
import os

_GUI_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONFIG_PATH = os.path.join(_GUI_ROOT, "config.ini")


class ConfigError(Exception):
    """Raised when config.ini is missing or invalid."""


def load() -> dict:
    cp = configparser.ConfigParser(interpolation=None)
    if not cp.read(CONFIG_PATH, encoding="utf-8"):
        raise ConfigError(
            f"config.ini not found at:\n{CONFIG_PATH}\n\n"
            "Copy config.example.ini to config.ini and set your SQL Server instance."
        )
    try:
        conn = cp.get("database", "connection_string").strip()
    except (configparser.NoSectionError, configparser.NoOptionError) as exc:
        raise ConfigError("config.ini must contain [database] connection_string.") from exc

    if not conn or "YOUR_SERVER" in conn or "YOUR_DATABASE" in conn:
        raise ConfigError(
            "Please edit config.ini and configure [database] connection_string."
        )

    return {
        "connection_string": conn,
        "impersonate": cp.getboolean("database", "impersonate_user", fallback=True),
        "timeout": cp.getint("database", "login_timeout_seconds", fallback=15),
        "debug": cp.getboolean("ui", "show_technical_errors", fallback=False),
        "exclude_capture": cp.getboolean("ui", "exclude_from_screen_capture", fallback=False),
    }
