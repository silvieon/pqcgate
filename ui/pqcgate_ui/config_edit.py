"""Find, read and safely edit the pqcgate config file.

Edits keep comments when ruamel.yaml is installed (python3-ruamel.yaml);
otherwise PyYAML is used and comments are lost (a .bak copy is kept).
Every write is validated with `pqcgate check` when the binary is found, and
rolled back if the gateway would refuse the file.
"""

import os
import shutil
import subprocess
import tempfile

try:
    from ruamel.yaml import YAML  # round-trip: keeps comments and layout

    _yaml = YAML()
    _yaml.preserve_quotes = True
    _yaml.width = 4096
    ROUND_TRIP = True
except ImportError:  # pragma: no cover - depends on the system
    import re

    import yaml as _pyyaml

    ROUND_TRIP = False

    class _Loader(_pyyaml.SafeLoader):
        """YAML 1.2 booleans, as the gateway reads them: `mode: off` is the
        string "off", not false (PyYAML defaults to YAML 1.1)."""

    _Loader.yaml_implicit_resolvers = {
        k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:bool"]
        for k, v in _pyyaml.SafeLoader.yaml_implicit_resolvers.items()
    }
    _Loader.add_implicit_resolver(
        "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF"))

MODES = ("off", "report", "enforce")
SWITCHES = (
    "smtp_inbound", "smtp_outbound", "submission", "imap", "pop3", "xmpp", "ldap",
    "implicit_tls", "dnssec", "kerberos", "ikev2", "wireguard",
)
VERDICTS = ("pass", "allowlisted", "off", "violation", "reject")
PRESETS = ("none", "balanced", "quiet", "off")
LEVELS = ("info", "warn", "error")


def config_candidates(env=None):
    """Same search order as `pqcgate config-path` on Linux (XDG spec)."""
    env = os.environ if env is None else env
    c = []
    if env.get("PQCGATE_CONFIG"):
        c.append(env["PQCGATE_CONFIG"])
    if os.name == "nt":
        if env.get("APPDATA"):
            c.append(os.path.join(env["APPDATA"], "pqcgate", "pqcgate.yaml"))
        c.append(os.path.join(env.get("ProgramData", r"C:\ProgramData"), "pqcgate", "pqcgate.yaml"))
        return c
    home = env.get("XDG_CONFIG_HOME", "")
    if not os.path.isabs(home):
        home = os.path.join(os.path.expanduser("~"), ".config")
    c.append(os.path.join(home, "pqcgate", "pqcgate.yaml"))
    for d in (env.get("XDG_CONFIG_DIRS") or "/etc/xdg").split(":"):
        if os.path.isabs(d):
            c.append(os.path.join(d, "pqcgate", "pqcgate.yaml"))
    c.append("/etc/pqcgate/pqcgate.yaml")
    return c


def find_config(env=None):
    c = config_candidates(env)
    for p in c:
        if os.path.isfile(p):
            return p
    return c[-1]


def user_css_path(env=None):
    env = os.environ if env is None else env
    if os.name == "nt":
        return os.path.join(env.get("APPDATA", ""), "pqcgate", "ui.css")
    home = env.get("XDG_CONFIG_HOME", "")
    if not os.path.isabs(home):
        home = os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(home, "pqcgate", "ui.css")


def load(path):
    with open(path, "r", encoding="utf-8") as f:
        if ROUND_TRIP:
            data = _yaml.load(f)
        else:
            data = _pyyaml.load(f, Loader=_Loader)
    return data if data is not None else {}


def dump(data, path):
    with open(path, "w", encoding="utf-8") as f:
        if ROUND_TRIP:
            _yaml.dump(data, f)
        else:
            _pyyaml.safe_dump(data, f, sort_keys=False, default_flow_style=False)


def _map(parent, key):
    v = parent.get(key)
    if v is None:
        v = {}
        parent[key] = v
    return v


# --- edits on the loaded document --------------------------------------------

def get_mode(data, name):
    if name == "global":
        return str((data.get("global") or {}).get("mode", "off"))
    return str(((data.get("switches") or {}).get(name) or {}).get("mode", "off"))


def has_schedule(data, name):
    sw = data.get("global") if name == "global" else (data.get("switches") or {}).get(name)
    return bool(sw and sw.get("schedule"))


def set_mode(data, name, mode):
    if mode not in MODES:
        raise ValueError("mode must be off, report or enforce")
    if name == "global":
        _map(data, "global")["mode"] = mode
        return
    if name not in SWITCHES:
        raise ValueError("unknown switch " + name)
    sws = _map(data, "switches")
    sw = sws.get(name)
    if sw is None:
        sws[name] = {"mode": mode}
    else:
        sw["mode"] = mode


def allowlist(data, kind):
    """kind: domains | cidrs. Returns display strings."""
    out = []
    for e in ((data.get("allowlist") or {}).get(kind) or []):
        if isinstance(e, dict):
            s = str(e.get("name") or e.get("cidr") or e.get("value") or "")
            if e.get("until"):
                s += "  (until " + str(e["until"]) + ")"
            if e.get("note"):
                s += "  # " + str(e["note"])
            out.append(s)
        else:
            out.append(str(e))
    return out


def allowlist_add(data, kind, value):
    value = value.strip()
    if not value:
        raise ValueError("empty entry")
    lst = _map(data, "allowlist").get(kind)
    if lst is None:
        lst = []
        data["allowlist"][kind] = lst
    lst.append(value)


def allowlist_remove(data, kind, index):
    lst = (data.get("allowlist") or {}).get(kind) or []
    del lst[index]


def log_settings(data):
    lg = data.get("log") or {}
    b = lg.get("batch") or {}
    r = lg.get("rate_limit") or {}
    s = lg.get("sample") or {}
    iv = b.get("interval", None)
    return {
        "enabled": lg.get("enabled", True) is not False,
        "reduction": str(lg.get("reduction", "none") or "none"),
        "level": str(lg.get("level", "") or ""),
        "batch_interval": parse_seconds(iv) if iv is not None else None,
        "batch_verdicts": list(b.get("verdicts") or []),
        "sample": {str(k): int(v) for k, v in s.items()},
        "rate_per_second": r.get("per_second"),
        "burst": r.get("burst"),
        "file": lg.get("file", ""),
    }


def set_log(data, enabled=None, reduction=None, level=None, batch_interval=None,
            batch_verdicts=None, sample=None, rate_per_second=None, burst=None):
    """None leaves a setting alone; "" or 0 clears an override (preset applies)."""
    lg = _map(data, "log")
    if enabled is not None:
        if enabled:
            lg.pop("enabled", None)
        else:
            lg["enabled"] = False
    if reduction is not None:
        if reduction not in PRESETS:
            raise ValueError("unknown preset")
        lg["reduction"] = reduction
    if level is not None:
        if level == "":
            lg.pop("level", None)
        elif level in LEVELS:
            lg["level"] = level
        else:
            raise ValueError("level must be info, warn or error")
    if batch_interval is not None or batch_verdicts is not None:
        if batch_interval == -1:  # back to the preset
            lg.pop("batch", None)
        else:
            b = _map(lg, "batch")
            if batch_interval is not None:
                b["interval"] = "%ds" % int(batch_interval)
            if batch_verdicts is not None:
                bad = [v for v in batch_verdicts if v not in VERDICTS]
                if bad:
                    raise ValueError("unknown verdicts: " + ", ".join(bad))
                b["verdicts"] = list(batch_verdicts)
    if sample is not None:
        clean = {k: int(v) for k, v in sample.items() if int(v) > 1}
        if clean:
            lg["sample"] = clean
        else:
            lg.pop("sample", None)
    if rate_per_second is not None:
        if rate_per_second == -1:
            lg.pop("rate_limit", None)
        else:
            r = _map(lg, "rate_limit")
            r["per_second"] = float(rate_per_second) if rate_per_second % 1 else int(rate_per_second)
            if burst:
                r["burst"] = int(burst)
            else:
                r.pop("burst", None)


def parse_seconds(v):
    """'90s', '5m', '1h', '1m30s' or a number of seconds."""
    if isinstance(v, (int, float)):
        return int(v)
    s, total, num = str(v).strip(), 0, ""
    units = {"h": 3600, "m": 60, "s": 1}
    i = 0
    while i < len(s):
        ch = s[i]
        if ch.isdigit() or ch == ".":
            num += ch
        elif s.startswith("ms", i):
            total += float(num or 0) / 1000
            num = ""
            i += 1
        elif ch in units:
            total += float(num or 0) * units[ch]
            num = ""
        else:
            raise ValueError("bad duration " + s)
        i += 1
    if num:
        total += float(num)
    return int(total)


# --- safe write --------------------------------------------------------------

def find_pqcgate():
    for name in ("pqcgate", "pqcgate.exe"):
        p = shutil.which(name)
        if p:
            return p
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "..", "..", "pqcgate"), "/usr/local/bin/pqcgate", "/usr/bin/pqcgate"):
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return os.path.abspath(p)
    return None


def check(path, binary=None):
    """Run `pqcgate check`. Returns (ok, output); ok is None if no binary."""
    binary = binary or find_pqcgate()
    if not binary:
        return None, "pqcgate binary not found; the gateway will validate on reload"
    try:
        p = subprocess.run([binary, "check", "-c", path], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)
    return p.returncode == 0, (p.stdout + p.stderr).strip()


def save(data, path, binary=None):
    """Write data to path atomically after validating it. Returns (ok, message)."""
    d = os.path.dirname(os.path.abspath(path)) or "."
    if not os.access(d, os.W_OK) or (os.path.exists(path) and not os.access(path, os.W_OK)):
        return False, ("no permission to write %s. Run the UI as a user who can edit it, "
                       "or keep your config in ~/.config/pqcgate/pqcgate.yaml" % path)
    fd, tmp = tempfile.mkstemp(prefix=".pqcgate-ui-", suffix=".yaml", dir=d)
    os.close(fd)
    try:
        dump(data, tmp)
        ok, out = check(tmp, binary)
        if ok is False:
            return False, "config refused by pqcgate check, nothing saved:\n" + out
        if os.path.exists(path):
            shutil.copy2(path, path + ".bak")
            st = os.stat(path)
            try:
                os.chmod(tmp, st.st_mode & 0o777)
            except OSError:
                pass
        os.replace(tmp, path)
        tmp = None
        note = "" if ROUND_TRIP else " (PyYAML: comments were not kept; previous file in .bak)"
        return True, "saved " + path + note
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
