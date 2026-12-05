"""Find, read and safely edit the pqcgate config file.

Edits keep comments when ruamel.yaml is installed (python3-ruamel.yaml);
otherwise PyYAML is used and comments are lost (a .bak copy is kept).
Every write is validated with `pqcgate check` when the binary is found, and
rolled back if the gateway would refuse the file.

The system config (/etc/pqcgate/pqcgate.yaml, root:pqcgate 0640) is read and
written through pqcgate-ui-helper, started with pkexec: see read_privileged
and run_job.
"""

import io
import json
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
        return loads(f.read())


def loads(text):
    if ROUND_TRIP:
        data = _yaml.load(text)
    else:
        data = _pyyaml.load(text, Loader=_Loader)
    return data if data is not None else {}


def dumps(data):
    if ROUND_TRIP:
        buf = io.StringIO()
        _yaml.dump(data, buf)
        return buf.getvalue()
    return _pyyaml.safe_dump(data, sort_keys=False, default_flow_style=False)


def dump(data, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(dumps(data))


def _flow_map():
    """A new mapping written on one line, {like: this}, as the Go app does."""
    if ROUND_TRIP:
        from ruamel.yaml.comments import CommentedMap
        m = CommentedMap()
        m.fa.set_flow_style()
        return m
    return {}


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


# --- listeners ---------------------------------------------------------------

PROTOCOLS = ("smtp", "submission", "smtp-outbound", "imap", "pop3", "xmpp-c2s", "xmpp-s2s",
             "ldap", "tls", "dns", "kerberos")

_PROTO = {  # description, usual listen address, backend, PROXY protocol to the backend
    "smtp": ("Inbound mail (SMTP, port 25)", "0.0.0.0:25", "127.0.0.1:2525", True),
    "submission": ("Mail submission from clients (port 587)", "0.0.0.0:587", "127.0.0.1:2587", True),
    "smtp-outbound": ("Outbound mail relay (your MTA sends through it)", "127.0.0.1:10025", "", False),
    "imap": ("IMAP with STARTTLS (port 143)", "0.0.0.0:143", "127.0.0.1:1143", True),
    "pop3": ("POP3 with STARTTLS (port 110)", "0.0.0.0:110", "127.0.0.1:1110", True),
    "xmpp-c2s": ("XMPP clients (port 5222)", "0.0.0.0:5222", "127.0.0.1:15222", False),
    "xmpp-s2s": ("XMPP servers (port 5269)", "0.0.0.0:5269", "127.0.0.1:15269", False),
    "ldap": ("LDAP with StartTLS (port 389)", "0.0.0.0:389", "127.0.0.1:1389", False),
    "tls": ("Any implicit-TLS service (IMAPS 993, LDAPS 636, ...)", "0.0.0.0:993", "127.0.0.1:1143", True),
    "dns": ("DNS: DNSSEC algorithm checks (port 53)", "0.0.0.0:53", "127.0.0.1:5353", False),
    "kerberos": ("Kerberos KDC: PKINIT and etype checks (port 88)", "0.0.0.0:88", "127.0.0.1:1088", False),
}

_DEFAULT_SWITCH = {
    "smtp": "smtp_inbound", "smtp-outbound": "smtp_outbound", "submission": "submission", "imap": "imap",
    "pop3": "pop3", "xmpp-c2s": "xmpp", "xmpp-s2s": "xmpp", "ldap": "ldap", "tls": "implicit_tls",
    "dns": "dnssec", "kerberos": "kerberos",
}

# The editor's fields, in file order. Others in a listener are left alone.
LISTENER_FIELDS = ("name", "protocol", "switch", "listen", "backend", "backend_proxy_protocol",
                   "cert", "key", "hostname", "verify", "helo_name", "mx_port")


def describe(protocol):
    return _PROTO.get(protocol, (protocol,))[0]


def suggest(protocol):
    """(listen, backend, proxy): the gateway on the public port, the real
    server moved to a local one behind it."""
    d = _PROTO.get(protocol)
    return (d[1], d[2], d[3]) if d else ("", "", False)


def default_switch(protocol):
    return _DEFAULT_SWITCH.get(protocol, "")


def needs_tls(protocol):
    return protocol in ("smtp", "submission", "imap", "pop3", "xmpp-c2s", "xmpp-s2s", "ldap", "tls")


def needs_backend(protocol):
    return protocol != "smtp-outbound"


def listeners(data):
    """The listeners as plain dicts with every LISTENER_FIELDS key."""
    out = []
    for n in data.get("listeners") or []:
        n = n or {}
        d = {k: n.get(k) for k in LISTENER_FIELDS}
        for k in LISTENER_FIELDS:
            if k == "backend_proxy_protocol":
                d[k] = n.get(k) is True or str(n.get(k)).lower() == "true"
            elif k == "mx_port":
                try:
                    d[k] = int(n.get(k) or 0)
                except (TypeError, ValueError):
                    d[k] = 0
            else:
                d[k] = "" if n.get(k) is None else str(n.get(k))
        out.append(d)
    return out


def check_listener(lst):
    """The mistakes the editor can see before a save, as a sentence, or None."""
    bad = []
    if not str(lst.get("name") or "").strip():
        bad.append("a name")
    p = lst.get("protocol")
    if p not in PROTOCOLS:
        bad.append("a protocol")
    if not str(lst.get("listen") or "").strip():
        bad.append("a listen address")
    if needs_backend(p) and not str(lst.get("backend") or "").strip():
        bad.append("a backend")
    if needs_tls(p) and not (lst.get("cert") and lst.get("key")):
        bad.append("a certificate and key")
    if bad:
        return "The listener needs " + ", ".join(bad) + "."
    if lst.get("switch") and lst["switch"] not in SWITCHES:
        return "Unknown switch %s." % lst["switch"]
    if lst.get("verify") not in (None, "", "none", "pkix"):
        return "verify must be none or pkix."
    return None


def _write_listener(n, lst):
    p = lst.get("protocol")
    vals = dict(lst)
    if not needs_backend(p):
        vals["backend"] = ""
        vals["backend_proxy_protocol"] = False
    if not needs_tls(p):
        vals["cert"] = vals["key"] = vals["hostname"] = ""
    if p != "smtp-outbound":
        vals["verify"] = vals["helo_name"] = ""
        vals["mx_port"] = 0
    for k in LISTENER_FIELDS:
        v = vals.get(k)
        if k == "backend_proxy_protocol":
            v = True if v else None
        elif k == "mx_port":
            v = int(v) if v else None
        else:
            v = str(v).strip() if v else None
        if v is None:
            n.pop(k, None)
        else:
            n[k] = v


def add_listener(data, lst):
    err = check_listener(lst)
    if err:
        raise ValueError(err)
    seq = data.get("listeners")
    if seq is None:
        data["listeners"] = seq = []
        seq = data["listeners"]
    if ROUND_TRIP and len(seq) == 0 and hasattr(seq, "fa"):
        seq.fa.set_block_style()  # "listeners: []" becomes a block list
    n = _flow_map()
    _write_listener(n, lst)
    seq.append(n)


def update_listener(data, i, lst):
    """Rewrites listener i in place: comments and fields the editor doesn't
    know about are kept."""
    err = check_listener(lst)
    if err:
        raise ValueError(err)
    _write_listener(data["listeners"][i], lst)


def remove_listener(data, i):
    del data["listeners"][i]


def set_status_listen(data, addr):
    st = _map(data, "status")
    if addr:
        st["listen"] = addr
    else:
        st.pop("listen", None)


# --- first-run setup ---------------------------------------------------------

_SETUP_TEMPLATE = """# pqcgate policy, written by the pqcgate setup assistant.
# Modes: off | report (allow, log, tag) | enforce (refuse non-PQC sessions).
# Full reference: /usr/share/doc/pqcgate/examples/pqcgate.example.yaml
timezone: Local

log:
  file: %s
  reduction: balanced       # none | balanced | quiet | off

# Local endpoint for the pqcgate UIs and scripts: loopback or unix socket only.
status: {}

defaults:
  require_tls13: true       # hybrid ML-KEM needs TLS 1.3
  reject: temporary         # temporary = 4xx (sender retries), permanent = 5xx (bounce)

# The "cover everything" switch can raise every protocol switch but never
# lower one. Leave it off unless you accept refusing most of today's peers.
global:
  mode: off

allowlist:
  domains: []
  cidrs: []

switches: {}

listeners: []
"""


def new_config(protocol, listen, backend, proxy=False, cert="", key="", hostname="",
               mode="report", log_file="/var/log/pqcgate/events.jsonl", status_listen="127.0.0.1:8787", name=""):
    """A first config from the setup assistant's answers, as text."""
    data = loads(_SETUP_TEMPLATE % json.dumps(log_file))
    if status_listen:
        set_status_listen(data, status_listen)
    lst = {"name": name or protocol, "protocol": protocol, "listen": listen, "backend": backend,
           "backend_proxy_protocol": proxy, "cert": cert, "key": key, "hostname": hostname}
    if protocol == "smtp-outbound":
        lst.update(verify="none", helo_name=hostname, hostname="")
    add_listener(data, lst)
    set_mode(data, default_switch(protocol), mode)
    return dumps(data)


# --- safe write --------------------------------------------------------------

def find_pqcgate():
    if os.environ.get("PQCGATE_BIN"):
        return os.environ["PQCGATE_BIN"]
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


def writable(path):
    """Whether this user can replace path (or create it, with its folders)."""
    d = os.path.dirname(os.path.abspath(path)) or "."
    while not os.path.exists(d):
        parent = os.path.dirname(d)
        if parent == d:
            return False
        d = parent
    return os.access(d, os.W_OK) and (not os.path.exists(path) or os.access(path, os.W_OK))


def save(data, path, binary=None):
    """Write data to path atomically after validating it. Returns (ok, message)."""
    d = os.path.dirname(os.path.abspath(path)) or "."
    if writable(path):
        os.makedirs(d, exist_ok=True)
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


def save_text(text, path, binary=None):
    """Like save, for a whole file the setup assistant wrote."""
    return save(loads(text), path, binary)


# --- the system config and the service, through polkit -------------------------

SYSTEM_CONFIG = "/etc/pqcgate/pqcgate.yaml"
SERVICE = "pqcgate.service"


def find_helper():
    """pqcgate-ui-helper: $PQCGATE_UI_HELPER, the packaged one, or a dev build."""
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.environ.get("PQCGATE_UI_HELPER", ""), "/usr/libexec/pqcgate-ui/pqcgate-ui-helper",
              # ui/install.sh: PREFIX/share/pqcgate-ui/pqcgate_ui -> PREFIX/libexec/pqcgate-ui
              os.path.join(here, "..", "..", "..", "libexec", "pqcgate-ui", "pqcgate-ui-helper"),
              os.path.join(here, "..", "pqcgate-ui-helper")):  # source tree: go build -o ui/pqcgate-ui-helper
        if p and os.path.isfile(p) and os.access(p, os.X_OK):
            return os.path.abspath(p)
    return None


class HelperError(Exception):
    pass


def _pkexec(args, timeout=300):
    helper = find_helper()
    if not helper:
        raise HelperError("pqcgate-ui-helper is not installed (package pqcgate-ui), so the system config "
                          "and the service can't be changed from here")
    cmd = [helper] + args
    if os.geteuid() != 0:
        if not shutil.which("pkexec"):
            raise HelperError("pkexec (polkit) is not installed")
        cmd = ["pkexec"] + cmd
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise HelperError("timed out waiting for authorization")
    if p.returncode in (126, 127) and cmd[0] == "pkexec":
        raise HelperError("not authorized" if p.returncode == 126 else "authorization failed")
    return p


def read_privileged():
    """The system config's text, read as root (one polkit prompt)."""
    p = _pkexec(["read"])
    if p.returncode != 0:
        raise HelperError(p.stderr.strip() or "could not read %s" % SYSTEM_CONFIG)
    return p.stdout


def run_job(config_text=None, selfsigned_host=None, service=(), binary=None):
    """Asks the helper, as root, to do these in order: write a self-signed
    pair in /etc/pqcgate, install config_text as the system config, then run
    the service steps. config_text is checked here first, and again by the
    helper. Returns the helper's result dict; raises HelperError."""
    with tempfile.TemporaryDirectory(prefix="pqcgate-ui-") as d:
        job = {}
        if config_text is not None:
            cfg = os.path.join(d, "config.yaml")
            with open(cfg, "w", encoding="utf-8") as f:
                f.write(config_text)
            ok, out = check(cfg, binary)
            if ok is False:
                raise HelperError("config refused by pqcgate check, nothing saved:\n" + out)
            job["config"] = cfg
        if selfsigned_host:
            job["selfsigned"] = selfsigned_host
        if service:
            job["service"] = list(service)
        jf = os.path.join(d, "job.json")
        with open(jf, "w", encoding="utf-8") as f:
            json.dump(job, f)
        p = _pkexec(["job", jf])
        try:
            res = json.loads(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise HelperError(p.stderr.strip() or "the helper gave no result")
        if not res.get("ok"):
            raise HelperError(res.get("error") or "failed")
        return res


def self_signed_user(cert, key, host):
    """A self-signed pair for a per-user config, written as this user."""
    helper = find_helper()
    if not helper:
        raise HelperError("pqcgate-ui-helper is not installed (package pqcgate-ui)")
    p = subprocess.run([helper, "selfsigned", cert, key, host or "localhost"], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise HelperError(p.stderr.strip())


def service_manager():
    if os.path.isdir("/run/systemd/system"):
        return "systemd"
    if os.path.exists("/sbin/openrc-run"):
        return "openrc"
    return None


def service_state():
    """(installed, active, enabled) for the system service; None where unknown."""
    m = service_manager()

    def run(*a):
        try:
            return subprocess.run(list(a), capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return None
    if m == "systemd":
        p = run("systemctl", "show", SERVICE, "--property=LoadState,ActiveState,UnitFileState")
        if not p or p.returncode != 0:
            return None, None, None
        kv = dict(line.split("=", 1) for line in p.stdout.splitlines() if "=" in line)
        installed = kv.get("LoadState") == "loaded"
        return installed, kv.get("ActiveState"), kv.get("UnitFileState") == "enabled"
    if m == "openrc":
        installed = os.path.exists("/etc/init.d/pqcgate")
        p = run("rc-service", "pqcgate", "status")
        active = None if p is None else ("active" if p.returncode == 0 else "inactive")
        q = run("rc-update", "show", "default")
        enabled = None if q is None else any(line.split()[:1] == ["pqcgate"] for line in q.stdout.splitlines())
        return installed, active, enabled
    return None, None, None
