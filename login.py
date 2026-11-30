#!/usr/bin/env python3
"""Login interativo no DeepSeek Web → grava userToken/cookie no config.json.

Uso:
  python3 login.py           # abre o browser; faz login; guarda sessão
  python3 login.py --discard # apaga perfil + limpa credenciais
  python3 login.py --check   # testa se o token atual ainda vale

A sessão do browser fica em .browser-profile/ (persistente).
Qualquer erro de auth (INVALID_TOKEN, ban, etc.) → descarta a sessão.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPConnection

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.environ.get("DEEPSEEK_CONFIG", os.path.join(HERE, "config.json"))
CONFIG_EXAMPLE_PATH = os.path.join(HERE, "config.example.json")
PROFILE_DIR = os.path.join(HERE, ".browser-profile")
# Clone do perfil real: Chrome BLOQUEIA debug no user-data-dir default.
DEBUG_PROFILE_DIR = os.path.join(HERE, ".chrome-debug-profile")
DEBUG_PORT = int(os.environ.get("DEEPSEEK_DEBUG_PORT", "9222"))
CHAT_URL = "https://chat.deepseek.com/"

# Preferência: Chrome (nativo/Flatpak) → Chromium → Brave.
_BROWSER_ALIASES = {
    "chrome": "com.google.Chrome",
    "google-chrome": "com.google.Chrome",
    "google-chrome-stable": "com.google.Chrome",
    "chromium": "org.chromium.Chromium",
    "chromium-browser": "org.chromium.Chromium",
}
# Ordem de descoberta (nativo Chrome → Flatpak Chrome → Chromium → Brave).
_DISCOVERY = (
    ("native", "/usr/bin/google-chrome-stable"),
    ("native", "/usr/bin/google-chrome"),
    ("native", "/opt/google/chrome/google-chrome"),
    ("which", "google-chrome-stable"),
    ("which", "google-chrome"),
    ("flatpak", "com.google.Chrome"),
    ("native", "/usr/bin/chromium-browser"),
    ("native", "/usr/bin/chromium"),
    ("native", "/snap/bin/chromium"),
    ("which", "chromium-browser"),
    ("which", "chromium"),
    ("flatpak", "org.chromium.Chromium"),
    ("native", "/usr/bin/brave-browser-stable"),
    ("native", "/usr/bin/brave-browser"),
    ("which", "brave-browser-stable"),
    ("which", "brave-browser"),
)


def _flatpak_installed(app_id):
    if not shutil.which("flatpak"):
        return False
    try:
        r = subprocess.run(
            ["flatpak", "info", app_id],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return r.returncode == 0
    except Exception:
        return False


def resolve_browser(explicit=None):
    """Devolve dict {type, cmd|path, label} — nativo ou Flatpak."""
    if explicit is None:
        env = os.environ.get("DEEPSEEK_BROWSER")
        if env:
            explicit = env

    if explicit:
        key = explicit.strip()
        # caminho absoluto / binário no PATH
        path = None
        if os.path.isfile(key) and os.access(key, os.X_OK):
            path = key
        else:
            path = shutil.which(key)
        if path:
            return {"type": "native", "path": path, "label": path}
        # alias chrome → flatpak
        app_id = _BROWSER_ALIASES.get(key) or (
            key if key.startswith("com.") or key.startswith("org.") else None
        )
        if app_id and _flatpak_installed(app_id):
            return {"type": "flatpak", "app_id": app_id, "label": f"{app_id} (Flatpak)"}
        raise FileNotFoundError(
            f"browser não encontrado: {explicit!r}\n"
            "Neste PC o Chrome é Flatpak — usa:\n"
            "  python3 login.py --browser chrome\n"
            "ou:\n"
            "  python3 login.py --browser com.google.Chrome"
        )

    for kind, value in _DISCOVERY:
        if kind == "native":
            if os.path.isfile(value) and os.access(value, os.X_OK):
                return {"type": "native", "path": value, "label": value}
        elif kind == "which":
            found = shutil.which(value)
            if found:
                return {"type": "native", "path": found, "label": found}
        elif kind == "flatpak" and _flatpak_installed(value):
            return {"type": "flatpak", "app_id": value, "label": f"{value} (Flatpak)"}
    raise FileNotFoundError(
        "nenhum browser encontrado (Chrome/Chromium/Brave, nativo ou Flatpak).\n"
        "Ex.: python3 login.py --browser chrome"
    )


def default_user_data_dir(browser):
    """Perfil real do browser (onde já estás logado) — não o .browser-profile vazio."""
    home = os.path.expanduser("~")
    if browser["type"] == "flatpak":
        app = browser["app_id"]
        if app == "com.google.Chrome":
            return os.path.join(home, ".var/app/com.google.Chrome/config/google-chrome")
        if app == "org.chromium.Chromium":
            return os.path.join(home, ".var/app/org.chromium.Chromium/config/chromium")
        return os.path.join(home, f".var/app/{app}/config")
    path = (browser.get("path") or "").lower()
    label = path
    if "brave" in label:
        return os.path.join(home, ".config/BraveSoftware/Brave-Browser")
    if "chromium" in label:
        return os.path.join(home, ".config/chromium")
    return os.path.join(home, ".config/google-chrome")


def kill_browser(browser):
    """Fecha o Chrome/Brave para libertar o perfil."""
    if browser.get("type") == "flatpak":
        subprocess.run(
            ["flatpak", "kill", browser["app_id"]],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    # reforço
    subprocess.run(
        ["pkill", "-f", "/app/extra/chrome"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    time.sleep(1.0)


def clone_profile_for_debug(src_dir, dst_dir):
    """Cópia REAL do perfil → pasta NÃO-default (Chrome exige isto p/ CDP).

    NÃO usar hardlinks: o Chrome do debug escreveria no perfil real e pode
    corromper o userToken.
    """
    if not os.path.isdir(src_dir):
        raise FileNotFoundError(f"perfil Chrome não encontrado: {src_dir}")
    if os.path.isdir(dst_dir):
        shutil.rmtree(dst_dir, ignore_errors=True)
    os.makedirs(os.path.dirname(dst_dir) or ".", exist_ok=True)
    print(
        f"[login] a copiar perfil → {dst_dir} (sem hardlinks; exclui caches)…",
        file=sys.stderr,
    )
    # rsync é mais rápido/resumível que shutil em árvores grandes
    excludes = [
        "--exclude=Cache/",
        "--exclude=Code Cache/",
        "--exclude=GPUCache/",
        "--exclude=GrShaderCache/",
        "--exclude=ShaderCache/",
        "--exclude=DawnGraphiteCache/",
        "--exclude=DawnWebGPUCache/",
        "--exclude=Service Worker/",
        "--exclude=BrowserMetrics/",
        "--exclude=Crash Reports/",
        "--exclude=CrashpadMetrics*",
        "--exclude=optimization_guide_model_store/",
        "--exclude=component_crx_cache/",
    ]
    if shutil.which("rsync"):
        r = subprocess.run(
            ["rsync", "-a", "--delete"] + excludes + [src_dir.rstrip("/") + "/", dst_dir.rstrip("/") + "/"],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(f"rsync falhou: {r.stderr[:300]}")
    else:
        shutil.copytree(
            src_dir,
            dst_dir,
            symlinks=True,
            ignore=shutil.ignore_patterns(
                "Cache", "Code Cache", "GPUCache", "GrShaderCache",
                "ShaderCache", "DawnGraphiteCache", "DawnWebGPUCache",
                "Service Worker", "BrowserMetrics", "Crash Reports",
                "CrashpadMetrics*", "optimization_guide_model_store",
                "component_crx_cache",
            ),
        )
    for name in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
        p = os.path.join(dst_dir, name)
        try:
            if os.path.lexists(p):
                os.unlink(p)
        except OSError:
            pass
    return dst_dir


def browser_launch_cmd(browser, port, url, user_data_dir):
    """Monta o argv com remote debugging num user-data-dir NÃO-default."""
    chrome_flags = [
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        f"--user-data-dir={user_data_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        "--profile-directory=Default",
        url,
    ]
    if browser["type"] == "native":
        return [browser["path"]] + chrome_flags
    return [
        "flatpak",
        "run",
        "--filesystem=home",
        f"--filesystem={user_data_dir}:create",
        browser["app_id"],
    ] + chrome_flags


def profile_in_use(profile_dir):
    """True se o Chrome já tem este user-data-dir aberto (SingletonLock / processos)."""
    if not profile_dir:
        return False
    lock = os.path.join(profile_dir, "SingletonLock")
    if os.path.exists(lock):
        # symlink para hostname-pid; se o pid vive, está em uso
        try:
            target = os.readlink(lock) if os.path.islink(lock) else ""
            if "-" in target:
                pid_s = target.rsplit("-", 1)[-1]
                if pid_s.isdigit() and os.path.exists(f"/proc/{pid_s}"):
                    return True
            # ficheiro/lock presente sem pid claro → assume em uso
            if os.path.exists(lock):
                return True
        except OSError:
            return True
    # fallback: processo chrome com este user-data-dir
    try:
        out = subprocess.check_output(["ps", "-eo", "args"], text=True, errors="replace")
    except Exception:
        return False
    needle = f"--user-data-dir={profile_dir}"
    for line in out.splitlines():
        if "chrome" in line.lower() and needle in line and "remote-debugging-port" not in line:
            return True
        if "chrome" in line.lower() and profile_dir in line and "zygote" not in line:
            # flatpak /app/extra/chrome sem flag explícita mas com metrics-dir no perfil
            if "Crashpad" in line or "type=" in line:
                continue
            if "/app/extra/chrome" in line or "google-chrome" in line:
                return True
    return False


def wait_profile_free(profile_dir, timeout=300):
    """Bloqueia até o utilizador fechar o Chrome deste perfil."""
    if not profile_in_use(profile_dir) and not profile_in_use_flatpak_default():
        return
    print(
        "[login] O Chrome já está aberto com o teu perfil — "
        "o debug port SÓ liga se o Chrome arrancar do zero.\n"
        "[login] Fecha TODAS as janelas do Chrome e espera…",
        file=sys.stderr,
    )
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not profile_in_use(profile_dir) and not profile_in_use_flatpak_default():
            # dá um segundo para libertar locks
            time.sleep(1.2)
            if not profile_in_use(profile_dir) and not profile_in_use_flatpak_default():
                print("[login] Chrome fechado — a continuar", file=sys.stderr)
                return
        time.sleep(0.8)
    raise TimeoutError("timeout à espera que feches o Chrome")


def profile_in_use_flatpak_default():
    """Chrome Flatpak a correr (mesmo sem --user-data-dir na cmdline)."""
    try:
        out = subprocess.check_output(["ps", "-eo", "args"], text=True, errors="replace")
    except Exception:
        return False
    for line in out.splitlines():
        # processo principal flatpak chrome (não zygote/crashpad)
        if "/app/extra/chrome" in line and "--type=" not in line and "crashpad" not in line:
            return True
        if "com.google.Chrome" in line and "flatpak" in line and "bwrap" not in line:
            if "info" in line or "run" in line:
                continue
    return False


# --------------------------------------------------------------- config I/O ----

def _default_config():
    """Base sem segredos: config.example.json se existir, senão defaults embutidos."""
    if os.path.exists(CONFIG_EXAMPLE_PATH):
        try:
            with open(CONFIG_EXAMPLE_PATH, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            if isinstance(cfg, dict):
                return cfg
        except Exception:
            pass
    return {
        "port": 8000,
        "host": "127.0.0.1",
        "userToken": "",
        "cookie": "",
        "deviceId": "",
        "hifLeim": "",
        "shumeiDeviceId": "",
        "locale": "pt_BR",
        "timezoneOffset": -10800,
        "clientVersion": "2.10.0",
        "defaultModel": "deepseek-chat",
        "searchEnabled": False,
        "thinkingEnabled": False,
    }


def load_config():
    """Lê config.json local. Se ainda não existir, parte do example (sem gravar)."""
    cfg = _default_config()
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            disk = json.load(f)
        if isinstance(disk, dict):
            cfg.update(disk)
    cfg.setdefault("port", 8000)
    cfg.setdefault("host", "127.0.0.1")
    cfg.setdefault("userToken", "")
    cfg.setdefault("cookie", "")
    cfg.setdefault("deviceId", "")
    cfg.setdefault("locale", "pt_BR")
    cfg.setdefault("timezoneOffset", -10800)
    cfg.setdefault("clientVersion", "2.10.0")
    cfg.setdefault("defaultModel", "deepseek-chat")
    return cfg


def save_config(cfg):
    """Grava config.json (criado pelo login; nunca vai para o git)."""
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")


def discard_session(reason=""):
    """Limpa token/cookie do config. Nunca apaga o perfil real do Chrome."""
    cfg = load_config()
    cfg["userToken"] = ""
    cfg["cookie"] = ""
    save_config(cfg)
    for d in (PROFILE_DIR, DEBUG_PROFILE_DIR):
        if os.path.isdir(d):
            shutil.rmtree(d, ignore_errors=True)
    msg = "credenciais limpas no config.json (perfil do Chrome intacto)"
    if reason:
        msg += f": {reason}"
    print(f"[login] {msg}", file=sys.stderr)
    return cfg


def is_auth_error(exc_or_text):
    text = str(exc_or_text).upper()
    compact = text.replace(" ", "_").replace("-", "_")
    needles = (
        "INVALID_TOKEN", "TOKEN_EXPIRED", "UNAUTHORIZED",
        "AUTHORIZATION_FAILED", "SUSPEND", "SUSPENDED", "BANNED",
        "CHALLENGE_REQUIRED", "40303", "40002", "40003",
        "NOT_LOGIN", "AUTHENTICATION",
    )
    return any(n in text or n in compact for n in needles)


# ----------------------------------------------------------- mini CDP client ----

class CdpError(RuntimeError):
    pass


class MiniWs:
    """WebSocket cliente mínimo (só o que o CDP precisa)."""

    def __init__(self, url):
        # ws://127.0.0.1:PORT/devtools/page/ID
        assert url.startswith("ws://")
        rest = url[5:]
        hostport, _, path = rest.partition("/")
        path = "/" + path
        if ":" in hostport:
            host, port_s = hostport.split(":", 1)
            port = int(port_s)
        else:
            host, port = hostport, 80
        self.sock = socket.create_connection((host, port), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CdpError("CDP websocket handshake falhou")
            buf += chunk
        if b"101" not in buf.split(b"\r\n", 1)[0]:
            raise CdpError(f"CDP upgrade recusado: {buf[:200]!r}")
        expected = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        )
        if expected not in buf:
            # alguns browsers ok sem validar; seguimos
            pass
        self._id = 0

    def send_json(self, obj):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        fin_opcode = 0x80 | 0x1  # text
        mask_bit = 0x80
        n = len(data)
        header = bytearray([fin_opcode])
        if n < 126:
            header.append(mask_bit | n)
        elif n < 65536:
            header.append(mask_bit | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(mask_bit | 127)
            header.extend(struct.pack("!Q", n))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(header + masked)

    def recv_json(self, timeout=10):
        self.sock.settimeout(timeout)
        # frame header
        hdr = self._recv_exact(2)
        opcode = hdr[0] & 0x0F
        masked = bool(hdr[1] & 0x80)
        ln = hdr[1] & 0x7F
        if ln == 126:
            ln = struct.unpack("!H", self._recv_exact(2))[0]
        elif ln == 127:
            ln = struct.unpack("!Q", self._recv_exact(8))[0]
        if masked:
            mask = self._recv_exact(4)
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(self._recv_exact(ln)))
        else:
            payload = self._recv_exact(ln)
        if opcode == 0x8:
            raise CdpError("CDP websocket fechado")
        if opcode == 0x9:  # ping → pong
            self._send_raw(0xA, payload)
            return self.recv_json(timeout=timeout)
        return json.loads(payload.decode("utf-8"))

    def _send_raw(self, opcode, payload):
        fin_opcode = 0x80 | opcode
        mask_bit = 0x80
        n = len(payload)
        header = bytearray([fin_opcode, mask_bit | n])
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(header + masked)

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise CdpError("CDP conexão cortada")
            buf += chunk
        return buf

    def call(self, method, params=None, timeout=15):
        self._id += 1
        mid = self._id
        self.send_json({"id": mid, "method": method, "params": params or {}})
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = self.recv_json(timeout=max(0.5, deadline - time.time()))
            if msg.get("id") == mid:
                if "error" in msg:
                    raise CdpError(str(msg["error"]))
                return msg.get("result")
        raise CdpError(f"timeout CDP {method}")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def cdp_list_targets(port=DEBUG_PORT):
    conn = HTTPConnection("127.0.0.1", port, timeout=3)
    conn.request("GET", "/json/list")
    res = conn.getresponse()
    data = json.loads(res.read().decode("utf-8"))
    conn.close()
    return data


def cdp_version(port=DEBUG_PORT):
    conn = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/json/version")
        res = conn.getresponse()
        ok = res.status == 200
        res.read()
        return ok
    except Exception:
        return False
    finally:
        conn.close()


def wait_debug_port(port=DEBUG_PORT, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cdp_version(port):
            return True
        time.sleep(0.25)
    return False


def pick_chat_target(targets):
    pages = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
    for t in pages:
        if "deepseek.com" in (t.get("url") or ""):
            return t
    return pages[0] if pages else None


# DeepSeek web userToken é opaco ~64 chars (pode conter + / =).
_MIN_TOKEN_LEN = 48


def extract_token_from_localstorage(raw):
    """localStorage.userToken pode ser string opaca ou JSON com .value."""
    if raw is None:
        return ""
    if isinstance(raw, dict):
        return str(raw.get("value") or raw.get("token") or "")
    s = str(raw).strip()
    if not s or s == "null":
        return ""
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                return str(obj.get("value") or obj.get("token") or "")
        except json.JSONDecodeError:
            # fallback: apanhar "value":"..." sem partir no +
            m = re.search(r'"value"\s*:\s*"((?:\\.|[^"\\])*)"', s)
            if m:
                try:
                    return json.loads(f'"{m.group(1)}"')
                except Exception:
                    return m.group(1)
    return s


def token_looks_valid(token):
    t = (token or "").strip()
    if len(t) < _MIN_TOKEN_LEN:
        return False
    # não aceitar JSON cru / lixo
    if t.startswith("{") or " " in t:
        return False
    return True


def grab_credentials_via_cdp(port=DEBUG_PORT):
    targets = cdp_list_targets(port)
    target = pick_chat_target(targets)
    if not target:
        raise CdpError("nenhuma página CDP encontrada")
    # Preferir página já no chat.deepseek.com
    for t in targets:
        if t.get("type") == "page" and "chat.deepseek.com" in (t.get("url") or ""):
            if t.get("webSocketDebuggerUrl"):
                target = t
                break
    ws = MiniWs(target["webSocketDebuggerUrl"])
    try:
        ws.call("Runtime.enable")
        ws.call("Network.enable")
        # garantir origem deepseek
        url = target.get("url") or ""
        if "chat.deepseek.com" not in url:
            ws.call("Page.enable")
            ws.call("Page.navigate", {"url": CHAT_URL})
            time.sleep(2.0)
        result = ws.call(
            "Runtime.evaluate",
            {
                "expression": """(() => {
  const raw = localStorage.getItem('userToken');
  const device = localStorage.getItem('deepseek-device-id:chat')
    || localStorage.getItem('deviceId')
    || localStorage.getItem('ds_device_id')
    || '';
  const hif = localStorage.getItem('hif_leim_cached') || '';
  return JSON.stringify({raw, device, hif, href: location.href});
})()""",
                "returnByValue": True,
            },
        )
        payload = ((result or {}).get("result") or {}).get("value") or "{}"
        try:
            info = json.loads(payload) if isinstance(payload, str) else {}
        except json.JSONDecodeError:
            info = {"raw": payload}
        token = extract_token_from_localstorage(info.get("raw"))
        device_id = str(info.get("device") or "").strip().strip('"')
        hif_leim = str(info.get("hif") or "").strip().strip('"')
        # cookies
        cookies = ws.call("Network.getAllCookies") or {}
        parts = []
        for c in cookies.get("cookies") or []:
            domain = c.get("domain") or ""
            if "deepseek.com" not in domain:
                continue
            parts.append(f"{c['name']}={c['value']}")
        cookie_header = "; ".join(parts)
        return {
            "userToken": token,
            "cookie": cookie_header,
            "deviceId": device_id,
            "hifLeim": hif_leim,
            "url": info.get("href") or target.get("url") or "",
        }
    finally:
        ws.close()


# --------------------------------------------------------------- browser ----

def launch_browser(port=DEBUG_PORT, browser=None, isolated=False):
    if cdp_version(port):
        print(f"[login] browser debug já ativo na porta {port}", file=sys.stderr)
        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{port}/json/new?{urllib.parse.quote(CHAT_URL)}",
                timeout=3,
            ).read()
        except Exception:
            pass
        return None

    resolved = resolve_browser(browser)
    real_udd = default_user_data_dir(resolved)

    # Chrome recusa DevTools no user-data-dir *default* — mesmo com a flag.
    # Por isso: fechar Chrome → clonar perfil para pasta não-default → debug.
    if not isolated:
        print("[login] a garantir que o Chrome está fechado…", file=sys.stderr)
        kill_browser(resolved)
        wait_profile_free(real_udd, timeout=60)
        user_data_dir = clone_profile_for_debug(real_udd, DEBUG_PROFILE_DIR)
        mode = f"clone do teu perfil ({real_udd} → {user_data_dir})"
    else:
        os.makedirs(PROFILE_DIR, exist_ok=True)
        user_data_dir = PROFILE_DIR
        mode = "isolado (.browser-profile)"

    cmd = browser_launch_cmd(resolved, port, CHAT_URL, user_data_dir)
    print(f"[login] a abrir {resolved['label']} [{mode}]…", file=sys.stderr)
    err_log = open(os.path.join(HERE, ".login-chrome.err"), "w", encoding="utf-8")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=err_log,
        start_new_session=True,
    )
    if not wait_debug_port(port, timeout=45):
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            err_log.flush()
            err_log.close()
            tip = open(os.path.join(HERE, ".login-chrome.err"), encoding="utf-8").read()[-500:]
        except Exception:
            tip = ""
        raise RuntimeError(
            "browser não abriu a porta de debug a tempo.\n"
            "Fecha o Chrome e tenta: python3 login.py --browser chrome\n"
            + (f"stderr: {tip}" if tip else "")
        )
    try:
        err_log.close()
    except Exception:
        pass
    print(f"[login] debug OK em 127.0.0.1:{port}", file=sys.stderr)
    return proc


def wait_for_login(port=DEBUG_PORT, timeout=300):
    print(
        "[login] à espera do userToken no chat.deepseek.com… "
        f"(mín. {_MIN_TOKEN_LEN} chars; timeout {timeout}s)",
        file=sys.stderr,
    )
    deadline = time.time() + timeout
    last_err = None
    last_len = 0
    while time.time() < deadline:
        try:
            creds = grab_credentials_via_cdp(port)
            token = creds.get("userToken") or ""
            last_len = len(token)
            if token_looks_valid(token):
                print(f"[login] token encontrado ({len(token)} chars)", file=sys.stderr)
                return creds
            if token:
                print(
                    f"[login] token ainda curto/inválido ({len(token)} chars) — a esperar…",
                    file=sys.stderr,
                )
        except Exception as exc:
            last_err = exc
        time.sleep(0.8)
    raise TimeoutError(
        f"timeout à espera do login (último token len={last_len})"
        + (f" (erro: {last_err})" if last_err else "")
    )


def verify_credentials(cfg):
    """Chamada leve à API sem descartar sessão no proxy (evita double-discard)."""
    sys.path.insert(0, HERE)
    import proxy as p

    # Pedido direto — NÃO usar unwrap() do proxy (esse descarta em INVALID_TOKEN).
    try:
        headers = p.base_headers(cfg)
        req = urllib.request.Request(
            p.BASE + "/api/v0/chat_session/create",
            data=b"{}",
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as res:
            data = json.loads(res.read().decode("utf-8", "replace"))
        if isinstance(data, dict) and data.get("code"):
            return False, data.get("msg") or f"code {data.get('code')}"
        inner = (data or {}).get("data") or {}
        if inner.get("biz_code"):
            return False, inner.get("biz_msg") or f"biz_code {inner.get('biz_code')}"
        return True, "ok"
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:200]
        return False, f"HTTP {exc.code}: {body}"
    except Exception as exc:
        return False, str(exc)


def cmd_login(timeout=300, browser=None, isolated=False):
    try:
        launch_browser(browser=browser, isolated=isolated)
        creds = wait_for_login(timeout=timeout)
        cfg = load_config()
        cfg["userToken"] = creds["userToken"]
        cfg["cookie"] = creds["cookie"]
        if creds.get("deviceId"):
            cfg["deviceId"] = creds["deviceId"]
        if creds.get("hifLeim"):
            cfg["hifLeim"] = creds["hifLeim"]
        save_config(cfg)
        print(
            f"[login] guardado: token={len(cfg['userToken'])} chars, "
            f"cookie={len(cfg['cookie'])} chars",
            file=sys.stderr,
        )
        ok, msg = verify_credentials(cfg)
        if not ok:
            print(f"[login] verificação falhou: {msg}", file=sys.stderr)
            print(
                "[login] config.json mantido — abre o chat.deepseek.com no Chrome, "
                "confirma o login, fecha o Chrome e corre login.py outra vez.",
                file=sys.stderr,
            )
            return 2
        print("[login] sessão OK — podes usar o proxy", file=sys.stderr)
        return 0
    except KeyboardInterrupt:
        print("\n[login] cancelado", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"[login] erro: {exc}", file=sys.stderr)
        return 1


def cmd_check():
    cfg = load_config()
    if not cfg.get("userToken"):
        print("[login] sem userToken — corre: python3 login.py", file=sys.stderr)
        return 1
    ok, msg = verify_credentials(cfg)
    if ok:
        print("[login] token válido", file=sys.stderr)
        return 0
    print(f"[login] falhou: {msg}", file=sys.stderr)
    if is_auth_error(msg):
        discard_session(msg)
        return 2
    return 1


def main():
    ap = argparse.ArgumentParser(description="Login DeepSeek Web → config.json")
    ap.add_argument("--discard", action="store_true", help="apaga sessão guardada")
    ap.add_argument("--check", action="store_true", help="verifica token atual")
    ap.add_argument("--timeout", type=int, default=300, help="segundos à espera do login")
    ap.add_argument(
        "--browser",
        default=None,
        help="chrome | google-chrome-stable | com.google.Chrome | /caminho/binário. "
             "Default: Chrome nativo → Chrome Flatpak → Chromium → Brave",
    )
    ap.add_argument(
        "--isolated",
        action="store_true",
        help="usa .browser-profile/ vazio em vez do perfil real do Chrome",
    )
    args = ap.parse_args()
    if args.discard:
        discard_session("pedido manual")
        return 0
    if args.check:
        return cmd_check()
    return cmd_login(timeout=args.timeout, browser=args.browser, isolated=args.isolated)


if __name__ == "__main__":
    sys.exit(main() or 0)
