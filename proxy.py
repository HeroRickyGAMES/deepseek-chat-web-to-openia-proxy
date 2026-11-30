#!/usr/bin/env python3
"""OpenAI-compatible proxy for the DeepSeek Web API (chat.deepseek.com).

Python 3.9+ standard library + wasmtime (bundled in ./vendor) to run DeepSeek's
own SHA3 WASM module for the DeepSeekHashV1 proof-of-work. No npm/Node needed.
"""

import base64
import hashlib
import json
import mimetypes
import os
import re
import secrets
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "vendor"))
try:
    import wasmtime
except ImportError:
    sys.stderr.write(
        "wasmtime não encontrado. Instale com: pip install wasmtime==51.0.0\n"
    )
    raise

BASE = "https://chat.deepseek.com"
WASM_PATH = os.path.join(HERE, "sha3_wasm_bg.7b9ca65ddd.wasm")
CONFIG_PATH = os.environ.get("DEEPSEEK_CONFIG", os.path.join(HERE, "config.json"))


class UpstreamError(Exception):
    def __init__(self, status, message, code=None):
        super().__init__(message)
        self.status = status
        self.code = code


# ---------------------------------------------------------------- config -----

def load_config():
    cfg = {
        "port": 8000,
        "host": "127.0.0.1",
        "userToken": "",
        "cookie": "",
        "deviceId": "e058f237-c22e-455a-a004-1c1a4012560e",
        "hifLeim": "",
        "shumeiDeviceId": "",
        "locale": "pt_BR",
        "timezoneOffset": -10800,
        "clientVersion": "2.10.0",
        "defaultModel": "deepseek-chat",
        "searchEnabled": False,
        "thinkingEnabled": False,
        # Rollover: novo chat DeepSeek com resumo quando a sessão enche.
        "rolloverTokens": 90000,
        "maxSeedChars": 24000,
        "summaryChars": 12000,
    }
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, encoding="utf-8") as f:
                cfg.update(json.load(f))
        except Exception as exc:
            print(f"[config] falha ao ler {CONFIG_PATH}: {exc}", file=sys.stderr)
    envmap = {
        "PORT": "port", "HOST": "host",
        "DEEPSEEK_USER_TOKEN": "userToken", "DEEPSEEK_COOKIE": "cookie",
        "DEEPSEEK_DEVICE_ID": "deviceId", "DEEPSEEK_HIF_LEIM": "hifLeim",
        "DEEPSEEK_SHUMEI_DEVICE_ID": "shumeiDeviceId",
    }
    for key, name in envmap.items():
        if key in os.environ:
            cfg[name] = os.environ[key]
    try:
        cfg["port"] = int(cfg["port"])
        cfg["timezoneOffset"] = int(cfg["timezoneOffset"])
    except (TypeError, ValueError):
        raise SystemExit("port e timezoneOffset devem ser números")
    return cfg


# ------------------------------------------------------------- PoW solver ----

class PowSolver:
    """Runs DeepSeek's official wasm-bindgen module to solve DeepSeekHashV1.

    Engine/Module are shared; each solve() gets its own Store+Instance.
    Wasmtime Store is not thread-safe — sharing one across ThreadingHTTPServer
    worker threads corrupts the stack walker and aborts the process.
    """

    def __init__(self, wasm_path):
        self.engine = wasmtime.Engine()
        self.module = wasmtime.Module.from_file(self.engine, wasm_path)
        self._local = threading.local()

    def _ctx(self):
        """Per-thread Store/Instance (reused within the same worker thread)."""
        ctx = self._local
        if getattr(ctx, "store", None) is None:
            store = wasmtime.Store(self.engine)
            exports = wasmtime.Instance(store, self.module, []).exports(store)
            ctx.store = store
            ctx.exports = exports
            ctx.memory = exports["memory"]
        return ctx

    def _write_string(self, ctx, text):
        data = text.encode("utf-8")
        ptr = ctx.exports["__wbindgen_export_0"](ctx.store, len(data), 1)
        ctx.memory.write(ctx.store, data, ptr)
        return ptr, len(data)

    def solve(self, challenge, prefix, difficulty):
        ctx = self._ctx()
        ret = ctx.exports["__wbindgen_add_to_stack_pointer"](ctx.store, -16)
        cp, cl = self._write_string(ctx, challenge)
        pp, pl = self._write_string(ctx, prefix)
        ctx.exports["wasm_solve"](ctx.store, ret, cp, cl, pp, pl, float(difficulty))
        raw = ctx.memory.read(ctx.store, ret, ret + 16)
        status = struct.unpack_from("<i", raw, 0)[0]
        value = struct.unpack_from("<d", raw, 8)[0]
        ctx.exports["__wbindgen_add_to_stack_pointer"](ctx.store, 16)
        return None if status == 0 else int(value)

    def header(self, ch, target_path):
        prefix = f'{ch["salt"]}_{ch["expire_at"]}_'
        answer = self.solve(ch["challenge"], prefix, ch["difficulty"])
        if answer is None:
            raise UpstreamError(502, "PoW solver não encontrou resposta (challenge expirado?)")
        payload = {
            "algorithm": ch.get("algorithm", "DeepSeekHashV1"),
            "challenge": ch["challenge"],
            "salt": ch["salt"],
            "answer": answer,
            "signature": ch["signature"],
            "target_path": target_path,
        }
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return base64.b64encode(raw).decode("ascii")


# --------------------------------------------------------------- helpers -----

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")


def base_headers(cfg):
    h = {
        "Accept": "*/*",
        "Accept-Language": "pt-BR,pt;q=0.9",
        "Content-Type": "application/json",
        "Origin": BASE,
        "Referer": BASE + "/",
        "User-Agent": UA,
        "x-client-bundle-id": "com.deepseek.chat",
        "x-client-locale": str(cfg["locale"]),
        "x-client-platform": "web",
        "x-client-timezone-offset": str(cfg["timezoneOffset"]),
        "x-client-version": str(cfg["clientVersion"]),
        "x-device-id": str(cfg["deviceId"]),
        "x-device-model": "",
    }
    if cfg.get("userToken"):
        h["Authorization"] = "Bearer " + str(cfg["userToken"])
    if cfg.get("cookie"):
        h["Cookie"] = str(cfg["cookie"])
    if cfg.get("hifLeim"):
        h["x-hif-leim"] = str(cfg["hifLeim"])
    return h


def discard_auth_session(reason=""):
    """Limpa token/cookie em disco + memória quando o DeepSeek rejeita o login."""
    try:
        from login import discard_session
        discard_session(reason or "auth error")
    except Exception as exc:
        print(f"[auth] falha ao descartar sessão: {exc}", file=sys.stderr)
        # fallback mínimo em memória/disco
        try:
            cfg = load_config()
            cfg["userToken"] = ""
            cfg["cookie"] = ""
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
                f.write("\n")
        except Exception:
            pass
    handler_cls = globals().get("Handler")
    if handler_cls is not None and getattr(handler_cls, "cfg", None) is not None:
        handler_cls.cfg["userToken"] = ""
        handler_cls.cfg["cookie"] = ""


def is_auth_failure(exc_or_text):
    """Deteta auth morta. DeepSeek manda 'invalid token' (com espaço) OU INVALID_TOKEN."""
    text = str(exc_or_text).upper()
    compact = text.replace(" ", "_").replace("-", "_")
    needles = (
        "INVALID_TOKEN", "TOKEN_EXPIRED", "UNAUTHORIZED",
        "AUTHORIZATION_FAILED", "SUSPEND", "SUSPENDED", "BANNED",
        "CHALLENGE_REQUIRED", "40303", "40002", "40003",
        "NOT_LOGIN", "AUTHENTICATION", "FORBIDDEN",
    )
    if any(n in text or n in compact for n in needles):
        return True
    code = getattr(exc_or_text, "code", None)
    try:
        if int(code) in (40002, 40003, 40303, 401, 403):
            return True
    except (TypeError, ValueError):
        pass
    return False


def _auth_failed_error(msg, code=None):
    """UpstreamError 401 + descarta sessão + mensagem acionável para o OpenCode."""
    detail = (msg or "invalid token").strip()
    err = UpstreamError(
        401,
        f"{detail}. Corre: python3 login.py  (sessão descartada; o proxy recarrega sozinho depois).",
        code,
    )
    discard_auth_session(detail)
    return err


def unwrap(data):
    if not isinstance(data, dict):
        raise UpstreamError(502, f"resposta inesperada do DeepSeek: {str(data)[:200]}")
    if data.get("code"):
        err = UpstreamError(401, data.get("msg") or f"DeepSeek code {data['code']}", data["code"])
        if is_auth_failure(err):
            raise _auth_failed_error(str(err), data.get("code"))
        raise err
    inner = data.get("data") or {}
    if inner.get("biz_code"):
        err = UpstreamError(401, inner.get("biz_msg") or f"DeepSeek biz_code {inner['biz_code']}",
                            inner["biz_code"])
        if is_auth_failure(err):
            raise _auth_failed_error(str(err), inner.get("biz_code"))
        raise err
    return inner.get("biz_data") or inner or data


def api_json(endpoint, body, cfg, timeout=30):
    req = urllib.request.Request(
        BASE + endpoint,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=base_headers(cfg),
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:
            text = res.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")
        raise UpstreamError(exc.code, f"DeepSeek HTTP {exc.code}: {text[:200]}")
    except Exception as exc:
        raise UpstreamError(502, f"não foi possível acessar o DeepSeek: {exc}")
    try:
        return unwrap(json.loads(text))
    except json.JSONDecodeError:
        raise UpstreamError(502, f"DeepSeek retornou JSON inválido: {text[:200]}")


def api_get_json(endpoint, cfg, timeout=30):
    headers = base_headers(cfg)
    headers.pop("Content-Type", None)
    req = urllib.request.Request(BASE + endpoint, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:
            text = res.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")
        raise UpstreamError(exc.code, f"DeepSeek HTTP {exc.code}: {text[:200]}")
    except Exception as exc:
        raise UpstreamError(502, f"não foi possível acessar o DeepSeek: {exc}")
    try:
        return unwrap(json.loads(text))
    except json.JSONDecodeError:
        raise UpstreamError(502, f"DeepSeek retornou JSON inválido: {text[:200]}")


def read_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(p.get("text", "") for p in content
                         if isinstance(p, dict) and p.get("type") == "text")
    return ""


# --------------------------------------------------------------- DSML tools --
# OpenCode ensina tools; DeepSeek responde em markup DSML no texto.
# Convertemos DSML → tool_calls OpenAI e limpamos o markup do content.

_DSML_PIPE = r"[|｜]{1,2}"
_DSML_TAG = re.compile(
    rf"</?\s*{_DSML_PIPE}\s*DSML\s*{_DSML_PIPE}\s*[^>]*>",
    re.IGNORECASE,
)
_DSML_INVOKE = re.compile(
    rf"<\s*{_DSML_PIPE}\s*DSML\s*{_DSML_PIPE}\s*invoke\s+name=\"([^\"]+)\"\s*>"
    rf"(.*?)"
    rf"</\s*{_DSML_PIPE}\s*DSML\s*{_DSML_PIPE}\s*invoke\s*>",
    re.IGNORECASE | re.DOTALL,
)
_DSML_PARAM = re.compile(
    rf"<\s*{_DSML_PIPE}\s*DSML\s*{_DSML_PIPE}\s*parameter\s+name=\"([^\"]+)\"([^>]*)>"
    rf"(.*?)"
    rf"</\s*{_DSML_PIPE}\s*DSML\s*{_DSML_PIPE}\s*parameter\s*>",
    re.IGNORECASE | re.DOTALL,
)
_DSML_CALLS_WRAP = re.compile(
    rf"<\s*{_DSML_PIPE}\s*DSML\s*{_DSML_PIPE}\s*(?:tool_)?calls\s*>"
    rf"(.*?)"
    rf"</\s*{_DSML_PIPE}\s*DSML\s*{_DSML_PIPE}\s*(?:tool_)?calls\s*>",
    re.IGNORECASE | re.DOTALL,
)
_TOOL_XML_BLOCK = re.compile(
    r"<(?:tool_calls|function_calls|tool_call|function_call)\b[^>]*>.*?"
    r"</(?:tool_calls|function_calls|tool_call|function_call)\s*>",
    re.IGNORECASE | re.DOTALL,
)
_TOOL_XML_TAG = re.compile(
    r"</?(?:tool_calls|function_calls|tool_call|function_call|invoke|parameter)\b[^>]*>",
    re.IGNORECASE,
)
_DSML_HOLD = re.compile(
    r"(?:<|</)\s*[|｜]{0,2}\s*(?:D(?:S(?:M(?:L)?)?)?)?\s*[|｜]{0,2}\s*\w*$"
    r"|<\s*(?:/?\s*t(?:o(?:o(?:l(?:_(?:c(?:a(?:l(?:l(?:s)?)?)?)?)?)?)?)?)?)?$"
    r"|<\s*(?:/?\s*f(?:u(?:n(?:c(?:t(?:i(?:o(?:n(?:_(?:c(?:a(?:l(?:l(?:s)?)?)?)?)?)?)?)?)?)?)?)?)?)?$"
    r"|<\s*(?:/?\s*i(?:n(?:v(?:o(?:k(?:e)?)?)?)?)?)?$"
    r"|<\s*(?:/?\s*p(?:a(?:r(?:a(?:m(?:e(?:t(?:e(?:r)?)?)?)?)?)?)?)?)?$"
    r"|<{1,3}O(?:P(?:E(?:N(?:A(?:I(?:_(?:T(?:O(?:O(?:L(?:_(?:C(?:A(?:L(?:L(?:S)?)?)?)?)?)?)?)?)?)?)?)?)?)?)?)?(?:>{0,4})?$"
    # Marcador abreviado <<>> (e prefixos < / << / <<> ) — não emitir até fechar ou JSON.
    r"|<{1,4}>{0,4}$"
    r"|(?:^|\n)\s*(?:c(?:a(?:l(?:l)?)?)?|r(?:u(?:n)?)?)\s*(?:t(?:o(?:o(?:l)?)?)?)?\s*$",
    re.IGNORECASE,
)


def _parse_param_body(attrs, body):
    """DSML parameter: string=\"true\">body  OU  string=\"valor\"> (valor no atributo)."""
    body = (body or "").strip()
    attrs = attrs or ""
    m = re.search(r"""string\s*=\s*(["'])(.*?)\1""", attrs, re.IGNORECASE | re.DOTALL)
    if m:
        sval = m.group(2)
        low = sval.lower()
        if low == "true":
            return body
        if low == "false":
            if body:
                try:
                    return json.loads(body)
                except Exception:
                    return body
            return False
        # Valor no atributo (ex.: search query="...")
        return body if body else sval
    if body:
        try:
            return json.loads(body)
        except Exception:
            return body
    return body


# Aliases que o modelo inventa vs schema real do OpenCode.
_TOOL_ARG_ALIASES = {
    "write": {
        "filepath": "path", "file_path": "path", "file": "path", "filename": "path",
        "text": "content", "body": "content", "data": "content", "source": "content",
    },
    "edit": {
        "filepath": "path", "file_path": "path", "file": "path",
        "old_string": "oldString", "oldtext": "oldString", "old": "oldString",
        "new_string": "newString", "newtext": "newString", "new": "newString",
    },
    "bash": {
        "cmd": "command", "cmd_line": "command", "cmdline": "command",
        "script": "command", "shell_command": "command",
    },
    "shell": {
        "cmd": "command", "cmd_line": "command", "script": "command",
    },
    "read": {
        "filepath": "path", "file_path": "path", "file": "path", "filename": "path",
    },
}
# Built-ins do OpenCode: tool calls DIRETAS (nunca tools.write dentro de execute).
_BUILTIN_TOOLS = {"write", "edit", "read", "shell", "bash", "grep", "glob", "patch", "webfetch", "websearch"}
# Aliases de nome de tool
_TOOL_NAME_ALIASES = {
    "bash": "shell",
    "run": "shell",
    "terminal": "shell",
    "cmd": "shell",
    "create_file": "write",
    "write_file": "write",
    "read_file": "read",
    "str_replace": "edit",
    "search_replace": "edit",
}


def _norm_key(key):
    return re.sub(r"[^a-z0-9]", "", (key or "").lower())


def normalize_tool_args(name, args):
    if not isinstance(args, dict):
        return args
    short = (name or "").split(".")[-1].lower()
    short = _TOOL_NAME_ALIASES.get(short, short)
    mapping = dict(_TOOL_ARG_ALIASES.get(short, {}))
    # bash aliases usam o mapa de shell
    if short == "shell":
        mapping.update(_TOOL_ARG_ALIASES.get("bash", {}))
    norm_map = {_norm_key(k): v for k, v in mapping.items()}
    norm_map.setdefault("filepath", "path")
    out = {}
    for k, v in args.items():
        nk = _norm_key(k)
        dest = mapping.get(k) or mapping.get(k.lower()) or norm_map.get(nk) or k
        if dest not in out:
            out[dest] = v
    return out


def _rewrite_execute_code(code):
    """Corrige JS gerado pelo modelo: tools.write/bash → não existem no Code Mode.

    Built-ins não estão em `tools.*` dentro de execute. Se o código só chama um
    built-in, o proxy promove para tool call direta (feito em wrap_opencode_tool).
    Aqui só reescreve bash→shell em paths Code Mode legítimos.
    """
    if not isinstance(code, str):
        return code
    code = re.sub(r"\btools\.bash\b", "tools.shell", code)
    return code


_EXECUTE_BUILTIN_CALL = re.compile(
    r"""(?:await\s+)?tools\.(write|edit|read|bash|shell)\s*\(\s*(\{.*?\})\s*\)""",
    re.DOTALL,
)


def _try_promote_execute_to_builtin(code):
    """Se execute só faz tools.write/edit/read/shell(...), promove a tool direta."""
    if not isinstance(code, str):
        return None
    # remover return/console.log wrappers superficiais
    snippets = []
    for m in _EXECUTE_BUILTIN_CALL.finditer(code):
        snippets.append((m.group(1).lower(), m.group(2)))
    if len(snippets) != 1:
        return None
    # garantir que não há outras calls tools.*
    others = re.findall(r"tools\.([A-Za-z_][\w.]*)\s*\(", code)
    others = [o for o in others if o.split(".")[0].lower() not in
              ("write", "edit", "read", "bash", "shell")]
    if others:
        return None
    name, obj_src = snippets[0]
    try:
        args = json.loads(obj_src)
    except Exception:
        # JSON do modelo pode ter aspas simples — tentativa leve
        try:
            args = json.loads(obj_src.replace("'", '"'))
        except Exception:
            return None
    if not isinstance(args, dict):
        return None
    name = _TOOL_NAME_ALIASES.get(name, name)
    args = normalize_tool_args(name, args)
    return name, args


def wrap_opencode_tool(name, args):
    """Ajusta nome/args ao OpenCode: write/shell/edit/read = tool calls DIRETAS."""
    raw_name = (name or "").strip()
    short = raw_name.split(".")[-1].lower()

    # tools.write / tools.bash como nome de invoke → built-in direto
    if raw_name.startswith("tools."):
        path = raw_name[6:]  # after tools.
        top = path.split(".", 1)[0].lower()
        if top in _BUILTIN_TOOLS or top in _TOOL_NAME_ALIASES:
            short = _TOOL_NAME_ALIASES.get(top, top)
            args = normalize_tool_args(short, args if isinstance(args, dict) else {})
            return short, args
        # Code Mode real (browser, automation, …) → execute
        js = f"return await {raw_name}({json.dumps(args if isinstance(args, dict) else {}, ensure_ascii=False)});"
        return "execute", {"code": js}

    if short == "execute" or raw_name == "execute":
        if not isinstance(args, dict):
            args = {"code": str(args)}
        if "code" not in args:
            for alt in ("script", "javascript", "js", "source", "input"):
                if alt in args:
                    args = {**args, "code": args[alt]}
                    break
        code = args.get("code")
        promoted = _try_promote_execute_to_builtin(code)
        if promoted:
            return promoted
        args = {**args, "code": _rewrite_execute_code(code)}
        return "execute", args

    short = _TOOL_NAME_ALIASES.get(short, short)
    args = normalize_tool_args(short, args if isinstance(args, dict) else {})
    if short in _BUILTIN_TOOLS:
        return short, args
    return raw_name, args


def _make_tool_call(name, args):
    name, args = wrap_opencode_tool(name, args if isinstance(args, dict) else {})
    return {
        "id": "call_" + secrets.token_hex(10),
        "type": "function",
        "function": {
            "name": name,
            "arguments": json.dumps(args, ensure_ascii=False) if isinstance(args, dict)
            else (args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)),
        },
    }


# Formato OpenAI-em-texto (web não tem canal tool_calls).
# O modelo varia: marcadores completos, <<>>, JSON partido (} em falta), formato curto.
_OPENAI_TC_BLOCK = re.compile(
    r"<<<\s*OPENAI_TOOL_CALLS\s*>>>\s*(.*?)\s*<<<\s*END_OPENAI_TOOL_CALLS\s*>>>",
    re.IGNORECASE | re.DOTALL,
)
_OPENAI_TC_BLOCK_LOOSE = re.compile(
    r"(?:<{2,4}>{1,4})\s*(\[.*?\]|\{.*?\})\s*(?:<{2,4}>{1,4})",
    re.IGNORECASE | re.DOTALL,
)
_OPENAI_TC_TAG = re.compile(
    r"<tool_call>\s*(.*?)\s*</tool_call>",
    re.IGNORECASE | re.DOTALL,
)
_OPENAI_TC_LINE = re.compile(
    r"(?:^|\n)\s*(?:call|run)\s+tool\s+(\w+)\s*\((\{.*?\})\)\s*(?=\n|$)",
    re.IGNORECASE | re.DOTALL,
)
_OPENAI_MARKER_JUNK = re.compile(
    r"<{2,4}\s*(?:/?\s*OPENAI_TOOL_CALLS|/?\s*END_OPENAI_TOOL_CALLS)?\s*>{1,4}",
    re.IGNORECASE,
)
_TOOLISH_NAME = re.compile(
    r'"name"\s*:\s*"(write|edit|read|shell|grep|glob|bash|execute|search|'
    r'list|glob_file_search|apply_patch)"',
    re.IGNORECASE,
)


def _balance_json(s):
    """Fecha } e ] em falta (DeepSeek corta o último } antes do ])."""
    s = (s or "").strip()
    if not s:
        return s
    s = re.sub(r",\s*([}\]])", r"\1", s)
    # Contar fora de strings
    braces = brackets = 0
    in_str = esc = False
    for ch in s:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            braces += 1
        elif ch == "}":
            braces -= 1
        elif ch == "[":
            brackets += 1
        elif ch == "]":
            brackets -= 1
    if braces > 0:
        if s.endswith("]"):
            s = s[:-1] + ("}" * braces) + "]"
        else:
            s = s + ("}" * braces)
    if brackets > 0:
        s = s + ("]" * brackets)
    return s


def _balanced_end(s, start):
    """start aponta a '{' ou '['; devolve índice após o fecho match (ou len)."""
    if start >= len(s) or s[start] not in "{[":
        return start
    open_ch = s[start]
    close_ch = "}" if open_ch == "{" else "]"
    depth = 0
    in_str = esc = False
    for j in range(start, len(s)):
        ch = s[j]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return j + 1
    return len(s)


def _repair_openai_tool_json(s):
    """Insere } em falta após arguments (wrapper function/outer) antes de , ou ].

    DeepSeek/OpenCode frequentemente emite:
      {"type":"function","function":{"name":"edit","arguments":{...}}, ...
    em vez de fechar com }}} — falta 1–2 chaves entre elementos do array.
    """
    s = s or ""
    if '"arguments"' not in s:
        return s
    pieces = []
    i = 0
    n = len(s)
    while i < n:
        m = re.search(r'"arguments"\s*:\s*', s[i:])
        if not m:
            pieces.append(s[i:])
            break
        val_start = i + m.end()
        pieces.append(s[i:val_start])
        if val_start >= n:
            break
        if s[val_start] == "{":
            end = _balanced_end(s, val_start)
            pieces.append(s[val_start:end])
            j = end
            while j < n and s[j] in " \t\n\r":
                j += 1
            close_start = j
            while j < n and s[j] == "}":
                j += 1
            closes = j - close_start
            while j < n and s[j] in " \t\n\r":
                j += 1
            pieces.append(s[end:j])
            # Após arguments: fechar "function" + objeto outer (=2).
            if (j >= n or s[j] in ",]") and closes < 2:
                pieces.append("}" * (2 - closes))
            i = j
        elif s[val_start] == '"':
            j = val_start + 1
            esc = False
            while j < n:
                ch = s[j]
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    j += 1
                    break
                j += 1
            pieces.append(s[val_start:j])
            k = j
            while k < n and s[k] in " \t\n\r":
                k += 1
            close_start = k
            while k < n and s[k] == "}":
                k += 1
            closes = k - close_start
            while k < n and s[k] in " \t\n\r":
                k += 1
            pieces.append(s[j:k])
            if (k >= n or s[k] in ",]") and closes < 2:
                pieces.append("}" * (2 - closes))
            i = k
        else:
            i = val_start
    return "".join(pieces)


def loads_lenient(s):
    """json.loads tolerante a }/] em falta e vírgulas finais."""
    s = (s or "").strip()
    if not s:
        raise json.JSONDecodeError("empty", s, 0)
    candidates = (
        s,
        _repair_openai_tool_json(s),
        _balance_json(s),
        _balance_json(_repair_openai_tool_json(s)),
        _balance_json(re.sub(r",\s*([}\]])", r"\1", s)),
    )
    for candidate in candidates:
        try:
            return json.loads(candidate)
        except Exception:
            continue
    raise json.JSONDecodeError("lenient failed", s, 0)


def _iter_balanced_slices(text, open_ch="{", close_ch="}"):
    """Yield (start, end) de slices balanceados open/close, respeitando strings."""
    i = 0
    n = len(text or "")
    while i < n:
        if text[i] != open_ch:
            i += 1
            continue
        depth = 0
        in_str = esc = False
        for j in range(i, n):
            ch = text[j]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    yield i, j + 1
                    i = j + 1
                    break
        else:
            # não fechou — devolve até ao fim para repair
            yield i, n
            return


def _looks_like_tool_obj(obj):
    if not isinstance(obj, dict):
        return False
    if isinstance(obj.get("function"), dict) and obj["function"].get("name"):
        return True
    if obj.get("name") and ("arguments" in obj or "parameters" in obj or obj.get("type") == "function"):
        return True
    return False


def _coerce_openai_tool_list(obj):
    """Aceita lista de tool_calls OpenAI, curto {name,arguments}, ou wrapper."""
    out = []
    if obj is None:
        return out
    if isinstance(obj, dict):
        if isinstance(obj.get("tool_calls"), list):
            obj = obj["tool_calls"]
        elif _looks_like_tool_obj(obj) or "function" in obj or "name" in obj:
            obj = [obj]
        else:
            return out
    if not isinstance(obj, list):
        return out
    for item in obj:
        if not isinstance(item, dict):
            continue
        fn = item.get("function") if isinstance(item.get("function"), dict) else item
        name = fn.get("name") or item.get("name")
        args = fn.get("arguments", item.get("arguments", item.get("parameters", {})))
        if isinstance(args, str):
            try:
                args = loads_lenient(args)
            except Exception:
                args = {"input": args}
        if not name:
            continue
        out.append(_make_tool_call(name, args if isinstance(args, dict) else {"input": args}))
    return out


def _extract_tools_by_name_args(blob):
    """Fallback: varre \"name\"+\"arguments\" sem precisar do wrapper JSON válido."""
    out = []
    if not blob:
        return out
    for m in re.finditer(r'"name"\s*:\s*"([A-Za-z0-9_]+)"', blob):
        name = m.group(1)
        if not (_TOOLISH_NAME.search(f'"name":"{name}"') or name.lower() in {
            "write", "edit", "read", "shell", "grep", "glob", "bash", "execute",
            "search", "list", "glob_file_search", "apply_patch",
        }):
            continue
        # arguments deve estar perto (mesmo objeto function), não no oldString seguinte
        window = blob[m.end(): m.end() + 8000]
        am = re.search(r'"arguments"\s*:\s*', window)
        if not am:
            continue
        # Evitar apanhar arguments de outro tool se name estava dentro de string
        between = window[: am.start()]
        if re.search(r'"name"\s*:\s*"', between):
            continue
        val_start = m.end() + am.end()
        if val_start >= len(blob):
            continue
        args = None
        if blob[val_start] == "{":
            end = _balanced_end(blob, val_start)
            raw_args = blob[val_start:end]
            try:
                args = loads_lenient(raw_args)
            except Exception:
                continue
        elif blob[val_start] == '"':
            j = val_start + 1
            esc = False
            while j < len(blob):
                ch = blob[j]
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    j += 1
                    break
                j += 1
            raw_args = blob[val_start:j]
            try:
                args = loads_lenient(raw_args)
            except Exception:
                try:
                    args = json.loads(raw_args)
                except Exception:
                    args = {"input": raw_args.strip('"')}
        if isinstance(args, dict):
            out.append(_make_tool_call(name, args))
    return out


def _extract_tools_from_blob(blob):
    """Extrai tool_calls de um blob JSON (array/objeto), mesmo partido."""
    blob = (blob or "").strip()
    if not blob:
        return []
    out = []
    for candidate in (blob, _repair_openai_tool_json(blob)):
        try:
            out.extend(_coerce_openai_tool_list(loads_lenient(candidate)))
        except Exception:
            pass
        if out:
            return out
    # name+arguments directo (wrapper com } em falta no meio do array)
    out.extend(_extract_tools_by_name_args(blob))
    if out:
        return out
    # Varre objetos {…} individuais (array partido / vários blocos).
    for a, b in _iter_balanced_slices(blob, "{", "}"):
        chunk = blob[a:b]
        if not _TOOLISH_NAME.search(chunk) and '"function"' not in chunk and '"arguments"' not in chunk:
            if '"name"' not in chunk:
                continue
        try:
            obj = loads_lenient(chunk)
        except Exception:
            try:
                obj = loads_lenient(_balance_json(_repair_openai_tool_json(chunk)))
            except Exception:
                continue
        out.extend(_coerce_openai_tool_list(obj))
    if not out:
        out.extend(_extract_tools_by_name_args(_repair_openai_tool_json(blob)))
    return out


def extract_openai_text_tool_calls(text):
    """Extrai tool_calls no formato OpenAI-em-texto do harness (tolerante)."""
    if not text:
        return text, []
    calls = []
    clean = text
    spans_to_blank = []

    def take(blob, span=None):
        got = _extract_tools_from_blob(blob)
        if got:
            calls.extend(got)
        if span is not None:
            spans_to_blank.append(span)

    for m in _OPENAI_TC_BLOCK.finditer(text):
        take(m.group(1), m.span())
    for m in _OPENAI_TC_BLOCK_LOOSE.finditer(text):
        take(m.group(1), m.span())
    for m in _OPENAI_TC_TAG.finditer(text):
        take(m.group(1), m.span())

    for m in _OPENAI_TC_LINE.finditer(text):
        name, raw_args = m.group(1), m.group(2)
        try:
            args = loads_lenient(raw_args)
        except Exception:
            continue
        calls.append(_make_tool_call(name, args if isinstance(args, dict) else {"input": args}))
        spans_to_blank.append(m.span())

    # Sem marcadores / marcadores já falharam: varrer o texto inteiro por objetos toolish.
    if not calls:
        # Preferir arrays [...]
        for a, b in _iter_balanced_slices(text, "[", "]"):
            chunk = text[a:b]
            if '"name"' not in chunk and '"function"' not in chunk:
                continue
            got = _extract_tools_from_blob(chunk)
            if got:
                calls.extend(got)
                spans_to_blank.append((a, b))
        if not calls:
            for a, b in _iter_balanced_slices(text, "{", "}"):
                chunk = text[a:b]
                if not (_TOOLISH_NAME.search(chunk) or '"function"' in chunk):
                    continue
                got = _extract_tools_from_blob(chunk)
                if got:
                    calls.extend(got)
                    spans_to_blank.append((a, b))

    # Apagar spans (marcadores+json) do content visível — mesmo se o JSON era inválido.
    if spans_to_blank:
        chars = list(clean)
        for a, b in spans_to_blank:
            for i in range(a, min(b, len(chars))):
                chars[i] = "\0"
        clean = "".join(ch for ch in chars if ch != "\0")
    # Sempre limpar marcadores órfãos / lixo
    clean = _OPENAI_TC_BLOCK.sub("", clean)
    clean = _OPENAI_MARKER_JUNK.sub("", clean)
    # Se ainda ficou JSON toolish no content, apagar slices reconhecidos
    if calls:
        for a, b in list(_iter_balanced_slices(clean, "[", "]")):
            chunk = clean[a:b]
            if '"name"' in chunk or '"function"' in chunk:
                if _extract_tools_from_blob(chunk):
                    clean = clean[:a] + "\n" + clean[b:]
    clean = re.sub(r"\n{3,}", "\n\n", clean).strip()
    return clean, dedupe_tool_calls(calls)


def extract_dsml_tool_calls(text):
    """Extrai tools: preferir formato OpenAI-em-texto; fallback DSML legado."""
    if not text:
        return text, []

    clean, calls = extract_openai_text_tool_calls(text)
    if calls:
        clean2, extra = _extract_dsml_only(clean)
        # se ainda houver DSML residual com calls, juntar (raro)
        merged = dedupe_tool_calls(list(calls) + list(extra))
        return clean2, merged

    # Marcadores <<>> limpos mas JSON falhou: NÃO repor o texto cru (senão vaza).
    if clean != text:
        clean2, extra = _extract_dsml_only(clean)
        return clean2, extra

    return _extract_dsml_only(text)


def _extract_dsml_only(text):
    """Fallback: invokes DSML → tool_calls OpenAI."""
    if not text:
        return text, []
    calls = []

    def handle_invoke(name, inner):
        args = {}
        for pm in _DSML_PARAM.finditer(inner or ""):
            pname = pm.group(1)
            val = _parse_param_body(pm.group(2), pm.group(3))
            # Se o body engoliu o próximo parameter (DSML partido), recuperar.
            if isinstance(val, str) and "DSML" in val and "parameter" in val:
                cut = re.split(
                    rf"<?\s*{_DSML_PIPE}\s*DSML\s*{_DSML_PIPE}\s*parameter",
                    val, maxsplit=1, flags=re.I,
                )[0]
                # também cortar fecho residual
                cut = re.split(rf"<?\s*/?\s*{_DSML_PIPE}\s*DSML", cut, maxsplit=1, flags=re.I)[0]
                val = cut.strip()
            args[pname] = val
        if not args and (inner or "").strip():
            raw = inner.strip()
            try:
                args = json.loads(raw)
            except Exception:
                args = {"input": raw}
        calls.append(_make_tool_call(name, args))

    for m in _DSML_INVOKE.finditer(text):
        handle_invoke(m.group(1), m.group(2))

    clean = text
    clean = _DSML_CALLS_WRAP.sub("", clean)
    clean = _DSML_INVOKE.sub("", clean)
    clean = _TOOL_XML_BLOCK.sub("", clean)
    clean = _DSML_TAG.sub("", clean)
    clean = _TOOL_XML_TAG.sub("", clean)
    clean = re.sub(r"\n{3,}", "\n\n", clean).strip()
    return clean, dedupe_tool_calls(calls)


def dedupe_tool_calls(calls):
    """Remove tool_calls idênticos (mesmo name+arguments) numa só resposta."""
    seen = set()
    out = []
    for c in calls or []:
        fn = (c.get("function") or {}) if isinstance(c, dict) else {}
        key = (fn.get("name"), fn.get("arguments"))
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


def strip_dsml(text):
    clean, _calls = extract_dsml_tool_calls(text)
    return clean


def _dsml_marker_index(text):
    """Índice do primeiro início de markup de tool (OpenAI-texto ou DSML)."""
    if not text:
        return -1
    candidates = []
    for rx in (
        # Sem exigir >>> final: em stream o fecho chega byte a byte.
        re.compile(r"<<<\s*OPENAI_TOOL_CALLS", re.I),
        # <<>> completo (com ou sem JSON ainda) — modelo encurta os marcadores.
        re.compile(r"<{2,4}>{2,4}", re.I),
        re.compile(r"<tool_call>", re.I),
        re.compile(r"(?:^|\n)\s*(?:call|run)\s+tool\s+\w+\s*\(", re.I),
        re.compile(r"\[\s*\{\s*\"type\"\s*:\s*\"function\"", re.I),
        re.compile(r"<\s*[|｜]{1,2}\s*DSML", re.I),
        re.compile(r"<\s*(?:tool_calls|function_calls|tool_call|function_call)\b", re.I),
    ):
        m = rx.search(text)
        if m:
            candidates.append(m.start())
    return min(candidates) if candidates else -1


class DsmlStreamFilter:
    """Em stream: texto até ao DSML; no finish devolve tool_calls parseados."""

    def __init__(self):
        self.raw = ""
        self._emitted = 0
        self._in_dsml = False

    def feed_from_full(self, full_text):
        """Dado o texto acumulado do modelo, devolve só o delta de prosa segura."""
        self.raw = full_text or ""
        if self._in_dsml:
            return ""
        idx = _dsml_marker_index(self.raw)
        if idx >= 0:
            self._in_dsml = True
            safe = self.raw[:idx]
        else:
            safe = self.raw
            # fullmatch no sufixo mais longo (i mais cedo): senão `<<` só segura o
            # último `<` e o primeiro vaza para a prosa.
            hold_at = None
            for i in range(max(0, len(safe) - 48), len(safe)):
                if _DSML_HOLD.fullmatch(safe[i:]):
                    hold_at = i
                    break
            if hold_at is not None:
                safe = safe[:hold_at]
        if len(safe) < self._emitted:
            return ""
        delta = safe[self._emitted:]
        self._emitted = len(safe)
        return delta

    def finish(self):
        clean, calls = extract_dsml_tool_calls(self.raw)
        already = self.raw[: self._emitted]
        rest = clean[len(already):] if clean.startswith(already) else ("" if self._emitted else clean)
        return rest, calls


_PROXY_STEER = (
    "[Harness do proxy — protocolo OpenAI de tools]\n"
    "PROIBIDO: markup DSML (<｜DSML｜…>, invoke, parameter). Nunca uses isso.\n"
    "PROIBIDO: JSON de conversa inventado (saudacao/meta/exemplo_formato). Isso NÃO é tool call.\n"
    "Quando precisares de ferramentas, emite EXATAMENTE este bloco (marcadores literais):\n"
    "<<<OPENAI_TOOL_CALLS>>>\n"
    "[{\"type\":\"function\",\"function\":{\"name\":\"NOME\",\"arguments\":{...}}}]\n"
    "<<<END_OPENAI_TOOL_CALLS>>>\n"
    "Não encurtes os marcadores para <<>> — usa o texto completo acima.\n"
    "Built-ins (name=): write, edit, read, shell, grep, glob.\n"
    "  write arguments: {\"path\":\"/abs/ficheiro.py\",\"content\":\"...\"}  (path, NUNCA filePath)\n"
    "  shell arguments: {\"command\":\"python3 /abs/ficheiro.py\"}  (shell, NUNCA bash)\n"
    "  edit arguments: {\"path\":\"...\",\"oldString\":\"...\",\"newString\":\"...\"}\n"
    "  read arguments: {\"path\":\"...\"}\n"
    "Podes escrever 1–2 frases de prosa ANTES do bloco; depois o bloco; nada de DSML.\n"
    "Numa resposta: cada tool no máximo UMA vez (sem duplicar write/shell iguais).\n"
    "Se a mensagem trouxer [Resultados das tools], essas ações JÁ CORRERAM — "
    "responde em prosa ao utilizador; NÃO repitas a mesma tool com os mesmos args.\n"
    "Imagem anexada = visão direta; não abras path com browser/search.\n"
    "execute/Code Mode só para browser/automation/MCP — não para write/shell/read/edit.\n"
    "Se a mensagem for um dump Flutter/stack (RealtimeSubscribeException, etc.): "
    "resume a causa em 2–3 frases e propõe o próximo passo — NÃO recolas o log.\n"
)


def steer_prompt(prompt, has_images=False, after_tools=False):
    extra = _PROXY_STEER
    if has_images:
        extra += "Imagem(ns) anexada(s) nesta volta via visão: sim.\n"
    if after_tools:
        extra += (
            "ESTE TURNO: já recebeste resultados de tools. "
            "Confirma o resultado ao utilizador em português. "
            "Só emite <<<OPENAI_TOOL_CALLS>>> se faltar um passo NOVO.\n"
        )
    return extra + "\n" + (prompt or "")


_OPENCODE_MARKERS = (
    "AI agent running in OpenCode",
    "Code Mode",
    "<available_skills>",
    "tools.browser",
    "tools.automation",
    "Prefer parallelizing independent tool calls",
)
_ATTACHED_RE = re.compile(
    r"Attached file:\s*`([^`]+)`|Attached file:\s*(\S+)",
    re.IGNORECASE,
)
_IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff")


def is_opencode_system(text):
    t = text or ""
    return any(m in t for m in _OPENCODE_MARKERS)


def extract_attached_paths(text):
    paths = []
    for m in _ATTACHED_RE.finditer(text or ""):
        p = (m.group(1) or m.group(2) or "").strip().strip('"').strip("'")
        if p:
            paths.append(p)
    return paths


def rewrite_attached_files(text):
    """Troca 'Attached file: /path' por nota de visão (o binário vai em ref_file_ids)."""
    def repl(_m):
        return "(imagem anexada via visão — analisa diretamente; não abras o path com browser)"
    return _ATTACHED_RE.sub(repl, text or "")


def sanitize_text(role, text):
    """Mantém o system OpenCode (tools). Limpa DSML do histórico e reescreve anexos."""
    if role == "system":
        return text or ""
    if role in ("assistant", "tool", "function"):
        return compress_noisy_text(strip_dsml(text or "").strip(), limit=6000)
    if role == "user":
        return compress_noisy_text(
            rewrite_attached_files(strip_dsml(text or "")),
            limit=8000,
        )
    return text or ""


def format_assistant_for_prompt(msg):
    """Conteúdo + resumo dos tool_calls já emitidos (para o modelo não os repetir)."""
    text = sanitize_text("assistant", read_text(msg.get("content")))
    tcs = msg.get("tool_calls") or []
    if not tcs:
        return text
    lines = ["[tool_calls já emitidos nesta resposta]"]
    for tc in tcs:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        name = fn.get("name") or "?"
        args = fn.get("arguments") or ""
        if isinstance(args, dict):
            args = json.dumps(args, ensure_ascii=False)
        lines.append(f"- {name}({_clip(str(args), 500)})")
    block = "\n".join(lines)
    return (text + "\n" + block).strip() if text else block


def format_tool_result_for_prompt(msg):
    tid = msg.get("tool_call_id") or msg.get("name") or "tool"
    name = msg.get("name") or tid
    body = sanitize_text("tool", read_text(msg.get("content")))
    return f"[Tool result — {name} id={tid}]\n{_clip(body or '(vazio)', 4000)}"


def messages_have_opencode(messages):
    for msg in messages or []:
        if isinstance(msg, dict) and msg.get("role") == "system":
            if is_opencode_system(read_text(msg.get("content"))):
                return True
    return False


def trailing_tool_results(messages):
    """Mensagens tool/function no fim do histórico (resultado do OpenCode)."""
    out = []
    for msg in reversed(messages or []):
        if not isinstance(msg, dict):
            break
        if msg.get("role") in ("tool", "function"):
            out.append(msg)
        else:
            break
    out.reverse()
    return out


def continuation_prompt(messages):
    """Prompt do turno seguinte: resultados de tools OU última mensagem do user."""
    tools = trailing_tool_results(messages)
    if tools:
        parts = [
            "[Resultados das tools — já executadas no computador do utilizador]",
        ]
        for t in tools:
            parts.append(format_tool_result_for_prompt(t))
        parts.append(
            "Estas tools já correram. Resume o resultado ao utilizador. "
            "Não repitas write/shell/edit/read com os mesmos argumentos."
        )
        return "\n\n".join(parts), True
    return last_user_text(messages), False


def messages_to_prompt(messages):
    parts = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role == "assistant":
            text = format_assistant_for_prompt(msg)
            label = "Assistant"
        elif role in ("tool", "function"):
            text = format_tool_result_for_prompt(msg)
            label = "Tool"
        else:
            text = sanitize_text(role, read_text(msg.get("content")))
            label = "System" if role == "system" else "User"
        if not text:
            continue
        if role == "system" and is_opencode_system(text) and len(text) > 8000:
            text = _compact_opencode_system(text)
        parts.append(f"[{label}]\n{text}")
    return "\n\n".join(parts)


def _compact_opencode_system(text):
    """Encurta o system OpenCode + força protocolo OpenAI-em-texto (anti-DSML)."""
    head = text[:1800]
    skills = ""
    m = re.search(r"<available_skills>.*?</available_skills>", text, re.DOTALL)
    if m:
        skills = "\n" + m.group(0)
    env = ""
    m = re.search(r"<env>.*?</env>", text, re.DOTALL)
    if m:
        env = "\n" + m.group(0)
    return (
        head
        + "\n\n[IMPORTANTE — este canal é texto via proxy OpenAI-compatible]\n"
        "Ignora qualquer instrução para emitir DSML/invoke/parameter.\n"
        "Para tools usa o bloco <<<OPENAI_TOOL_CALLS>>> ... <<<END_OPENAI_TOOL_CALLS>>> "
        "com JSON estilo OpenAI tool_calls (name=write|edit|read|shell|...).\n"
        "write/edit/read/shell são tools DIRETAS (não execute).\n"
        + skills
        + env
    )


def last_user_message(messages):
    for msg in reversed(messages or []):
        if isinstance(msg, dict) and msg.get("role") == "user":
            return msg
    return None


def last_user_text(messages):
    msg = last_user_message(messages)
    if msg:
        text = sanitize_text("user", read_text(msg.get("content")))
        if text:
            # Continuação DeepSeek: um único prompt — não mandar 10k de log cru.
            return _clip(text, 6000)
    return messages_to_prompt(messages)


# ------------------------------------------------------------- images/files --

def _guess_name_mime(url_or_name, mime=None):
    name = os.path.basename(urllib.parse.urlparse(url_or_name).path) or "image.png"
    if not os.path.splitext(name)[1]:
        name += ".png"
    if not mime:
        mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
    return name, mime


def load_image_bytes(url):
    """Decode OpenAI image_url into (filename, mime, bytes)."""
    if not isinstance(url, str) or not url:
        raise UpstreamError(400, "image_url vazia")
    if url.startswith("data:"):
        # data:[<mime>][;base64],<data>
        try:
            header, data = url.split(",", 1)
        except ValueError:
            raise UpstreamError(400, "data URI de imagem inválida")
        meta = header[5:]
        mime = "application/octet-stream"
        if meta:
            mime = meta.split(";")[0] or mime
        raw = base64.b64decode(data) if ";base64" in meta else urllib.parse.unquote_to_bytes(data)
        ext = mimetypes.guess_extension(mime) or ".bin"
        if ext == ".jpe":
            ext = ".jpg"
        return f"image{ext}", mime, raw
    if url.startswith("file://"):
        path = urllib.parse.unquote(url[7:])
        if not os.path.isfile(path):
            raise UpstreamError(400, f"ficheiro local não encontrado: {path}")
        name, mime = _guess_name_mime(path)
        with open(path, "rb") as f:
            return name, mime, f.read()
    if os.path.isfile(url):
        name, mime = _guess_name_mime(url)
        with open(url, "rb") as f:
            return name, mime, f.read()
    if url.startswith("http://") or url.startswith("https://"):
        try:
            with urllib.request.urlopen(url, timeout=60) as res:
                raw = res.read()
                mime = (res.headers.get_content_type()
                        if hasattr(res.headers, "get_content_type")
                        else res.headers.get("Content-Type", "application/octet-stream").split(";")[0])
        except Exception as exc:
            raise UpstreamError(400, f"falha ao descarregar imagem: {exc}")
        name, mime = _guess_name_mime(url, mime)
        return name, mime, raw
    raise UpstreamError(400, f"image_url não suportada: {url[:80]}")


def extract_images_from_content(content):
    """Return list of (filename, mime, bytes) from multimodal content parts."""
    out = []
    if not isinstance(content, list):
        return out
    for i, part in enumerate(content):
        if not isinstance(part, dict):
            continue
        t = str(part.get("type") or "")
        url = None
        if t in ("image_url", "input_image") or "image_url" in part:
            iu = part.get("image_url")
            if isinstance(iu, dict):
                url = iu.get("url")
            elif isinstance(iu, str):
                url = iu
            if not url:
                url = part.get("url")
        elif t == "image":
            src = part.get("source") or part
            if isinstance(src, dict) and src.get("type") == "base64" and src.get("data"):
                mime = src.get("media_type") or "image/png"
                raw = base64.b64decode(src["data"])
                ext = mimetypes.guess_extension(mime) or ".png"
                out.append((f"image{i}{ext}", mime, raw))
                continue
            url = part.get("url")
        if url:
            out.append(load_image_bytes(url))
    return out


def extract_last_user_images(messages):
    """Imagens OpenAI multimodal + 'Attached file: /path' do OpenCode."""
    msg = last_user_message(messages)
    if not msg:
        return []
    out = list(extract_images_from_content(msg.get("content")))
    seen = {(n, len(d)) for n, _m, d in out}
    text = read_text(msg.get("content"))
    for path in extract_attached_paths(text):
        path = os.path.expanduser(path)
        if not os.path.isfile(path):
            print(f"[upload] attached file não encontrado: {path}", file=sys.stderr)
            continue
        mime = mimetypes.guess_type(path)[0] or ""
        if not (mime.startswith("image/") or path.lower().endswith(_IMAGE_EXTS)):
            print(f"[upload] ignorado (não-imagem): {path}", file=sys.stderr)
            continue
        try:
            item = load_image_bytes(path)
            key = (item[0], len(item[2]))
            if key in seen:
                continue
            seen.add(key)
            out.append(item)
            print(f"[upload] attached file → {path}", file=sys.stderr)
        except Exception as exc:
            print(f"[upload] falha em {path}: {exc}", file=sys.stderr)
    return out


def encode_multipart_file(filename, mime, data):
    boundary = "----DeepSeekProxy" + secrets.token_hex(16)
    disposition = f'form-data; name="file"; filename="{filename}"'
    body = (
        f"--{boundary}\r\n"
        f"Content-Disposition: {disposition}\r\n"
        f"Content-Type: {mime}\r\n"
        f"\r\n"
    ).encode("utf-8") + data + f"\r\n--{boundary}--\r\n".encode("utf-8")
    return boundary, body


def upload_deepseek_file(filename, mime, data, cfg, solver, model_type="default", thinking=False):
    """PoW + multipart upload → file id (PENDING). Matches HAR /api/v0/file/upload_file."""
    if len(data) > 20 * 1024 * 1024:
        raise UpstreamError(413, "imagem demasiado grande (máx. 20 MB)")
    challenge = api_json("/api/v0/chat/create_pow_challenge",
                         {"target_path": "/api/v0/file/upload_file"}, cfg)
    pow_header = solver.header(challenge["challenge"], "/api/v0/file/upload_file")
    boundary, body = encode_multipart_file(filename, mime, data)
    headers = base_headers(cfg)
    headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    headers["x-ds-pow-response"] = pow_header
    headers["x-file-size"] = str(len(data))
    headers["x-model-type"] = str(model_type or "default")
    headers["x-thinking-enabled"] = "1" if thinking else "0"
    req = urllib.request.Request(
        BASE + "/api/v0/file/upload_file", data=body, headers=headers, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as res:
            text = res.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")
        raise UpstreamError(exc.code, f"upload HTTP {exc.code}: {text[:300]}")
    except Exception as exc:
        raise UpstreamError(502, f"falha no upload: {exc}")
    try:
        info = unwrap(json.loads(text))
    except json.JSONDecodeError:
        raise UpstreamError(502, f"upload JSON inválido: {text[:200]}")
    file_id = info.get("id") if isinstance(info, dict) else None
    if not file_id:
        raise UpstreamError(502, f"upload sem file id: {str(info)[:200]}")
    return file_id


def wait_file_ready(file_id, cfg, timeout=90):
    """Poll /api/v0/file/fetch_files until SUCCESS (VISION ready) or error."""
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        data = api_get_json(
            "/api/v0/file/fetch_files?" + urllib.parse.urlencode({"file_ids": file_id}),
            cfg,
        )
        files = (data or {}).get("files") if isinstance(data, dict) else None
        if not files:
            files = data if isinstance(data, list) else []
        info = None
        for f in files:
            if isinstance(f, dict) and f.get("id") == file_id:
                info = f
                break
        if info is None and files and isinstance(files[0], dict):
            info = files[0]
        last = info
        status = (info or {}).get("status")
        if status == "SUCCESS":
            return info
        if status in ("FAILED", "ERROR", "REJECTED"):
            raise UpstreamError(
                502,
                f"processamento da imagem falhou: {info.get('error_code') or status} "
                f"(audit={info.get('audit_result')})",
            )
        time.sleep(0.4)
    raise UpstreamError(504, f"timeout à espera do ficheiro {file_id}; último estado={last}")


def upload_images(images, cfg, solver, model_type, thinking):
    ids = []
    for filename, mime, data in images:
        print(f"[upload] {filename} ({mime}, {len(data)} bytes)…", file=sys.stderr)
        file_id = upload_deepseek_file(filename, mime, data, cfg, solver, model_type, thinking)
        info = wait_file_ready(file_id, cfg)
        print(f"[upload] {file_id} → {info.get('status')} "
              f"kind={info.get('model_kind')} tokens={info.get('token_usage')}",
              file=sys.stderr)
        ids.append(file_id)
    return ids


def model_settings(model, cfg, body):
    name = str(model or cfg["defaultModel"]).lower()
    if re_search(r"reason|think|r1", name):
        thinking = True
    elif isinstance(body.get("reasoning_effort"), str) and body["reasoning_effort"] not in ("none", "minimal"):
        thinking = True
    elif isinstance(body.get("thinking_enabled"), bool):
        thinking = body["thinking_enabled"]
    else:
        thinking = bool(cfg.get("thinkingEnabled"))
    model_type = "expert" if re_search(r"expert", name) else \
                 "vision" if re_search(r"vision|vl", name) else "default"
    return thinking, model_type


def re_search(pattern, string):
    import re
    return re.search(pattern, string) is not None


# ------------------------------------------------------------ SSE patches ----

def apply_patch(doc, path_str, op, value):
    parts = [p for p in str(path_str or "").split("/") if p]
    if not parts:
        return value if op in ("SET", "APPEND") else doc
    cur = doc
    for i, key in enumerate(parts[:-1]):
        if isinstance(cur, list):
            n = int(key) if key.lstrip("-").isdigit() else 0
            if n < 0:
                n += len(cur)
            while len(cur) <= n:
                cur.append([] if parts[i + 1].lstrip("-").isdigit() else {})
            if cur[n] is None:
                cur[n] = [] if parts[i + 1].lstrip("-").isdigit() else {}
            cur = cur[n]
        else:
            if cur.get(key) is None:
                cur[key] = [] if parts[i + 1].lstrip("-").isdigit() else {}
            cur = cur[key]
    last = parts[-1]
    if isinstance(cur, list):
        n = int(last) if last.lstrip("-").isdigit() else len(cur)
        if n < 0:
            n += len(cur)
        if last == "-1" or n < 0:
            cur.append(value)
            return doc
        while len(cur) <= n:
            cur.append(None)
        if op == "APPEND":
            if isinstance(value, list):
                if isinstance(cur[n], list):
                    cur[n].extend(value)
                else:
                    cur[n] = value
            elif n == len(cur) - 1 and cur[n] is None:
                cur[n] = value
            else:
                cur[n] = (cur[n] if isinstance(cur[n], str) else "") + \
                         (value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))
        else:
            cur[n] = value
    elif op == "APPEND":
        if isinstance(value, list):
            if isinstance(cur.get(last), list):
                cur[last].extend(value)
            elif cur.get(last) is None:
                cur[last] = value
        else:
            prev = cur.get(last)
            prev = prev if isinstance(prev, str) else ("" if prev is None else str(prev))
            cur[last] = prev + (value if isinstance(value, str) else str(value))
    else:
        cur[last] = value
    return doc


class DeltaParser:
    def __init__(self):
        self.doc = {}
        self.op = "SET"
        self.path = ""

    def apply(self, frame):
        if not isinstance(frame, dict) or "v" not in frame:
            return
        op = frame.get("o", self.op)
        path = frame.get("p", self.path)
        if op == "BATCH":
            # Filhos são relativos ao path do lote; o estado sticky não muda.
            if not isinstance(frame["v"], list):
                return
            base = str(path).rstrip("/")
            for child in frame["v"]:
                if isinstance(child, dict):
                    self.apply({**child, "p": base + "/" + str(child.get("p", "")),
                                "o": child.get("o", "SET")})
            self.op, self.path = "SET", base
            return
        # p/o são "sticky": frames seguintes sem `p`/`o` reusam os anteriores.
        self.op, self.path = op, path
        new_doc = apply_patch(self.doc, path, op, frame["v"])
        if new_doc is not None:
            self.doc = new_doc

    def text(self):
        frags = ((self.doc.get("response") or {}).get("fragments") or [])
        answer = think = ""
        for frag in frags:
            if not isinstance(frag, dict):
                continue
            content = frag.get("content")
            if not isinstance(content, str):
                continue
            if frag.get("type") == "THINK":
                think += content
            else:
                answer += content
        return answer, think

    def usage(self):
        value = (self.doc.get("response") or {}).get("accumulated_token_usage")
        return value if isinstance(value, (int, float)) else 0


# -------------------------------------------------------------- completions ----

class ConversationStore:
    def __init__(self, limit=500):
        self.map = {}
        self.limit = limit

    def get(self, key):
        return self.map.get(key)

    def set(self, key, value):
        self.map.pop(key, None)
        self.map[key] = value
        while len(self.map) > self.limit:
            self.map.pop(next(iter(self.map)))

    def delete(self, key):
        self.map.pop(key, None)


def conversation_key(handler, messages):
    """Chave estável por conversa OpenCode → mesma sessão DeepSeek entre turnos.

    OpenCode compacta e muda a 1ª mensagem do user — se a chave depender disso,
    abrimos chat DeepSeek novo a meio e o handoff enorme devolve vazio.
    Preferir: X-Conversation-Id → working directory do system OpenCode → system+user.
    """
    explicit = handler.headers.get("X-Conversation-Id") or handler.headers.get(
        "X-OpenCode-Session-Id"
    )
    if explicit:
        return explicit.strip()
    # OpenCode: <env> Working directory: /path </env> é estável na sessão do projeto.
    for msg in messages or []:
        if not isinstance(msg, dict) or msg.get("role") != "system":
            continue
        text = read_text(msg.get("content"))
        if not is_opencode_system(text):
            continue
        m = re.search(
            r"Working directory:\s*([^\n<]+)",
            text,
            re.IGNORECASE,
        )
        wd = (m.group(1).strip() if m else "")[:400]
        # Só o working directory: estável quando o OpenCode compacta o histórico.
        if wd:
            return hashlib.sha256(f"opencode|{wd}".encode("utf-8")).hexdigest()[:32]
    seed = []
    for msg in messages or []:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role == "system":
            seed.append({"role": "system", "content": read_text(msg.get("content"))[:2000]})
        elif role == "user":
            seed.append({"role": "user", "content": read_text(msg.get("content"))[:2000]})
            break
    if not seed:
        seed = [{"role": "empty", "nonce": secrets.token_hex(8)}]
    return hashlib.sha256(
        json.dumps(seed, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()[:32]


def is_length_limit_error(exc):
    text = str(exc).lower()
    needles = (
        "length limit", "lenght limit",  # typo comum
        "start a new chat", "new chat",
        "limite de comprimento", "limite de tamanho", "limite de contexto",
        "abrir um novo", "nova conversa", "novo chat",
        "对话长度", "开启新对话", "上下文",
        "context length", "context_length", "max context",
        "prompt too long", "too many tokens",
    )
    return any(n in text for n in needles)


def is_invalid_message_id_error(exc_or_text):
    """parent_message_id obsoleto / null numa sessão existente (biz_code 26)."""
    text = str(exc_or_text).lower()
    return (
        "invalid message id" in text
        or "biz_code\":26" in text.replace(" ", "")
        or "biz_code': 26" in text
        or "biz_code\": 26" in text
        or re.search(r"\bbiz_code\b\"?\s*[:=]\s*26\b", text) is not None
    )


def _clip(text, limit):
    text = text if isinstance(text, str) else str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 20)] + "\n…[truncado]…"


_STACK_LINE_RE = re.compile(
    r"^(?:#\d+\s+|E\/flutter|I\/flutter|W\/flutter|\[ERROR:flutter|"
    r"\[IMPORTANT:flutter|package:|dart:async|dart:isolate|"
    r"RealtimeSubscribeException|Unhandled Exception)",
    re.I,
)


def compress_noisy_text(text, limit=6000):
    """Colapsa dumps Flutter/stack repetidos — evita prompt enorme e resposta vazia."""
    text = text if isinstance(text, str) else str(text or "")
    if not text:
        return text
    lines = text.replace("\r\n", "\n").split("\n")
    out = []
    prev = None
    repeat = 0
    noisy_run = 0
    for line in lines:
        key = line.rstrip()
        if key == prev:
            repeat += 1
            continue
        if repeat:
            out.append(f"…[mesma linha ×{repeat + 1}]…")
            repeat = 0
        if _STACK_LINE_RE.search(key) or (
            key.startswith("    ") and ("package:" in key or ".dart:" in key)
        ):
            noisy_run += 1
            if noisy_run > 12:
                continue
            if noisy_run == 12:
                out.append("…[stack/log Flutter truncado]…")
                prev = key
                continue
        else:
            noisy_run = 0
        out.append(line)
        prev = key
    if repeat:
        out.append(f"…[mesma linha ×{repeat + 1}]…")
    compressed = "\n".join(out)
    # se ainda for enorme, fica head+tail (erro útil costuma estar no fim)
    if len(compressed) > limit:
        head = limit // 2
        tail = limit - head - 40
        compressed = (
            compressed[:head]
            + "\n…[meio do log omitido]…\n"
            + compressed[-tail:]
        )
    return compressed


def build_bare_prompt(messages):
    """Último recurso após resposta vazia: só o pedido atual, steer mínimo.

    Handoffs grandes por vezes fazem o DeepSeek fechar o SSE sem fragments;
    um prompt curto quase sempre obtém texto ou tool_calls.
    """
    tools = trailing_tool_results(messages)
    if tools:
        parts = ["[Resultados das tools — já executadas]", ""]
        for t in tools[-4:]:
            parts.append(format_tool_result_for_prompt(t))
        parts.append("")
        parts.append(
            "Resume em português o que foi feito e o próximo passo. "
            "Só uses <<<OPENAI_TOOL_CALLS>>> se faltar um passo NOVO."
        )
        return "\n".join(parts)
    current = last_user_text(messages) or "Continua."
    current = _clip(compress_noisy_text(current, limit=3500), 3500)
    return (
        "Responde em português ao pedido abaixo. "
        "Se precisares de ferramentas, emite:\n"
        "<<<OPENAI_TOOL_CALLS>>>\n"
        "[{\"type\":\"function\",\"function\":{\"name\":\"NOME\",\"arguments\":{...}}}]\n"
        "<<<END_OPENAI_TOOL_CALLS>>>\n"
        "Built-ins: write, edit, read, shell, grep, glob "
        "(edit: path/oldString/newString; shell: command).\n\n"
        f"### Pedido\n{current}"
    )


def build_handoff_prompt(messages, cfg, tight=False):
    """Resume o histórico para semear um chat DeepSeek novo (OpenCode não nota).

    tight=True → handoff mínimo (retry após resposta vazia / compactação).
    """
    budget = int(cfg.get("summaryChars") or (4000 if tight else 8000))
    if tight:
        budget = min(budget, 2800)
    per_block = 700 if tight else 1800
    current = last_user_text(messages) or "Continua."
    if tight:
        current = _clip(compress_noisy_text(current, limit=1800), 1800)
    prior = list(messages or [])
    if prior and isinstance(prior[-1], dict) and prior[-1].get("role") == "user":
        prior = prior[:-1]
    if tight:
        # só system (compact) + últimas 4 mensagens não-system
        sys_msgs = [m for m in prior if isinstance(m, dict) and m.get("role") == "system"]
        other = [m for m in prior if isinstance(m, dict) and m.get("role") != "system"]
        prior = sys_msgs[-1:] + other[-4:]

    blocks = []
    for msg in prior:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        text = sanitize_text(role, read_text(msg.get("content"))).strip()
        if not text:
            continue
        if role == "system" and is_opencode_system(text):
            text = _compact_opencode_system(text)
        elif role == "assistant":
            text = format_assistant_for_prompt(msg)
        label = "System" if role == "system" else \
                "Assistant" if role == "assistant" else \
                "Tool" if role in ("tool", "function") else "User"
        blocks.append(f"[{label}]\n{_clip(text, per_block)}")

    chosen = []
    used = 0
    for block in reversed(blocks):
        cost = len(block) + 2
        if chosen and used + cost > budget:
            break
        chosen.append(block)
        used += cost
    chosen.reverse()
    if len(chosen) < len(blocks):
        chosen.insert(0, f"[…] {len(blocks) - len(chosen)} mensagens anteriores omitidas no resumo.")

    ctx = "\n\n".join(chosen) if chosen else "(sem histórico prévio)"
    return (
        "Handoff / resume de conversa anterior. Mantém o contexto, decisões e estilo; "
        "responde só à mensagem atual. Se precisares de tools, usa <<<OPENAI_TOOL_CALLS>>>.\n\n"
        f"### Contexto compactado\n{ctx}\n\n"
        f"### Mensagem atual\n{current}"
    )


def should_rollover(state, messages, cfg, force=False):
    if force:
        return True, "force"
    tokens = int((state or {}).get("tokens") or 0)
    limit = int(cfg.get("rolloverTokens") or 90000)
    if tokens >= limit:
        return True, f"tokens={tokens}>={limit}"
    # Sessão com id mas sem parent → próximo completion dá biz_code 26.
    if state.get("sessionId") and state.get("parentMessageId") is None:
        return True, "missing-parent-id"
    # Sessão antiga envenenada com catálogo de tools do OpenCode → reseedar limpo.
    if messages_have_opencode(messages) and state.get("sessionId") and not state.get("cleanSeed"):
        return True, "opencode-clean-seed"
    return False, ""


def create_chat_session(cfg):
    created = api_json("/api/v0/chat_session/create", {}, cfg)
    session_id = ((created.get("chat_session") or {}).get("id") if isinstance(created, dict) else None)
    if not session_id:
        raise UpstreamError(502, "DeepSeek não retornou chat_session id")
    return session_id


def open_completion(body, cfg, solver, store, key, force_rollover=False, tight_handoff=False,
                     bare=False):
    messages = body.get("messages") or []
    if not isinstance(messages, list) or not messages:
        raise UpstreamError(400, "messages array está vazio")
    model = body.get("model") or cfg["defaultModel"]
    thinking, model_type = model_settings(model, cfg, body)
    # bare/retry: thinking às vezes devolve SSE sem fragments úteis
    if bare or tight_handoff:
        thinking = False
    state = store.get(key) or {}
    opencode = messages_have_opencode(messages)

    images = extract_last_user_images(messages)
    upload_model_type = model_type if model_type != "default" else "default"

    roll, reason = should_rollover(state, messages, cfg, force=force_rollover)
    if bare:
        roll, reason = True, "bare-retry"
    elif tight_handoff:
        roll, reason = True, "tight-handoff"
    if roll and state.get("sessionId"):
        print(f"[session] rollover ({reason}) — novo chat com resumo", file=sys.stderr)
        store.delete(key)
        state = {}

    session_id = state.get("sessionId")
    parent_id = state.get("parentMessageId")
    continuation = bool(session_id)
    if not session_id:
        session_id = create_chat_session(cfg)

    ref_file_ids = []
    # bare: não reenviar imagens (upload + vision costuma coincidir com SSE vazio)
    if images and not bare:
        ref_file_ids = upload_images(images, cfg, solver, upload_model_type, thinking)

    challenge = api_json("/api/v0/chat/create_pow_challenge",
                         {"target_path": "/api/v0/chat/completion"}, cfg)
    pow_header = solver.header(challenge["challenge"], "/api/v0/chat/completion")

    max_seed = int(cfg.get("maxSeedChars") or 24000)
    after_tools = False
    if bare:
        prompt = build_bare_prompt(messages)
        after_tools = bool(trailing_tool_results(messages))
        print(f"[session] seed=bare chars={len(prompt)}", file=sys.stderr)
    elif continuation:
        prompt, after_tools = continuation_prompt(messages)
        if after_tools:
            print(f"[session] continuation=tool-results chars={len(prompt)}", file=sys.stderr)
        else:
            print(f"[session] continuation=user chars={len(prompt or '')}", file=sys.stderr)
        # Continuação gigante (pós-compactação OpenCode com dump) → forçar handoff apertado
        if len(prompt or "") > 12000:
            print(f"[session] continuation enorme ({len(prompt)}) — tight handoff", file=sys.stderr)
            store.delete(key)
            session_id = create_chat_session(cfg)
            parent_id = None
            continuation = False
            prompt = build_handoff_prompt(messages, cfg, tight=True)
            after_tools = bool(trailing_tool_results(messages))
            print(f"[session] seed=handoff-tight chars={len(prompt)}", file=sys.stderr)
    else:
        full = messages_to_prompt(messages)
        # Chat novo: histórico grande / rollover → handoff; senão prompt sanitizado.
        if force_rollover or roll or tight_handoff or len(full) > max_seed:
            prompt = build_handoff_prompt(messages, cfg, tight=tight_handoff)
            tag = "handoff-tight" if tight_handoff else "handoff"
            print(f"[session] seed={tag} chars={len(prompt)} "
                  f"(full={len(full)}, rollover={force_rollover or roll})", file=sys.stderr)
        else:
            prompt = full
            if opencode:
                print(f"[session] seed=sanitized-opencode chars={len(prompt)}", file=sys.stderr)
        # seed completo também pode terminar em tool results
        if trailing_tool_results(messages):
            after_tools = True
    if images and not bare and not (prompt or "").strip():
        prompt = "Analisa a imagem."
    if bare:
        # steer completo + handoff = prompt que o DeepSeek por vezes engole em silêncio
        pass
    else:
        prompt = steer_prompt(prompt, has_images=bool(images), after_tools=after_tools)

    payload = {
        "chat_session_id": session_id,
        "parent_message_id": parent_id,
        "model_type": None if continuation else model_type,
        "prompt": prompt,
        "ref_file_ids": ref_file_ids,
        "thinking_enabled": thinking,
        "search_enabled": bool(body.get("search_enabled", cfg.get("searchEnabled", False))),
        "action": None,
        "preempt": False,
    }
    if cfg.get("shumeiDeviceId"):
        payload["shumei_device_id"] = cfg["shumeiDeviceId"]

    headers = base_headers(cfg)
    headers["x-ds-pow-response"] = pow_header
    req = urllib.request.Request(
        BASE + "/api/v0/chat/completion",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        upstream = urllib.request.urlopen(req, timeout=900)
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")
        err = UpstreamError(exc.code, f"DeepSeek completion HTTP {exc.code}: {text[:300]}")
        if not force_rollover and is_length_limit_error(err):
            print("[session] limite no HTTP — a repetir com rollover", file=sys.stderr)
            return open_completion(body, cfg, solver, store, key, force_rollover=True)
        if not force_rollover and is_invalid_message_id_error(text):
            print("[session] invalid message id no HTTP — novo chat", file=sys.stderr)
            store.delete(key)
            return open_completion(
                body, cfg, solver, store, key, force_rollover=True, tight_handoff=True,
            )
        raise err
    except UpstreamError:
        raise
    except Exception as exc:
        raise UpstreamError(502, f"falha na completion: {exc}")
    # DeepSeek por vezes devolve JSON (ex. hCaptcha / biz 26) em vez de SSE.
    try:
        raise_if_json_challenge(upstream)
    except UpstreamError as exc:
        if not force_rollover and is_invalid_message_id_error(exc):
            print("[session] invalid message id (JSON) — novo chat", file=sys.stderr)
            store.delete(key)
            return open_completion(
                body, cfg, solver, store, key, force_rollover=True, tight_handoff=True,
            )
        raise
    return upstream, model, session_id


def parse_completion_json_error(text):
    """Interpreta corpo JSON de erro/captcha da completion."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    code = data.get("code")
    msg = str(data.get("msg") or "")
    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    biz_code = inner.get("biz_code") if isinstance(inner, dict) else None
    biz_msg = str((inner or {}).get("biz_msg") or "") if isinstance(inner, dict) else ""
    if (
        code in (40303, 403, 401)
        or "CHALLENGE" in msg.upper()
        or (isinstance(inner, dict) and inner.get("provider") in ("hcaptcha", "recaptcha"))
    ):
        provider = (inner or {}).get("provider") or "captcha"
        print(f"[auth] CHALLENGE_REQUIRED provider={provider} code={code}", file=sys.stderr)
        err = UpstreamError(
            403,
            "DeepSeek pediu hCaptcha (CHALLENGE_REQUIRED). "
            "Corre: python3 login.py  (faz login no browser; a sessão antiga foi descartada).",
            code,
        )
        discard_auth_session(f"CHALLENGE_REQUIRED code={code}")
        return err
    if biz_code == 26 or is_invalid_message_id_error(biz_msg) or is_invalid_message_id_error(text):
        return UpstreamError(
            502,
            f"DeepSeek invalid message id (biz_code={biz_code or 26}): "
            f"{biz_msg or msg or text[:120]}",
            biz_code or 26,
        )
    if biz_code not in (None, 0):
        return UpstreamError(
            502,
            f"DeepSeek biz_code={biz_code} {biz_msg or msg} body={text[:240]}",
            biz_code,
        )
    if code not in (0, None):
        return UpstreamError(
            502,
            f"DeepSeek JSON em vez de stream: code={code} msg={msg} body={text[:240]}",
            code,
        )
    return None


def raise_if_json_challenge(upstream):
    """Se a completion veio como application/json (captcha/erro), falha com mensagem clara."""
    ctype = (upstream.headers.get("Content-Type") or "").lower()
    if "text/event-stream" in ctype:
        return
    if "application/json" not in ctype and "json" not in ctype:
        # SSE sem content-type explícito: deixa o consume_sse tratar
        if "text/" in ctype or not ctype:
            return
    text = upstream.read().decode("utf-8", "replace").strip()
    try:
        upstream.close()
    except Exception:
        pass
    if not text:
        raise UpstreamError(502, "DeepSeek devolveu corpo vazio na completion")
    err = parse_completion_json_error(text)
    if err:
        raise err
    # code=0 + biz_code no data (já coberto acima); resto:
    raise UpstreamError(502, f"DeepSeek resposta inesperada (não-SSE): {text[:240]}")


def consume_sse(upstream, on_frame):
    event = ""
    data_lines = []

    def dispatch():
        nonlocal event, data_lines
        if not data_lines:
            event = ""
            return
        raw = "\n".join(data_lines)
        data_lines = []
        parsed = raw
        if raw.startswith(("{", "[")):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                pass
        on_frame(event, parsed)
        event = ""

    try:
        for raw_line in upstream:
            line = raw_line.decode("utf-8", "replace").rstrip("\r\n")
            if line == "":
                dispatch()
                continue
            if line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
            elif line.startswith("{") and not data_lines and not event:
                # JSON solto (captcha) sem framing SSE
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    continue
                on_frame("error", parsed)
        dispatch()
    finally:
        try:
            upstream.close()
        except Exception:
            pass


# ------------------------------------------------------------------ server ----

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    cfg = None
    solver = None
    store = None

    def log_message(self, fmt, *args):
        print("[http] " + (fmt % args), file=sys.stderr)

    def _json(self, status, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, err):
        status = err.status if isinstance(err, UpstreamError) else 500
        payload = {"error": {"message": str(err), "type": "deepseek_web_proxy_error"}}
        if isinstance(err, UpstreamError) and err.code is not None:
            payload["error"]["code"] = err.code
        self._json(status, payload)

    def _sse_start(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

    def _sse_write(self, text):
        data = text.encode("utf-8")
        self.wfile.write(f"{len(data):X}\r\n".encode("ascii") + data + b"\r\n")
        self.wfile.flush()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "content-type, authorization, x-conversation-id")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        try:
            if path in ("/health", "/v1/health"):
                self._reload_creds_if_needed()
                self._json(200, {
                    "status": "ok",
                    "configured": bool(self.cfg.get("userToken")),
                    "cookie": bool(self.cfg.get("cookie")),
                    "wasm": os.path.exists(WASM_PATH),
                })
            elif path == "/v1/models":
                self._json(200, {"object": "list", "data": [
                    {"id": "deepseek-chat", "object": "model", "created": 0, "owned_by": "deepseek-web"},
                    {"id": "deepseek-reasoner", "object": "model", "created": 0, "owned_by": "deepseek-web"},
                    {"id": "deepseek-expert", "object": "model", "created": 0, "owned_by": "deepseek-web"},
                    {"id": "deepseek-vision", "object": "model", "created": 0, "owned_by": "deepseek-web"},
                ]})
            else:
                self._error(UpstreamError(404, "not found"))
        except Exception as exc:
            self._error(exc)

    def do_POST(self):
        try:
            if self.path.split("?", 1)[0] != "/v1/chat/completions":
                self._error(UpstreamError(404, "not found"))
                return
            length = int(self.headers.get("Content-Length", "0"))
            if length > 12 * 1024 * 1024:
                self._error(UpstreamError(413, "request body too large"))
                return
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            self._completion(body)
        except json.JSONDecodeError:
            self._error(UpstreamError(400, "invalid JSON body"))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            print("[error]", repr(exc), file=sys.stderr)
            try:
                self._error(exc)
            except Exception:
                pass

    def _reload_creds_if_needed(self):
        """Se a memória ficou sem token (captcha/discard) mas o disco tem, recarrega.

        Depois de `login.py` o ficheiro atualiza; sem isto o proxy continua a dizer
        que falta userToken até reiniciar.
        """
        if self.cfg.get("userToken") and self.cfg.get("cookie"):
            return
        fresh = load_config()
        if fresh.get("userToken"):
            self.cfg["userToken"] = fresh["userToken"]
            print("[config] userToken recarregado do disco", file=sys.stderr)
        if fresh.get("cookie"):
            self.cfg["cookie"] = fresh["cookie"]
        for k in ("deviceId", "hifLeim", "shumeiDeviceId"):
            if fresh.get(k):
                self.cfg[k] = fresh[k]

    def _completion(self, body):
        self._reload_creds_if_needed()
        if not self.cfg.get("userToken"):
            raise UpstreamError(
                401,
                'Sem userToken. Corre: python3 login.py  (depois disso o proxy recarrega sozinho)',
            )
        key = conversation_key(self, body.get("messages") or [])
        rolled = False
        upstream, model, session_id = open_completion(
            body, self.cfg, self.solver, self.store, key,
        )

        def run_once(upstream, session_id, allow_rollover):
            parser = DeltaParser()
            ready_id = [None]
            emit_holder = [None]
            emitted = {"n": 0}
            filt_a, filt_t = DsmlStreamFilter(), DsmlStreamFilter()

            def emit():
                if emit_holder[0] is None:
                    return
                answer, think = parser.text()
                delta = {}
                ca = filt_a.feed_from_full(answer)
                ct = filt_t.feed_from_full(think)
                if ca:
                    delta["content"] = ca
                if ct:
                    delta["reasoning_content"] = ct
                if delta:
                    emitted["n"] += 1
                    emit_holder[0](delta)

            def finish_filters():
                rest_a, calls = filt_a.finish()
                rest_t, _ = filt_t.finish()
                delta = {}
                if rest_a:
                    delta["content"] = rest_a
                if rest_t:
                    delta["reasoning_content"] = rest_t
                if delta and emit_holder[0] is not None:
                    emit_holder[0](delta)
                return calls

            def on_frame(event, data):
                if event == "ready":
                    if isinstance(data, dict) and isinstance(data.get("response_message_id"), int):
                        ready_id[0] = data["response_message_id"]
                    return
                if event in ("close", "finish"):
                    return
                if isinstance(data, dict) and (data.get("code") or
                                               (isinstance(data.get("data"), dict) and
                                                data["data"].get("biz_code"))):
                    parsed_err = parse_completion_json_error(json.dumps(data))
                    msg = str(
                        data.get("msg")
                        or (data.get("data") or {}).get("biz_msg")
                        or data
                    )[:200]
                    err = parsed_err or UpstreamError(
                        502, "DeepSeek stream error: " + msg, data.get("code"),
                    )
                    if allow_rollover and emitted["n"] == 0 and (
                        is_length_limit_error(err) or is_invalid_message_id_error(err)
                    ):
                        raise _Rollover(err)
                    # Captcha / auth: não mascarar como rollover
                    if parsed_err and parsed_err.status == 403:
                        raise parsed_err
                    raise err
                if event and event not in ("message", "delta"):
                    return
                parser.apply(data)
                if allow_rollover and emitted["n"] == 0:
                    ans, _th = parser.text()
                    if ans and len(ans) < 240 and is_length_limit_error(ans):
                        raise _Rollover(UpstreamError(502, ans.strip()))
                emit()

            return parser, ready_id, emit_holder, on_frame, finish_filters

        chat_id = "chatcmpl-" + secrets.token_hex(12)
        created = int(time.time())

        if body.get("stream"):
            self._sse_start()

            def send_chunk(delta, finish=None, usage=None):
                obj = {
                    "id": chat_id, "object": "chat.completion.chunk", "created": created,
                    "model": model,
                    "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
                }
                if usage:
                    obj["usage"] = usage
                self._sse_write("data: " + json.dumps(obj, ensure_ascii=False) + "\n\n")

            parser = ready_id = finish_filters = None
            empty_stage = 0  # 0=normal, 1=tried tight, 2=tried bare
            try:
                while True:
                    while True:
                        parser, ready_id, emit_holder, on_frame, finish_filters = run_once(
                            upstream, session_id, allow_rollover=not rolled,
                        )
                        emit_holder[0] = send_chunk
                        try:
                            consume_sse(upstream, on_frame)
                            break
                        except _Rollover as exc:
                            print(f"[session] rollover no stream ({exc})", file=sys.stderr)
                            rolled = True
                            self.store.delete(key)
                            upstream, model, session_id = open_completion(
                                body, self.cfg, self.solver, self.store, key,
                                force_rollover=True, tight_handoff=True,
                            )
                    tool_calls = dedupe_tool_calls(finish_filters() if finish_filters else [])
                    ans_txt, think_txt = parser.text() if parser else ("", "")
                    # fallback: extrair tools do texto cru (filtros de stream por vezes falham)
                    if not tool_calls and ans_txt:
                        _clean, parsed = extract_dsml_tool_calls(ans_txt)
                        tool_calls = dedupe_tool_calls(parsed)
                        if tool_calls:
                            ans_txt = _clean
                    empty = (
                        not tool_calls
                        and not (ans_txt or "").strip()
                        and not (think_txt or "").strip()
                    )
                    if empty and empty_stage < 2:
                        frags = ((parser.doc.get("response") or {}).get("fragments") or []) if parser else []
                        print(
                            f"[session] resposta vazia stage={empty_stage} "
                            f"ready={ready_id[0] if ready_id else None} "
                            f"frags={len(frags)} doc_keys={list((parser.doc if parser else {}).keys())}",
                            file=sys.stderr,
                        )
                        rolled = True
                        self.store.delete(key)
                        if empty_stage == 0:
                            empty_stage = 1
                            print("[session] retry #1 handoff apertado", file=sys.stderr)
                            upstream, model, session_id = open_completion(
                                body, self.cfg, self.solver, self.store, key,
                                force_rollover=True, tight_handoff=True,
                            )
                        else:
                            empty_stage = 2
                            print("[session] retry #2 bare prompt", file=sys.stderr)
                            upstream, model, session_id = open_completion(
                                body, self.cfg, self.solver, self.store, key,
                                force_rollover=True, bare=True,
                            )
                        continue
                    break
                if tool_calls:
                    print(f"[tools] {len(tool_calls)} tool_call(s)", file=sys.stderr)
                    for i, tc in enumerate(tool_calls):
                        send_chunk({
                            "tool_calls": [{
                                "index": i,
                                "id": tc["id"],
                                "type": "function",
                                "function": {
                                    "name": tc["function"]["name"],
                                    "arguments": tc["function"]["arguments"],
                                },
                            }],
                        })
                    finish = "tool_calls"
                else:
                    finish = "stop"
                    if not (ans_txt or "").strip() and not (think_txt or "").strip():
                        print("[warn] SSE vazio após bare — a devolver erro", file=sys.stderr)
                        self.store.delete(key)
                        raise UpstreamError(
                            503,
                            "DeepSeek devolveu SSE vazio após retries. "
                            "Reenvia o pedido em 1 frase (ex.: «faz commit e push do workflow»).",
                        )
                usage = parser.usage()
                send_chunk({}, finish, {"prompt_tokens": 0, "completion_tokens": usage,
                                        "total_tokens": usage} if usage else None)
                self._sse_write("data: [DONE]\n\n")
                self._sse_write("")
            except Exception as exc:
                if is_invalid_message_id_error(exc) and not rolled:
                    print("[session] invalid message id no handler — a limpar estado", file=sys.stderr)
                    self.store.delete(key)
                self._sse_write("data: " + json.dumps({"error": {"message": str(exc)}}) + "\n\n")
                self._sse_write("data: [DONE]\n\n")
                self._sse_write("")
            if parser is not None:
                self._persist(key, parser, ready_id[0] if ready_id else None, session_id, clean_seed=True)
            return

        parser = ready_id = finish_filters = None
        empty_stage = 0
        while True:
            while True:
                parser, ready_id, emit_holder, on_frame, finish_filters = run_once(
                    upstream, session_id, allow_rollover=not rolled,
                )
                try:
                    consume_sse(upstream, on_frame)
                    break
                except _Rollover as exc:
                    print(f"[session] rollover ({exc})", file=sys.stderr)
                    rolled = True
                    self.store.delete(key)
                    upstream, model, session_id = open_completion(
                        body, self.cfg, self.solver, self.store, key,
                        force_rollover=True, tight_handoff=True,
                    )
            tool_calls = dedupe_tool_calls(finish_filters() if finish_filters else [])
            answer, think = parser.text()
            content, parsed_calls = extract_dsml_tool_calls(answer)
            if not tool_calls:
                tool_calls = dedupe_tool_calls(parsed_calls)
            think = strip_dsml(think).strip()
            empty = not content and not tool_calls and not think
            if empty and empty_stage < 2:
                frags = ((parser.doc.get("response") or {}).get("fragments") or [])
                print(
                    f"[session] resposta vazia stage={empty_stage} "
                    f"ready={ready_id[0] if ready_id else None} frags={len(frags)}",
                    file=sys.stderr,
                )
                rolled = True
                self.store.delete(key)
                if empty_stage == 0:
                    empty_stage = 1
                    print("[session] retry #1 handoff apertado", file=sys.stderr)
                    upstream, model, session_id = open_completion(
                        body, self.cfg, self.solver, self.store, key,
                        force_rollover=True, tight_handoff=True,
                    )
                else:
                    empty_stage = 2
                    print("[session] retry #2 bare prompt", file=sys.stderr)
                    upstream, model, session_id = open_completion(
                        body, self.cfg, self.solver, self.store, key,
                        force_rollover=True, bare=True,
                    )
                continue
            break
        self._persist(
            key, parser, ready_id[0] if ready_id else None, session_id, clean_seed=True,
        )
        if not content and not tool_calls and not think:
            print("[warn] SSE vazio após bare — a devolver erro", file=sys.stderr)
            self.store.delete(key)
            raise UpstreamError(
                503,
                "DeepSeek devolveu SSE vazio após retries. "
                "Reenvia o pedido em 1 frase (ex.: «faz commit e push do workflow»).",
            )
        message = {"role": "assistant", "content": content or (None if tool_calls else "")}
        if think:
            message["reasoning_content"] = think
        if tool_calls:
            message["tool_calls"] = tool_calls
            print(f"[tools] {len(tool_calls)} tool_call(s)", file=sys.stderr)
        usage = parser.usage()
        self._json(200, {
            "id": chat_id, "object": "chat.completion", "created": created, "model": model,
            "choices": [{
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if tool_calls else "stop",
            }],
            "usage": {"prompt_tokens": 0, "completion_tokens": usage, "total_tokens": usage},
        })

    def _persist(self, key, parser, ready_id, session_id, clean_seed=False):
        cursor = ready_id
        if cursor is None and parser is not None:
            cursor = (parser.doc.get("response") or {}).get("message_id")
        # Sem parent id válido: NÃO guardar sessionId+null (próximo turno → biz_code 26).
        if session_id and cursor is None:
            print(
                "[session] sem response_message_id — a descartar estado "
                "(evita invalid message id)",
                file=sys.stderr,
            )
            self.store.delete(key)
            return
        if session_id:
            prev = self.store.get(key) or {}
            tokens = (parser.usage() if parser is not None else 0) or prev.get("tokens") or 0
            self.store.set(key, {
                "sessionId": session_id,
                "parentMessageId": cursor,
                "tokens": tokens,
                "cleanSeed": bool(clean_seed or prev.get("cleanSeed")),
            })


class _Rollover(Exception):
    """Sinal interno: sessão DeepSeek cheia → abrir chat novo com resumo."""


def main():
    cfg = load_config()
    solver = PowSolver(WASM_PATH)
    Handler.cfg = cfg
    Handler.solver = solver
    Handler.store = ConversationStore()
    server = ThreadingHTTPServer((cfg["host"], cfg["port"]), Handler)
    print(f"DeepSeek OpenAI proxy (Python) em http://{cfg['host']}:{cfg['port']}")
    print(f"config: {CONFIG_PATH}")
    print("credenciais: " + ("token OK" if cfg.get("userToken") else "TOKEN MISSING") +
          ", " + ("cookie OK" if cfg.get("cookie") else "cookie missing"))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
