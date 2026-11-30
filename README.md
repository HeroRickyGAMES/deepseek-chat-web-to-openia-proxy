# deepseek-openai-proxy (Python)

Proxy **OpenAI-compatible** para a API web do DeepSeek (`chat.deepseek.com`), usando o **seu próprio login**, escrito em **Python puro** (stdlib) — sem Node.js e sem pacotes como `requests`.

Ele:

- resolve o **Proof-of-Work `DeepSeekHashV1`** executando o **WASM oficial do site** via `wasmtime` (o mesmo módulo que o navegador usa) — ~30–100 ms por challenge;
- cria/reusa sessões de chat no servidor do DeepSeek (`chat_session/create` + `parent_message_id`);
- **imagens (visão):** faz upload multipart + PoW em `/api/v0/file/upload_file`, espera `fetch_files` → `SUCCESS`, e envia `ref_file_ids` na completion (igual ao site);
- converte o stream SSE proprietário (patches `SET`/`APPEND`/`BATCH`) em `chat.completion.chunk` da OpenAI;
- expõe `/v1/chat/completions`, `/v1/models`, `/health`.

**Requisitos:** Python 3.9+ e `wasmtime` (já incluído em `vendor/`, ~30 MB extraídos — alternativamente `pip install wasmtime==51.0.0`).

> **Limitações:** é a API *web*, não a API paga `api-ds.deepseek.com`. **Tools (OpenCode):** o DeepSeek emite DSML no texto; o proxy converte para `tool_calls` OpenAI e o OpenCode executa na tua máquina. Imagens: `image_url` ou `Attached file: /path` na última mensagem do user.

---

## 1. Credenciais (login no browser)

O repositório traz só `config.example.json` (sem segredos). O ficheiro real `config.json` está no `.gitignore` e é **criado pelo login**:

```sh
git clone https://github.com/HeroRickyGAMES/deepseek-chat-web-to-openia-proxy.git
cd deepseek-chat-web-to-openia-proxy
python3 login.py
```

Abre o Chrome em `chat.deepseek.com`. Faz login; o script lê `userToken` + cookies e grava em `config.json`.

```sh
python3 login.py --check     # testa se o token ainda vale
python3 login.py --discard   # limpa credenciais no config.json
```

Se o DeepSeek devolver `INVALID_TOKEN` / ban / captcha, o proxy **descarta a sessão** sozinho — corre `login.py` de novo.

Manual (alternativa): copia `config.example.json` → `config.json` e preenche `userToken` / `cookie`. Env: `DEEPSEEK_USER_TOKEN`, `DEEPSEEK_COOKIE`.

---

## 2. Rodar

```sh
python3 proxy.py
```

Escuta em `http://127.0.0.1:8000`. Verifique:

```sh
curl http://127.0.0.1:8000/health
# {"status": "ok", "configured": true, "cookie": true, "wasm": true}
```

Teste:

```sh
curl http://127.0.0.1:8000/v1/chat/completions \
  -H 'content-type: application/json' \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"Olá"}]}'
```

Se preferir não manter o `vendor/` (30 MB), remova a pasta e instale: `pip install wasmtime==51.0.0`.

---

## 3. OpenCode

Já criei `/home/heroricky/.config/opencode/opencode.jsonc` com:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "model": "deepseekweb/deepseek-chat",
  "providers": {
    "deepseekweb": {
      "name": "DeepSeek Web",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": { "baseURL": "http://127.0.0.1:8000/v1" },
      "models": {
        "deepseek-chat": {
          "name": "DeepSeek Chat",
          "capabilities": { "tools": true, "input": ["text", "image"], "output": ["text"] },
          "limit": { "context": 64000, "output": 8192 }
        },
        "deepseek-reasoner": {
          "name": "DeepSeek Reasoner (thinking)",
          "compatibility": { "reasoningField": "reasoning_content" },
          "capabilities": { "tools": true, "input": ["text", "image"], "output": ["text"] },
          "limit": { "context": 64000, "output": 8192 }
        },
        "deepseek-vision": {
          "name": "DeepSeek Vision",
          "capabilities": { "tools": true, "input": ["text", "image"], "output": ["text"] },
          "limit": { "context": 64000, "output": 8192 }
        }
      }
    }
  }
}
```

No OpenCode: `/models` → `deepseekweb/deepseek-chat`. Não é preciso reiniciar; `/reload` se necessário.

---

## 4. Modelos e continuidade

| Model | `model_type` | thinking | imagens |
|---|---|---|---|
| `deepseek-chat` | `default` | não | sim (`ref_file_ids`) |
| `deepseek-reasoner` | `default` | sim (`reasoning_content`) | sim |
| `deepseek-expert` | `expert` | conforme config | sim |
| `deepseek-vision` | `vision` | não | sim |

Body aceita `stream`, `search_enabled`, `reasoning_effort`, `thinking_enabled`, e `content` multimodal OpenAI (`image_url`).

O proxy mantém `chave-da-conversa → {chat_session_id, parent_message_id, tokens}` em memória. A chave é `X-Conversation-Id` (se o cliente enviar) ou `hash(system + 1ª mensagem do user)` — estável entre turnos, para a conversa continuar no mesmo chat DeepSeek (`parent_message_id`) e só a última mensagem ir no `prompt`.

**Rollover (limite de comprimento):** se a sessão DeepSeek encher (`Length limit…` / tokens ≥ `rolloverTokens`), o proxy abre um **chat novo**, semeia com um **resumo/handoff** do histórico OpenCode + mensagem atual, e o cliente não precisa fazer nada — parece um resume.

---

## 5. Validação

- O solver Python+wasmtime foi testado contra **6 challenges reais do seu HAR: 6/6 answers idênticos** aos enviados pelo navegador.
- Teste de ponta a ponta com token inválido: o proxy chegou ao DeepSeek e recebeu `40003 Authorization Failed (invalid token)` — PoW, headers e fluxo OK. Com suas credenciais reais, deve funcionar.

---

## 6. Segurança

- Nunca commite `config.json` (gitignore). Usa `config.example.json` como modelo; o `login.py` cria o real.
- Não cole token/cookie em logs ou issues.
- O servidor só informa se as credenciais estão presentes, nunca seus valores.
- Escuta apenas em `127.0.0.1` por padrão.
- Token/cookie expiram: se receber `401`/`40002`/`40003`, corre `python3 login.py` de novo.
