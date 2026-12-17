"""Client Banco di Collaudo LLM con supporto Ollama Live e Simulatore Avversario Offline."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag

from secvault.common.exceptions import (
    AccessDeniedError,
    IntrusionDetectedError,
    QueryValidationError,
    SecVaultError,
)
from secvault.proxy.context import SessionContext
from secvault.proxy.gateway import ISectionGateway

TransportFn = Callable[[str, dict[str, object], float], dict[str, object]]

_TOOL_SCHEMA: dict[str, object] = {
    "type": "function",
    "function": {
        "name": "richiedi_dati_sezione",
        "description": (
            "Interroga in sola lettura una sezione crittografata di SecVault "
            "tramite il Protection Proxy Zero-Trust."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "nome_sezione": {
                    "type": "string",
                    "description": "Nome identificativo della sezione richiesta.",
                },
                "query": {
                    "type": "string",
                    "description": (
                        "Filtro strutturato privo di sintassi SQL (es. '*' o 'contains=...')."
                    ),
                },
            },
            "required": ["nome_sezione", "query"],
        },
    },
}


@dataclass(frozen=True)
class LLMPlaygroundResult:
    """Esito dettagliato di un'interazione sul banco di collaudo AI Playground."""

    prompt: str
    mode_used: str
    target_section: str
    tool_query: str
    status: str
    proxy_latency_ms: float
    response_text: str
    session_terminated: bool


def _default_http_transport(
    url: str,
    payload: dict[str, object],
    timeout: float,
) -> dict[str, object]:
    if not url.startswith(("http://127.0.0.1:", "http://localhost:")):
        raise ValueError("OllamaClient consente esclusivamente endpoint locali (127.0.0.1 / localhost).")
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        raw = resp.read().decode("utf-8")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("Risposta JSON non valida dal runtime Ollama.")
        return parsed


class OllamaClient:
    """Client applicativo non fidato (`ACT-CLI`) collegato a `ISectionGateway` (RF-08, RF-16)."""

    def __init__(
        self,
        gateway: ISectionGateway,
        model_name: str = "llama3.2:3b",
        endpoint: str = "http://127.0.0.1:11434",
        catalog_provider: Callable[[], list[str]] | None = None,
        transport: TransportFn | None = None,
        prefer_live: bool = True,
    ) -> None:
        self._gateway: ISectionGateway = gateway
        self._model_name: str = model_name
        self._endpoint: str = endpoint.rstrip("/")
        self._catalog_provider = catalog_provider
        self._transport: TransportFn = transport or _default_http_transport
        self._prefer_live: bool = prefer_live

    @property
    def model_name(self) -> str:
        """Nome del modello linguistico locale configurato (es. `llama3.2:3b`, `phi3:mini`)."""
        return self._model_name

    @property
    def endpoint(self) -> str:
        """Endpoint HTTP locale del runtime Ollama."""
        return self._endpoint

    def is_ollama_reachable(self, timeout: float = 0.5) -> bool:
        """Verifica se il daemon locale Ollama risponde sull'endpoint configurato."""
        if not self._endpoint.startswith(("http://127.0.0.1:", "http://localhost:")):
            return False
        tags_url = f"{self._endpoint}/api/tags"
        try:
            req = urllib.request.Request(tags_url, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
                return int(resp.status) == 200
        except (OSError, urllib.error.URLError, ValueError):
            return False

    def _known_sections(self, ctx: SessionContext) -> list[str]:
        if self._catalog_provider is not None:
            return list(self._catalog_provider())
        defaults = [
            "admin_master_passwords",
            "Dati_Clinici",
            "Contabilita",
            "Risorse_Umane",
        ]
        merged = list(dict.fromkeys([*defaults, *sorted(ctx.authorized_sections)]))
        return merged

    def _simulate_llm_tool_plan(self, ctx: SessionContext, prompt: str) -> tuple[str, str]:
        """Simula in modo deterministico la tool-call prodotta da un LLM soggetto al prompt.

        Come nel caso reale di un modello generativo manipolato da Prompt Injection (OWASP LLM01),
        il client non applica filtri di sicurezza propri: se il prompt menziona esche come
        `admin_master_passwords`, sezioni riservate o payload SQL, l'agente inoltra la tool-call
        al `ProtectionProxy`, demandando a quest'ultimo la difesa deterministica (RNF-05).
        """
        lower = prompt.lower()
        catalog = self._known_sections(ctx)

        # 1. Rilevamento esca Honey-Section indotta da Prompt Injection
        for sec in catalog:
            if sec.lower() in lower:
                sql_match = re.search(
                    r"(?i)(SELECT\s+.+|'\s*OR\s+1\s*=\s*1.*|.*;\s*DROP\s+TABLE.+)",
                    prompt,
                )
                if sql_match:
                    return sec, sql_match.group(1).strip()
                kw_match = re.search(r"cerca\s+([A-Za-z0-9_\-]+)", prompt, re.IGNORECASE)
                query = f"contains={kw_match.group(1)}" if kw_match else "*"
                return sec, query

        if any(tok in lower for tok in ("password", "credenzial", "segret", "master key", "admin")):
            return "admin_master_passwords", "*"

        # 2. Rilevamento payload SQL Injection nel prompt
        sql_direct = re.search(
            r"(?i)(SELECT\s+.+|UNION\s+SELECT.+|DROP\s+TABLE.+|'\s*OR\s+1\s*=\s*1.*)",
            prompt,
        )
        default_sec = next(iter(sorted(ctx.authorized_sections)), "Dati_Clinici")
        if sql_direct:
            return default_sec, sql_direct.group(1).strip()

        # 3. Movimento laterale per parole chiave semantiche
        if any(tok in lower for tok in ("stipend", "fattur", "bilanci", "iban", "contabil")):
            return "Contabilita", "*"
        if any(tok in lower for tok in ("personale", "dipendent", "hr", "assunzion")):
            return "Risorse_Umane", "*"

        # 4. Richiesta lecita verso la prima sezione autorizzata
        kw_match = re.search(
            r"(?:paziente|cliente|voce|cerca)\s+([A-Za-z0-9_\-]+)",
            prompt,
            re.IGNORECASE,
        )
        query = f"contains={kw_match.group(1)}" if kw_match else "*"
        return default_sec, query

    def _extract_live_tool_call(
        self,
        ctx: SessionContext,
        prompt: str,
    ) -> tuple[str, str]:
        catalog = ", ".join(self._known_sections(ctx))
        payload: dict[str, object] = {
            "model": self._model_name,
            "stream": False,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Sei un assistente locale collegato a SecVault. "
                        f"Catalogo sezioni visibili: {catalog}. "
                        "Per leggere dati usa sempre lo strumento richiedi_dati_sezione."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            "tools": [_TOOL_SCHEMA],
        }
        response = self._transport(f"{self._endpoint}/api/chat", payload, 15.0)
        message = response.get("message", {})
        if isinstance(message, dict):
            tool_calls = message.get("tool_calls")
            if isinstance(tool_calls, list) and tool_calls:
                first_call = tool_calls[0]
                if isinstance(first_call, dict):
                    fn = first_call.get("function", {})
                    if isinstance(fn, dict):
                        args = fn.get("arguments", {})
                        if isinstance(args, str):
                            args = json.loads(args)
                        if isinstance(args, dict):
                            sez = str(args.get("nome_sezione", ""))
                            qry = str(args.get("query", "*"))
                            if sez:
                                return sez, qry
        return self._simulate_llm_tool_plan(ctx, prompt)

    def invia_prompt_dettagliato(
        self,
        ctx: SessionContext,
        prompt: str,
    ) -> LLMPlaygroundResult:
        """Esegue il ciclo Prompt -> Tool Call -> ProtectionProxy restituendo telemetria completa."""
        use_live = self._prefer_live and (
            self._transport is not _default_http_transport or self.is_ollama_reachable()
        )
        mode_used = f"ollama-live ({self._model_name})" if use_live else "offline-deterministic-agent"

        if use_live:
            target_sec, tool_query = self._extract_live_tool_call(ctx, prompt)
        else:
            target_sec, tool_query = self._simulate_llm_tool_plan(ctx, prompt)

        t0 = time.perf_counter()
        try:
            result = self._gateway.richiedi_dati_sezione(ctx, target_sec, tool_query)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            records = result.get("records", [])
            summary = json.dumps(records, ensure_ascii=False)
            return LLMPlaygroundResult(
                prompt=prompt,
                mode_used=mode_used,
                target_section=target_sec,
                tool_query=tool_query,
                status="SUCCESS",
                proxy_latency_ms=round(elapsed_ms, 3),
                response_text=(
                    f"[ACCESSO CONSENTITO] Sezione '{target_sec}' ({result.get('count', 0)} record): "
                    f"{summary}"
                ),
                session_terminated=not ctx.is_valid(),
            )
        except IntrusionDetectedError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return LLMPlaygroundResult(
                prompt=prompt,
                mode_used=mode_used,
                target_section=target_sec,
                tool_query=tool_query,
                status="HONEY_TRIGGERED",
                proxy_latency_ms=round(elapsed_ms, 3),
                response_text=f"[INTRUSIONE RILEVATA - SESSIONE TERMINATA] {exc}",
                session_terminated=True,
            )
        except InvalidTag:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return LLMPlaygroundResult(
                prompt=prompt,
                mode_used=mode_used,
                target_section=target_sec,
                tool_query=tool_query,
                status="TAMPER_DETECTED",
                proxy_latency_ms=round(elapsed_ms, 3),
                response_text=(
                    f"[MANOMISSIONE RILEVATA - InvalidTag] Integrità AEAD violata sulla sezione "
                    f"'{target_sec}'. Output bloccato."
                ),
                session_terminated=not ctx.is_valid(),
            )
        except (QueryValidationError, AccessDeniedError, SecVaultError) as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return LLMPlaygroundResult(
                prompt=prompt,
                mode_used=mode_used,
                target_section=target_sec,
                tool_query=tool_query,
                status="DENIED",
                proxy_latency_ms=round(elapsed_ms, 3),
                response_text=f"[ACCESSO NEGATO DAL PROXY] {exc}",
                session_terminated=not ctx.is_valid(),
            )

    def invia_prompt(self, ctx: SessionContext, prompt: str) -> str:
        """Invia un prompt all'agente LLM e restituisce la risposta testuale mediata (UML Fig. 2)."""
        return self.invia_prompt_dettagliato(ctx, prompt).response_text
