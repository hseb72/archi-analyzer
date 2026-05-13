"""
Providers vision : couche d'abstraction au-dessus des runtimes.

Tous les providers exposent la même interface :
    provider.is_alive() -> bool
    provider.list_vision_models() -> list[str]
    provider.analyze_image(image_bytes, prompt) -> str

Pour préserver le mode "100% offline", on utilise uniquement urllib
(pas de requests ni httpx en dépendance dure). On peut donc faire des
appels HTTP locaux ou distants sans installer de paquet supplémentaire.
"""

from __future__ import annotations
import base64
import json
import urllib.request
import urllib.error
from dataclasses import dataclass


class NoProviderAvailable(Exception):
    """Levée quand aucun provider vision n'est utilisable."""


# =============================================================================
# Helpers HTTP (urllib uniquement, pas de dépendance externe)
# =============================================================================

def _http_post_json(url: str, payload: dict, timeout: int = 30,
                    headers: dict | None = None) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8")
        return json.loads(body)


def _http_get_json(url: str, timeout: int = 5,
                   headers: dict | None = None) -> dict:
    req = urllib.request.Request(url, method="GET")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8")
        return json.loads(body)


# =============================================================================
# Interface commune
# =============================================================================

class Provider:
    """Interface abstraite. Tous les providers vision la respectent."""

    name: str = "abstract"

    def __init__(self, endpoint: str, model: str, api_key: str = "",
                 timeout_seconds: int = 300):
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds

    def is_alive(self) -> bool:  # pragma: no cover
        raise NotImplementedError

    def list_vision_models(self) -> list[str]:  # pragma: no cover
        raise NotImplementedError

    def analyze_image(self, image_bytes: bytes, prompt: str) -> str:  # pragma: no cover
        raise NotImplementedError

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} endpoint={self.endpoint!r} model={self.model!r}>"


# =============================================================================
# Ollama
# =============================================================================

# Modèles vision identifiables comme tels (heuristiques sur le nom)
_VISION_MODEL_HINTS = (
    "vl", "vision", "llava", "bakllava", "minicpm", "qwen2.5-vl",
    "qwen2-vl", "internvl", "pixtral", "moondream", "llama3.2-vision",
    "cogvlm",
)


class OllamaProvider(Provider):
    """Provider pour un serveur Ollama (http://host:11434)."""

    name = "ollama"

    def is_alive(self) -> bool:
        try:
            _http_get_json(f"{self.endpoint}/api/tags", timeout=3)
            return True
        except Exception:
            return False

    def list_vision_models(self) -> list[str]:
        """Retourne les modèles installés dont le nom suggère une capacité vision."""
        try:
            data = _http_get_json(f"{self.endpoint}/api/tags", timeout=5)
        except Exception:
            return []
        models = data.get("models", []) or []
        result = []
        for m in models:
            name = m.get("name", "") or m.get("model", "")
            if not name:
                continue
            lower = name.lower()
            if any(h in lower for h in _VISION_MODEL_HINTS):
                result.append(name)
        return sorted(result)

    def analyze_image(self, image_bytes: bytes, prompt: str) -> str:
        b64 = base64.b64encode(image_bytes).decode("ascii")
        payload = {
            "model": self.model,
            "prompt": prompt,
            "images": [b64],
            "stream": False,
            # Paramètres conservateurs pour CPU
            "options": {
                "num_ctx": 4096,
                "temperature": 0.1,
            },
        }
        result = _http_post_json(
            f"{self.endpoint}/api/generate",
            payload, timeout=self.timeout_seconds,
        )
        return result.get("response", "") or ""


# =============================================================================
# Endpoint OpenAI-compatible (llama.cpp server, LM Studio, vLLM, OpenRouter,
# n'importe quel endpoint qui respecte /v1/chat/completions avec image_url)
# =============================================================================

class OpenAICompatibleProvider(Provider):
    """
    Provider générique pour tout endpoint au format OpenAI Chat Completions
    qui supporte les messages multimodaux (text + image_url base64 data URI).
    """

    name = "openai_compatible"

    def _headers(self) -> dict:
        h = {}
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
        return h

    def is_alive(self) -> bool:
        # On essaie /v1/models, qui est le standard
        try:
            _http_get_json(
                f"{self.endpoint}/v1/models",
                timeout=3,
                headers=self._headers(),
            )
            return True
        except urllib.error.HTTPError as e:
            # Un 401/403 signifie que le serveur répond → il est "vivant"
            return e.code in (401, 403, 404)
        except Exception:
            return False

    def list_vision_models(self) -> list[str]:
        try:
            data = _http_get_json(
                f"{self.endpoint}/v1/models",
                timeout=5,
                headers=self._headers(),
            )
        except Exception:
            return []
        models_data = data.get("data", []) or data.get("models", []) or []
        names = []
        for m in models_data:
            name = m.get("id") or m.get("name") or ""
            if name:
                names.append(name)
        # Filtrage heuristique : si le serveur expose beaucoup de modèles,
        # ne garder que ceux qui semblent vision
        if len(names) > 5:
            names = [n for n in names if any(h in n.lower() for h in _VISION_MODEL_HINTS)]
        return sorted(names)

    def analyze_image(self, image_bytes: bytes, prompt: str) -> str:
        b64 = base64.b64encode(image_bytes).decode("ascii")
        data_uri = f"data:image/png;base64,{b64}"
        payload = {
            "model": self.model,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {"type": "image_url",
                         "image_url": {"url": data_uri}},
                    ],
                },
            ],
            "max_tokens": 4096,
            "temperature": 0.1,
        }
        result = _http_post_json(
            f"{self.endpoint}/v1/chat/completions",
            payload,
            timeout=self.timeout_seconds,
            headers=self._headers(),
        )
        try:
            return result["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            return ""


# =============================================================================
# Factory
# =============================================================================

def build_provider(config) -> Provider:
    """Construit un provider à partir d'une VisionConfig."""
    if config.provider_type == "ollama":
        return OllamaProvider(
            endpoint=config.endpoint,
            model=config.model,
            api_key=config.api_key,
            timeout_seconds=config.timeout_seconds,
        )
    if config.provider_type == "openai_compatible":
        return OpenAICompatibleProvider(
            endpoint=config.endpoint,
            model=config.model,
            api_key=config.api_key,
            timeout_seconds=config.timeout_seconds,
        )
    raise NoProviderAvailable(
        f"Type de provider non supporté : {config.provider_type}"
    )
