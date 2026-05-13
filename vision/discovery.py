"""
Découverte automatique des providers vision installés localement.

On scanne les ports usuels :
- Ollama       : http://localhost:11434
- llama.cpp    : http://localhost:8080  (serveur llama-server)
- LM Studio    : http://localhost:1234
- vLLM / autre : http://localhost:8000

Pour chacun, on tente une requête de probe et on liste les modèles vision.
"""

from dataclasses import dataclass

from .providers import OllamaProvider, OpenAICompatibleProvider


# Endpoints standards à scanner
_STANDARD_LOCAL_ENDPOINTS = [
    ("ollama", "http://localhost:11434"),
    ("openai_compatible", "http://localhost:8080"),  # llama-server
    ("openai_compatible", "http://localhost:1234"),  # LM Studio
    ("openai_compatible", "http://localhost:8000"),  # vLLM, etc.
    ("openai_compatible", "http://127.0.0.1:8080"),
]


@dataclass
class ProviderStatus:
    """État d'un provider détecté."""
    provider_type: str        # "ollama" | "openai_compatible"
    endpoint: str
    is_alive: bool
    vision_models: list[str]
    detection_note: str = ""

    def has_vision(self) -> bool:
        return self.is_alive and bool(self.vision_models)


def discover_available_providers(quick: bool = True) -> list[ProviderStatus]:
    """
    Tente de joindre tous les providers locaux standards et retourne
    leur statut.

    Args:
        quick: si True, on s'arrête au premier provider trouvé avec
               des modèles vision (raccourci classique au démarrage).
               Si False, on scanne tout (utile pour l'écran "diagnostic").
    """
    results: list[ProviderStatus] = []
    for ptype, endpoint in _STANDARD_LOCAL_ENDPOINTS:
        if ptype == "ollama":
            probe = OllamaProvider(endpoint=endpoint, model="")
        else:
            probe = OpenAICompatibleProvider(endpoint=endpoint, model="")

        alive = probe.is_alive()
        models = probe.list_vision_models() if alive else []
        note = ""
        if alive and not models:
            note = "Serveur joignable, mais aucun modèle vision détecté."
        elif not alive:
            note = "Pas de réponse."

        status = ProviderStatus(
            provider_type=ptype,
            endpoint=endpoint,
            is_alive=alive,
            vision_models=models,
            detection_note=note,
        )
        results.append(status)

        if quick and status.has_vision():
            return results

    return results


def get_first_usable(statuses: list[ProviderStatus]) -> ProviderStatus | None:
    """Retourne le premier provider avec un modèle vision disponible."""
    for s in statuses:
        if s.has_vision():
            return s
    return None
