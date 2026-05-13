"""
Module vision : découverte, configuration et appel d'un modèle vision
local (Ollama, llama.cpp) ou distant (endpoint OpenAI-compatible).

Le module est conçu pour être 100% optionnel : si aucun modèle vision
n'est disponible, l'application fonctionne en mode dégradé (formats
draw.io / SVG uniquement).
"""

from .config import (
    VisionConfig,
    load_config,
    save_config,
    get_config_path,
    DEFAULT_CONFIG_DIR,
)
from .providers import (
    Provider,
    OllamaProvider,
    OpenAICompatibleProvider,
    NoProviderAvailable,
    build_provider,
)
from .discovery import discover_available_providers, ProviderStatus
from .extractor import extract_from_image

__all__ = [
    "VisionConfig",
    "load_config",
    "save_config",
    "get_config_path",
    "DEFAULT_CONFIG_DIR",
    "Provider",
    "OllamaProvider",
    "OpenAICompatibleProvider",
    "NoProviderAvailable",
    "build_provider",
    "discover_available_providers",
    "ProviderStatus",
    "extract_from_image",
]
