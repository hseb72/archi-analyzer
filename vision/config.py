"""
Persistance de la configuration du modèle vision.

Stockée par défaut dans ~/.archi-analyzer/vision_config.yaml
"""

from dataclasses import dataclass, asdict, field
from pathlib import Path

import yaml


DEFAULT_CONFIG_DIR = Path.home() / ".archi-analyzer"
DEFAULT_CONFIG_FILENAME = "vision_config.yaml"


@dataclass
class VisionConfig:
    """Configuration d'un provider vision (local ou distant)."""
    provider_type: str = "none"        # "ollama" | "openai_compatible" | "none"
    endpoint: str = ""                 # URL complète (ex: http://localhost:11434)
    model: str = ""                    # Identifiant du modèle (ex: minicpm-v:8b)
    api_key: str = ""                  # Optionnelle, pour les endpoints sécurisés
    timeout_seconds: int = 300         # CPU : 5 min par défaut
    max_image_dim: int = 1600          # Réduction côté client si supérieur

    # Préférences d'extraction
    multi_pass: bool = True            # Découper l'extraction en plusieurs passes
    language: str = "fr"               # langue des prompts

    def is_configured(self) -> bool:
        return self.provider_type != "none" and bool(self.endpoint) and bool(self.model)

    def to_dict(self) -> dict:
        d = asdict(self)
        # Ne jamais persister la clé API en clair si vide
        if not d.get("api_key"):
            d.pop("api_key", None)
        return d


def get_config_path(config_dir: Path | str | None = None) -> Path:
    """Chemin du fichier de configuration."""
    base = Path(config_dir) if config_dir else DEFAULT_CONFIG_DIR
    return base / DEFAULT_CONFIG_FILENAME


def load_config(config_dir: Path | str | None = None) -> VisionConfig:
    """Charge la config depuis le disque, ou retourne une config vide."""
    path = get_config_path(config_dir)
    if not path.exists():
        return VisionConfig()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        # Filtrer aux champs connus (forward-compat)
        valid_keys = set(VisionConfig.__dataclass_fields__.keys())
        filtered = {k: v for k, v in data.items() if k in valid_keys}
        return VisionConfig(**filtered)
    except Exception:
        return VisionConfig()


def save_config(config: VisionConfig, config_dir: Path | str | None = None) -> Path:
    """Persiste la config sur disque."""
    path = get_config_path(config_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        yaml.dump(
            config.to_dict(), f,
            sort_keys=False, allow_unicode=True, default_flow_style=False,
        )
    return path


def clear_config(config_dir: Path | str | None = None) -> bool:
    """Supprime la config (revient en mode 'aucun provider')."""
    path = get_config_path(config_dir)
    if path.exists():
        path.unlink()
        return True
    return False
