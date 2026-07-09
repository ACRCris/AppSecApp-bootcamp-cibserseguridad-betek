from google_play_scraper import app

from .base import ConsultorActualizacion


class ConsultorActualizacionPlayStore(ConsultorActualizacion):
    """Lee de Google Play el timestamp de última actualización de una app.

    Es la señal de cambio confiable: la *versión* que expone Play Store suele
    venir como "Varies with device" y APKPure sirve versiones distintas, pero
    el campo `updated` (fecha de última publicación) sí es consistente."""

    def __init__(self, lang: str = "es", country: str = "co"):
        self._lang = lang
        self._country = country

    def ultima_actualizacion(self, package: str) -> int | None:
        try:
            return app(package, lang=self._lang, country=self._country).get("updated")
        except Exception:  # noqa: BLE001 — app no listada / sin red: se trata como desconocido
            return None
