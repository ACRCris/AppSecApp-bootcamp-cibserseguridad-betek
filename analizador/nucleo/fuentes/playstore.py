from google_play_scraper import search

from .base import BuscadorApps, ResolvedorAppId
from .resolvedor_appid import ResolvedorAppIdPlayStore


class BuscadorPlayStore(BuscadorApps):
    """Busca apps en Google Play (metadata en vivo; no descarga el APK)."""

    def __init__(
        self, lang: str = "es", country: str = "co",
        resolvedor: ResolvedorAppId | None = None,
    ):
        self._lang = lang
        self._country = country
        # Respaldo para recuperar el appId del 'resultado destacado' que la API
        # deja en None (ver ResolvedorAppIdPlayStore).
        self._resolvedor = resolvedor or ResolvedorAppIdPlayStore(lang, country)

    def buscar(self, texto: str, limite: int = 5) -> list[dict]:
        resultados = search(
            texto, lang=self._lang, country=self._country, n_hits=limite + 3
        )
        if any(r.get("appId") is None for r in resultados):
            self._completar_appids(texto, resultados)

        candidatas = [
            {
                "package": r["appId"],
                "titulo": r["title"],
                "developer": r.get("developer"),
                "rating": r.get("score"),
                "instalaciones": r.get("installs"),
                "icono": r.get("icon"),
            }
            for r in resultados
            if r.get("appId")
        ]
        return candidatas[:limite]

    def _completar_appids(self, texto: str, resultados: list[dict]) -> None:
        """Rellena los appId nulos con los packages que sí expone el HTML de
        búsqueda (en orden de relevancia), sin pisar los ya identificados."""
        conocidos = {r["appId"] for r in resultados if r.get("appId")}
        faltantes = (p for p in self._resolvedor.packages(texto) if p not in conocidos)
        for r in resultados:
            if r.get("appId") is None:
                r["appId"] = next(faltantes, None)
