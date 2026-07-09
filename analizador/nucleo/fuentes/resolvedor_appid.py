import re

import requests

from .base import ResolvedorAppId


class ResolvedorAppIdPlayStore(ResolvedorAppId):
    """Extrae los package_name de la página de búsqueda web de Play Store.

    La API de google-play-scraper deja el 'resultado destacado' (el match
    exacto, arriba de todo) con appId=None; el HTML sí expone su package en los
    enlaces `?id=<package>`, en el mismo orden de relevancia. Se usa como
    respaldo para recuperar ese package que la API no identifica."""

    _PATRON = re.compile(r"/store/apps/details\?id=([a-zA-Z0-9._]+)")

    def __init__(self, lang: str = "es", country: str = "co"):
        self._lang = lang
        self._country = country

    def packages(self, texto: str) -> list[str]:
        url = "https://play.google.com/store/search"
        params = {"q": texto, "c": "apps", "hl": self._lang, "gl": self._country}
        try:
            html = requests.get(
                url, params=params, headers={"User-Agent": "Mozilla/5.0"}, timeout=10
            ).text
        except requests.RequestException:
            return []

        vistos: list[str] = []
        for package in self._PATRON.findall(html):
            if package not in vistos:
                vistos.append(package)
        return vistos
