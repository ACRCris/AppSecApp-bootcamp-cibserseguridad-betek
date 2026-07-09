"""Reutilización de análisis previos cuando la app no cambió en Play Store.

Evita re-descargar y re-analizar apps que ya se procesaron y no se han
actualizado desde entonces (un análisis estático de una versión idéntica
daría el mismo resultado). La única responsabilidad de este módulo es esa
decisión y la copia del reporte vigente a la carpeta de salida.
"""

import json
from pathlib import Path

from .persistencia import RepositorioResultados
from .puntaje import CalculadoraRiesgo

CLAVE_ACTUALIZACION = "play_store_updated"


def esta_vigente(reporte_cache: dict, actualizacion_actual: int | None) -> bool:
    """¿El análisis en caché sigue representando la versión publicada hoy?

    Criterio conservador (prioriza no repetir trabajo innecesario): solo se
    considera obsoleto cuando se puede *probar* que la app se actualizó, es
    decir cuando hay timestamp guardado y el actual es estrictamente mayor.
    Si falta cualquiera de los dos, no hay evidencia de cambio → se reutiliza.
    """
    guardado = reporte_cache.get("meta", {}).get(CLAVE_ACTUALIZACION)
    if guardado is None or actualizacion_actual is None:
        return True
    return actualizacion_actual <= guardado


class ReutilizadorCache:
    """Si existe un análisis previo vigente para el package, lo copia a la
    carpeta de salida (asegurando el puntaje) en lugar de rehacerlo."""

    def __init__(
        self,
        cache_dir: Path,
        repositorio_salida: RepositorioResultados,
        calculadora: CalculadoraRiesgo | None = None,
    ):
        self._cache_dir = cache_dir
        self._repositorio = repositorio_salida
        self._calculadora = calculadora

    def intentar(self, package: str, actualizacion_actual: int | None) -> dict | None:
        """Devuelve el reporte reutilizado (ya escrito en salida) o None si no
        hay caché vigente y hay que analizar de nuevo."""
        cache_path = self._cache_dir / f"{package}.json"
        if not cache_path.exists():
            return None

        with open(cache_path) as f:
            reporte = json.load(f)
        if "parametros" not in reporte:
            return None

        if not esta_vigente(reporte, actualizacion_actual):
            return None

        # Los reportes previos al scoring no traen puntaje: se completa al copiar.
        if reporte.get("puntaje") is None and self._calculadora is not None:
            reporte["puntaje"] = self._calculadora.calcular(reporte["parametros"])

        # Se estampa el timestamp observado ahora como nueva línea base: así una
        # corrida futura podrá detectar si la app se actualizó desde este reuso.
        if actualizacion_actual is not None:
            reporte.setdefault("meta", {})[CLAVE_ACTUALIZACION] = actualizacion_actual

        salida = self._repositorio.guardar(reporte, package)
        reporte.setdefault("meta", {})["archivo_salida"] = str(salida)
        return reporte
