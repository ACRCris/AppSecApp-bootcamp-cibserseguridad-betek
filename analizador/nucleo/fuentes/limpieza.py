from pathlib import Path

from .base import FuenteReporteApk, FuenteReporteApkLimpiable


class ReporteApkConLimpieza(FuenteReporteApk):
    """Decora una fuente de análisis para que libere sus datos de trabajo.

    Tras un análisis EXITOSO elimina los artefactos de la fuente (APK subido +
    código descompilado, que ocupan GBs). Si el análisis FALLA, no borra nada:
    así el reintento puede aprovechar la caché de la herramienta y no rehacer
    la descompilación (el análisis queda 'retomable').

    Es un decorador (mismo contrato FuenteReporteApk), así que se compone en el
    Composition Root sin tocar ni al Orquestador ni a la fuente decorada.
    """

    def __init__(self, fuente: FuenteReporteApkLimpiable):
        self._fuente = fuente

    def analizar(self, ruta_apk: Path) -> dict:
        # Si analizar() lanza, la excepción se propaga ANTES de eliminar: los
        # datos quedan en la herramienta para poder reintentar.
        reporte = self._fuente.analizar(ruta_apk)

        identificador = reporte.get("md5")
        if identificador:
            try:
                self._fuente.eliminar(identificador)
            except Exception:  # noqa: BLE001 — limpiar es best-effort: no debe
                pass            # tumbar un análisis que sí terminó bien
        return reporte
