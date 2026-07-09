"""Análisis a nivel de *app* (por package_name), con reutilización de caché.

Mientras el Orquestador se ocupa de un APK ya descargado, este servicio sube
un nivel: dado un package decide si reutiliza un análisis vigente o lo baja y
analiza. Separar ambas responsabilidades permite que el CLI, la GUI y el lote
compartan exactamente el mismo flujo de app sin duplicar lógica.
"""

from dataclasses import dataclass

from .fuentes.base import ConsultorActualizacion, DescargadorApk
from .pipeline import Orquestador
from .reutilizacion import CLAVE_ACTUALIZACION, ReutilizadorCache


@dataclass(frozen=True)
class ResultadoApp:
    estado: str          # "reutilizado" | "ok"
    reporte: dict


class AnalizadorDeApp:
    """Descarga + analiza una app, reutilizando el análisis previo si sigue
    vigente. El consultor y el reutilizador son opcionales: sin ellos, se
    comporta como una descarga+análisis normal (abierto/cerrado)."""

    def __init__(
        self,
        descargador: DescargadorApk,
        orquestador: Orquestador,
        consultor: ConsultorActualizacion | None = None,
        reutilizador: ReutilizadorCache | None = None,
    ):
        self._descargador = descargador
        self._orquestador = orquestador
        self._consultor = consultor
        self._reutilizador = reutilizador

    def analizar(self, package: str) -> ResultadoApp:
        actualizacion = (
            self._consultor.ultima_actualizacion(package) if self._consultor else None
        )

        if self._reutilizador is not None:
            reutilizado = self._reutilizador.intentar(package, actualizacion)
            if reutilizado is not None:
                return ResultadoApp("reutilizado", reutilizado)

        apk = self._descargador.descargar(package)
        reporte = self._orquestador.analizar(
            str(apk), metadata_extra={CLAVE_ACTUALIZACION: actualizacion}
        )
        return ResultadoApp("ok", reporte)
