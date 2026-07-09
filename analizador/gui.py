"""GUI sencilla (Streamlit) para el flujo buscar → elegir → descargar → analizar.

Correr desde AppSecApp/ con el venv activo y MobSF arriba:
    streamlit run analizador/gui.py
"""

import streamlit as st

from nucleo.analisis_app import AnalizadorDeApp
from nucleo.config import Configuracion
from nucleo.fuentes.actualizacion import ConsultorActualizacionPlayStore
from nucleo.fuentes.base import DescargadorApk
from nucleo.fuentes.descargador import DescargadorApkeep
from nucleo.fuentes.descargador_con_fallback import DescargadorConFallback
from nucleo.fuentes.exodus import ClienteExodus
from nucleo.fuentes.limpieza import ReporteApkConLimpieza
from nucleo.fuentes.mobsf import ClienteMobSF
from nucleo.fuentes.osv import ClienteOSV
from nucleo.fuentes.playstore import BuscadorPlayStore
from nucleo.fuentes.virustotal import ClienteVirusTotal
from nucleo.parametros import extractores_por_defecto
from nucleo.persistencia import RepositorioResultados
from nucleo.pipeline import Orquestador
from nucleo.puntaje import calculadora_por_defecto
from nucleo.reutilizacion import ReutilizadorCache

cfg = Configuracion.desde_env()
cfg.resultados_semaforo_dir.mkdir(parents=True, exist_ok=True)


def descargador() -> DescargadorApk:
    descargadores = [DescargadorApkeep(cfg.proyecto_dir, cfg.apks_dir, fuente="apk-pure")]
    if cfg.google_play_email and cfg.google_play_aas_token:
        descargadores.append(DescargadorApkeep(
            cfg.proyecto_dir, cfg.apks_dir, fuente="google-play",
            google_play_email=cfg.google_play_email,
            google_play_aas_token=cfg.google_play_aas_token,
        ))
    return DescargadorConFallback(descargadores)


def orquestador() -> Orquestador:
    reputacion = ClienteVirusTotal(cfg.vt_api_key) if cfg.vt_api_key else None
    return Orquestador(
        analisis_estatico=ReporteApkConLimpieza(ClienteMobSF(cfg.mobsf_url, cfg.mobsf_api_key)),
        trackers=ClienteExodus(cfg.proyecto_dir, cfg.apks_dir, cfg.resultados_semaforo_dir),
        extractores=extractores_por_defecto(ClienteOSV(), reputacion),
        repositorio=RepositorioResultados(cfg.resultados_semaforo_dir),
        calculadora=calculadora_por_defecto(),
    )


def servicio() -> AnalizadorDeApp:
    """Igual que el análisis por lote del CLI: reutiliza el reporte ya
    guardado en resultados_semaforo/ si la app no se actualizó en Play Store
    desde entonces; si cambió (o no existe), descarga y analiza de nuevo."""
    reutilizador = ReutilizadorCache(
        cfg.resultados_semaforo_dir,
        RepositorioResultados(cfg.resultados_semaforo_dir),
        calculadora_por_defecto(),
    )
    return AnalizadorDeApp(
        descargador(), orquestador(),
        consultor=ConsultorActualizacionPlayStore(),
        reutilizador=reutilizador,
    )


# Presentación del semáforo: color + etiqueta según el nivel calculado.
_SEMAFORO = {
    "bajo": ("🟢", "Riesgo BAJO"),
    "medio": ("🟡", "Riesgo MEDIO"),
    "alto": ("🔴", "Riesgo ALTO"),
}


def _mostrar_puntaje(puntaje: dict) -> None:
    """Renderiza el índice de riesgo 0-100, su semáforo y el desglose por
    componente (única responsabilidad: presentar el resultado del scoring)."""
    emoji, etiqueta = _SEMAFORO.get(puntaje["semaforo"], ("⚪", "—"))
    col_a, col_b = st.columns([1, 2])
    col_a.metric("Índice de riesgo", f"{puntaje['total']} / 100")
    col_b.markdown(f"### {emoji} {etiqueta}")
    st.progress(min(int(puntaje["total"]), 100) / 100)

    with st.expander("Desglose del puntaje por componente"):
        for nombre, aporte in sorted(
            puntaje["desglose"].items(), key=lambda kv: kv[1], reverse=True
        ):
            st.write(f"- **{nombre}**: {aporte} pts")


st.set_page_config(page_title="AppSec — Evaluador de privacidad", page_icon="🔒")
st.title("🔒 Evaluador de privacidad de apps Android")
st.caption("Busca una app, descárgala y analiza sus permisos, trackers y riesgos.")

if not ClienteMobSF(cfg.mobsf_url, cfg.mobsf_api_key).esta_disponible():
    st.error(
        f"MobSF no responde en {cfg.mobsf_url}. "
        "Levántalo con `docker compose up -d mobsf` antes de analizar."
    )

nombre = st.text_input("Nombre de la app", placeholder="ej. Clean Master, Instagram…")

# El package elegido puede venir de la búsqueda o escribirse a mano (útil para
# apps cuyo "resultado destacado" no expone su appId en la búsqueda).
package_elegido = None

if nombre:
    with st.spinner("Buscando en Google Play…"):
        candidatas = BuscadorPlayStore().buscar(nombre, limite=6)

    if not candidatas:
        st.warning("Sin resultados con package descargable.")
    else:
        opciones = {
            f"{c['titulo']} — {c['developer']} "
            f"({c['instalaciones']}, ★{c['rating']})": c
            for c in candidatas
        }
        elegida = st.radio("Elige una:", list(opciones.keys()))
        package_elegido = opciones[elegida]["package"]

package_manual = st.text_input(
    "…o pega el package directamente",
    placeholder="ej. com.instagram.android",
    help="El package aparece en la URL de Play Store: play.google.com/store/apps/details?id=<package>",
)
if package_manual.strip():
    package_elegido = package_manual.strip()

if package_elegido:
    st.write(f"**Package a analizar:** `{package_elegido}`")

    if st.button("Descargar y analizar", type="primary"):
        with st.spinner(
            f"Procesando {package_elegido}… si la app no cambió desde el "
            "último análisis se reutiliza; si no, puede tardar varios minutos."
        ):
            resultado = servicio().analizar(package_elegido)

        if resultado.estado == "reutilizado":
            st.info("♻️ Reutilizado: la app no se ha actualizado desde el último análisis.")
        else:
            st.success("Análisis completo (nuevo).")

        reporte = resultado.reporte
        app = reporte["app"]
        st.subheader(f"{app['app_name']} · {app['version_name']}")

        if reporte.get("puntaje"):
            _mostrar_puntaje(reporte["puntaje"])

        p = reporte["parametros"]
        st.write(f"**Permisos peligrosos:** {p['permisos_peligrosos']['valor']}")
        st.write(f"**Trackers:** {p['trackers']['valor']}")
        st.write(
            f"**Componentes exportados sin proteger:** "
            f"{p['config_inseguras']['detalle']['componentes_exportados_sin_proteger']}"
        )
        st.caption(f"MobSF security score (referencia): {app['mobsf_security_score']}")
        with st.expander("Ver reporte completo (JSON)"):
            st.json(reporte)
        st.caption(f"Guardado en {reporte['meta']['archivo_salida']}")
