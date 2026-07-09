# AppSecApp — entorno del proyecto (Equipo 8)

Herramienta de evaluación de privacidad/seguridad de apps Android.

## ⚠️ Aviso de uso responsable

Este proyecto es **educativo y de investigación**. Al usarlo aceptás que:

- Es para **fines educativos, de investigación en seguridad y pruebas
  autorizadas** únicamente. No lo uses para vigilar personas ni sin permiso.
- Los resultados son **automáticos y experimentales**: el índice de riesgo es
  un modelo en calibración y **puede tener falsos positivos**. **No constituye
  una acusación** ni un veredicto definitivo sobre ninguna app o su desarrollador;
  las apps se analizan como material de estudio del método, no para señalarlas.
- La **descarga de APKs** (vía APKPure / F-Droid / Google Play) está sujeta a
  los términos de servicio de cada fuente; es tu responsabilidad respetarlos.
- El software se entrega **sin garantía** (ver [LICENSE](LICENSE)); los autores
  no se responsabilizan del uso que se le dé.

Nunca subas tu archivo `.env` ni credenciales (API keys, tokens): están
excluidos por `.gitignore` a propósito. Copiá `.env.example` y completá tus
valores localmente.

## Requisitos

- Docker Desktop.
- **macOS:** dar acceso a Docker en *Configuración del Sistema → Privacidad y
  Seguridad → Archivos y Carpetas* para la carpeta del proyecto (además de la
  lista de *File sharing* de Docker Desktop), o los volúmenes fallan con
  `operation not permitted`.
- Python 3.11+ en el host (el orquestador `analizar.py` corre local, no en
  contenedor — ver "Arquitectura" abajo).

## Arquitectura

El orquestador (`analizador/analizar.py`) corre **en el host** dentro de un
venv, no dentro de un contenedor. Solo las herramientas pesadas van en Docker:

| Servicio | Qué hace | Cómo se usa |
|---|---|---|
| `mobsf` | Análisis estático (permisos, storage, TLS/cleartext, configs). Queda arriba en `:8000`, el host le habla por REST. | `docker compose up -d mobsf` |
| `exodus` | `exodus-standalone` (trackers). Imagen solo `amd64`; en Apple Silicon se emula (`platform: linux/amd64`). El CLI lo invoca por subprocess. | `docker compose run --rm exodus /apks/<archivo>.apk` |
| `apkeep` | Descarga APKs por `package_name` (APKPure). Imagen propia (`apkeep/Dockerfile`). Si baja un `.xapk`, el código extrae el APK base. | `docker compose --profile tools run --rm apkeep -a <package> -d apk-pure /apks` |

(Se descartó correr el orquestador dentro de un contenedor `analizador`
porque necesitaría montar el socket de Docker del host —
docker-outside-of-docker— para poder lanzar el contenedor de `exodus`, lo
cual da al contenedor control total sobre Docker del host. Más simple y más
seguro correrlo directo en el host.)

## Primer arranque

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r analizador/requirements.txt

cp .env.example .env
docker compose up -d mobsf              # espera a que quede "healthy"
docker compose logs mobsf | grep -i "API Key"   # copiar a MOBSF_API_KEY en .env

cd analizador
python3 analizar.py estado              # smoke test: confirma que MobSF responde
```

APKs de prueba van en `apks/` (ignorado por git); los reportes se guardan en
`resultados/` (también ignorado).

## Buscar y descargar por nombre (sin APK a mano)

```bash
python3 analizar.py buscar "clean master"        # lista candidatas + package_name
python3 analizar.py analizar-app com.cleanmaster.clma   # descarga (apkeep) + analiza
```

`buscar` usa Google Play (google-play-scraper) para resolver el nombre a un
`package_name`; `analizar-app` descarga ese APK con el contenedor `apkeep` y
lo pasa por el pipeline completo.

> Nota: google-play-scraper deja el `appId` vacío en el "resultado destacado"
> superior de la búsqueda (limitación conocida de la librería), así que ese
> resultado exacto se descarta de la lista. Si no aparece la app que buscas,
> pasá el `package_name` directo (`analizar-app <package>`, o el campo manual
> en la GUI); lo ves en la URL de Play Store: `...?id=<package>`.

### GUI (Streamlit)

Flujo visual buscar → elegir → descargar → analizar:

```bash
streamlit run analizador/gui.py     # abre http://localhost:8501
```

## Analizar un APK ya descargado

```bash
source .venv/bin/activate   # si no está activo
cd analizador
python3 analizar.py analizar ../apks/<archivo>.apk
```

Corre **MobSF** (upload → scan → report_json) + **Exodus** (`docker compose
run`) + **OSV.dev** (CVE de los SDKs/trackers detectados) + **VirusTotal**
(reputación, si hay `VT_API_KEY`), y guarda en `resultados/<archivo>.json`
un reporte normalizado con los parámetros definidos en el analizador.

## Estructura del código (SOLID)

```
analizador/
├── analizar.py               # CLI y composition root: único lugar que arma
│                             #   las implementaciones concretas (DIP)
└── nucleo/
    ├── config.py             # Configuracion inmutable, se inyecta (no global)
    ├── modelos.py            # ValorParametro, ContextoAnalisis
    ├── persistencia.py       # RepositorioResultados (guardar JSON) (SRP)
    ├── pipeline.py           # Orquestador: depende solo de abstracciones
    ├── fuentes/              # una clase por herramienta externa (SRP)
    │   ├── base.py           # interfaces: FuenteReporteApk, FuenteReputacion,
    │   │                     #   FuenteVulnerabilidades, Verificable (ISP/LSP)
    │   ├── mobsf.py          # ClienteMobSF
    │   ├── exodus.py         # ClienteExodus
    │   ├── osv.py            # ClienteOSV
    │   └── virustotal.py     # ClienteVirusTotal
    └── parametros/           # un extractor por parámetro (SRP/OCP)
        ├── base.py           # ExtractorParametro (interfaz)
        ├── __init__.py       # extractores_por_defecto(): registro; agregar un
        │                     #   parámetro nuevo = nueva clase en esta lista,
        │                     #   sin tocar el pipeline (OCP)
        ├── permisos.py       # PLATFORM: peligrosos, sobre-privilegio, +INTERNET
        ├── trackers.py       # PRIVACY: trackers (Exodus ∪ MobSF)
        ├── red.py            # NETWORK: cifrado en tránsito
        ├── almacenamiento.py # STORAGE: hallazgos MSTG-STORAGE-*
        ├── configuracion.py  # CODE: exportados, backup, debuggable
        ├── cadena_suministro.py  # M2: CVE en SDKs (vía OSV)
        ├── reputacion.py     # vetting NIST: procedencia (vía VirusTotal)
        └── manuales.py       # minimización de datos, declaración vs. realidad
```

El reporte trae 11 parámetros. 9 se extraen automáticamente. Solo
**minimización de datos** y **declaración vs. realidad** no son evaluables con
análisis estático y quedan marcados como pendientes de revisión manual
(Fase 4). **Procedencia/reputación** requiere `VT_API_KEY` (VirusTotal,
gratis, 4 req/min) — si no está configurada queda marcado como no evaluado,
sin romper el pipeline.

## Apagar

```bash
docker compose down
```

## Estado actual

- **Fase 0** (entorno): lista.
- **Fase 1** (integración de MobSF + Exodus + OSV.dev + VirusTotal, y
  extracción de parámetros): lista — probada end-to-end contra 2 APKs reales
  (F-Droid como respetuosa, Clean Master como abusiva).
- Pendiente: Fase 2 (definir pesos en la matriz Parámetro→Seguridad),
  Fase 3 (fórmula de scoring + semáforo bajo/medio/alto), completar el set de
  apps (faltan las 3-5 comunes).
