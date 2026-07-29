# Wireshark MCP Server

Captura y análisis de paquetes para agentes de IA a través del [Model Context Protocol](https://modelcontextprotocol.io/) (MCP).

Funciona con **cualquier host MCP de stdio**: Cursor, Claude Desktop, Claude Code, VS Code / Copilot, Windsurf, agentes personalizados y herramientas similares. Sin bloqueo de proveedor: el host solo necesita ejecutar:

```text
python -m wireshark_mcp
```

**Versión 0.2.2**

| Docs (wiki) | |
|-------------|--|
| [Configuración para principiantes](docs/Setup.md) | Instalar TShark + este paquete |
| [Clientes MCP](docs/Clients.md) | Cursor, Claude, VS Code, genéricos |
| [Solución de problemas](docs/Troubleshooting.md) | Servidor offline, problemas de PATH |
| [Seguridad](docs/Security.md) | Reglas de captura segura |

GitHub Pages (opcional): configurar **Settings → Pages → Source = GitHub Actions**, entonces el flujo de trabajo `Pages` publica `docs/` como HTML.

## Qué obtienes

- Captura en vivo y análisis de pcap/pcapng a través de **herramientas (tools)** de MCP
- Flujos de trabajo guiados mediante **prompts** de MCP
- **Preflight** de inicio: si falta TShark, el proceso termina para que el host muestre el servidor como offline/error en lugar de una lista de herramientas rota
- CLIs de `setup` / `doctor` para que un nuevo usuario pueda configurar las rutas sin adivinar

## Requisitos

- Python **3.10+**
- [TShark](https://www.wireshark.org/download.html) (`PATH` o `TSHARK_PATH`)
- [Npcap](https://npcap.com/#download) (Windows) o libpcap (Unix) para captura **en vivo**
- Autorización para capturar en la red objetivo

## Inicio rápido (5 minutos)

```bash
git clone https://github.com/A-G-U-P-T-A/wireshark-mcp
cd wireshark-mcp
python -m venv .venv

# Windows:  .venv\Scripts\activate
# Unix:     source .venv/bin/activate

python -m pip install -e .
python -m wireshark_mcp doctor
python -m wireshark_mcp setup
```

`setup` detecta TShark (o solicita su ruta) y escribe o imprime un bloque JSON estándar de `mcpServers`. Dirige tu host a esa configuración, luego **recarga / reinicia** el host.

Instalación de Wireshark en Windows:

```bash
winget install --id WiresharkFoundation.Wireshark -e
```

## Configuración MCP (cualquier host)

```json
{
  "mcpServers": {
    "wireshark": {
      "command": "/absolute/path/to/.venv/bin/python",
      "args": ["-m", "wireshark_mcp"],
      "env": {
        "TSHARK_PATH": "/absolute/path/to/tshark"
      }
    }
  }
}
```

Ejemplos de rutas en Windows:

- Python: `C:\\Users\\YOU\\...\\wireshark-mcp\\.venv\\Scripts\\python.exe`
- TShark: `C:\\Program Files\\Wireshark\\tshark.exe`

Plantilla prefabricada: [`examples/mcpServers.wireshark.json`](examples/mcpServers.wireshark.json)  
Ubicaciones de archivos específicas por cliente: [`docs/Clients.md`](docs/Clients.md)

### CLI

| Comando | Propósito |
|---------|-----------|
| `python -m wireshark_mcp` | Ejecutar el servidor MCP (stdio) |
| `python -m wireshark_mcp doctor` | Informe de dependencias JSON (salida 0/1) |
| `python -m wireshark_mcp setup` | Configuración interactiva de TShark + host |
| `python -m wireshark_mcp setup --client print` | Imprimir solo el JSON |

## Estructura del proyecto

```text
src/wireshark_mcp/     # Paquete del servidor MCP (tools, prompts, preflight)
examples/              # Ejemplo de JSON de mcpServers
docs/                  # Wiki de configuración para principiantes
tests/                 # pytest (sin captura en vivo por defecto)
.cursor/skills/        # Skill opcional para agente de Cursor
pyshark_mcp.py         # Shim legacy delgado
```

## Herramientas (seleccionadas)

| Área | Herramientas |
|------|--------|
| Configuración | `check_environment`, `configure_tshark` |
| Captura | `list_interfaces`, `quick_capture`, `capture_live_packets`, `save_capture_to_file` |
| Análisis | `read_pcap_file`, `analyze_traffic`, `deep_packet_analysis`, `quick_traffic_analysis` |
| Protocolos de App | `analyze_dns_traffic`, `analyze_http_traffic`, `analyze_http_traffic_tabular` |
| Diagnósticos | `protocol_hierarchy_statistics`, `expert_information`, `filtered_packet_display` |

## Prompts y recursos

**Prompts:** `packet_capture_help`, `investigate_live_traffic`, `analyze_pcap_file`, `security_traffic_review`, `safe_capture_rules`

**Recursos:** `pyshark://version`, `pyshark://config` (`allow_simulation` siempre es `false`)

## Seguridad

- Interfaces permitidas mediante lista blanca desde `tshark -D`; se rechazan metacaracteres de shell
- Los subprocesos utilizan argv + `shell=False`
- Los fallos devuelven errores — **sin paquetes simulados**

Detalles: [docs/Security.md](docs/Security.md)

## Pruebas y CI

```bash
python -m pip install -e ".[dev]"
pytest -q -m "not live"
```

GitHub Actions instala TShark en Ubuntu y ejecuta la suite de pruebas no en vivo.

## Licencia

MIT
