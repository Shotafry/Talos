![Talos](assets/banner.svg)

# Talos

Herramienta de auditoría de seguridad para equipos Linux y Windows. Comprueba la configuración del sistema contra un catálogo de 167 reglas y genera un informe con una puntuación de 0 a 100, los fallos encontrados y la forma de corregirlos. Es un único ejecutable, sin dependencias ni instalación, y no modifica el equipo.

Está inspirado en herramientas como [Lynis](https://cisofy.com/lynis/). Lo desarrollé para auditar mis propios servidores de una forma más eficiente, con un informe que explica cada fallo en español.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/informe-oscuro.png">
    <img src="assets/informe-claro.png" alt="Informe de Talos con un índice de 79 sobre 100, el recuento de resultados y el primer fallo crítico con su solución" width="100%">
  </picture>
</p>

## Características

- **Solo lectura.** La corrección se describe en el informe y nunca se aplica.
- **Sin conexión.** La auditoría no usa la red y funciona en equipos aislados.
- **Tres formatos.** Informe en consola, HTML interactivo y JSON.
- **Vulnerabilidades conocidas.** Detecta versiones afectadas por fallos como PwnKit, Looney Tunables o regreSSHion, según la distribución.
- **Esquema Nacional de Seguridad.** Las comprobaciones indican los controles del ENS con los que se relacionan.
- **Integración continua.** El código de salida indica si hay fallos de severidad alta o crítica.

## Instalación

### Linux

```bash
curl -fLO https://github.com/Shotafry/Talos/releases/latest/download/talos-linux-amd64
curl -fLO https://github.com/Shotafry/Talos/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS

chmod +x talos-linux-amd64
sudo mv talos-linux-amd64 /usr/local/bin/talos
```

### Windows

```powershell
$url = "https://github.com/Shotafry/Talos/releases/latest/download"
Invoke-WebRequest "$url/talos-windows-amd64.exe" -OutFile talos.exe
Invoke-WebRequest "$url/SHA256SUMS" -OutFile SHA256SUMS

# Los dos valores deben coincidir
(Get-FileHash .\talos.exe).Hash.ToLower()
(Select-String .\SHA256SUMS -Pattern "talos-windows-amd64.exe").Line.Split()[0]
```

SmartScreen muestra un aviso la primera vez porque el ejecutable no está firmado con un certificado de editor.

Las dos plataformas tienen también versión para `arm64`. Todos los ficheros están en [Releases](https://github.com/Shotafry/Talos/releases/latest).

### Compilación

Requiere [Go](https://go.dev/dl/) 1.25 o superior:

```bash
git clone https://github.com/Shotafry/Talos.git
cd Talos
go build -o talos .
```

`./scripts/build.sh` genera los ejecutables de las cuatro plataformas y sus huellas en `dist/`.

## Uso

```bash
talos audit                      # auditoría rápida en la consola
talos audit --profile full       # catálogo completo
talos audit -o informe.html      # informe HTML interactivo
talos audit --only SSH,KERNEL    # solo esas categorías
```

Todas las comprobaciones se ejecutan al usar `sudo`, o una consola de administrador en Windows. Sin privilegios, las que los necesitan aparecen como no aplicables.

### Perfiles

| Perfil | Contenido | Linux | Windows |
| --- | --- | --- | --- |
| `core` | Comprobaciones esenciales. Es el perfil por defecto | 42 | 30 |
| `critical` | Severidad alta y crítica | 56 | 17 |
| `full` | Catálogo completo | 123 | 44 |

### Opciones

| Opción | Función |
| --- | --- |
| `--profile <perfil>` | `core`, `critical` o `full` |
| `--only <categorías>` | Limita la auditoría a unas categorías, separadas por comas |
| `-o`, `--output <fichero>` | Guarda el informe. La extensión (`.html` o `.json`) determina el formato |
| `--format <formato>` | Fuerza el formato: `text`, `html` o `json` |
| `-q`, `--quiet` | Oculta la cabecera |
| `-v`, `--verbose` | Muestra el detalle de cada comprobación |

### Otras órdenes

| Orden | Función |
| --- | --- |
| `talos catalog list` | Muestra las comprobaciones disponibles |
| `talos catalog lint` | Valida el catálogo |
| `talos update` | Descarga el último catálogo y verifica su huella |
| `talos version` | Muestra la versión |

`talos update` guarda el catálogo en `/var/lib/talos` o en `%ProgramData%\Talos`. La variable `TALOS_DATA_DIR` permite usar otra carpeta.

## Informe

El informe HTML es un solo fichero que se abre sin conexión. Incluye todas las comprobaciones con el valor leído y su corrección, filtros por estado, severidad y categoría, y tema claro y oscuro.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/explorador-oscuro.png">
    <img src="assets/explorador-claro.png" alt="Lista de comprobaciones del informe, con filtros por estado, severidad y categoría" width="100%">
  </picture>
</p>

La puntuación es el porcentaje de puntos obtenidos sobre los posibles. Las comprobaciones no aplicables no cuentan.

| Puntuación | Nivel |
| --- | --- |
| 90 a 100 | Excelente |
| 80 a 89 | Bueno |
| 50 a 79 | Moderado |
| 0 a 49 | Deficiente |

## Funcionamiento

```mermaid
flowchart LR
  A[Catálogo] --> B[Lectura del sistema]
  B --> C[Evaluación]
  C --> D[Puntuación]
  D --> E[Informe]
```

Cada comprobación es una ficha YAML que indica qué dato se lee, qué valor es correcto, cuántos puntos vale y cómo se corrige:

```yaml
- id: SSH-01
  category: SSH
  os: linux
  read: { type: sshd_t, key: permitrootlogin }
  comparator: eq
  expected: { good: "no", medium: ["prohibit-password"] }
  points: 8
  severity: high
  remediation: "En /etc/ssh/sshd_config pon PermitRootLogin no y recarga el servicio."
```

El motor lee cada dato con una lista cerrada de programas y sin abrir una shell. Una ficha no puede ejecutar órdenes propias.

### Categorías

| Sistema | Categorías |
| --- | --- |
| Linux | SSH, kernel, cortafuegos, cuentas, puertos, actualizaciones, control de acceso obligatorio, auditoría, ficheros, servicios, contenedores, hora y vulnerabilidades |
| Windows | SMB, credenciales, Defender, directivas del sistema, cuentas, auditoría, cortafuegos, escritorio remoto, servicios, resolución de nombres, TLS, actualizaciones y vulnerabilidades |

## Compatibilidad

| Sistema | Versiones |
| --- | --- |
| Linux | Debian, Ubuntu, RHEL y Alpine |
| Windows | Windows 10, Windows 11 y Windows Server |

Las comprobaciones de vulnerabilidades por versión están adaptadas a Debian y Ubuntu.

## Conexiones de red

`talos audit` no abre ninguna conexión. Solo dos órdenes usan la red, y únicamente al ejecutarlas:

- `talos update` descarga el catálogo de las versiones publicadas en este repositorio.
- `talos push` envía el informe a un servidor de Argos, la plataforma de la que procede Talos. Necesita la dirección del servidor y un token.

## Procedencia

El código y los textos del catálogo son propios. Los valores de referencia proceden de la documentación oficial de cada fabricante y de los avisos de seguridad de las distribuciones. El detalle está en [CREDITS.md](CREDITS.md).

## Licencia

El uso es gratuito, también para auditar equipos de terceros. No se permite vender Talos, redistribuirlo ni reutilizar su código sin autorización. Los términos completos están en [LICENSE](LICENSE).

---

Este README está redactado con ayuda de IA y revisado por mí.

Bray Lozano - [braylozano.com](https://braylozano.com)
