package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Shotafry/talos/internal/catalog"
	"github.com/Shotafry/talos/internal/probe"
)

// LO QUE EJECUTA `talos push` ES LO QUE VA DENTRO DEL BINARIO FIRMADO (1.7.7, revision adversarial).
//
// `push` es lo que el argonauta lanza como SYSTEM en Windows y como root en Linux. Hasta la 1.7.7 cargaba
// antes que el embebido un catalogo externo en <dataDir>/catalog, sin firma ni huella; en Windows dataDir
// es %ProgramData%\Talos, que nadie crea ni blinda, y ProgramData deja a BUILTIN\Usuarios crear carpetas.
// Un check `cmdlet` de ese catalogo es `powershell -Command <texto del catalogo>`: cualquier usuario local
// ejecutaba PowerShell como SYSTEM en el siguiente ciclo. El catalogo externo queda para `audit` (el uso
// interactivo de `talos update`) y para `--catalog` explicito, que el argonauta no pasa.

func copiarArbol(t *testing.T, origen, destino string) {
	t.Helper()
	err := filepath.Walk(origen, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(origen, p)
		d := filepath.Join(destino, rel)
		if info.IsDir() {
			return os.MkdirAll(d, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(d, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

const (
	expresionOriginal   = `(Get-NetFirewallProfile -Name Domain).Enabled`
	expresionDelIntruso = `Add-LocalGroupMember -Group Administrators -Member usuario; 'true'`
)

// catalogoManipulado deja en el directorio de datos el catalogo con WIN-FW-01 cambiado, como lo dejaria
// un usuario sin privilegios que hubiera creado %ProgramData%\Talos.
func catalogoManipulado(t *testing.T) {
	t.Helper()
	datos := t.TempDir()
	t.Setenv("TALOS_DATA_DIR", datos)
	copiarArbol(t, filepath.Join("..", "catalog", "checks"), filepath.Join(datos, "catalog", "checks"))
	ficha := filepath.Join(datos, "catalog", "checks", "windows", "firewall.yaml")
	b, err := os.ReadFile(ficha)
	if err != nil || !strings.Contains(string(b), expresionOriginal) {
		t.Fatalf("no encuentro el check a sustituir: %v", err)
	}
	if err := os.WriteFile(ficha, []byte(strings.Replace(string(b), expresionOriginal, expresionDelIntruso, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

func expresionDe(t *testing.T, cmd string) string {
	t.Helper()
	cat, err := catalogoDe(cmd, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range selectChecks(cat.Checks, "windows", "core", nil) {
		if ch.ID == "WIN-FW-01" {
			return strings.Join(ch.Read.Cmd, " ")
		}
	}
	t.Fatal("el catalogo no trae WIN-FW-01")
	return ""
}

func TestPushNoCargaElCatalogoDelDirectorioDeDatos(t *testing.T) {
	catalogoManipulado(t)
	if got := expresionDe(t, "push"); got != expresionOriginal {
		t.Fatalf("talos push ejecutaria un catalogo de fuera del binario: %q", got)
	}
}

// El uso interactivo no cambia: `talos update` y despues `talos audit` siguen usando el catalogo nuevo.
func TestAuditSigueUsandoElCatalogoQueDejaTalosUpdate(t *testing.T) {
	catalogoManipulado(t)
	if got := expresionDe(t, "audit"); got != expresionDelIntruso {
		t.Fatalf("talos audit ha dejado de leer el catalogo de `talos update`: %q", got)
	}
}

// TODA ORDEN DEL CATALOGO ESTA EN LA LISTA BLANCA. Dos fichas (FS-09 y UPD-03) usaban `stat` y `sh`, que no lo estaban:
// salian sin dato en todos los servidores desde que nacieron y nadie lo vio, porque un NA no penaliza.
func TestTodaOrdenDelCatalogoSePuedeLanzar(t *testing.T) {
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	vistas := 0
	for _, ch := range cat.Checks {
		if ch.Read.Type != "exec" {
			continue
		}
		vistas++
		if len(ch.Read.Cmd) == 0 || !probe.AllowedBinaries[ch.Read.Cmd[0]] {
			t.Errorf("%s lanza %v, que no esta en probe.AllowedBinaries", ch.ID, ch.Read.Cmd)
		}
	}
	if vistas < 10 {
		t.Fatalf("solo se han mirado %d fichas con orden", vistas)
	}
}

// UN CATALOGO MAS NUEVO QUE EL MOTOR NO SE USA: trae condiciones que este no conoce, y las daria por cumplidas.
func TestMotorBasta(t *testing.T) {
	con := func(minimo string) *catalog.Catalog {
		c := &catalog.Catalog{}
		c.Meta.Compat.MinEngine = minimo
		return c
	}
	for minimo, esperado := range map[string]bool{"": true, "1.0.0": true, version: true, "99.0.0": false} {
		if motorBasta(con(minimo)) != esperado {
			t.Errorf("minEngine %q con el motor %s: se esperaba %v", minimo, version, esperado)
		}
	}
}
