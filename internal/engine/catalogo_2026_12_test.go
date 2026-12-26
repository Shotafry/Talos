package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Shotafry/talos/internal/engine/typed"
	"github.com/Shotafry/talos/internal/probe"
)

// Las fichas y los criterios de 2026.12.2, con el catalogo de verdad.
func TestCatalogoDiciembre2026(t *testing.T) {
	soloLlave := map[string]string{"passwordauthentication": "no", "kbdinteractiveauthentication": "no"}
	cuentas := func(sudoers string) probe.RawRead {
		return probe.RawRead{Exists: true, Cuentas: typed.Cuentas{Sudoers: sudoers, Passwd: "deploy:x:1001:1001::/h:/bin/bash\nwww-data:x:33:33::/v:/usr/sbin/nologin", Group: "docker:x:9:deploy", Anfitrion: "srv"}}
	}
	val := func(v string) probe.RawRead { return probe.RawRead{Value: v, Exists: true} }
	sal := func(v string) probe.RawRead { return probe.RawRead{Stdout: v, Exists: true} }
	ss := func(dir string) probe.RawRead { return sal("tcp LISTEN 0 511 " + dir + ":6379 0.0.0.0:*") }
	const abierto = "deploy ALL=(ALL) NOPASSWD:ALL"
	casos := []struct {
		nombre, id string
		raw        probe.RawRead
		facts      Facts
		estado     string
	}{
		{"sudo sin clave y solo llave", "VULN-05", cuentas(abierto), Facts{SSHD: soloLlave}, "NA"},
		{"sudo sin clave y contraseña por PAM", "VULN-05", cuentas(abierto), Facts{SSHD: map[string]string{"passwordauthentication": "no", "kbdinteractiveauthentication": "yes"}}, "FAIL"},
		{"sudo sin clave y contraseña abierta para una red", "VULN-05", cuentas(abierto), Facts{SSHD: map[string]string{"passwordauthentication": "match", "kbdinteractiveauthentication": "no"}}, "FAIL"},
		{"sudo sin clave y sshd sin leer", "VULN-05", cuentas(abierto), Facts{}, "FAIL"},
		{"sudo con clave", "VULN-05", cuentas("%sudo ALL=(ALL) ALL"), Facts{}, "PASS"},
		{"solo llave: queda escrito quien lo tiene", "USERS-07", cuentas(abierto), Facts{SSHD: soloLlave}, "FAIL"},
		{"el despliegue no es una cuenta de servicio", "USERS-06", cuentas(abierto), Facts{}, "PASS"},
		{"el servidor web si, tambien con solo llave", "USERS-06", cuentas("www-data ALL=(ALL) NOPASSWD:ALL"), Facts{SSHD: soloLlave}, "FAIL"},
		{"Redis solo en local", "PORTS-6379", ss("127.0.0.1"), Facts{}, "PASS"},
		{"Redis solo en local, IPv6", "PORTS-6379", ss("[::1]"), Facts{}, "PASS"},
		{"Redis en la red", "PORTS-6379", ss("10.0.0.5"), Facts{}, "FAIL"},
		{"Redis en todas", "PORTS-6379", ss("0.0.0.0"), Facts{}, "FAIL"},
		{"carpeta temporal con las tres", "FS-10", sal("rw,nosuid,nodev,noexec,relatime"), Facts{}, "PASS"},
		{"carpeta temporal ejecutable", "FS-10", sal("rw,nosuid,nodev,relatime"), Facts{}, "WARN"},
		{"carpeta temporal sin nada", "FS-10", sal("rw,relatime"), Facts{}, "FAIL"},
		{"volcados con Apport", "VULN-04", val("|/usr/share/apport/apport"), Facts{}, "PASS"},
		{"volcados con systemd", "VULN-04", val("|/usr/lib/systemd/systemd-coredump"), Facts{}, "PASS"},
		{"volcados a un fichero", "VULN-04", val("core"), Facts{}, "PASS"},
		{"volcados a un programa ajeno", "VULN-04", val("|/tmp/x"), Facts{}, "FAIL"},
		{"BPF cerrado como lo trae Ubuntu", "KRNL-15", val("2"), Facts{}, "PASS"},
		{"BPF abierto", "KRNL-15", val("0"), Facts{}, "FAIL"},
		{"contraseña por PAM", "SSH-20", sal("kbdinteractiveauthentication yes"), Facts{}, "FAIL"},
		{"contraseña por PAM, OpenSSH antiguo", "SSH-20", sal("challengeresponseauthentication no"), Facts{}, "PASS"},
		{"nucleo de 24.04 antes de la correccion", "VULN-NUCLEO-UB2404", val("6.8.0-48-generic"), Facts{DistroRelease: "24.04", KernelRelease: "6.8.0-48-generic"}, "FAIL"},
		{"nucleo de 24.04, uno antes", "VULN-NUCLEO-UB2404", val("6.8.0-146-generic"), Facts{DistroRelease: "24.04", KernelRelease: "6.8.0-146-generic"}, "FAIL"},
		{"nucleo de 24.04 corregido", "VULN-NUCLEO-UB2404", val("6.8.0-147-generic"), Facts{DistroRelease: "24.04", KernelRelease: "6.8.0-147-generic"}, "PASS"},
		{"nucleo de nube: numera aparte", "VULN-NUCLEO-UB2404", val("6.8.0-1030-aws"), Facts{DistroRelease: "24.04", KernelRelease: "6.8.0-1030-aws"}, "NA"},
		{"nucleo HWE: otra rama", "VULN-NUCLEO-UB2404", val("6.17.0-5-generic"), Facts{DistroRelease: "24.04", KernelRelease: "6.17.0-5-generic"}, "NA"},
		{"nucleo de 26.04 corregido", "VULN-NUCLEO-UB2604", val("7.0.0-48-generic"), Facts{DistroRelease: "26.04", KernelRelease: "7.0.0-48-generic"}, "PASS"},
		{"nucleo de 22.04 sin corregir", "VULN-NUCLEO-UB2204", val("5.15.0-197-generic"), Facts{DistroRelease: "22.04", KernelRelease: "5.15.0-197-generic"}, "FAIL"},
		{"nucleo HWE de una rama muerta", "VULN-NUCLEO-UB2404-HWE", val("6.17.0-35-generic"), Facts{DistroRelease: "24.04", KernelRelease: "6.17.0-35-generic"}, "FAIL"},
		{"nucleo HWE corregido", "VULN-NUCLEO-UB2404-HWE", val("7.0.0-31-generic"), Facts{DistroRelease: "24.04", KernelRelease: "7.0.0-31-generic"}, "PASS"},
		{"nucleo HWE sin corregir", "VULN-NUCLEO-UB2404-HWE", val("7.0.0-28-generic"), Facts{DistroRelease: "24.04", KernelRelease: "7.0.0-28-generic"}, "FAIL"},
		{"el de fabrica no es HWE", "VULN-NUCLEO-UB2404-HWE", val("6.8.0-48-generic"), Facts{DistroRelease: "24.04", KernelRelease: "6.8.0-48-generic"}, "NA"},
		{"volcados a uno que se parece", "VULN-04", val("|/usr/share/apport/apport-puerta %p"), Facts{}, "FAIL"},
		{"volcados con Apport y sus argumentos", "VULN-04", val("|/usr/share/apport/apport -p%p"), Facts{}, "PASS"},
		{"contraseña cerrada y abierta en un bloque", "SSH-02", sal("passwordauthentication no"), Facts{SSHD: map[string]string{"passwordauthentication": "match"}}, "FAIL"},
		{"socket de Docker de otra cuenta", "DOCKER-04", sal("660 deploy www-data"), Facts{}, "FAIL"},
		{"socket de Docker de fabrica", "DOCKER-04", sal("660 root docker"), Facts{}, "PASS"},
		{"registros de Docker con -1, sin limite", "DOCKER-05", probe.RawRead{Exists: true, Content: `{"log-opts": { "max-size": "-1" }}`}, Facts{}, "FAIL"},
		{"registros de Docker sin limite", "DOCKER-05", probe.RawRead{}, Facts{}, "FAIL"},
		{"registros de Docker con limite", "DOCKER-05", probe.RawRead{Exists: true, Content: `{"log-opts": { "max-size": "10m" }}`}, Facts{}, "PASS"},
		{"contenedor con el socket", "DOCKER-02", probe.RawRead{Exists: true, Contenedores: []typed.Contenedor{{Nombre: "p", Montajes: []typed.Montaje{{Origen: "/run/docker.sock"}}}}}, Facts{}, "FAIL"},
		{"sin contenedores", "DOCKER-02", probe.RawRead{Exists: true}, Facts{}, "PASS"},
	}
	for _, c := range casos {
		c.facts.OS = "ubuntu"
		c.facts.Services = map[string]bool{"ssh": true, "docker": true}
		c.facts.Files = map[string]bool{"/var/run/docker.sock": true}
		v := Evaluate(fichaDelCatalogo(t, c.id), c.raw, Env{OS: "ubuntu", IsRoot: true, Facts: c.facts})
		if v.Status != c.estado {
			t.Errorf("%s (%s): %s, se esperaba %s (leido %q, %s)", c.nombre, c.id, v.Status, c.estado, v.ValueRead, v.Reason)
		}
	}
}

// De un fichero no viaja su principio: el de `daemon.json` puede llevar la contraseña de un proxy.
func TestElInformeNoLlevaElFichero(t *testing.T) {
	const clave = "Inventada-2026"
	proxy := `{ "proxies": { "http-proxy": "http://svc:` + clave + `@proxy.casa.test:3128" }`
	env := Env{OS: "ubuntu", IsRoot: true, Facts: Facts{OS: "ubuntu", Services: map[string]bool{"docker": true}}}
	for contenido, leido := range map[string]string{proxy + "}": "", proxy + `, "log-opts": { "max-size": "10m" } }`: `"max-size": "10m"`} {
		if v := Evaluate(fichaDelCatalogo(t, "DOCKER-05"), probe.RawRead{Exists: true, Content: contenido}, env); v.ValueRead != leido {
			t.Errorf("valor leido %q, se esperaba %q", v.ValueRead, leido)
		}
	}
	// Una lista de nombres va entera: de ella depende saber que ha aparecido uno.
	sudoers := ""
	for i := 0; i < 40; i++ {
		sudoers += fmt.Sprintf("cuenta-de-despliegue-%02d ALL=(ALL) NOPASSWD: ALL\n", i)
	}
	v := Evaluate(fichaDelCatalogo(t, "USERS-07"), probe.RawRead{Exists: true, Cuentas: typed.Cuentas{Sudoers: sudoers}}, env)
	if !strings.HasSuffix(v.ValueRead, "cuenta-de-despliegue-39") {
		t.Errorf("la lista se corta: %q", v.ValueRead)
	}
}
