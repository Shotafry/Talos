package probe

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// ErrNotAllowed se devuelve cuando argv[0] no esta en la lista blanca.
var ErrNotAllowed = errors.New("comando no permitido")

// ErrPkgAbsent indica que el paquete consultado no esta instalado (vuln no aplicable).
var ErrPkgAbsent = errors.New("paquete no instalado")

// pkgVersion devuelve la version instalada de un paquete (Debian via dpkg-query, RHEL via rpm).
// Si no esta instalado, devuelve Err=ErrPkgAbsent (el motor lo marca NA: la vuln no aplica).
func pkgVersion(pkg string, allow map[string]bool, timeoutMs int) RawRead {
	r := runExec([]string{"dpkg-query", "-W", "-f", "${Version}", pkg}, allow, timeoutMs)
	if r.Err == nil && r.Exit == 0 {
		if v := strings.TrimSpace(r.Stdout); v != "" {
			return RawRead{Value: v, Exists: true}
		}
	}
	r = runExec([]string{"rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", pkg}, allow, timeoutMs)
	if r.Err == nil && r.Exit == 0 {
		if v := strings.TrimSpace(r.Stdout); v != "" && !strings.Contains(v, "not installed") {
			return RawRead{Value: v, Exists: true}
		}
	}
	return RawRead{Exists: false, Err: ErrPkgAbsent}
}

// binariosDeWindows son los unicos que Talos lanza en Windows, con su ruta bajo %SystemRoot%. Por ruta
// absoluta y no por el PATH: Talos corre como SYSTEM, y un directorio escribible por un usuario delante en
// el PATH del sistema seria una escalada. Lo que no esta aqui no se lanza en Windows.
var binariosDeWindows = map[string]string{
	"powershell": `System32\WindowsPowerShell\v1.0\powershell.exe`,
	"reg":        `System32\reg.exe`,
	"net":        `System32\net.exe`,
}

// RutaDeBinario es la ruta con la que se lanza un binario de la lista blanca en el sistema que corre.
func RutaDeBinario(nombre string) (string, error) {
	return rutaDeBinario(nombre, runtime.GOOS, os.Getenv("SystemRoot"))
}

// rutaDeBinario no consulta el sistema para que los tests de Windows corran en Linux. En Linux el nombre
// se queda: el PATH es el de la unidad de systemd, que no hereda nada de un usuario.
func rutaDeBinario(nombre, goos, raizDelSistema string) (string, error) {
	if goos != "windows" {
		return nombre, nil
	}
	rel, ok := binariosDeWindows[nombre]
	if !ok {
		return "", ErrNotAllowed
	}
	// Solo una raiz con letra de unidad: una relativa o de red no es la del sistema, y antes que
	// fiarse de ella se usa la de fabrica (la misma regla que PowerShellDelSistema del argonauta).
	if !unidadAbsoluta(raizDelSistema) {
		raizDelSistema = `C:\Windows`
	}
	return strings.TrimRight(raizDelSistema, `\`) + `\` + rel, nil
}

func unidadAbsoluta(ruta string) bool {
	if len(ruta) < 3 || ruta[1] != ':' || ruta[2] != '\\' {
		return false
	}
	c := ruta[0] | 0x20
	return c >= 'a' && c <= 'z'
}

func runExec(argv []string, allow map[string]bool, timeoutMs int) RawRead {
	if len(argv) == 0 {
		return RawRead{Err: errors.New("argv vacio")}
	}
	if allow != nil && !allow[argv[0]] {
		return RawRead{Err: ErrNotAllowed}
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	binario, err := RutaDeBinario(argv[0])
	if err != nil {
		return RawRead{Err: err}
	}
	cmd := exec.CommandContext(ctx, binario, argv[1:]...) // sin shell: argv directo, sin inyeccion
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err = cmd.Run()

	rr := RawRead{Stdout: out.String(), Stderr: errb.String()}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			rr.Exit = ee.ExitCode() // salio con codigo != 0: no es error de probe
		} else {
			rr.Err = err // no se pudo ejecutar (no existe, timeout): el motor -> NA
		}
	}
	return rr
}
