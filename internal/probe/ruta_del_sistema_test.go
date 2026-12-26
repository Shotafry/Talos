package probe

import (
	"errors"
	"testing"
)

// EN WINDOWS NADA SE BUSCA POR EL PATH (1.7.7, revision adversarial). Talos corre como SYSTEM: un
// directorio escribible por un usuario delante en el PATH del sistema le daria un `powershell.exe` suyo.
// El argonauta ya fija la ruta de PowerShell por lo mismo (internal/windows.PowerShellDelSistema).
// El fichero no acaba en _windows_test.go a proposito: asi corre en Linux, que es donde corre la suite.
func TestEnWindowsLosBinariosSalenDeSystemRootYNoDelPath(t *testing.T) {
	casos := []struct{ nombre, raiz, quiero string }{
		{"powershell", `C:\Windows`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
		{"reg", `D:\WINNT\`, `D:\WINNT\System32\reg.exe`},
		{"net", `C:\Windows`, `C:\Windows\System32\net.exe`},
		// Sin %SystemRoot% o con uno relativo no se cae al PATH: se usa la raiz de fabrica.
		{"powershell", "", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
		{"reg", `.\bin`, `C:\Windows\System32\reg.exe`},
		{"net", `\\servidor\recurso`, `C:\Windows\System32\net.exe`},
	}
	for _, c := range casos {
		got, err := rutaDeBinario(c.nombre, "windows", c.raiz)
		if err != nil || got != c.quiero {
			t.Errorf("%s con SystemRoot=%q: %q, %v; quiero %q", c.nombre, c.raiz, got, err, c.quiero)
		}
	}
}

// Un binario de la lista blanca de Linux no tiene ruta conocida en Windows: no se lanza por el PATH.
func TestEnWindowsUnBinarioSinRutaDelSistemaNoSeLanza(t *testing.T) {
	for _, nombre := range []string{"sshd", "systemctl", "ss", `C:\Users\Public\powershell.exe`} {
		if got, err := rutaDeBinario(nombre, "windows", `C:\Windows`); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s: %q, %v; quiero ErrNotAllowed", nombre, got, err)
		}
	}
}

// En Linux el PATH es el de la unidad de systemd, que no hereda nada de un usuario: no cambia.
func TestEnLinuxElNombreSeQuedaComoEsta(t *testing.T) {
	if got, err := rutaDeBinario("sshd", "linux", ""); err != nil || got != "sshd" {
		t.Fatalf("%q, %v", got, err)
	}
}
