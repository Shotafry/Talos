package engine

import (
	"strings"
	"testing"

	"github.com/Shotafry/talos/internal/catalog"
	"github.com/Shotafry/talos/internal/probe"
)

// LO QUE DEPENDE DE DONDE CORRE EL SERVIDOR (1.8.0), con el catalogo de verdad: tres fichas daban un fallo que no lo era.
func TestCondicionesDelHost(t *testing.T) {
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	fichas := map[string]catalog.Check{}
	for _, ch := range cat.Checks {
		fichas[ch.ID] = ch
	}
	ufwApagado := probe.RawRead{Stdout: "Status: inactive", Exists: true}
	conClave := probe.RawRead{Content: "root:$6$x$y:20000:0:99999:7:::", Exists: true}
	uno := probe.RawRead{Value: "1", Exists: true}
	casos := []struct {
		nombre, id string
		raw        probe.RawRead
		facts      Facts
		estado     string
	}{
		{"cortafuegos apagado en Hetzner: lo filtra Hetzner", "FW-01", ufwApagado, Facts{Provider: "hetzner", Virt: "kvm"}, "NA"},
		{"cortafuegos apagado en una virtual propia: nadie filtra por ella", "FW-01", ufwApagado, Facts{Virt: "kvm"}, "FAIL"},
		{"cortafuegos apagado en una fisica", "FW-01", ufwApagado, Facts{Virt: "none"}, "FAIL"},
		{"root con contraseña y cerrado por SSH: es la consola de emergencia", "USERS-01", conClave, Facts{SSHD: map[string]string{"permitrootlogin": "no"}}, "NA"},
		{"root con contraseña y abierto por SSH", "USERS-01", conClave, Facts{SSHD: map[string]string{"permitrootlogin": "yes"}}, "FAIL"},
		{"root con contraseña y sshd sin leer: no se da por bueno", "USERS-01", conClave, Facts{}, "FAIL"},
		{"espacios de nombres limitados por AppArmor", "VULN-01", uno, Facts{Sysctls: map[string]string{"kernel.apparmor_restrict_unprivileged_userns": "1"}}, "NA"},
		{"espacios de nombres abiertos", "VULN-01", uno, Facts{Sysctls: map[string]string{"kernel.apparmor_restrict_unprivileged_userns": "0"}}, "FAIL"},
		{"registro de sshd en INFO: no se ven las llaves rechazadas", "SSH-17", probe.RawRead{Stdout: "loglevel INFO"}, Facts{}, "WARN"},
		{"registro de sshd en VERBOSE", "SSH-17", probe.RawRead{Stdout: "loglevel VERBOSE"}, Facts{}, "PASS"},
		{"root cerrado en general y abierto para una red", "USERS-01", conClave, Facts{SSHD: map[string]string{"permitrootlogin": "match"}}, "FAIL"},
		{"actualizaciones solas", "UPD-03", probe.RawRead{Stdout: "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";"}, Facts{}, "PASS"},
		{"se contesto No en dpkg-reconfigure", "UPD-03", probe.RawRead{Stdout: "APT::Periodic::Unattended-Upgrade \"0\";"}, Facts{}, "FAIL"},
		{"sin unattended-upgrades", "UPD-03", probe.RawRead{Stdout: "APT \"\";"}, Facts{}, "FAIL"},
		{"dnf que instala", "UPD-04", probe.RawRead{Stdout: "enabled\nstatic"}, Facts{}, "PASS"},
		{"dnf que no instala", "UPD-04", probe.RawRead{Stdout: "disabled\nstatic", Exit: 1}, Facts{}, "FAIL"},
		{"firewalld parado", "FW-02", probe.RawRead{Stdout: "inactive", Exit: 3}, Facts{}, "FAIL"},
		{"firewalld en marcha", "FW-02", probe.RawRead{Stdout: "active"}, Facts{}, "PASS"},
		{"nftables que descarta", "FW-03", probe.RawRead{Stdout: "table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n }\n}"}, Facts{}, "PASS"},
		{"nftables solo con las cadenas de Docker", "FW-03", probe.RawRead{Stdout: "table ip filter {\n chain FORWARD {\n  type filter hook forward priority filter; policy drop;\n }\n}"}, Facts{}, "FAIL"},
		{"plazo de entrada sin limite", "SSH-08", probe.RawRead{Stdout: "logingracetime 0"}, Facts{}, "FAIL"},
		{"plazo de entrada de un minuto", "SSH-08", probe.RawRead{Stdout: "logingracetime 60"}, Facts{}, "PASS"},
		{"sin sondeo de sesiones", "SSH-15", probe.RawRead{Stdout: "clientaliveinterval 0"}, Facts{}, "FAIL"},
		{"con sondeo de sesiones", "SSH-15", probe.RawRead{Stdout: "clientaliveinterval 300"}, Facts{}, "PASS"},
	}
	for _, c := range casos {
		ch, ok := fichas[c.id]
		if !ok {
			t.Fatalf("no existe la ficha %s", c.id)
		}
		c.facts.OS = "ubuntu"
		c.facts.Services = map[string]bool{"ssh": true}
		c.facts.Packages = map[string]bool{"ufw": true, "apt": true, "dnf": true, "firewalld": true, "nftables": true}
		v := Evaluate(ch, c.raw, Env{OS: "ubuntu", IsRoot: true, Facts: c.facts})
		if v.Status != c.estado {
			t.Errorf("%s (%s): %s, se esperaba %s (%s)", c.nombre, c.id, v.Status, c.estado, v.Reason)
		}
		if c.estado == "NA" && !strings.HasPrefix(v.Reason, "no aplica: ") {
			t.Errorf("%s: el motivo no explica por que no aplica: %q", c.nombre, v.Reason)
		}
	}
}
