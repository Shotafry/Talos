package engine

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Shotafry/talos/internal/catalog"
	"github.com/Shotafry/talos/internal/engine/typed"
	"github.com/Shotafry/talos/internal/probe"
)

// Facts son los hechos del host que el motor consulta para la aplicabilidad.
// Lo recolecta el paquete facts (impuro, T9); aqui es solo dato (PURO).
// Bloque ampliable: anadir campos no rompe a los consumidores.
type Facts struct {
	OS            string          // id de SO del host (debian, ubuntu, rhel, alpine, windows...)
	DistroRelease string          // VERSION_ID de /etc/os-release ("11", "22.04") - para el pack por version
	KernelRelease string          // p.ej. 5.15.0-89-generic
	Services      map[string]bool // unidades systemd instaladas
	Packages      map[string]bool // paquetes instalados
	Files         map[string]bool // ficheros/directorios presentes
	Virt          string          // systemd-detect-virt: kvm, vmware, none (fisica); vacio = no se sabe
	Provider      string          // nube del host segun su DMI (hetzner); vacio = maquina propia o no reconocida
	Sysctls       map[string]string
	SSHD          map[string]string // configuracion efectiva (sshd -T); vacia sin privilegio
}

// Env es el contexto barato ya resuelto que el motor necesita para evaluar.
type Env struct {
	OS     string // SO del host (para el filtro check.os)
	IsRoot bool
	Facts  Facts
}

// Verdict es el resultado de evaluar un check. ValueRead + Status bastan para re-puntuar en Argos.
type Verdict struct {
	CheckID     string
	Status      string // PASS | WARN | FAIL | NA
	ValueRead   string
	Band        string // good|medium|weak|""
	Reason      string // motivo legible ES (sobre todo en NA)
	Points      int
	Earned      int // PASS=points, WARN=ceil(points/2), FAIL/NA=0
	Severity    string
	Criticality string
	Category    string
	ENS         []string
}

// Evaluate aplica el orden exacto: applicability -> privilegio -> error de probe ->
// extraccion de valor -> banda -> estado. NA nunca penaliza (Earned=0, fuera del score).
func Evaluate(check catalog.Check, raw probe.RawRead, env Env) Verdict {
	v := Verdict{
		CheckID:     check.ID,
		Severity:    check.Severity,
		Criticality: check.Criticality,
		Category:    check.Category,
		ENS:         check.ENSControls,
		Points:      check.Points,
	}

	if ok, reason := applicabilityHolds(check.Applicability, env.Facts); !ok {
		v.Status, v.Reason = "NA", reason
		return v
	}
	if check.RequiresPrivilege && !env.IsRoot {
		v.Status, v.Reason = "NA", "requiere privilegios de root (ejecuta con sudo)"
		return v
	}
	if errors.Is(raw.Err, probe.ErrPkgAbsent) {
		v.Status, v.Reason = "NA", "no aplica: el paquete no esta instalado (la vulnerabilidad no afecta)"
		return v
	}
	if raw.Err != nil {
		v.Status, v.Reason = "NA", "no se pudo leer: "+raw.Err.Error()
		return v
	}
	// Un comando que fallo (exit != 0) y no dejo salida usable -> no pudimos leer el estado: NA.
	// (systemd is-active inactivo SI deja salida "inactive", asi que ese caso si se evalua.)
	if isCommandRead(check.Read.Type) && raw.Exit != 0 && strings.TrimSpace(raw.Stdout) == "" {
		v.Status, v.Reason = "NA", fmt.Sprintf("no se pudo leer (salida vacia, codigo %d)", raw.Exit)
		return v
	}
	// Un cmdlet de PowerShell que devuelve $null/vacio SALE con exit 0 (la propiedad no
	// existe en ese Defender/Windows, o el cmdlet no esta disponible). Eso es "no se pudo
	// leer" -> NA, no FAIL: un valor vacio no debe penalizar el indice (invariante: NA no
	// penaliza). No afecta a ss/systemd (dejan salida util como "inactive"/sockets).
	if check.Read.Type == "cmdlet" && strings.TrimSpace(raw.Stdout) == "" {
		v.Status, v.Reason = "NA", "no se pudo leer (cmdlet sin salida)"
		return v
	}

	if check.Read.Type == "cuentas" {
		respuesta, err := raw.Cuentas.Responder(check.Read.Key)
		if err != nil {
			v.Status, v.Reason = "NA", "no se pudo leer: "+err.Error()
			return v
		}
		raw.Value = respuesta
	}
	value := extractValue(check, raw)
	// `sshd -T` no cuenta los bloques Match: una directiva cerrada en general y abierta en uno esta abierta para alguien.
	if check.Read.Type == "sshd_t" && env.Facts.SSHD[check.Read.Key] == "match" && eqNorm(value, "no") {
		value = "abierta en un bloque Match"
	}
	band := matchBand(check.Comparator, check.Expected, value)
	v.ValueRead = valorParaElInforme(check, value)
	v.Band = band
	switch band {
	case "good":
		v.Status, v.Earned = "PASS", check.Points
	case "medium":
		v.Status, v.Earned = "WARN", (check.Points+1)/2 // ceil(points/2)
	default:
		v.Status, v.Earned = "FAIL", 0
	}
	return v
}

// isCommandRead indica si el read ejecuta un comando (su salida/exit importan).
// registry NO entra: su ausencia es senal ("absent"), no un error de lectura.
func isCommandRead(t string) bool {
	switch t {
	case "exec", "sshd_t", "ss", "systemd", "pkgmgr", "cmdlet", "netaccounts":
		return true
	default:
		return false
	}
}

// extractValue normaliza el valor a comparar usando el evaluador tipado de cada tipo de read.
func extractValue(check catalog.Check, raw probe.RawRead) string {
	if raw.Value != "" {
		return raw.Value // pre-extraido (tests o cache del runner)
	}
	switch check.Read.Type {
	case "sshd_t":
		return typed.ParseSSHD(raw.Stdout)[check.Read.Key]
	// sysctl: el probe ya devuelve el valor normalizado en raw.Value (atendido arriba).
	case "registry":
		if !raw.Exists {
			return "absent" // clave/valor ausente: cada ficha decide si es seguro o no
		}
		return typed.RegistryValue(raw.Stdout, check.Read.Name)
	case "netaccounts":
		return typed.NetAccountsField(raw.Stdout, check.Read.Key)
	case "cmdlet":
		return strings.TrimSpace(raw.Stdout)
	case "ss":
		return ssValue(check.Read, raw.Stdout)
	case "shadow":
		return shadowValue(check.Read, raw.Content)
	case "passwd":
		return strconv.Itoa(typed.UID0Count(raw.Content))
	case "docker":
		return listaONinguno(typed.ContenedoresCon(check.Read.Key, raw.Contenedores))
	case "pkgmgr":
		if check.Read.Op == "security" {
			return strconv.Itoa(typed.CountSecurityUpgradable(raw.Stdout))
		}
		return strconv.Itoa(typed.CountUpgradable(raw.Stdout))
	case "file":
		if check.Comparator == "exists" {
			return boolStr(raw.Exists)
		}
		return strings.TrimSpace(raw.Content)
	case "stat":
		return boolStr(raw.Exists)
	default:
		if check.Comparator == "exists" {
			return boolStr(raw.Exists)
		}
		return strings.TrimSpace(raw.Stdout)
	}
}

// valorParaElInforme es lo que viaja y se guarda. De un fichero, o de una orden que contesta varias lineas, solo el trozo que casa: el principio de
// `daemon.json` puede llevar la contraseña de un proxy, y lo ve cualquiera que abra la ficha. Las listas de nombres van enteras.
func valorParaElInforme(check catalog.Check, value string) string {
	switch check.Read.Type {
	case "cuentas", "docker":
		return recortar(value, 2000)
	case "file", "exec":
		esTexto := check.Read.Type == "file" || strings.Contains(value, "\n")
		if patron, ok := check.Expected.Good.(string); ok && esTexto && strings.HasSuffix(check.Comparator, "regex") {
			re, err := regexp.Compile(patron)
			if err != nil {
				return ""
			}
			return truncateValue(re.FindString(value))
		}
	}
	return truncateValue(value)
}

func recortar(s string, tope int) string {
	if len(s) <= tope {
		return s
	}
	return s[:tope] + "..."
}

// truncateValue colapsa espacios/saltos y limita la longitud del valor que se guarda y muestra
// (evita persistir ficheros enteros leidos por regex/nregex).
func truncateValue(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return recortar(s, 120)
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func listaONinguno(l []string) string {
	if len(l) == 0 {
		return "ninguno"
	}
	return strings.Join(l, ", ")
}

// ssValue: con read.Key = puerto, devuelve si hay un socket a la escucha en ese puerto y accesible
// desde fuera del host: lo que solo escucha en 127.0.0.1 o ::1 no esta expuesto
// ("true"/"false"); sin Key, "exposed" si algun servicio sensible escucha en wildcard, si no "none".
func ssValue(read catalog.Read, stdout string) string {
	socks := typed.ParseSS(stdout)
	if read.Key != "" {
		for _, s := range socks {
			if strconv.Itoa(s.Port) == read.Key && !s.Local {
				return "true"
			}
		}
		return "false"
	}
	for _, s := range socks {
		if s.Wildcard && sensitivePorts[s.Port] {
			return "exposed"
		}
	}
	return "none"
}

// sensitivePorts: servicios que no deberian escuchar en 0.0.0.0/[::] (bases de datos, admin).
var sensitivePorts = map[int]bool{
	2375: true, 2376: true, 3306: true, 5432: true, 6379: true, 9200: true,
	11211: true, 27017: true, 5984: true, 9000: true, 9090: true, 8086: true,
}

// shadowValue: User="*" -> "true" si alguna cuenta tiene contrasena vacia;
// User=<nombre> -> estado de esa cuenta (LOCKED|NOLOGIN|PASSWORD|EMPTY).
func shadowValue(read catalog.Read, content string) string {
	if read.User == "*" {
		return boolStr(typed.HasEmptyPassword(content))
	}
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, read.User+":") {
			return typed.ShadowState(line)
		}
	}
	return ""
}

func applicabilityHolds(a *catalog.Applicability, f Facts) (bool, string) {
	if a == nil {
		return true, ""
	}
	if len(a.AnyOf) > 0 {
		ok := false
		for _, p := range a.AnyOf {
			if predHolds(p, f) {
				ok = true
				break
			}
		}
		if !ok {
			return false, "no aplica: " + describeOne(a.AnyOf[0], f)
		}
	}
	for _, p := range a.AllOf {
		if !predHolds(p, f) {
			return false, "no aplica: " + describeOne(p, f)
		}
	}
	if a.Not != nil && predHolds(*a.Not, f) {
		if a.Not.Because != "" {
			return false, "no aplica: " + a.Not.Because
		}
		return false, "no aplica: condicion excluyente presente"
	}
	return true, ""
}

func predHolds(p catalog.Predicate, f Facts) bool {
	switch {
	case p.Service != "":
		return f.Services[p.Service]
	case p.Package != "":
		return f.Packages[p.Package]
	case p.File != "":
		return f.Files[p.File]
	case p.OS != "":
		return p.OS == f.OS || p.OS == "linux" // family linux
	case p.Release != "":
		return p.Release == f.DistroRelease // version del SO (pack por version)
	case p.Provider != "":
		return p.Provider == f.Provider
	case p.Sysctl != "":
		return casaClaveValor(p.Sysctl, f.Sysctls)
	case p.SSHD != "":
		for _, par := range strings.Split(p.SSHD, ",") {
			if !casaClaveValor(par, f.SSHD) {
				return false
			}
		}
		return true
	case p.Kernel != "":
		re, err := regexp.Compile(p.Kernel)
		return err == nil && re.MatchString(f.KernelRelease)
	default:
		return true
	}
}

// casaClaveValor resuelve "clave=valor" contra un hecho leido. Lo que no se pudo leer NO casa: asi una excepcion no se
// da por buena sin haberla visto, y la comprobacion se evalua como siempre.
func casaClaveValor(par string, leidos map[string]string) bool {
	clave, valor, ok := strings.Cut(par, "=")
	if !ok {
		return false
	}
	leido, hay := leidos[strings.TrimSpace(clave)]
	return hay && strings.EqualFold(strings.TrimSpace(leido), strings.TrimSpace(valor))
}

func describeOne(p catalog.Predicate, f Facts) string {
	host := strings.TrimSpace(f.OS + " " + f.DistroRelease)
	switch {
	case p.Service != "":
		return "el servicio " + p.Service + " no esta instalado"
	case p.Package != "":
		return "el paquete " + p.Package + " no esta instalado"
	case p.File != "":
		return "el fichero " + p.File + " no existe"
	case p.OS != "":
		if host != "" {
			return "regla solo para " + p.OS + " (este host: " + host + ")"
		}
		return "regla solo para " + p.OS
	case p.Release != "":
		if host != "" {
			return "regla solo para la release " + p.Release + " del SO (este host: " + host + ")"
		}
		return "regla solo para la release " + p.Release + " del SO"
	case p.Provider != "":
		return "regla solo para servidores de " + p.Provider
	case p.Sysctl != "":
		return "el kernel no tiene " + p.Sysctl
	case p.SSHD != "":
		return "sshd no tiene " + p.SSHD
	case p.Kernel != "":
		return "regla para otra rama del nucleo (este host: " + f.KernelRelease + ")"
	default:
		return "condicion no cumplida"
	}
}
