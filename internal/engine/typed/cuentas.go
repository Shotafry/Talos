package typed

import (
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Cuentas son los ficheros que dicen quien manda en el host: sudoers (con lo que incluye), passwd y group.
type Cuentas struct {
	Sudoers string
	Passwd  string
	Group   string
	// Anfitrion, el nombre del equipo: una regla puede ser para otro.
	Anfitrion string
}

// Responder contesta a una pregunta de una ficha. Una lista vacia con algo sin entender es un error: «ninguno» solo se dice si se ha leido todo.
func (c Cuentas) Responder(pregunta string) (string, error) {
	p := leerSudoers(c.Sudoers)
	var out []string
	switch pregunta {
	case "sudo-sin-clave", "cuentas-sudo-sin-clave":
		out = c.conSudo(&p, true)
	case "servicio-sudo-sin-clave":
		out = c.conSudo(&p, true)
		if len(out) == 1 && out[0] == todasLasCuentas {
			break
		}
		out = slices.DeleteFunc(out, func(u string) bool { return !c.esDeServicio(u) })
	case "docker-sin-sudo":
		admin := c.conSudo(&p, false)
		if len(admin) == 1 && admin[0] == todasLasCuentas {
			break
		}
		for _, u := range c.miembros("docker") {
			if u != "root" && !slices.Contains(admin, u) {
				out = append(out, u)
			}
		}
		out = unicos(out)
	default:
		return "", errors.New("pregunta desconocida: " + pregunta)
	}
	if pregunta == "sudo-sin-clave" {
		if len(out) > 0 {
			return strconv.Itoa(len(out)), nil
		}
	} else if len(out) > 0 {
		return strings.Join(out, ", "), nil
	}
	if len(p.noEntendido) > 0 {
		return "", errors.New("sudoers tiene " + strings.Join(unicos(p.noEntendido), " y "))
	}
	if pregunta == "sudo-sin-clave" {
		return "0", nil
	}
	return "ninguno", nil
}

const todasLasCuentas = "todas las cuentas"

// conSudo son las cuentas (sin root) que pueden lanzar cualquier cosa como root: todas, o solo las que no escriben contraseña. Para cada una mandan
// las reglas en su orden, y la ultima que le toca gana.
func (c Cuentas) conSudo(p *politicaDeSudo, soloSinClave bool) []string {
	nombres := map[string]bool{}
	for _, f := range c.passwd() {
		nombres[f[0]] = true
	}
	for _, u := range c.miembrosDe(func([]string) bool { return true }) {
		nombres[u] = true
	}
	for _, r := range p.reglas {
		for _, u := range r.usuarios {
			for _, x := range p.resolver(strings.TrimPrefix(u, "!"), p.usuariosDe, 0) {
				// Una cuenta de un directorio no esta en passwd, y la regla la nombra.
				if x != "ALL" && !strings.ContainsAny(x[:1], "%#+!") {
					nombres[x] = true
				}
			}
		}
	}
	const cualquiera = "\x00otra"
	if c.puede(p, cualquiera, soloSinClave) {
		return []string{todasLasCuentas}
	}
	var out []string
	for u := range nombres {
		if u != "root" && c.uid(u) != "0" && c.puede(p, u, soloSinClave) {
			out = append(out, u)
		}
	}
	return unicos(out)
}

func (c Cuentas) puede(p *politicaDeSudo, u string, soloSinClave bool) bool {
	exento := !p.pidenTodos || c.casa(p, p.exentos, u) || (p.grupoExento != "" && slices.Contains(c.miembros(p.grupoExento), u))
	// Por orden: `ALL` cambia lo que hubieran dicho las anteriores de cualquier otra.
	estado := map[string]bool{}
	for _, r := range p.reglas {
		if !c.casa(p, r.usuarios, u) || !c.esAqui(p, r.anfitriones) {
			continue
		}
		for _, o := range r.ordenes {
			total, entendida := daRoot(o.orden)
			if !entendida {
				p.noEntendido = append(p.noEntendido, "una orden")
			}
			if !total || !o.comoRoot {
				continue
			}
			if o.orden == "ALL" {
				clear(estado)
			}
			if o.negada {
				delete(estado, o.orden)
				continue
			}
			estado[o.orden] = o.sinClave || exento
		}
	}
	for _, sinClave := range estado {
		if sinClave || !soloSinClave {
			return true
		}
	}
	return false
}

// casa mira una lista de cuentas de sudoers. La ultima que casa manda, y con `!` es que no.
func (c Cuentas) casa(p *politicaDeSudo, quienes []string, u string) bool {
	si := false
	for _, q := range quienes {
		niega := strings.HasPrefix(q, "!")
		for _, x := range p.resolver(strings.TrimSpace(strings.TrimLeft(q, "! ")), p.usuariosDe, 0) {
			n := niega != strings.HasPrefix(x, "!")
			if c.es(strings.TrimLeft(x, "! "), u) {
				si = !n
			}
		}
	}
	return si
}

func (c Cuentas) es(quien, u string) bool {
	switch {
	case quien == "ALL", quien == u:
		return true
	case strings.HasPrefix(quien, "%#"):
		return slices.Contains(c.miembrosDe(func(f []string) bool { return f[2] == quien[2:] }), u)
	case strings.HasPrefix(quien, "%"):
		return slices.Contains(c.miembros(strings.TrimPrefix(quien[1:], ":")), u)
	case strings.HasPrefix(quien, "#"):
		return c.uid(u) == quien[1:]
	}
	return false
}

// esAqui: una regla con el nombre de otro equipo no vale en este. Una direccion o un grupo de red no se resuelven, y cuentan como este.
func (c Cuentas) esAqui(p *politicaDeSudo, anfitriones []string) bool {
	corto, _, _ := strings.Cut(c.Anfitrion, ".")
	si := false
	for _, a := range anfitriones {
		niega := strings.HasPrefix(a, "!")
		for _, x := range p.resolver(strings.TrimLeft(a, "! "), p.anfitrionDe, 0) {
			x = strings.TrimLeft(x, "! ")
			if c.Anfitrion == "" || x == "ALL" || strings.EqualFold(x, c.Anfitrion) || strings.EqualFold(x, corto) || strings.ContainsAny(x, "+*?/:") || strings.Trim(x, "0123456789.") == "" {
				si = !niega
			}
		}
	}
	return si
}

func (c Cuentas) uid(u string) string {
	for _, f := range c.passwd() {
		if f[0] == u {
			return f[2]
		}
	}
	return ""
}

func (c Cuentas) miembros(grupo string) []string {
	return c.miembrosDe(func(f []string) bool { return f[0] == grupo })
}

// miembrosDe une los que lista /etc/group y los que lo tienen de grupo principal en /etc/passwd.
func (c Cuentas) miembrosDe(es func([]string) bool) []string {
	var out []string
	for _, l := range strings.Split(c.Group, "\n") {
		f := strings.Split(strings.TrimSpace(l), ":")
		if len(f) < 4 || !es(f) {
			continue
		}
		out = append(out, porComas(f[3])...)
		for _, p := range c.passwd() {
			if p[3] == f[2] {
				out = append(out, p[0])
			}
		}
	}
	return out
}

func (c Cuentas) passwd() [][]string {
	var out [][]string
	for _, l := range strings.Split(c.Passwd, "\n") {
		if f := strings.Split(strings.TrimSpace(l), ":"); len(f) >= 7 {
			out = append(out, f)
		}
	}
	return out
}

// esDeServicio: con uid de sistema o sin consola. Es la cuenta que usa un programa y no una persona ni un despliegue.
func (c Cuentas) esDeServicio(u string) bool {
	for _, f := range c.passwd() {
		if f[0] != u {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		sinConsola := strings.HasSuffix(f[6], "/nologin") || strings.HasSuffix(f[6], "/false")
		return err == nil && uid != 0 && (uid < 1000 || sinConsola)
	}
	return false
}

func porComas(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func unicos(l []string) []string {
	vistos := map[string]bool{}
	var out []string
	for _, x := range l {
		if !vistos[x] {
			vistos[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}
