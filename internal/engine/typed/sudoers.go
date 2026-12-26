package typed

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// EL LECTOR DE SUDOERS (2026.12.2). Lee la gramatica por piezas y no con expresiones: con ellas, un alias de ordenes, dos
// anfitriones en una regla o un comentario pegado daban «ninguno» con cuentas que eran root sin contraseña, contrastado con el
// sudo de verdad. Lo que no se entiende se apunta, y entonces nadie puede decir «ninguno».
//
// Lo que no resuelve: los grupos y las cuentas de un directorio (LDAP, SSSD), y las ordenes que dejan hacerse root sin ser un
// interprete conocido (un guion que cualquiera puede editar).

type reglaDeSudo struct {
	usuarios, anfitriones []string
	ordenes               []ordenDeSudo
}

type ordenDeSudo struct {
	comoRoot bool
	sinClave bool
	negada   bool
	orden    string
}

type politicaDeSudo struct {
	reglas []reglaDeSudo
	// Quien no escribe la contraseña por un `Defaults`: "ALL", o los usuarios de `Defaults:quien`.
	exentos     []string
	noEntendido []string
	usuariosDe  map[string][]string
	anfitrionDe map[string][]string
	ordenesDe   map[string][]string
	destinosDe  map[string][]string
	pidenTodos  bool
	grupoExento string
}

var (
	etiquetas  = []string{"NOPASSWD", "PASSWD", "NOEXEC", "EXEC", "SETENV", "NOSETENV", "LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT", "NOLOG_OUTPUT", "FOLLOW", "NOFOLLOW", "MAIL", "NOMAIL", "INTERCEPT", "NOINTERCEPT"}
	opciones   = regexp.MustCompile(`^(ROLE|TYPE|APPARMOR_PROFILE|PRIVS|LIMITPRIVS|NOTBEFORE|NOTAFTER|CWD|CHROOT|TIMEOUT)\s*=\s*("[^"]*"|[^\s,:]+)\s*`)
	resumen    = regexp.MustCompile(`^sha(224|256|384|512)\s*:\s*[0-9A-Za-z+/=]+\s*,?\s*`)
	defAlias   = regexp.MustCompile(`^(User|Runas|Host|Cmnd|Cmd)_Alias\s+`)
	nombreDeA  = regexp.MustCompile(`^\s*([A-Z][A-Z0-9_]*)\s*=`)
	versionFin = regexp.MustCompile(`[-0-9.]+$`)
)

// Programas que, sin argumentos fijados, dan una consola de root o dejan escribir donde se quiera. No es la lista de todos los que hay.
var danRoot = map[string]bool{}

func init() {
	for _, p := range strings.Fields(`sh bash dash rbash zsh ksh mksh csh tcsh fish ash busybox su sudo env nice nohup timeout xargs find awk gawk mawk nawk
		python perl ruby lua node nodejs php tclsh expect vi vim view nvim nano emacs ed ex less more man tee cp mv dd ln install tar rsync cpio unzip chmod chown
		docker podman nerdctl ctr runc systemd-run systemctl nsenter unshare chroot setpriv strace gdb apt apt-get aptitude dpkg rpm yum dnf snap pip npm
		git ssh scp sftp socat nc crontab at visudo sudoedit vipw passwd chpasswd usermod useradd adduser groupmod gpasswd mount insmod modprobe ldconfig`) {
		danRoot[p] = true
	}
}

// lineasLogicas quita los comentarios y une las lineas partidas, en el orden en que lo hace sudo: una barra al final de un comentario no une nada.
func lineasLogicas(texto string) []string {
	var out []string
	var b strings.Builder
	comillas, comentario := false, false
	r := []rune(strings.ReplaceAll(texto, "\r\n", "\n"))
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case c == '\n':
			out = append(out, strings.TrimSpace(b.String()))
			b.Reset()
			comillas, comentario = false, false
		case comentario:
		case c == '\\' && i+1 < len(r) && r[i+1] == '\n':
			b.WriteRune(' ')
			i++
		case c == '\\' && i+1 < len(r):
			b.WriteRune(c)
			b.WriteRune(r[i+1])
			i++
		case c == '"':
			comillas = !comillas
			b.WriteRune(c)
		case c == '#' && !comillas:
			// «#1000» es una cuenta por su numero: solo al empezar un nombre.
			antes := strings.TrimRight(b.String(), " \t")
			empieza := b.Len() == 0 || strings.ContainsAny(b.String()[b.Len()-1:], " \t,(!%:=")
			numero := i+1 < len(r) && r[i+1] >= '0' && r[i+1] <= '9'
			if empieza && numero && !strings.HasSuffix(antes, "ALL") {
				b.WriteRune(c)
			} else {
				comentario = true
			}
		default:
			b.WriteRune(c)
		}
	}
	return append(out, strings.TrimSpace(b.String()))
}

// partir separa por un caracter que no este escapado, entre comillas ni entre parentesis.
func partir(s string, sep byte) []string {
	var out []string
	hondo, comillas, desde := 0, false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			comillas = !comillas
		case comillas:
		case c == '(':
			hondo++
		case c == ')' && hondo > 0:
			hondo--
		case c == sep && hondo == 0:
			out = append(out, s[desde:i])
			desde = i + 1
		}
	}
	return append(out, s[desde:])
}

func limpio(s string) string {
	s = strings.TrimSpace(s)
	return strings.ReplaceAll(strings.ReplaceAll(s, `"`, ""), `\`, "")
}

func lista(s string) []string {
	var out []string
	for _, x := range partir(s, ',') {
		if x = limpio(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func leerSudoers(texto string) politicaDeSudo {
	p := politicaDeSudo{usuariosDe: map[string][]string{}, anfitrionDe: map[string][]string{}, ordenesDe: map[string][]string{}, destinosDe: map[string][]string{}, pidenTodos: true}
	var reglas []string
	for _, l := range lineasLogicas(texto) {
		switch {
		case l == "":
		case strings.HasPrefix(l, "@include"):
			p.noEntendido = append(p.noEntendido, "un include que no se ha podido seguir")
		case strings.HasPrefix(l, "Defaults"):
			p.defaults(strings.TrimPrefix(l, "Defaults"))
		case defAlias.MatchString(l):
			p.alias(l)
		default:
			// Los alias valen aunque se definan despues: las reglas, al final.
			reglas = append(reglas, l)
		}
	}
	for _, l := range reglas {
		p.regla(l)
	}
	return p
}

func (p *politicaDeSudo) alias(l string) {
	m := defAlias.FindStringSubmatch(l)
	destino := map[string]map[string][]string{"User": p.usuariosDe, "Runas": p.destinosDe, "Host": p.anfitrionDe, "Cmnd": p.ordenesDe, "Cmd": p.ordenesDe}[m[1]]
	nombre := ""
	for _, trozo := range partir(l[len(m[0]):], ':') {
		if n := nombreDeA.FindStringSubmatch(trozo); n != nil {
			nombre = n[1]
			destino[nombre] = append(destino[nombre], lista(trozo[len(n[0]):])...)
		} else if nombre != "" {
			// Dos puntos dentro de una orden (un resumen `sha256:`).
			destino[nombre] = append(destino[nombre], lista(trozo)...)
		} else {
			p.noEntendido = append(p.noEntendido, "un alias")
		}
	}
}

func (p *politicaDeSudo) defaults(resto string) {
	ambito, quien := byte(0), "ALL"
	if resto != "" && strings.ContainsRune(":@!>", rune(resto[0])) {
		ambito = resto[0]
		campos := strings.Fields(strings.TrimSpace(resto[1:]))
		if len(campos) == 0 {
			return
		}
		quien = campos[0]
		resto = strings.TrimSpace(resto[1:])[len(campos[0]):]
	}
	for _, x := range partir(resto, ',') {
		x = strings.TrimSpace(x)
		if n, v, ok := strings.Cut(x, "="); ok && strings.TrimSpace(strings.TrimRight(n, "+-")) == "exempt_group" {
			p.grupoExento = limpio(v)
			continue
		}
		niega := strings.HasPrefix(x, "!")
		if strings.TrimSpace(strings.TrimPrefix(x, "!")) != "authenticate" {
			continue
		}
		switch {
		case ambito == ':' && niega:
			p.exentos = append(p.exentos, lista(quien)...)
		case ambito == ':':
			p.exentos = slices.DeleteFunc(p.exentos, func(e string) bool { return slices.Contains(lista(quien), e) })
		case niega:
			// Por anfitrion, por orden o por destino: se cuenta como si fuera para todo, que es el lado seguro.
			p.pidenTodos = false
		case ambito == 0:
			p.pidenTodos = true
		}
	}
}

func (p *politicaDeSudo) regla(l string) {
	izquierda, derecha, ok := cortarFuera(l, '=')
	usuarios, anfitriones, bien := quienYDonde(izquierda)
	if !ok || !bien {
		p.noEntendido = append(p.noEntendido, "una regla")
		return
	}
	// `quien donde = ordenes : otro_sitio = ordenes`: cada tramo nuevo empieza por un nombre y un igual.
	for {
		ordenes, resto, sigue := p.hastaElSiguiente(derecha)
		p.reglas = append(p.reglas, reglaDeSudo{usuarios: usuarios, anfitriones: anfitriones, ordenes: p.ordenes(ordenes)})
		if !sigue {
			return
		}
		izquierda, derecha, ok = cortarFuera(resto, '=')
		if !ok {
			p.noEntendido = append(p.noEntendido, "una regla")
			return
		}
		anfitriones = lista(izquierda)
	}
}

func cortarFuera(s string, sep byte) (string, string, bool) {
	t := partir(s, sep)
	if len(t) < 2 {
		return s, "", false
	}
	return t[0], s[len(t[0])+1:], true
}

// quienYDonde separa `ana,  www-data ALL`: la lista de cuentas acaba en el primer espacio que no va pegado a una coma.
func quienYDonde(s string) (usuarios, anfitriones []string, ok bool) {
	s = strings.TrimSpace(s)
	comillas := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			comillas = !comillas
		case !comillas && (c == ' ' || c == '\t'):
			antes, despues := strings.TrimRight(s[:i], " \t"), strings.TrimLeft(s[i:], " \t")
			if strings.HasSuffix(antes, ",") || strings.HasPrefix(despues, ",") || strings.HasSuffix(antes, "!") {
				continue
			}
			u, a := lista(antes), lista(despues)
			return u, a, len(u) > 0 && len(a) > 0
		}
	}
	return nil, nil, false
}

// hastaElSiguiente corta en los dos puntos que abren otro anfitrion, y no en los de una etiqueta ni en los de un resumen.
func (p *politicaDeSudo) hastaElSiguiente(s string) (ordenes, resto string, sigue bool) {
	trozos := partir(s, ':')
	pos := 0
	for i, t := range trozos[:len(trozos)-1] {
		pos += len(t)
		campos := strings.FieldsFunc(t, func(r rune) bool { return strings.ContainsRune(" \t,)", r) })
		ultima := ""
		if len(campos) > 0 {
			ultima = campos[len(campos)-1]
		}
		if !slices.Contains(etiquetas, ultima) && !strings.HasPrefix(ultima, "sha") && strings.Contains(strings.Join(trozos[i+1:], ":"), "=") {
			return s[:pos], s[pos+1:], true
		}
		pos++
	}
	return s, "", false
}

func (p *politicaDeSudo) ordenes(s string) []ordenDeSudo {
	var out []ordenDeSudo
	// El destino y las etiquetas valen para las ordenes que siguen hasta que otra las cambie.
	comoRoot, sinClave := true, false
	for _, x := range partir(s, ',') {
		x = strings.TrimSpace(x)
		if strings.HasPrefix(x, "(") {
			cierre := strings.IndexByte(x, ')')
			if cierre < 0 {
				p.noEntendido = append(p.noEntendido, "un destino")
				return out
			}
			comoRoot = p.llegaARoot(x[1:cierre])
			x = strings.TrimSpace(x[cierre+1:])
		}
		for {
			if m := opciones.FindString(x); m != "" {
				x = x[len(m):]
				continue
			}
			if m := resumen.FindString(x); m != "" {
				x = x[len(m):]
				continue
			}
			nombre, resto, ok := strings.Cut(x, ":")
			if ok && slices.Contains(etiquetas, strings.TrimSpace(nombre)) {
				switch strings.TrimSpace(nombre) {
				case "NOPASSWD":
					sinClave = true
				case "PASSWD":
					sinClave = false
				}
				x = strings.TrimSpace(resto)
				continue
			}
			break
		}
		negada := false
		for strings.HasPrefix(x, "!") {
			negada = !negada
			x = strings.TrimSpace(x[1:])
		}
		if x == "" {
			continue
		}
		for _, o := range p.resolver(x, p.ordenesDe, 0) {
			n := negada
			if strings.HasPrefix(o, "!") {
				n, o = !n, strings.TrimSpace(o[1:])
			}
			out = append(out, ordenDeSudo{comoRoot: comoRoot, sinClave: sinClave, negada: n, orden: o})
		}
	}
	return out
}

func (p *politicaDeSudo) resolver(x string, alias map[string][]string, hondo int) []string {
	suyos, ok := alias[x]
	if !ok || hondo > 20 {
		return []string{x}
	}
	var out []string
	for _, s := range suyos {
		out = append(out, p.resolver(s, alias, hondo+1)...)
	}
	return out
}

// llegaARoot dice si con ese destino se puede ser root. `(ALL, !root)` cuenta: siendo cualquier otro, tambien se llega.
func (p *politicaDeSudo) llegaARoot(destino string) bool {
	usuarios := partir(destino, ':')[0]
	if strings.TrimSpace(usuarios) == "" {
		return strings.TrimSpace(destino) == ""
	}
	for _, u := range lista(usuarios) {
		for _, r := range p.resolver(u, p.destinosDe, 0) {
			if r == "ALL" || r == "root" || r == "#0" || strings.HasPrefix(r, "%") {
				return true
			}
		}
	}
	return false
}

// daRoot dice si poder lanzar esa orden es poder hacerlo todo. `entendida` es falso si no se sabe.
func daRoot(orden string) (total, entendida bool) {
	if orden == "ALL" {
		return true, true
	}
	if strings.HasPrefix(orden, "^") {
		re, err := regexp.Compile(strings.Fields(orden)[0])
		return err == nil && re.MatchString("/bin/bash"), err == nil
	}
	campos := strings.Fields(orden)
	if len(campos) == 0 {
		return false, true
	}
	programa, args := campos[0], campos[1:]
	base := path.Base(programa)
	if strings.HasSuffix(programa, "/") || strings.ContainsAny(programa, "*?[") {
		return true, true
	}
	if !strings.HasPrefix(programa, "/") && programa != "sudoedit" && programa != "list" {
		return false, false
	}
	conocido := danRoot[base] || danRoot[versionFin.ReplaceAllString(base, "")]
	// Con los argumentos escritos solo se puede lanzar esa orden, salvo que lleven un comodin.
	return conocido && (len(args) == 0 || strings.ContainsAny(strings.Join(args, " "), "*?[")), true
}
