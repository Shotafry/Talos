package probe

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Shotafry/talos/internal/engine/typed"
)

// leerCuentas junta sudoers con lo que incluye. Sin sudoers no hay sudo, que tambien es una respuesta.
func leerCuentas(etc string) RawRead {
	c := typed.Cuentas{Anfitrion: anfitrion()}
	// En Ubuntu 26.04 `sudo` es sudo-rs, que si existe lee `sudoers-rs` en vez del otro. Se miran los dos: cual manda depende del que este puesto.
	for _, n := range []string{"sudoers", "sudoers-rs"} {
		texto, err := conIncludes(filepath.Join(etc, n), 0)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return RawRead{Err: err}
		}
		c.Sudoers += texto + "\n"
	}
	for n, destino := range map[string]*string{"passwd": &c.Passwd, "group": &c.Group} {
		b, err := os.ReadFile(filepath.Join(etc, n))
		if err != nil {
			return RawRead{Err: err}
		}
		*destino = string(b)
	}
	return RawRead{Exists: true, Cuentas: c}
}

func anfitrion() string {
	h, _ := os.Hostname()
	return h
}

var include = regexp.MustCompile(`^\s*[@#]include(dir)?\s+(.+?)\s*$`)

// conIncludes pone cada fichero incluido en su sitio. Uno que no existe no cuenta, como en sudo. De una carpeta no se leen los nombres con punto o que
// acaban en ~, y solo los ficheros de verdad: una tuberia dejaria a Talos esperando.
func conIncludes(ruta string, hondo int) (string, error) {
	if hondo > 20 {
		return "", errors.New("demasiados include en sudoers")
	}
	info, err := os.Stat(ruta)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New(ruta + " no es un fichero")
	}
	b, err := os.ReadFile(ruta)
	if err != nil {
		return "", err
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		m := include.FindStringSubmatch(l)
		if m == nil {
			out = append(out, l)
			continue
		}
		destino := strings.ReplaceAll(strings.ReplaceAll(strings.Trim(m[2], `"`), `\ `, " "), "%h", strings.Split(anfitrion(), ".")[0])
		if !filepath.IsAbs(destino) {
			destino = filepath.Join(filepath.Dir(ruta), destino)
		}
		ficheros := []string{destino}
		if m[1] != "" {
			ficheros = nil
			entradas, err := os.ReadDir(destino)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
			sort.Slice(entradas, func(i, j int) bool { return entradas[i].Name() < entradas[j].Name() })
			for _, e := range entradas {
				if !strings.Contains(e.Name(), ".") && !strings.HasSuffix(e.Name(), "~") {
					f := filepath.Join(destino, e.Name())
					if i, err := os.Stat(f); err == nil && i.Mode().IsRegular() {
						ficheros = append(ficheros, f)
					}
				}
			}
		}
		for _, f := range ficheros {
			t, err := conIncludes(f, hondo+1)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
			out = append(out, t)
		}
	}
	return strings.Join(out, "\n"), nil
}

var (
	unidadesDeDocker = []string{"/etc/systemd/system/docker.service", "/etc/systemd/system/docker.service.d/*.conf", "/run/systemd/system/docker.service.d/*.conf", "/lib/systemd/system/docker.service", "/etc/default/docker"}
	datosEnLaUnidad  = regexp.MustCompile(`(?:--data-root|--graph|\s-g)[=\s]+"?([^\s"']+)`)
)

// leerContenedores lee los ficheros de Docker y no lanza `docker`: la lista blanca va por binario, y con `docker` en ella un
// catalogo manipulado podria arrancar un contenedor.
func leerContenedores(daemon string, unidades []string, datos ...string) RawRead {
	var d struct {
		DataRoot    string `json:"data-root"`
		Graph       string `json:"graph"`
		UsernsRemap string `json:"userns-remap"`
	}
	if b, err := os.ReadFile(daemon); err == nil {
		if err := json.Unmarshal(b, &d); err != nil {
			return RawRead{Err: errors.New("daemon.json no se entiende")}
		}
	}
	raiz := d.DataRoot + d.Graph
	remap := d.UsernsRemap != ""
	for _, patron := range unidades {
		rutas, _ := filepath.Glob(patron)
		for _, r := range rutas {
			b, _ := os.ReadFile(r)
			if m := datosEnLaUnidad.FindSubmatch(b); m != nil && raiz == "" {
				raiz = string(m[1])
			}
			remap = remap || strings.Contains(string(b), "--userns-remap")
		}
	}
	if remap {
		// Cada cuenta tiene su carpeta, y la de fabrica puede quedar con lo de antes.
		return RawRead{Err: errors.New("Docker usa userns-remap y sus contenedores no se leen")}
	}
	for _, p := range datos {
		if _, err := os.Stat(filepath.Join(p, "containers")); raiz == "" && err == nil {
			raiz = p
		}
	}
	entradas, err := os.ReadDir(filepath.Join(raiz, "containers"))
	if err != nil {
		return RawRead{Err: errors.New("no se encuentran los contenedores de Docker")}
	}
	r := RawRead{Exists: true}
	for _, e := range entradas {
		c, enMarcha, err := leerContenedor(raiz, filepath.Join(raiz, "containers", e.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue // se borro mientras se leia
		}
		if err != nil {
			return RawRead{Err: err}
		}
		if enMarcha {
			r.Contenedores = append(r.Contenedores, c)
		}
	}
	return r
}

// leerContenedor decodifica el nombre, si corre, la cuenta y los montajes, y nada mas: en esos ficheros va tambien el entorno. Los montajes son los ya
// resueltos (`MountPoints`), que traen los heredados de otro contenedor.
func leerContenedor(raiz, dir string) (typed.Contenedor, bool, error) {
	var cfg struct {
		Name        string
		State       struct{ Running bool }
		Config      struct{ User string }
		MountPoints map[string]struct {
			Source, Name, Type string
			RW                 bool
		}
	}
	var host struct {
		Privileged bool
		CapAdd     []string
		PidMode    string
		GroupAdd   []string
		Devices    []struct{ PathOnHost string }
	}
	for fichero, destino := range map[string]any{"config.v2.json": &cfg, "hostconfig.json": &host} {
		b, err := os.ReadFile(filepath.Join(dir, fichero))
		if err != nil {
			return typed.Contenedor{}, false, err
		}
		if err := json.Unmarshal(b, destino); err != nil {
			return typed.Contenedor{}, false, errors.New("la configuracion de un contenedor no se entiende")
		}
	}
	c := typed.Contenedor{
		Nombre: strings.TrimPrefix(cfg.Name, "/"), Privilegiado: host.Privileged, Capacidades: host.CapAdd, ProcesosDelHost: host.PidMode == "host",
		Usuario: cfg.Config.User, MasGrupos: len(host.GroupAdd) > 0,
	}
	for _, d := range host.Devices {
		c.Dispositivos = append(c.Dispositivos, d.PathOnHost)
	}
	for _, m := range cfg.MountPoints {
		origen := m.Source
		if m.Name != "" || m.Type == "volume" {
			// Un volumen es suyo, salvo que por debajo sea una carpeta del host.
			if origen = carpetaDelVolumen(filepath.Join(raiz, "volumes", m.Name, "opts.json")); origen == "" {
				continue
			}
		}
		if strings.HasPrefix(origen, "/") {
			c.Montajes = append(c.Montajes, typed.Montaje{Origen: origen, SoloLectura: !m.RW})
		}
	}
	return c, cfg.State.Running, nil
}

func carpetaDelVolumen(opts string) string {
	var o struct{ MountDevice string }
	b, err := os.ReadFile(opts)
	if err != nil || json.Unmarshal(b, &o) != nil {
		return ""
	}
	return o.MountDevice
}
