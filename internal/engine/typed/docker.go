package typed

import (
	"path"
	"slices"
	"strings"
)

// Contenedor es lo que Talos mira de un contenedor en marcha. Nada de su entorno ni de sus ordenes: ahi hay credenciales.
type Contenedor struct {
	Nombre          string
	Privilegiado    bool
	Capacidades     []string
	ProcesosDelHost bool     // pid: host
	Dispositivos    []string // rutas del host
	Usuario         string   // con el que corre; vacio es root
	MasGrupos       bool     // group_add
	Montajes        []Montaje
}

type Montaje struct {
	Origen      string
	SoloLectura bool
}

// ContenedoresCon devuelve los nombres de los que cumplen la pregunta: "privilegiado" o "control-del-host".
func ContenedoresCon(pregunta string, cs []Contenedor) []string {
	var out []string
	for _, c := range cs {
		if (pregunta == "privilegiado" && c.privilegiado()) || (pregunta == "control-del-host" && c.controlaElHost()) {
			out = append(out, c.Nombre)
		}
	}
	return unicos(out)
}

func (c Contenedor) privilegiado() bool {
	if c.Privilegiado {
		return true
	}
	for _, cap := range c.Capacidades {
		switch strings.TrimPrefix(strings.ToUpper(cap), "CAP_") {
		case "ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF":
			return true
		case "SYS_PTRACE":
			if c.ProcesosDelHost {
				return true
			}
		}
	}
	// Un disco o la memoria del host, a pelo.
	return slices.ContainsFunc(c.Dispositivos, func(d string) bool {
		return slices.ContainsFunc([]string{"/dev/sd", "/dev/vd", "/dev/xvd", "/dev/nvme", "/dev/dm-", "/dev/mapper", "/dev/md", "/dev/mem", "/dev/kmem"}, func(p string) bool { return strings.HasPrefix(path.Clean(d), p) }) || path.Clean(d) == "/dev"
	})
}

// Los sockets por los que se manda en Docker o en containerd.
var sockets = []string{"/run/docker.sock", "/run/containerd/containerd.sock", "/run/crio/crio.sock", "/run/podman/podman.sock"}

// Donde escribir es hacerse root: lo que ejecuta o lee el sistema, las llaves y los datos de los demas contenedores.
var delicadas = []string{
	"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/crontab", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh", "/etc/systemd", "/etc/profile", "/etc/profile.d", "/etc/passwd",
	"/etc/shadow", "/etc/group", "/etc/pam.d", "/etc/ld.so.preload", "/etc/ld.so.conf.d", "/etc/docker", "/etc/init.d", "/root", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/usr/bin", "/usr/sbin", "/usr/lib",
	"/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/var/lib/docker", "/var/lib/containerd", "/var/spool/cron",
}

func dentro(hijo, padre string) bool {
	return padre == "/" || hijo == padre || strings.HasPrefix(hijo, padre+"/")
}

// controlaElHost: llega a un socket de Docker (en solo lectura da igual: por el se sigue mandando) o escribe donde hacerlo es ser root.
func (c Contenedor) controlaElHost() bool {
	for _, m := range c.Montajes {
		o := path.Clean(m.Origen)
		// `/var/run` es un enlace a `/run`.
		if dentro(o, "/var/run") {
			o = "/run" + strings.TrimPrefix(o, "/var/run")
		}
		if slices.Contains(sockets, o) {
			return true
		}
		// Con una carpeta que lo contiene hace falta ser root o tener su grupo: un `node-exporter` con `/` en solo lectura corre como `nobody`.
		esRoot := c.Usuario == "" || c.MasGrupos || strings.HasPrefix(c.Usuario, "root") || strings.HasPrefix(c.Usuario, "0")
		if esRoot && slices.ContainsFunc(sockets, func(s string) bool { return dentro(s, o) }) {
			return true
		}
		if m.SoloLectura {
			continue
		}
		if slices.ContainsFunc(delicadas, func(d string) bool { return dentro(d, o) || dentro(o, d) }) {
			return true
		}
		// `/home`, la de una cuenta entera o sus llaves.
		if p := strings.Split(strings.Trim(o, "/"), "/"); p[0] == "home" && (len(p) <= 2 || p[2] == ".ssh") {
			return true
		}
	}
	return false
}
