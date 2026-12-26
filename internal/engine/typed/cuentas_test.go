package typed

import (
	"reflect"
	"testing"
)

const passwdDePrueba = `root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
postgres:x:110:115::/var/lib/postgresql:/bin/bash
ana:x:1000:1000::/home/ana:/bin/bash
deploy:x:1001:1001::/home/deploy:/bin/bash
juan:x:1002:1002::/home/juan:/bin/bash
curioso:x:1003:999::/home/curioso:/bin/bash
tarea:x:1004:1004::/srv/tarea:/bin/false
`
const groupDePrueba = "sudo:x:27:ana,deploy\ndocker:x:999:deploy,otro\nweb:x:500:www-data,ana\nwww-data:x:33:\noperadores:x:1500:ana\n"

// Los casos de la revision a la contra, contrastados con el sudo de Ubuntu 24.04 (`sudo -n id -u` de cada cuenta).
func TestSudoSinClave(t *testing.T) {
	casos := []struct{ nombre, sudoers, sinClave, servicio string }{
		{"de fabrica: el grupo sudo pide contraseña", "root ALL=(ALL:ALL) ALL\n%sudo   ALL=(ALL:ALL) ALL", "ninguno", "ninguno"},
		{"cloud-init", "%sudo ALL=(ALL:ALL) ALL\nana ALL=(ALL) NOPASSWD:ALL\ndeploy ALL=(ALL) NOPASSWD:ALL", "ana, deploy", "ninguno"},
		{"acotado a una orden", "www-data ALL=(root) NOPASSWD: /usr/bin/systemctl restart web, /usr/bin/id", "ninguno", "ninguno"},
		{"un comentario no es una regla", "# %wheel ALL=(ALL) NOPASSWD: ALL\n#deploy ALL=(ALL) NOPASSWD: ALL", "ninguno", "ninguno"},
		{"cuenta de servicio con y sin consola", "www-data, postgres ALL=(ALL) NOPASSWD: ALL", "postgres, www-data", "postgres, www-data"},
		{"cuenta normal sin consola", "tarea ALL=NOPASSWD: ALL", "tarea", "tarea"},
		{"servicio dentro de un grupo", "%web ALL=(ALL) NOPASSWD: ALL", "ana, www-data", "www-data"},
		{"grupo por numero", "%#33 ALL=(ALL) NOPASSWD: ALL", "www-data", "www-data"},
		{"la etiqueta vale hasta PASSWD", "deploy ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL", "ninguno", "ninguno"},
		{"la etiqueta sigue tras la coma", "deploy ALL=(ALL) NOPASSWD: /bin/ls, ALL", "deploy", "ninguno"},
		{"otra etiqueta por medio", "deploy ALL=(ALL) NOPASSWD:SETENV: ALL", "deploy", "ninguno"},
		{"alias y linea partida", "User_Alias EQUIPO = ana, \\\n  www-data\nEQUIPO ALL=(ALL) NOPASSWD: ALL", "ana, www-data", "www-data"},
		{"alias dentro de alias", "User_Alias WEB = www-data\nUser_Alias TODOS = WEB\nTODOS ALL=(ALL) NOPASSWD: ALL", "www-data", "www-data"},
		{"alias de ordenes, definido despues", "deploy ALL=(ALL) NOPASSWD: TODO\nCmnd_Alias NADA = /bin/true : TODO = ALL", "deploy", "ninguno"},
		{"alias que no existe", "deploy ALL=(ALL) NOPASSWD: TODO", "", ""},
		{"dos anfitriones", "deploy ALL=(ALL) NOPASSWD: ALL : otro=(ALL) /bin/ls", "deploy", "ninguno"},
		{"dos anfitriones, el malo el segundo", "deploy otro=(ALL) /bin/ls : ALL=(ALL) NOPASSWD: ALL", "deploy", "ninguno"},
		{"otro anfitrion", "deploy otroservidor=(ALL) NOPASSWD: ALL", "ninguno", "ninguno"},
		{"este anfitrion, por su nombre corto", "deploy srv-web=(ALL) NOPASSWD: ALL", "deploy", "ninguno"},
		{"comentario pegado", "deploy ALL=(ALL) NOPASSWD: ALL#para el despliegue", "deploy", "ninguno"},
		{"comentario que acaba en barra", "# cuenta de despliegue \\\ndeploy ALL=(ALL) NOPASSWD: ALL", "deploy", "ninguno"},
		{"dos espacios y un tabulador en la lista", "deploy,  juan,\twww-data ALL=(ALL) NOPASSWD: ALL", "deploy, juan, www-data", "www-data"},
		{"exempt_group", "Defaults exempt_group=operadores\nana ALL=(ALL) ALL\njuan ALL=(ALL) ALL", "ana", "ninguno"},
		{"nadie escribe la contraseña", "Defaults env_reset, ! authenticate\n%sudo ALL=(ALL:ALL) ALL", "ana, deploy", "ninguno"},
		{"solo una cuenta no la escribe", "Defaults:deploy !authenticate\nana ALL=(ALL) ALL\ndeploy ALL=(ALL) ALL", "deploy", "ninguno"},
		{"para ser otra cuenta, que no es root", "deploy ALL=(www-data) NOPASSWD: ALL", "ninguno", "ninguno"},
		{"todos menos uno", "ALL, !juan ALL=(ALL) NOPASSWD: ALL", "todas las cuentas", "todas las cuentas"},
		{"la ultima regla manda", "deploy ALL=(ALL) NOPASSWD: ALL\ndeploy ALL=(ALL) PASSWD: ALL", "ninguno", "ninguno"},
		{"un interprete", "deploy ALL=(ALL) NOPASSWD: /bin/bash, /usr/bin/id", "deploy", "ninguno"},
		{"un interprete con version", "deploy ALL=(ALL) NOPASSWD: /usr/bin/python3.12", "deploy", "ninguno"},
		{"un interprete con su guion fijado", "deploy ALL=(ALL) NOPASSWD: /bin/bash /opt/copia.sh", "ninguno", "ninguno"},
		{"comodin, carpeta y expresion", "deploy ALL=(ALL) NOPASSWD: /usr/bin/*\njuan ALL=(ALL) NOPASSWD: /usr/bin/\nana ALL=(ALL) NOPASSWD: ^/.*$", "ana, deploy, juan", "ninguno"},
		{"todo menos su, que se esquiva", "deploy ALL=(ALL) NOPASSWD: ALL, !/usr/bin/su", "deploy", "ninguno"},
		{"nombre entre comillas y root por numero", "\"deploy\" ALL=(ALL) NOPASSWD: ALL\n#0 ALL=(ALL) NOPASSWD: ALL", "deploy", "ninguno"},
		{"un resumen delante", "deploy ALL=(ALL) NOPASSWD: sha256:AbC+/= /usr/bin/id, ALL", "deploy", "ninguno"},
		{"cuenta de un directorio", "maria.lopez ALL=(ALL) NOPASSWD: ALL", "maria.lopez", "ninguno"},
		{"un include sin seguir", "@include /etc/otro\nana ALL=(ALL) ALL", "", ""},
		{"algo sin entender no tapa lo que si", "esto no es sudoers\ndeploy ALL=(ALL) NOPASSWD: ALL", "deploy", ""},
	}
	for _, c := range casos {
		cu := Cuentas{Sudoers: c.sudoers, Passwd: passwdDePrueba, Group: groupDePrueba, Anfitrion: "srv-web.casa.test"}
		// Una respuesta vacia en la tabla es un error: no se puede decir «ninguno».
		for que, esperado := range map[string]string{"cuentas-sudo-sin-clave": c.sinClave, "servicio-sudo-sin-clave": c.servicio} {
			got, err := cu.Responder(que)
			if got != esperado || (err != nil) != (esperado == "") {
				t.Errorf("%s, %s: %q (%v), se esperaba %q", c.nombre, que, got, err, esperado)
			}
		}
	}
}

func TestDockerSinSudo(t *testing.T) {
	for sudoers, esperado := range map[string]string{
		"":                                "curioso, deploy, otro", // sin sudo instalado
		"%sudo ALL=(ALL:ALL) ALL":         "curioso, otro",
		"curioso ALL=(www-data) ALL":      "curioso, deploy, otro",
		"%docker ALL=(ALL) NOPASSWD: ALL": "ninguno",
	} {
		if got, err := (Cuentas{Sudoers: sudoers, Passwd: passwdDePrueba, Group: groupDePrueba}).Responder("docker-sin-sudo"); got != esperado || err != nil {
			t.Errorf("%q: %q (%v), se esperaba %q", sudoers, got, err, esperado)
		}
	}
}

func TestContenedoresCon(t *testing.T) {
	ro := func(o string) []Montaje { return []Montaje{{Origen: o, SoloLectura: true}} }
	rw := func(o string) []Montaje { return []Montaje{{Origen: o}} }
	control := []Contenedor{
		{Nombre: "socket", Montajes: ro("/var/run/docker.sock")}, {Nombre: "containerd", Montajes: ro("/run/containerd/containerd.sock")}, {Nombre: "run", Montajes: ro("/run")},
		{Nombre: "raiz-ro", Montajes: ro("/")}, {Nombre: "raiz-ro-con-grupo", Usuario: "1000", MasGrupos: true, Montajes: ro("/")}, {Nombre: "var", Montajes: rw("/var")}, {Nombre: "varlib", Montajes: rw("/var/lib/")},
		{Nombre: "usr", Montajes: rw("/usr")}, {Nombre: "cron", Montajes: rw("/etc/cron.d")}, {Nombre: "sudoersd", Montajes: rw("/etc/sudoers.d")}, {Nombre: "llaves", Montajes: rw("/root/.ssh")}, {Nombre: "home", Montajes: rw("/home/deploy")},
	}
	bien := []Contenedor{
		{Nombre: "web", Montajes: rw("/srv/web")}, {Nombre: "metricas", Usuario: "nobody", Montajes: ro("/")}, {Nombre: "registros", Montajes: ro("/var/lib/docker/containers")}, {Nombre: "hora", Montajes: ro("/etc/localtime")},
		{Nombre: "proyecto", Montajes: rw("/home/deploy/web")}, {Nombre: "certificados", Montajes: rw("/etc/letsencrypt")}, {Nombre: "parecido", Montajes: rw("/etc/cron.diario")}, {Nombre: "puerto", Capacidades: []string{"NET_BIND_SERVICE"}},
	}
	nombres := func(cs []Contenedor) (out []string) {
		for _, c := range cs {
			out = append(out, c.Nombre)
		}
		return unicos(out)
	}
	if got := ContenedoresCon("control-del-host", append(append([]Contenedor{}, control...), bien...)); !reflect.DeepEqual(got, nombres(control)) {
		t.Errorf("control del host: %v", got)
	}
	privilegiados := []Contenedor{
		{Nombre: "total", Privilegiado: true}, {Nombre: "admin", Capacidades: []string{"CAP_SYS_ADMIN"}}, {Nombre: "modulos", Capacidades: []string{"SYS_MODULE"}},
		{Nombre: "procesos", Capacidades: []string{"SYS_PTRACE"}, ProcesosDelHost: true}, {Nombre: "disco", Dispositivos: []string{"/dev/sda"}},
	}
	otros := append(append([]Contenedor{{Nombre: "ptrace", Capacidades: []string{"SYS_PTRACE"}}, {Nombre: "usb", Dispositivos: []string{"/dev/ttyUSB0"}}}, bien...), privilegiados...)
	if got := ContenedoresCon("privilegiado", otros); !reflect.DeepEqual(got, nombres(privilegiados)) {
		t.Errorf("privilegiado: %v", got)
	}
}
