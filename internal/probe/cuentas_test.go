package probe

import (
	"os"
	"path/filepath"
	"testing"
)

func escribe(t *testing.T, ruta, texto string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(ruta), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ruta, []byte(texto), 0o600); err != nil {
		t.Fatal(err)
	}
}

func pregunta(t *testing.T, r RawRead) string {
	t.Helper()
	if r.Err != nil {
		t.Fatal(r.Err)
	}
	v, err := r.Cuentas.Responder("cuentas-sudo-sin-clave")
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestLeerCuentasSigueLoQueIncluye(t *testing.T) {
	etc := t.TempDir()
	for _, u := range []string{"passwd", "group"} {
		escribe(t, etc+"/"+u, "")
	}
	if got := pregunta(t, leerCuentas(etc)); got != "ninguno" {
		t.Fatalf("sin sudo instalado: %q", got)
	}
	escribe(t, etc+"/sudoers", "%sudo ALL=(ALL:ALL) ALL\n@includedir "+etc+"/sudoers.d\n#includedir otra carpeta\n@include no-existe\n@includedir extra")
	escribe(t, etc+"/sudoers.d/90-cloud-init-users", "deploy ALL=(ALL) NOPASSWD:ALL\n")
	escribe(t, etc+"/sudoers.d/copia.bak", "viejo ALL=(ALL) NOPASSWD:ALL\n") // sudo no lee los que llevan punto
	escribe(t, etc+"/extra/x", "otro ALL=(ALL) NOPASSWD:ALL")
	if err := os.Symlink("/no/existe", etc+"/sudoers.d/roto"); err != nil {
		t.Fatal(err)
	}
	escribe(t, etc+"/sudoers-rs", "nuevo ALL=(ALL) NOPASSWD:ALL")
	if got := pregunta(t, leerCuentas(etc)); got != "deploy, nuevo, otro" {
		t.Fatalf("sudo sin clave: %q", got)
	}
	if r := leerCuentas(t.TempDir()); r.Err == nil {
		t.Fatal("sin passwd tiene que ser un error de lectura y no un equipo limpio")
	}
}

func TestLeerContenedores(t *testing.T) {
	dir := t.TempDir()
	pon := func(id, config, host string) {
		escribe(t, dir+"/datos/containers/"+id+"/config.v2.json", config)
		escribe(t, dir+"/datos/containers/"+id+"/hostconfig.json", host)
	}
	// Los montajes salen de los resueltos: aqui el socket es heredado de otro contenedor, y no esta en su configuracion.
	pon("a", `{"Name":"/hereda","State":{"Running":true},"Config":{"User":"root","Env":["CLAVE=no"]},"MountPoints":{"/s":{"Type":"bind","Source":"/var/run/docker.sock","RW":false},"/data":{"Type":"volume","Name":"datos","Source":"`+dir+`/datos/volumes/datos/_data","RW":true}}}`, `{"Binds":null}`)
	pon("b", `{"Name":"/parado","State":{"Running":false}}`, `{"Privileged":true}`)
	pon("c", `{"Name":"/volumen","State":{"Running":true},"MountPoints":{"/h":{"Type":"volume","Name":"raiz","Source":"x","RW":true}}}`, `{"CapAdd":["SYS_PTRACE"],"PidMode":"host","Devices":[{"PathOnHost":"/dev/sda"}],"GroupAdd":["999"]}`)
	escribe(t, dir+"/datos/volumes/raiz/opts.json", `{"MountType":"none","MountOpts":"bind","MountDevice":"/"}`)
	mira := func(r RawRead) {
		t.Helper()
		if r.Err != nil || len(r.Contenedores) != 2 {
			t.Fatalf("%v %+v", r.Err, r.Contenedores)
		}
	}
	escribe(t, dir+"/daemon.json", `{"data-root":"`+dir+`/datos"}`)
	r := leerContenedores(dir+"/daemon.json", nil, "/no/existe")
	mira(r)
	if c := r.Contenedores[0]; c.Nombre != "hereda" || c.Usuario != "root" || len(c.Montajes) != 1 || c.Montajes[0].Origen != "/var/run/docker.sock" || !c.Montajes[0].SoloLectura {
		t.Fatalf("hereda: %+v", c)
	}
	if c := r.Contenedores[1]; len(c.Montajes) != 1 || c.Montajes[0].Origen != "/" || !c.ProcesosDelHost || !c.MasGrupos || c.Dispositivos[0] != "/dev/sda" {
		t.Fatalf("volumen: %+v", c)
	}
	// La carpeta puede estar en la unidad de systemd y no en daemon.json.
	escribe(t, dir+"/unidad/x.conf", "[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// --data-root="+dir+"/datos\n")
	mira(leerContenedores("/no/existe", []string{dir + "/unidad/*.conf"}, "/no/existe"))
	mira(leerContenedores("/no/existe", nil, "/no/existe", dir+"/datos"))
	escribe(t, dir+"/remap.json", `{"userns-remap":"default","data-root":"`+dir+`/datos"}`)
	for _, mal := range []RawRead{leerContenedores("/no/existe", nil, "/no/existe"), leerContenedores(dir+"/remap.json", nil)} {
		if mal.Err == nil {
			t.Fatal("lo que no se puede leer tiene que ser un error, y no «ninguno»")
		}
	}
}
