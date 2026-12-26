// Package typed contiene evaluadores/parsers PUROS por dominio (sshd -T, ss, /etc/shadow,
// versiones, paquetes). Cada uno se valida contra OUTPUT REAL (fixtures en testdata/).
package typed

import "strings"

// ParseSSHD parsea el volcado de `sshd -T` (config efectiva: una directiva por linea,
// clave en minuscula, valor tal cual; las multivaluadas -ciphers/macs/kex- como CSV).
func ParseSSHD(stdout string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, found := strings.Cut(line, " ")
		key = strings.ToLower(key)
		if !found {
			m[key] = ""
			continue
		}
		m[key] = strings.TrimSpace(val)
	}
	// Antes de OpenSSH 8.7 la directiva se llamaba de otra manera, y hacia lo mismo.
	if v, ok := m["challengeresponseauthentication"]; ok && m["kbdinteractiveauthentication"] == "" {
		m["kbdinteractiveauthentication"] = v
	}
	return m
}

// IncludeDeSSHD es un `Include` de sshd_config, y si esta dentro de un bloque Match.
type IncludeDeSSHD struct {
	Patron string
	Dentro bool
}

// AbiertaEnMatch dice si un fichero de configuracion de sshd tiene, dentro de un bloque Match, esa directiva con algo que no sea
// "no". Un bloque llega hasta el siguiente Match o el final del fichero; "Match all" vale para todos y cuenta igual. `dentro`, si el fichero se
// incluye desde un bloque. Devuelve tambien sus Include, que quien lee los ficheros tiene que seguir.
func AbiertaEnMatch(texto, directiva string, dentro bool) (bool, []IncludeDeSSHD) {
	var includes []IncludeDeSSHD
	for _, linea := range strings.Split(texto, "\n") {
		campos := strings.Fields(strings.Replace(linea, "=", " ", 1))
		if len(campos) < 2 || strings.HasPrefix(campos[0], "#") {
			continue
		}
		clave := strings.ToLower(campos[0])
		// Los nombres de antes de OpenSSH 8.7, que siguen valiendo.
		if clave == "challengeresponseauthentication" || clave == "skeyauthentication" {
			clave = "kbdinteractiveauthentication"
		}
		switch clave {
		case "match":
			dentro = true
		case "include":
			for _, p := range campos[1:] {
				includes = append(includes, IncludeDeSSHD{Patron: strings.Trim(p, "\""), Dentro: dentro})
			}
		case directiva:
			if dentro && !strings.EqualFold(strings.Trim(campos[1], "\""), "no") {
				return true, nil
			}
		}
	}
	return false, includes
}
