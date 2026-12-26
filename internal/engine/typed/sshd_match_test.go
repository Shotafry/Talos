package typed

import "testing"

func TestAbiertaEnMatch(t *testing.T) {
	casos := map[string]bool{
		"PermitRootLogin no\n": false,
		"PermitRootLogin no\nMatch Address 10.0.0.0/8\n  PermitRootLogin yes\n":              true,
		"PermitRootLogin no\nMatch User root\n  PermitRootLogin=prohibit-password\n":         true,
		"PermitRootLogin no\nMatch Group sftp\n  ForceCommand internal-sftp\n":               false,
		"PermitRootLogin yes\nMatch User x\n  # PermitRootLogin yes\n  PermitRootLogin no\n": false,
	}
	for texto, esperado := range casos {
		if abierta, _ := AbiertaEnMatch(texto, "permitrootlogin", false); abierta != esperado {
			t.Errorf("%q: se esperaba %v", texto, esperado)
		}
	}
}

func TestMatchConNombresAntiguosEIncludes(t *testing.T) {
	if si, _ := AbiertaEnMatch("Match User deploy\n  ChallengeResponseAuthentication yes\n", "kbdinteractiveauthentication", false); !si {
		t.Error("el nombre antiguo de la directiva no se reconoce")
	}
	_, inc := AbiertaEnMatch("Include /etc/ssh/extra/*.conf\nMatch User x\n  Include dentro.conf\n", "passwordauthentication", false)
	if len(inc) != 2 || inc[0] != (IncludeDeSSHD{"/etc/ssh/extra/*.conf", false}) || inc[1] != (IncludeDeSSHD{"dentro.conf", true}) {
		t.Errorf("includes: %+v", inc)
	}
	if si, _ := AbiertaEnMatch("PasswordAuthentication yes\n", "passwordauthentication", true); !si {
		t.Error("incluido desde un bloque Match, vale para ese bloque")
	}
}
