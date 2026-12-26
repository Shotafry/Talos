package push

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type ca struct {
	cert  *x509.Certificate
	llave *ecdsa.PrivateKey
	pem   []byte
}

func nuevaCA(t *testing.T) *ca {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, p, p, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	return &ca{c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (a *ca) emitir(t *testing.T, uso x509.ExtKeyUsage) (certPEM, keyPEM []byte, par tls.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), ExtKeyUsage: []x509.ExtKeyUsage{uso}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, p, a.cert, &k.PublicKey, a.llave)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	par, _ = tls.X509KeyPair(certPEM, keyPEM)
	return
}

func portero(t *testing.T, a *ca, servidorCA *ca, vistas *int) *httptest.Server {
	_, _, par := servidorCA.emitir(t, x509.ExtKeyUsageServerAuth)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) > 0 {
			*vistas++
		}
		w.WriteHeader(204)
	}))
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{par}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestPushPorElCarrilPresentaElCertificadoYSoloSeFiaDeLaAutoridad(t *testing.T) {
	a, otra := nuevaCA(t), nuevaCA(t)
	cp, kp, _ := a.emitir(t, x509.ExtKeyUsageClientAuth)
	dir := t.TempDir()
	cert := filepath.Join(dir, "agent.pem")
	_ = os.WriteFile(cert, append(cp, kp...), 0o600)
	caf := filepath.Join(dir, "autoridad.pem")
	_ = os.WriteFile(caf, a.pem, 0o644)
	t.Setenv(VariableCertificado, cert)
	t.Setenv(VariableAutoridad, caf)

	vistas := 0
	buena := portero(t, a, a, &vistas)
	if err := Send(buena.URL, "argosagt_x", []byte("{}")); err != nil || vistas != 1 {
		t.Fatalf("err=%v vistas=%d", err, vistas)
	}
	impostor := portero(t, a, otra, &vistas)
	if err := Send(impostor.URL, "argosagt_x", []byte("{}")); err == nil {
		t.Fatal("Talos empujo a un servidor que no firma la autoridad de Argos")
	}
}

func TestPushConSoloUnaDeLasDosVariablesFalla(t *testing.T) {
	t.Setenv(VariableCertificado, "/x")
	t.Setenv(VariableAutoridad, "")
	if err := Send("https://127.0.0.1:1", "argosagt_x", []byte("{}")); err == nil {
		t.Fatal("se acepto media configuracion del carril")
	}
}

func TestPushSinVariablesEsElDeSiempre(t *testing.T) {
	t.Setenv(VariableCertificado, "")
	t.Setenv(VariableAutoridad, "")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer s.Close()
	if err := Send(s.URL, "argosagt_x", []byte("{}")); err != nil {
		t.Fatal(err)
	}
}
