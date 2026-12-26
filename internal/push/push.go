// Package push envia el informe de Talos a Argos (modo nativo). Impuro (red).
// Anti-C2: Talos EMPUJA; Argos nunca abre conexion ni ordena. El token de agente
// (argosagt_...) autentica el push contra POST /api/agents/hardening.
package push

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Variables con las que el argonauta pasa a Talos el material del carril propio de Argos (2.0.0): la RUTA
// del fichero con el certificado y la llave del equipo, y la RUTA de la autoridad de Argos. Con ellas Talos
// empuja con TLS 1.3 mutuo y se fia solo de esa autoridad; sin ellas, como siempre.
const (
	VariableCertificado = "TALOS_CLIENT_CERT"
	VariableAutoridad   = "TALOS_CA"
)

func clienteHTTP() (*http.Client, error) {
	cert, ca := os.Getenv(VariableCertificado), os.Getenv(VariableAutoridad)
	if cert == "" && ca == "" {
		return &http.Client{Timeout: 30 * time.Second}, nil
	}
	if cert == "" || ca == "" {
		return nil, errors.New("el carril propio de Argos pide las dos variables, TALOS_CLIENT_CERT y TALOS_CA")
	}
	par, err := tls.LoadX509KeyPair(cert, cert)
	if err != nil {
		return nil, fmt.Errorf("certificado del equipo: %w", err)
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return nil, fmt.Errorf("autoridad de Argos: %w", err)
	}
	raices := x509.NewCertPool()
	if !raices.AppendCertsFromPEM(pem) {
		return nil, errors.New("la autoridad de Argos no trae ningun certificado legible")
	}
	// Solo la autoridad de Argos: las raices del sistema no entran. Sin redirecciones: el informe lleva
	// la credencial y el carril no redirige.
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{par}, RootCAs: raices}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// Send envia el contrato JSON a POST <server>/api/agents/hardening con el token de agente.
func Send(server, token string, payload []byte) error {
	if server == "" || token == "" {
		return fmt.Errorf("push requiere --server y --token (o env TALOS_SERVER/TALOS_TOKEN)")
	}
	url := strings.TrimRight(server, "/") + "/api/agents/hardening"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	c, err := clienteHTTP()
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2000))
		return fmt.Errorf("Argos respondio %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}
