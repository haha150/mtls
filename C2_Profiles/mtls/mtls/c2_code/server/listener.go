package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	mythicConfig "github.com/MythicMeta/MythicContainer/config"
	"github.com/MythicMeta/MythicContainer/logging"
)

var debugLog *log.Logger

func init() {
	f, err := os.OpenFile("/tmp/mtls_debug.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		debugLog = log.New(os.Stderr, "[MTLS] ", log.LstdFlags)
	} else {
		debugLog = log.New(f, "[MTLS] ", log.LstdFlags)
	}
}

// Message framing: [4-byte big-endian length][payload]
const maxMessageSize = 10 * 1024 * 1024 // 10 MB max message

func StartListener(configInstance instanceConfig) {
	// Ensure CA exists
	if err := ensureCA(configInstance.ClientCAPath); err != nil {
		logging.LogFatalError(err, "Failed to ensure CA certificate")
	}
	// Ensure server cert exists
	if err := ensureServerCert(configInstance); err != nil {
		logging.LogFatalError(err, "Failed to ensure server certificate")
	}
	// Load server certificate
	serverCert, err := tls.LoadX509KeyPair(configInstance.ServerCertPath, configInstance.ServerKeyPath)
	if err != nil {
		logging.LogFatalError(err, "Failed to load server certificate/key")
	}
	// Load client CA for verification
	clientCACert, err := os.ReadFile(configInstance.ClientCAPath)
	if err != nil {
		logging.LogFatalError(err, "Failed to read client CA certificate")
	}
	clientCAPool := x509.NewCertPool()
	if !clientCAPool.AppendCertsFromPEM(clientCACert) {
		logging.LogFatalError(fmt.Errorf("failed to parse CA cert"), "Invalid CA certificate")
	}
	// Configure mTLS
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAPool,
		MinVersion:   tls.VersionTLS12,
	}
	address := fmt.Sprintf("%s:%d", configInstance.BindIP, configInstance.Port)
	if configInstance.BindIP == "" {
		address = fmt.Sprintf("0.0.0.0:%d", configInstance.Port)
	}
	listener, err := tls.Listen("tcp", address, tlsConfig)
	if err != nil {
		logging.LogFatalError(err, "Failed to start mTLS listener")
	}
	// Start internal cert API (for builder auto-generation)
	go startCertAPI(configInstance)
	logging.LogInfo("mTLS raw socket listener started", "address", address)
	debugLog.Printf("mTLS listener started on %s", address)
	for {
		conn, err := listener.Accept()
		if err != nil {
			logging.LogError(err, "Failed to accept connection")
			debugLog.Printf("Accept error: %v", err)
			continue
		}
		debugLog.Printf("New connection from %s", conn.RemoteAddr())
		go handleConnection(conn, configInstance)
	}
}

func handleConnection(conn net.Conn, configInstance instanceConfig) {
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		logging.LogError(fmt.Errorf("not a TLS connection"), "Connection rejected")
		return
	}
	// Complete TLS handshake
	debugLog.Printf("Starting TLS handshake with %s", conn.RemoteAddr())
	if err := tlsConn.Handshake(); err != nil {
		logging.LogError(err, "TLS handshake failed")
		debugLog.Printf("TLS handshake FAILED with %s: %v", conn.RemoteAddr(), err)
		return
	}
	state := tlsConn.ConnectionState()
	clientCN := "unknown"
	if len(state.PeerCertificates) > 0 {
		clientCN = state.PeerCertificates[0].Subject.CommonName
	}
	debugLog.Printf("TLS handshake OK: remote=%s CN=%s", conn.RemoteAddr(), clientCN)
	// Keep connection open for message exchange (like Sliver)
	for {
		// Read length-prefixed message from agent
		debugLog.Printf("Waiting for message from %s...", clientCN)
		agentMessage, err := readMessage(tlsConn)
		if err != nil {
			if err != io.EOF {
				logging.LogError(err, "Failed to read agent message")
				debugLog.Printf("Read error from %s: %v", clientCN, err)
			} else {
				debugLog.Printf("EOF from %s (client disconnected)", clientCN)
			}
			return
		}
		debugLog.Printf("Received %d bytes from %s, first 80: %q", len(agentMessage), clientCN, string(agentMessage[:min(80, len(agentMessage))]))
		// Forward to Mythic via HTTP POST to /agent_message
		debugLog.Printf("Forwarding to Mythic...")
		mythicResponse, err := forwardToMythic(agentMessage)
		if err != nil {
			logging.LogError(err, "Failed to forward message to Mythic")
			debugLog.Printf("Forward FAILED: %v", err)
			return
		}
		debugLog.Printf("Mythic responded with %d bytes, first 80: %q", len(mythicResponse), string(mythicResponse[:min(80, len(mythicResponse))]))
		// Send length-prefixed response back to agent
		if err := writeMessage(tlsConn, mythicResponse); err != nil {
			logging.LogError(err, "Failed to write response to agent")
			return
		}
	}
}

// readMessage reads a length-prefixed message: [4-byte big-endian length][payload]
func readMessage(conn net.Conn) ([]byte, error) {
	// Read 4-byte length header
	lengthBuf := make([]byte, 4)
	if _, err := io.ReadFull(conn, lengthBuf); err != nil {
		return nil, err
	}
	msgLen := binary.BigEndian.Uint32(lengthBuf)
	if msgLen == 0 {
		return nil, fmt.Errorf("received zero-length message")
	}
	if msgLen > maxMessageSize {
		return nil, fmt.Errorf("message too large: %d bytes", msgLen)
	}
	// Read the payload
	payload := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// writeMessage sends a length-prefixed message: [4-byte big-endian length][payload]
func writeMessage(conn net.Conn, data []byte) error {
	lengthBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lengthBuf, uint32(len(data)))
	// Write length + payload
	if _, err := conn.Write(lengthBuf); err != nil {
		return err
	}
	if _, err := conn.Write(data); err != nil {
		return err
	}
	return nil
}

// forwardToMythic sends agent bytes to Mythic's /agent_message endpoint and returns the response
func forwardToMythic(agentMessage []byte) ([]byte, error) {
	// Use MYTHIC_ADDRESS env var directly (set by Mythic in all C2 containers)
	mythicURL := os.Getenv("MYTHIC_ADDRESS")
	if mythicURL == "" {
		// Fallback to constructing from config
		mythicURL = fmt.Sprintf("http://%s:%d/agent_message",
			mythicConfig.MythicConfig.MythicServerHost,
			mythicConfig.MythicConfig.MythicServerPort)
	}
	logging.LogInfo("Forwarding to Mythic", "url", mythicURL, "size", len(agentMessage))
	req, err := http.NewRequest("POST", mythicURL, bytes.NewReader(agentMessage))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("mythic", "mtls")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send to Mythic: %v", err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read Mythic response: %v", err)
	}
	if resp.StatusCode != 200 {
		bodyPreview := string(responseBody[:min(500, len(responseBody))])
		debugLog.Printf("Mythic returned HTTP %d, URL=%s, body: %s", resp.StatusCode, mythicURL, bodyPreview)
		logging.LogError(nil, "Mythic returned non-200",
			"status", resp.StatusCode,
			"body_preview", bodyPreview)
		return nil, fmt.Errorf("Mythic returned HTTP %d", resp.StatusCode)
	}
	return responseBody, nil
}

// ============================================================
// Certificate generation for mTLS
// ============================================================

func ensureCA(caPath string) error {
	caKeyPath := caPath + ".key"
	if fileExists(caPath) && fileExists(caKeyPath) {
		return nil
	}
	logging.LogInfo("[*] Generating CA certificate for mTLS client verification...")
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate CA key: %v", err)
	}
	serialNumber, err := generateSerialNumber()
	if err != nil {
		return err
	}
	caTemplate := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Mythic mTLS CA"},
			CommonName:   "Mythic mTLS Certificate Authority",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("failed to create CA certificate: %v", err)
	}
	certOut, err := os.Create(caPath)
	if err != nil {
		return fmt.Errorf("failed to create CA cert file: %v", err)
	}
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: caDER}); err != nil {
		certOut.Close()
		return err
	}
	certOut.Close()
	keyOut, err := os.OpenFile(caKeyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("failed to create CA key file: %v", err)
	}
	marshaledKey, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		keyOut.Close()
		return fmt.Errorf("failed to marshal CA key: %v", err)
	}
	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: marshaledKey}); err != nil {
		keyOut.Close()
		return err
	}
	keyOut.Close()
	logging.LogInfo("[+] Successfully generated CA certificate", "path", caPath)
	return nil
}

func ensureServerCert(configInstance instanceConfig) error {
	if fileExists(configInstance.ServerCertPath) && fileExists(configInstance.ServerKeyPath) {
		return nil
	}
	logging.LogInfo("[*] Generating server certificate signed by CA...")
	caCertPEM, err := os.ReadFile(configInstance.ClientCAPath)
	if err != nil {
		return fmt.Errorf("failed to read CA cert: %v", err)
	}
	caKeyPEM, err := os.ReadFile(configInstance.ClientCAPath + ".key")
	if err != nil {
		return fmt.Errorf("failed to read CA key: %v", err)
	}
	caCertBlock, _ := pem.Decode(caCertPEM)
	if caCertBlock == nil {
		return fmt.Errorf("failed to decode CA cert PEM")
	}
	caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse CA cert: %v", err)
	}
	caKeyBlock, _ := pem.Decode(caKeyPEM)
	if caKeyBlock == nil {
		return fmt.Errorf("failed to decode CA key PEM")
	}
	caKey, err := x509.ParseECPrivateKey(caKeyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse CA key: %v", err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate server key: %v", err)
	}
	serialNumber, err := generateSerialNumber()
	if err != nil {
		return err
	}
	serverTemplate := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Mythic mTLS Server"},
			CommonName:   "Mythic mTLS Server",
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("0.0.0.0")},
		DNSNames:              []string{"localhost"},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, &serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("failed to create server certificate: %v", err)
	}
	certOut, err := os.Create(configInstance.ServerCertPath)
	if err != nil {
		return fmt.Errorf("failed to create server cert file: %v", err)
	}
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: serverDER}); err != nil {
		certOut.Close()
		return err
	}
	certOut.Close()
	keyOut, err := os.OpenFile(configInstance.ServerKeyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("failed to create server key file: %v", err)
	}
	marshaledKey, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		keyOut.Close()
		return fmt.Errorf("failed to marshal server key: %v", err)
	}
	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: marshaledKey}); err != nil {
		keyOut.Close()
		return err
	}
	keyOut.Close()
	logging.LogInfo("[+] Successfully generated server certificate signed by CA")
	return nil
}

func generateSerialNumber() (*big.Int, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %v", err)
	}
	return serialNumber, nil
}

// ============================================================
// Internal Cert API (for builder auto-generation)
// Listens on port 8444 (internal Docker network only)
// ============================================================

func startCertAPI(configInstance instanceConfig) {
	mux := http.NewServeMux()

	// GET /ca — returns the CA certificate PEM
	mux.HandleFunc("/ca", func(w http.ResponseWriter, r *http.Request) {
		caCertPEM, err := os.ReadFile(configInstance.ClientCAPath)
		if err != nil {
			http.Error(w, "CA cert not found", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(caCertPEM)
	})

	// POST /sign — signs a CSR and returns a client certificate PEM
	mux.HandleFunc("/sign", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		csrPEM, err := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err != nil {
			http.Error(w, "Failed to read CSR", http.StatusBadRequest)
			return
		}
		csrBlock, _ := pem.Decode(csrPEM)
		if csrBlock == nil {
			http.Error(w, "Invalid PEM", http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
		if err != nil {
			http.Error(w, fmt.Sprintf("Invalid CSR: %v", err), http.StatusBadRequest)
			return
		}
		// Load CA
		caCertPEM, err := os.ReadFile(configInstance.ClientCAPath)
		if err != nil {
			http.Error(w, "CA cert not found", http.StatusInternalServerError)
			return
		}
		caKeyPEM, err := os.ReadFile(configInstance.ClientCAPath + ".key")
		if err != nil {
			http.Error(w, "CA key not found", http.StatusInternalServerError)
			return
		}
		caCertBlock, _ := pem.Decode(caCertPEM)
		caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
		if err != nil {
			http.Error(w, "Failed to parse CA cert", http.StatusInternalServerError)
			return
		}
		caKeyBlock, _ := pem.Decode(caKeyPEM)
		caKey, err := x509.ParseECPrivateKey(caKeyBlock.Bytes)
		if err != nil {
			http.Error(w, "Failed to parse CA key", http.StatusInternalServerError)
			return
		}
		serialNumber, err := generateSerialNumber()
		if err != nil {
			http.Error(w, "Failed to generate serial", http.StatusInternalServerError)
			return
		}
		clientTemplate := x509.Certificate{
			SerialNumber: serialNumber,
			Subject:      csr.Subject,
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		clientDER, err := x509.CreateCertificate(rand.Reader, &clientTemplate, caCert, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, fmt.Sprintf("Failed to sign: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
		debugLog.Printf("Signed client cert for CN=%s", csr.Subject.CommonName)
	})

	certAPIAddr := "0.0.0.0:8444"
	logging.LogInfo("Starting internal cert API", "address", certAPIAddr)
	debugLog.Printf("Cert API listening on %s", certAPIAddr)
	if err := http.ListenAndServe(certAPIAddr, mux); err != nil {
		logging.LogError(err, "Cert API failed")
	}
}
