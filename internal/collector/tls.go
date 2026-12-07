
package collector

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

func loadCACertPool(caCertPath string) (*x509.CertPool, error) {
	if caCertPath == "" {
		return nil, errors.New("ca certificate path is empty")
	}

	caPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to append CA certificate to pool")
	}

	return pool, nil
}

func loadServerCertificate(certPath, keyPath string) (tls.Certificate, error) {
	if certPath == "" || keyPath == "" {
		return tls.Certificate{}, errors.New("server certificate or key path is empty")
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to load server key pair: %w", err)
	}

	return cert, nil
}

// NewServerTLSConfig يجهز إعدادات TLS 1.3 مع تفعيل التحقق المتبادل من شهادة العميل (mTLS)
func NewServerTLSConfig(certPath, keyPath, caCertPath string) (*tls.Config, error) {
	serverCert, err := loadServerCertificate(certPath, keyPath)
	if err != nil {
		return nil, err
	}

	caPool, err := loadCACertPool(caCertPath)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}
