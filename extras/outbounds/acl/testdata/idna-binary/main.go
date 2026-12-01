package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	client "github.com/apernet/hysteria/core/v2/client"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	dir := os.Args[3]
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(err)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	must(os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	must(os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600))
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	must(err)
	addr := udp.LocalAddr().String()
	udp.Close()
	raw, err := os.ReadFile(os.Args[2])
	must(err)
	var doc map[string]any
	must(json.Unmarshal(raw, &doc))
	doc["listen"] = addr
	doc["tls"] = map[string]any{"cert": certPath, "key": keyPath}
	doc["auth"] = map[string]any{"type": "password", "password": "fixture"}
	doc["resolver"] = map[string]any{"type": "udp", "udp": map[string]any{"addr": "127.0.0.1:9", "timeout": "100ms"}}
	config, err := json.Marshal(doc)
	must(err)
	path := filepath.Join(dir, "server.json")
	must(os.WriteFile(path, config, 0600))
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	logPath := filepath.Join(dir, "server.log")
	log, err := os.Create(logPath)
	must(err)
	defer log.Close()
	cmd := exec.CommandContext(ctx, os.Args[1], "server", "--disable-update-check", "--config", path)
	cmd.Stdout = log
	cmd.Stderr = log
	must(cmd.Start())
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	for n := 0; n < 200; n++ {
		b, _ := os.ReadFile(logPath)
		if strings.Contains(string(b), "server up and running") {
			break
		}
		if n == 199 {
			panic(string(b))
		}
		time.Sleep(25 * time.Millisecond)
	}
	serverAddr, err := net.ResolveUDPAddr("udp", addr)
	must(err)
	c, _, err := client.NewClient(&client.Config{ServerAddr: serverAddr, Auth: "fixture", TLSConfig: client.TLSConfig{InsecureSkipVerify: true, ServerName: "localhost"}})
	must(err)
	defer c.Close()
	port := echo.Addr().(*net.TCPAddr).Port
	for _, host := range []string{"пример.рф", "xn--e1afmkfd.xn--p1ai", "пример.xn--p1ai", "ПРИМЕР.РФ.", "пример。рф。", "bu\u0308cher.example", "xn--bcher-kva.example", "ｅｘａｍｐｌｅ.com", "ＥＸＡＭＰＬＥ。ＣＯＭ"} {
		conn, err := c.TCP(net.JoinHostPort(host, fmt.Sprint(port)))
		must(err)
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = conn.Write([]byte("fixture"))
		must(err)
		b := make([]byte, 7)
		_, err = io.ReadFull(conn, b)
		must(err)
		conn.Close()
		if string(b) != "fixture" {
			panic("wrong TCP result")
		}
	}
	conn, err := c.TCP(net.JoinHostPort("пример.рф.evil", fmt.Sprint(port)))
	if err == nil {
		conn.SetDeadline(time.Now().Add(time.Second))
		conn.Write([]byte("fixture"))
		b := make([]byte, 7)
		_, err = io.ReadFull(conn, b)
		conn.Close()
		if err == nil {
			panic("suffix boundary escaped")
		}
	}
	fmt.Println("Hysteria native IDNA: 9 TCP tunnels passed, outside suffix rejected")
}
