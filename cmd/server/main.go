package main

import (
	"Cryptography/internal/server"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

func run() error {
	address := flag.String("addr", "127.0.0.1:8080", "адрес сервера")
	directory := flag.String("data", ".local/server", "каталог данных")
	cert := flag.String("tls-cert", "", "сертификат TLS в PEM")
	key := flag.String("tls-key", "", "закрытый ключ TLS в PEM")
	flag.Parse()
	host, _, err := net.SplitHostPort(*address)
	if err != nil {
		return err
	}
	if (*cert == "") != (*key == "") {
		return fmt.Errorf("укажите оба параметра TLS")
	}
	if *cert == "" && !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("для сетевого адреса требуется TLS")
	}
	if err = os.MkdirAll(*directory, 0700); err != nil {
		return err
	}
	root, err := os.OpenRoot(*directory)
	if err != nil {
		return err
	}
	defer root.Close()
	handler, err := server.New(root)
	if err != nil {
		return err
	}
	httpServer := &http.Server{
		Addr: *address, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute,
	}
	log.Printf("Сервер слушает %s", *address)
	if *cert != "" {
		return httpServer.ListenAndServeTLS(*cert, *key)
	}
	return httpServer.ListenAndServe()
}

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
