package main

import (
	"flag"
	"log"
	"net/http"
	"path/filepath"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	dataDir := flag.String("data", "./data", "data directory")
	name := flag.String("name", "RinOS Software Repository",
		"server display name")
	baseURL := flag.String("base-url", "https://repo.os.rin.vc",
		"public base URL of this server (display and info API)")
	flag.Parse()

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		log.Fatal(err)
	}
	store, err := OpenStore(absData)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	rootKey, err := LoadOrCreateRootKey(filepath.Join(absData, "keys"))
	if err != nil {
		log.Fatalf("root key: %v", err)
	}
	srv := &Server{store: store, rootKey: rootKey, dataDir: absData,
		name: *name, baseURL: *baseURL}
	// Rebuild the catalog on startup so a fresh validity window is served
	// even after the previous catalog expired (7-day RPR limit).
	if len(store.snapshot().Packages) > 0 {
		if err := srv.rebuildCatalog(); err != nil {
			log.Printf("catalog rebuild on startup: %v", err)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.handleHome)
	mux.HandleFunc("/setup", srv.handleSetup)
	mux.HandleFunc("/login", srv.handleLogin)
	mux.HandleFunc("/logout", srv.handleLogout)
	mux.HandleFunc("/admin", srv.handleAdmin)
	mux.HandleFunc("/admin/upload", srv.handleUpload)
	mux.HandleFunc("/admin/packages/delete", srv.handleDeletePackage)
	mux.HandleFunc("/admin/users", srv.handleUsers)
	mux.HandleFunc("/admin/users/delete", srv.handleUserDelete)
	mux.HandleFunc("/admin/users/password", srv.handleUserPassword)
	mux.HandleFunc("/admin/publishers", srv.handlePublishers)
	mux.HandleFunc("/admin/publishers/delete", srv.handlePublisherDelete)
	mux.HandleFunc("/catalogs/", srv.handleCatalogFile)
	mux.HandleFunc("/root-key.der", srv.handleRootKey)
	mux.HandleFunc("/api/v1/info", srv.handleInfo)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	log.Printf("%s listening on %s (base %s)", *name, *addr, *baseURL)
	log.Printf("repository id: %s", store.snapshot().RepositoryID)
	log.Printf("root key fingerprint (SHA-256): %s", rootKey.Fingerprint())
	log.Fatal(http.ListenAndServe(*addr, mux))
}
