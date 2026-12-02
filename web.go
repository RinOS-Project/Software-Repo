package main

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type Server struct {
	store   *Store
	rootKey *RootKey
	dataDir string
	name    string
	baseURL string
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9._+\-]{1,63}$`)

func (s *Server) info() *serverInfo {
	st := s.store.snapshot()
	return &serverInfo{
		ServerName:   s.name,
		BaseURL:      s.baseURL,
		RepositoryID: st.RepositoryID,
		RootKeyID:    s.rootKey.Fingerprint(),
		CatalogPath:  "/catalogs/stable.rpr",
		Sequence:     st.Sequence,
		PackageCount: len(st.Packages),
	}
}

func (s *Server) page(r *http.Request, body string) pageData {
	data := pageData{Info: s.info()}
	if sess, ok := s.currentSession(r); ok {
		data.User = sess.User
		data.Role = sess.Role
		data.CSRF = sess.CSRF
		data.IsAdmin = sess.Role == "admin"
	}
	return data
}

func (s *Server) currentSession(r *http.Request) (*Session, bool) {
	cookie, err := r.Cookie("rin_repo_session")
	if err != nil {
		return nil, false
	}
	return s.store.session(cookie.Value)
}

func (s *Server) requireLogin(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	sess, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return nil, false
	}
	return sess, true
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	sess, ok := s.requireLogin(w, r)
	if !ok {
		return nil, false
	}
	if sess.Role != "admin" {
		http.Error(w, "admin only", http.StatusForbidden)
		return nil, false
	}
	return sess, true
}

func checkCSRF(w http.ResponseWriter, r *http.Request, sess *Session) bool {
	if r.FormValue("csrf") != sess.CSRF {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: "rin_repo_session", Value: token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: 24 * 60 * 60,
	})
}

// ---------- public pages ----------

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if s.store.userCount() == 0 {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	data := s.page(r, "home")
	data.Pkgs = s.store.snapshot().Packages
	render(w, "home", data)
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	st := s.store.snapshot()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"name":            s.name,
		"repository_id":   st.RepositoryID,
		"root_key_sha256": s.rootKey.Fingerprint(),
		"catalog_url":     strings.TrimSuffix(s.baseURL, "/") + "/catalogs/stable.rpr",
		"catalog_path":    "/catalogs/stable.rpr",
		"sequence":        st.Sequence,
		"package_count":   len(st.Packages),
		"format":          "signed catalog",
	})
}

func (s *Server) handleRootKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=root-key.der")
	_, _ = w.Write(s.rootKey.DER)
}

func (s *Server) handleCatalogFile(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/catalogs/")
	if rel == "" || strings.Contains(rel, "..") || strings.Contains(rel, "\\") {
		http.NotFound(w, r)
		return
	}
	full := filepath.Join(s.dataDir, "catalogs", rel)
	if _, err := os.Stat(full); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFile(w, r, full)
}

// ---------- setup / auth ----------

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if s.store.userCount() > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	data := s.page(r, "setup")
	if r.Method == http.MethodPost {
		username := strings.TrimSpace(r.FormValue("username"))
		password := r.FormValue("password")
		if !namePattern.MatchString(username) || len(password) < 8 {
			data.Error = "ユーザー名は英数字等1〜63文字、パスワードは8文字以上で入力してください。"
			render(w, "setup", data)
			return
		}
		hash, err := hashPassword(password)
		if err != nil {
			data.Error = "内部エラーが発生しました。"
			render(w, "setup", data)
			return
		}
		err = s.store.withState(func(st *State) error {
			if len(st.Users) > 0 {
				return fmt.Errorf("already initialized")
			}
			st.Users = append(st.Users, User{Name: username, PassHash: hash,
				Role: "admin", CreatedAt: time.Now()})
			return nil
		})
		if err != nil {
			data.Error = "すでに初期化されています。"
			render(w, "setup", data)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	render(w, "setup", data)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.store.userCount() == 0 {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	data := s.page(r, "login")
	if r.Method == http.MethodPost {
		user, ok := s.store.findUser(strings.TrimSpace(r.FormValue("username")))
		if !ok || !checkPassword(user.PassHash, r.FormValue("password")) {
			data.Error = "ユーザー名またはパスワードが違います。"
			render(w, "login", data)
			return
		}
		token, _, err := s.store.newSession(user)
		if err != nil {
			data.Error = "内部エラーが発生しました。"
			render(w, "login", data)
			return
		}
		s.setSessionCookie(w, token)
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	render(w, "login", data)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("rin_repo_session"); err == nil {
		s.store.dropSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "rin_repo_session", Value: "",
		Path: "/", MaxAge: -1, HttpOnly: true})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---------- admin: packages ----------

func catalogEntries(pkgs []PackageRecord) ([]CatalogEntry, error) {
	entries := make([]CatalogEntry, 0, len(pkgs))
	for _, p := range pkgs {
		sha, err := hex.DecodeString(p.SHA256)
		if err != nil || len(sha) != 32 {
			return nil, fmt.Errorf("package %s has a bad digest", p.Name)
		}
		pub, err := hex.DecodeString(p.PublisherID)
		if err != nil || len(pub) != 32 {
			return nil, fmt.Errorf("package %s has a bad publisher id", p.Name)
		}
		var deps [][]byte
		for _, d := range p.Dependencies {
			raw, err := base64.StdEncoding.DecodeString(d)
			if err != nil {
				return nil, err
			}
			deps = append(deps, raw)
		}
		var e CatalogEntry
		e.Name = p.Name
		e.Version = p.Version
		e.Path = "packages/" + p.FileName
		e.Size = uint64(p.Size)
		copy(e.SHA256[:], sha)
		copy(e.PublisherID[:], pub)
		e.PublisherGeneration = p.PublisherGeneration
		e.Dependencies = deps
		e.PackageType = p.PackageType
		entries = append(entries, e)
	}
	return entries, nil
}

func (s *Server) rebuildCatalog() error {
	st := s.store.snapshot()
	if len(st.Packages) == 0 {
		// An empty catalog cannot be built (RPR requires >= 1 entry);
		// remove the published catalog instead.
		_ = os.Remove(filepath.Join(s.dataDir, "catalogs", "stable.rpr"))
		return s.store.withState(func(state *State) error { return nil })
	}
	entries, err := catalogEntries(st.Packages)
	if err != nil {
		return err
	}
	_, err = PublishCatalog(s.dataDir, s.store, s.rootKey, entries, time.Now())
	return err
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireLogin(w, r); !ok {
		return
	}
	data := s.page(r, "admin")
	data.Pkgs = s.store.snapshot().Packages
	data.Notice = r.URL.Query().Get("notice")
	data.Error = r.URL.Query().Get("error")
	render(w, "admin", data)
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireLogin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, "upload too large or malformed", http.StatusBadRequest)
		return
	}
	if !checkCSRF(w, r, sess) {
		return
	}
	file, _, err := r.FormFile("package")
	if err != nil {
		http.Error(w, "package file is required", http.StatusBadRequest)
		return
	}
	defer file.Close()
	image, err := io.ReadAll(io.LimitReader(file, (256+16)<<20))
	if err != nil {
		http.Error(w, "cannot read upload", http.StatusBadRequest)
		return
	}
	st := s.store.snapshot()
	publishers := map[string][]byte{}
	for _, p := range st.Publishers {
		der, err := base64.StdEncoding.DecodeString(p.DER)
		if err == nil {
			publishers[p.KeyID] = der
		}
	}
	info, err := ParseRpk(image, s.rootKey.DER, publishers)
	if err != nil {
		http.Redirect(w, r, "/admin?error="+err.Error(), http.StatusSeeOther)
		return
	}
	fileName := info.PackageID + "-" + info.Version + ".rpk"
	pkgDir := filepath.Join(s.dataDir, "packages")
	// Catalog artifacts are resolved relative to /catalogs/, so the files
	// live under catalogs/packages/ on disk.
	pkgDir = filepath.Join(s.dataDir, "catalogs", "packages")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(filepath.Join(pkgDir, fileName), image, 0o644); err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	var deps []string
	for _, d := range info.Dependencies {
		deps = append(deps, base64.StdEncoding.EncodeToString(d))
	}
	record := PackageRecord{
		Name: info.PackageID, Version: info.Version, DisplayName: info.DisplayName,
		FileName: fileName, Size: int64(len(image)),
		SHA256:              hex.EncodeToString(info.FileSHA256[:]),
		PublisherID:         hex.EncodeToString(info.PublisherID[:]),
		PublisherGeneration: info.PublisherGeneration,
		PackageType:         info.PackageType,
		Dependencies:        deps,
		UploadedBy:          sess.User, UploadedAt: time.Now(),
	}
	err = s.store.withState(func(state *State) error {
		for i, p := range state.Packages {
			if p.Name == record.Name && p.Version == record.Version {
				state.Packages[i] = record
				return nil
			}
		}
		state.Packages = append(state.Packages, record)
		return nil
	})
	if err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	if err := s.rebuildCatalog(); err != nil {
		http.Redirect(w, r, "/admin?error=catalog: "+err.Error(), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin?notice=公開しました: "+record.Name+" "+record.Version,
		http.StatusSeeOther)
}

func (s *Server) handleDeletePackage(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !checkCSRF(w, r, sess) {
		return
	}
	name, version := r.FormValue("name"), r.FormValue("version")
	var removed *PackageRecord
	err := s.store.withState(func(state *State) error {
		kept := state.Packages[:0]
		for _, p := range state.Packages {
			if p.Name == name && p.Version == version {
				cp := p
				removed = &cp
				continue
			}
			kept = append(kept, p)
		}
		state.Packages = kept
		return nil
	})
	if err != nil || removed == nil {
		http.Redirect(w, r, "/admin?error=パッケージが見つかりません", http.StatusSeeOther)
		return
	}
	_ = os.Remove(filepath.Join(s.dataDir, "catalogs", "packages", removed.FileName))
	if err := s.rebuildCatalog(); err != nil {
		http.Redirect(w, r, "/admin?error=catalog: "+err.Error(), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin?notice=取り下げました: "+name+" "+version,
		http.StatusSeeOther)
}

// ---------- admin: users ----------

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		if !checkCSRF(w, r, sess) {
			return
		}
		username := strings.TrimSpace(r.FormValue("username"))
		password := r.FormValue("password")
		role := r.FormValue("role")
		data := s.page(r, "users")
		if !namePattern.MatchString(username) || len(password) < 8 ||
			(role != "admin" && role != "publisher") {
			data.Error = "入力が不正です（ユーザー名は英数字等、パスワードは8文字以上）。"
			data.Users = s.store.snapshot().Users
			render(w, "users", data)
			return
		}
		hash, err := hashPassword(password)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		err = s.store.withState(func(st *State) error {
			for _, u := range st.Users {
				if u.Name == username {
					return fmt.Errorf("user exists")
				}
			}
			st.Users = append(st.Users, User{Name: username, PassHash: hash,
				Role: role, CreatedAt: time.Now()})
			return nil
		})
		if err != nil {
			data.Error = "そのユーザーは既に存在します。"
			data.Users = s.store.snapshot().Users
			render(w, "users", data)
			return
		}
		http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
		return
	}
	data := s.page(r, "users")
	data.Users = s.store.snapshot().Users
	render(w, "users", data)
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !checkCSRF(w, r, sess) {
		return
	}
	username := r.FormValue("username")
	if username == sess.User {
		http.Error(w, "cannot delete yourself", http.StatusBadRequest)
		return
	}
	_ = s.store.withState(func(st *State) error {
		admins := 0
		for _, u := range st.Users {
			if u.Role == "admin" {
				admins++
			}
		}
		kept := st.Users[:0]
		for _, u := range st.Users {
			if u.Name == username {
				if u.Role == "admin" && admins <= 1 {
					return fmt.Errorf("last admin")
				}
				continue
			}
			kept = append(kept, u)
		}
		st.Users = kept
		return nil
	})
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

func (s *Server) handleUserPassword(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !checkCSRF(w, r, sess) {
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")
	if len(password) < 8 {
		http.Error(w, "password too short", http.StatusBadRequest)
		return
	}
	hash, err := hashPassword(password)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = s.store.withState(func(st *State) error {
		for i, u := range st.Users {
			if u.Name == username {
				st.Users[i].PassHash = hash
			}
		}
		return nil
	})
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

// ---------- admin: publisher keys ----------

func (s *Server) handlePublishers(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, "bad upload", http.StatusBadRequest)
			return
		}
		if !checkCSRF(w, r, sess) {
			return
		}
		name := strings.TrimSpace(r.FormValue("name"))
		file, _, err := r.FormFile("key")
		if err != nil || name == "" {
			http.Error(w, "name and key file are required", http.StatusBadRequest)
			return
		}
		defer file.Close()
		der, err := io.ReadAll(io.LimitReader(file, 1<<20))
		if err != nil {
			http.Error(w, "cannot read key", http.StatusBadRequest)
			return
		}
		if _, err := parseAnyRSAPublicKey(der); err != nil {
			http.Error(w, "key is not a valid RSA public key DER", http.StatusBadRequest)
			return
		}
		keyID := hex.EncodeToString(func() []byte { h := sha256.Sum256(der); return h[:] }())
		_ = s.store.withState(func(st *State) error {
			for _, p := range st.Publishers {
				if p.KeyID == keyID {
					return fmt.Errorf("duplicate")
				}
			}
			st.Publishers = append(st.Publishers, PublisherKey{
				KeyID: keyID, Name: name,
				DER: base64.StdEncoding.EncodeToString(der)})
			return nil
		})
		http.Redirect(w, r, "/admin/publishers", http.StatusSeeOther)
		return
	}
	data := s.page(r, "publishers")
	data.Pubs = s.store.snapshot().Publishers
	render(w, "publishers", data)
}

func (s *Server) handlePublisherDelete(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !checkCSRF(w, r, sess) {
		return
	}
	keyID := r.FormValue("key_id")
	_ = s.store.withState(func(st *State) error {
		kept := st.Publishers[:0]
		for _, p := range st.Publishers {
			if p.KeyID != keyID {
				kept = append(kept, p)
			}
		}
		st.Publishers = kept
		return nil
	})
	http.Redirect(w, r, "/admin/publishers", http.StatusSeeOther)
}

func parseAnyRSAPublicKey(der []byte) (*rsa.PublicKey, error) {
	if pub, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return pub, nil
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA key")
	}
	return pub, nil
}
