package main

import (
	"html/template"
	"net/http"
)

const pageStyle = `
:root { color-scheme: light; }
body { font-family: "Hiragino Sans", "Noto Sans JP", sans-serif; margin: 0;
  background: #eaf6fd; color: #173a52; }
header { background: #7ec3ea; color: #fff; padding: 14px 22px;
  display: flex; justify-content: space-between; align-items: center; }
header .title { font-size: 20px; font-weight: 700; }
header a { color: #fff; margin-left: 14px; }
main { max-width: 960px; margin: 24px auto; padding: 0 16px 40px; }
.card { background: #fff; border-radius: 12px; padding: 18px 22px;
  box-shadow: 0 2px 8px rgba(60,120,160,.15); margin-bottom: 18px; }
h1 { font-size: 22px; } h2 { font-size: 17px; color: #2b6ea6; }
table { border-collapse: collapse; width: 100%; }
th, td { border-bottom: 1px solid #d7ecf8; padding: 7px 8px; text-align: left;
  font-size: 14px; word-break: break-all; }
input, select { padding: 8px; border: 1px solid #a9d2ec; border-radius: 6px;
  margin: 4px 0 10px; width: 100%; box-sizing: border-box; }
button, .btn { background: #2b8fd6; color: #fff; border: 0; border-radius: 6px;
  padding: 9px 16px; cursor: pointer; font-size: 14px; text-decoration: none;
  display: inline-block; }
button.danger { background: #d65a5a; }
button.small { padding: 4px 10px; font-size: 12px; }
.error { background: #fdecec; border: 1px solid #e5a3a3; color: #8c2f2f;
  border-radius: 8px; padding: 10px 14px; margin-bottom: 14px; }
.notice { background: #e8f7e8; border: 1px solid #a3d5a3; color: #2f6b2f;
  border-radius: 8px; padding: 10px 14px; margin-bottom: 14px; }
code { background: #eef7fd; padding: 1px 5px; border-radius: 4px; }
.mono { font-family: monospace; font-size: 12px; }
label { font-size: 13px; font-weight: 600; }
`

const layoutSrc = `<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title><style>` + pageStyle + `</style></head>
<body>
<header><div class="title">{{.Info.ServerName}}</div>
<div>{{if .User}}<span>{{.User}} ({{.Role}})</span>
<a href="/admin">管理</a>{{if .IsAdmin}}<a href="/admin/users">ユーザー</a><a href="/admin/publishers">発行者キー</a>{{end}}
<form method="post" action="/logout" style="display:inline">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button class="small" type="submit">ログアウト</button></form>
{{else}}<a href="/login">ログイン</a>{{end}}</div></header>
<main>
{{if .Error}}<div class="error">{{.Error}}</div>{{end}}
{{if .Notice}}<div class="notice">{{.Notice}}</div>{{end}}
{{template "body" .}}
</main></body></html>`

var bodySrc = map[string]string{
	"home": `<div class="card"><h1>{{.Info.ServerName}}</h1>
<p>RinOS公式パッケージリポジトリです。RinOSのパッケージマネージャー
（AppManager / rinpkg）から利用できます。</p>
<table>
<tr><th>カタログURL</th><td class="mono">{{.Info.BaseURL}}{{.Info.CatalogPath}}</td></tr>
<tr><th>リポジトリID</th><td class="mono">{{.Info.RepositoryID}}</td></tr>
<tr><th>ルートキー指紋 (SHA-256)</th><td class="mono">{{.Info.RootKeyID}}</td></tr>
<tr><th>ルート公開鍵</th><td><a href="/root-key.der">root-key.der をダウンロード</a></td></tr>
<tr><th>カタログ sequence</th><td>{{.Info.Sequence}}</td></tr>
<tr><th>公開パッケージ数</th><td>{{.Info.PackageCount}}</td></tr>
</table></div>
<div class="card"><h2>RinOSへの追加方法</h2>
<p>このリポジトリはOS標準のRPRカタログ形式で配信しています。RinOS側では
<code>rinpkg repo add</code> でカタログURLとルートキー指紋を指定して追加できます。
同じ形式であれば、サードパーティが運用するリポジトリサーバーも同じ手順で
ユーザーが追加できます（署名検証とsequenceフロアはOS側で常に行われます）。</p>
</div>
{{if .Pkgs}}<div class="card"><h2>公開中のパッケージ</h2>
<table><tr><th>ID</th><th>バージョン</th><th>サイズ</th><th>発行者</th></tr>
{{range .Pkgs}}<tr><td>{{.Name}}</td><td>{{.Version}}</td><td>{{.Size}}</td>
<td class="mono">{{.PublisherID}}</td></tr>{{end}}</table></div>{{end}}`,

	"setup": `<div class="card"><h1>初期セットアップ</h1>
<p>管理者アカウントを作成します。この画面はユーザーが1人もいない
初回アクセス時のみ表示されます。</p>
<form method="post" action="/setup">
<label>管理者ユーザー名</label><input name="username" required>
<label>パスワード（8文字以上）</label><input name="password" type="password" required>
<button type="submit">管理者を作成</button></form></div>`,

	"login": `<div class="card"><h1>ログイン</h1>
<form method="post" action="/login">
<label>ユーザー名</label><input name="username" required>
<label>パスワード</label><input name="password" type="password" required>
<button type="submit">ログイン</button></form></div>`,

	"admin": `<div class="card"><h2>パッケージのアップロード</h2>
<p>署名済み <code>.rpk</code>（本番署名 v4 / 発行者署名 v3 / 署名 v2）のみ
受け付けます。署名は登録済み発行者キー（未登録の場合はルートキー）で検証され、
検証を通ったものだけがカタログに公開されます。</p>
<form method="post" action="/admin/upload" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="file" name="package" accept=".rpk,.rinpkg" required>
<button type="submit">アップロードして公開</button></form></div>
<div class="card"><h2>公開中のパッケージ（{{len .Pkgs}}）</h2>
<table><tr><th>ID</th><th>名前</th><th>バージョン</th><th>種別</th><th>サイズ</th>
<th>SHA-256</th><th>登録者</th>{{if .IsAdmin}}<th></th>{{end}}</tr>
{{range .Pkgs}}<tr><td>{{.Name}}</td><td>{{.DisplayName}}</td><td>{{.Version}}</td>
<td>{{.PackageType}}</td><td>{{.Size}}</td><td class="mono">{{.SHA256}}</td>
<td>{{.UploadedBy}}</td>{{if $.IsAdmin}}<td>
<form method="post" action="/admin/packages/delete"
 onsubmit="return confirm('このパッケージを取り下げますか？')">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="name" value="{{.Name}}">
<input type="hidden" name="version" value="{{.Version}}">
<button class="danger small" type="submit">取下げ</button></form></td>{{end}}</tr>
{{end}}</table>
<p>カタログ sequence: {{.Info.Sequence}} ／
<a href="/catalogs/stable.rpr">stable.rpr</a> ／
<a href="/root-key.der">ルート公開鍵</a></p></div>`,

	"users": `<div class="card"><h2>ユーザーを追加</h2>
<form method="post" action="/admin/users">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>ユーザー名</label><input name="username" required>
<label>パスワード（8文字以上）</label><input name="password" type="password" required>
<label>ロール</label><select name="role">
<option value="publisher">publisher（アップロード可）</option>
<option value="admin">admin（全権限）</option></select>
<button type="submit">追加</button></form></div>
<div class="card"><h2>ユーザー一覧</h2>
<table><tr><th>ユーザー名</th><th>ロール</th><th>作成日時</th><th></th></tr>
{{range .Users}}<tr><td>{{.Name}}</td><td>{{.Role}}</td><td>{{.CreatedAt}}</td>
<td><form method="post" action="/admin/users/password" style="display:inline">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="username" value="{{.Name}}">
<input name="password" type="password" placeholder="新しいパスワード" required
 style="width:160px;display:inline">
<button class="small" type="submit">パスワード変更</button></form>
<form method="post" action="/admin/users/delete" style="display:inline"
 onsubmit="return confirm('このユーザーを削除しますか？')">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="username" value="{{.Name}}">
<button class="danger small" type="submit">削除</button></form></td></tr>{{end}}
</table></div>`,

	"publishers": `<div class="card"><h2>発行者キーを登録</h2>
<p>パッケージ署名の検証に使う発行者の公開鍵（PKCS#1 DER形式）を登録します。
キーIDはDERのSHA-256で、パッケージのRDS1エンベロープと照合されます。
未登録の発行者のパッケージは、ルートキーで署名されている場合のみ受け付けます。</p>
<form method="post" action="/admin/publishers" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>表示名</label><input name="name" required>
<label>公開鍵DERファイル</label><input type="file" name="key" required>
<button type="submit">登録</button></form></div>
<div class="card"><h2>登録済み発行者キー</h2>
<table><tr><th>名前</th><th>キーID (SHA-256)</th><th></th></tr>
{{range .Pubs}}<tr><td>{{.Name}}</td><td class="mono">{{.KeyID}}</td>
<td><form method="post" action="/admin/publishers/delete"
 onsubmit="return confirm('このキーを削除しますか？')">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="key_id" value="{{.KeyID}}">
<button class="danger small" type="submit">削除</button></form></td></tr>{{end}}
</table></div>`,
}

var pages = map[string]*template.Template{}

func init() {
	for name, body := range bodySrc {
		src := layoutSrc
		t := template.Must(template.New(name).Parse(src))
		template.Must(t.New("body").Parse(body))
		pages[name] = t
	}
}

type pageData struct {
	Title   string
	User    string
	Role    string
	CSRF    string
	Error   string
	Notice  string
	Info    *serverInfo
	Pkgs    []PackageRecord
	Users   []User
	Pubs    []PublisherKey
	IsAdmin bool
}

type serverInfo struct {
	ServerName   string
	BaseURL      string
	RepositoryID string
	RootKeyID    string
	CatalogPath  string
	Sequence     uint64
	PackageCount int
}

func render(w http.ResponseWriter, body string, data pageData) {
	data.Title = data.Info.ServerName
	t, ok := pages[body]
	if !ok {
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.Execute(w, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}
