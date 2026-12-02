# RinOS Software Repository Server

RinOSのパッケージマネージャー（AppManager / rinpkg）向け公式リポジトリサーバーです。
`https://repo.os.rin.vc` で運用します。

OS-Coreの仕様（`docs/architecture/rin-package-repository-v1.md`、
`docs/architecture/rin-package-manager-v1.md`）に沿って、署名付き
RPR2カタログと `.rpk` パッケージをHTTPS配信します。

## 仕様への対応

- カタログは **RPR2** 形式（128+8バイトヘッダ、384バイトエントリ、
  128バイト依存レコード、ページ毎SHA-256）。OS-Core同梱の
  `scripts/rinpkg_publish.py` と同じバイト形式で生成し、
  `scripts/rinpkg.py` の検証を通過することを確認済みです。
- 署名はルートRSAキーによる **RDS1** エンベロープ（RSA-PKCS#1 v1.5 / SHA-256）。
  ルートキーの同一性は PKCS#1 DER の SHA-256（＝OS側にプロビジョニングする指紋）です。
- カタログの `sequence` は公開のたびに単調増加し、古いカタログは
  `catalogs/stable.rpr.history/` に残します。有効期限は仕様上限の7日で、
  起動時に再生成して鮮度を保ちます。
- アップロードされた `.rpk` は、OS-Coreの `rinpkg_build.py` と同じ検査
  （ヘッダCRC32、エントリ毎CRC32、レイアウト、RDS1署名検証）を通過した
  ものだけを公開します。未署名パッケージは受け付けません。
  署名検証は管理画面で登録した発行者キーで行い、未登録の場合は
  ルートキーで署名されたパッケージのみ受け付けます。
- 配信パスはOS側の解決規則に合わせています：
  - カタログ: `GET /catalogs/stable.rpr`
  - パッケージ: `GET /catalogs/packages/<id>-<version>.rpk`
    （カタログのあるディレクトリからの相対解決）

## サードパーティリポジトリについて

このサーバーが配信する形式はOS標準のRPR形式そのものです。ユーザーは
RinOS側で `rinpkg repo add`（カタログURL＋ルートキー指紋）を使えば、
第三者が運用する互換サーバーも同じ手順で追加できます。署名検証と
sequenceフロア（巻き戻し・すり替え拒否）はOS側で常に行われます。

## 管理機能（Web）

- 初回アクセス時に `/setup` へ誘導され、管理者アカウントを作成します
  （ユーザーが1人もいない場合のみ表示）。
- 管理者はユーザーの追加・削除・パスワード変更ができます。
  ロールは `admin`（全権限）と `publisher`（アップロードのみ）の2種です。
- 発行者キー（PKCS#1 DER）の登録・削除ができます。
- パッケージのアップロード（検証→公開）と取り下げができます。

## 起動

```sh
go build -o rin-repo-server .
./rin-repo-server -addr :8080 -data ./data -base-url https://repo.os.rin.vc
```

前面にTLS終端（リバースプロキシ等）を置いてHTTPSで公開してください。
OS側はHTTPS必須です。

主なエンドポイント:

| パス | 説明 |
| --- | --- |
| `/` | 公開情報（カタログURL、指紋、追加方法） |
| `/catalogs/stable.rpr` | 署名済みカタログ |
| `/catalogs/packages/<file>` | パッケージ本体 |
| `/root-key.der` | ルート公開鍵（PKCS#1 DER） |
| `/api/v1/info` | 機械可読なサーバー情報 |
| `/admin` | 管理画面（要ログイン） |

## データ配置

`-data` 以下に `state.json`（ユーザー・公開物メタデータ）、
`keys/root-key.pem`（秘密鍵、0600）、`catalogs/`（カタログと実ファイル）を
保存します。秘密鍵とデータディレクトリはバックアップとアクセス制限を
必ず行ってください。
