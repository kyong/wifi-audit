# AGENTS.md — WifiAudit

## プロジェクト概要

**WifiAudit** は、WiFi接続の不安定な原因を診断・記録するツールです。
最終的にはGUIアプリとして配布することを目指し、段階的に機能を拡張します。

### ゴール

- WiFi接続の問題（遅延・パケロス・信号低下・DNS障害）を定量的に可視化する
- ログを保存し、問題が起きたタイミングを後から分析できるようにする
- Nintendo Switchなどのゲーム機が切断される原因を特定できる診断機能を持つ
- 最終的にはデスクトップ（macOS / Windows / Linux）とモバイル（iOS / Android）に対応する

---

## 技術スタック方針

### 言語・フレームワーク（決定済み）

**Rust** を採用する。

| 選定理由 |
|----------|
| ネットワークI/O・パケット処理が高速で省メモリ |
| `tokio` による非同期ランタイムでバックグラウンド計測に最適 |
| Phase 2 で **Tauri v2** を使いデスクトップGUIにシームレスに移行できる |
| クロスコンパイルにより macOS / Windows / Linux バイナリを生成可能 |
| 型安全性・メモリ安全性により長期運用で信頼性が高い |

**方針：**
- Phase 1（CLI）は **Rust** で実装する（`clap` でCLI、`tokio` で非同期処理）
- Phase 2（GUI化）は **Tauri v2** でデスクトップアプリ化する
- Phase 3（モバイル）は Tauri v2 のモバイル対応、または Flutter + Rust FFI を検討する

### 対応プラットフォーム

- **Phase 1**: macOS / Linux（CLIベース）
- **Phase 2**: macOS / Windows / Linux（GUIアプリ）
- **Phase 3**: iOS / Android（モバイルアプリ）

---

## ディレクトリ構成（推奨）

```
wifi-audit/
├── AGENTS.md            # このファイル
├── README.md
├── Cargo.toml           # Rustプロジェクト設定
├── docs/                # 仕様・設計ドキュメント
├── src/
│   ├── main.rs          # CLIエントリポイント
│   ├── lib.rs           # ライブラリルート
│   ├── ping.rs          # Ping監視モジュール
│   ├── rssi.rs          # WiFi信号強度取得モジュール
│   ├── dns.rs           # DNSルックアップ計測モジュール
│   ├── reporter.rs      # ログ・レポート出力モジュール
│   ├── switch.rs        # Switch切断診断モード
│   └── platform/        # OS依存コード（抽象化レイヤー）
│       ├── mod.rs
│       ├── macos.rs
│       ├── windows.rs
│       └── linux.rs
├── logs/                # 計測ログ出力先（gitignore対象）
├── reports/             # 生成レポート出力先（gitignore対象）
├── tests/               # 統合テスト
└── scripts/             # ビルド・配布用スクリプト
```

---

## 機能仕様

### Phase 1（CLI）

#### 1. Ping監視（遅延・パケロス）

- 指定ホスト（デフォルト: `8.8.8.8`, `1.1.1.1`）へ定期的にPingを送信する
- 計測項目: RTT（ms）、パケロス率（%）、ジッター（ms）
- 異常検知閾値（設定可能）:
  - RTT > 100ms → 警告
  - RTT > 300ms → 異常
  - パケロス > 1% → 異常
- Nintendo Switch向けに任天堂サーバー（`eshop.nintendo.net` 等）へのPingも計測できること

#### 2. WiFi信号強度（RSSI）取得

- 現在接続中のWiFiのRSSI（dBm）を取得する
- OS別の取得方法:
  - macOS: `airport` コマンド または Core WLAN API
  - Windows: `netsh wlan show interfaces`
  - Linux: `iwconfig` または `iw dev`
- 品質の目安:
  - -50dBm 以上 → 良好
  - -70dBm ～ -50dBm → 普通
  - -70dBm 以下 → 不安定

#### 3. DNSルックアップ遅延

- 複数のDNSサーバーへの応答速度を計測する
  - デフォルト対象: `8.8.8.8`, `1.1.1.1`, `192.168.x.x`（ローカルルーター）
- 計測項目: 応答時間（ms）、タイムアウト有無
- ゲーム機で問題になりやすいため、Nintendo/PlayStation/Xbox のDNS解決も確認できること

#### 4. ログ保存・レポート出力

- 計測結果はタイムスタンプ付きでCSVに保存する
- レポートはMarkdownまたはHTML形式で出力する
- ログファイル名: `wifiaudit_YYYYMMDD_HHMMSS.csv`
- 異常発生時はログ内でフラグを立てる（`WARN` / `ERROR` カラム）

#### 5. Switch切断診断モード（`--switch-mode`）

- Nintendo Switch の切断原因として頻出する以下を集中的に診断する:
  - ゲームサーバーへのping安定性（MTU問題も考慮）
  - パケロスの瞬間的な発生
  - RSSIの急落
  - DNS解決の失敗・遅延
- 結果を「切断リスクスコア」として0〜100で表示する
- 想定コマンド: `wifiaudit --switch-mode --duration 30`

---

## コーディング規約

### 共通

- モジュールは**単一責任**で設計する（Ping計測・RSSI取得・DNS計測は必ず分離）
- OS依存のコードは必ず**抽象化レイヤー**を挟み、コアロジックをOSに依存させない
- すべての計測関数は**タイムアウト処理**を必ず実装する
- ログ・print文は使わず、構造化ロギング（`tracing` クレート）を使用する

### Rust（Phase 1）

- エディション: **Rust 2021**（最低 rustc 1.75 以上）
- フォーマッタ: `rustfmt`
- リンター: `clippy`（`#![deny(clippy::all)]`）
- テスト: 標準の `#[test]` + 統合テストは `tests/` ディレクトリ
- 依存管理: `cargo`
- 主要クレート:
  - `tokio` — 非同期ランタイム
  - `clap` — CLI引数パース
  - `surge-ping` または `pnet` — Ping送信
  - `trust-dns-resolver` — DNS計測
  - `csv` — CSV出力
  - `chrono` — タイムスタンプ
  - `tracing` — 構造化ロギング

### 将来的なGUI（Phase 2〜）

- UIロジックとビジネスロジックは必ず分離する
- 計測はバックグラウンドスレッド/非同期で行い、UIをブロックしない
- 設定値はすべてファイル（JSON / TOML）で永続化できること

---

## 計測の注意事項

- RSSI取得はOSにより**管理者権限**が必要な場合がある（特にLinux）
- Pingの生ソケット利用も**管理者権限**が必要なため、権限がない場合は`subprocess`で`ping`コマンドを呼ぶフォールバックを実装する
- モバイル（iOS）ではRSSI取得がサンドボックスにより制限される可能性がある → 設計時に考慮すること

---

## 開発フェーズ

| フェーズ | 内容 | ステータス |
|----------|------|----------|
| Phase 1 | CLI版（Ping / RSSI / DNS / ログ / Switchモード） | 🚧 開発中 |
| Phase 2 | GUIアプリ化（デスクトップ対応） | 📋 計画中 |
| Phase 3 | モバイル対応（iOS / Android） | 📋 計画中 |
| Phase 4 | レポートの可視化・グラフ表示 | 💡 アイデア |

---

## コントリビューション

- ブランチ戦略: `main` / `develop` / `feature/*`
- コミットメッセージ: [Conventional Commits](https://www.conventionalcommits.org/) に準拠
  - 例: `feat: add switch-mode diagnostic`, `fix: rssi fallback on Linux`
- PRを出す前に `pytest` が全件パスすること

---

## 今後の検討事項（TODO）

- [ ] 言語・フレームワークの最終決定
- [ ] モバイルでのRSSI取得可能範囲の調査
- [ ] Switchの切断リスクスコアのアルゴリズム設計
- [ ] レポートのフォーマット仕様策定（CSV / Markdown / HTML）
- [ ] 配布方法の検討（Homebrew / winget / App Store / Google Play）