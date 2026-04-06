# WifiAudit 📡

WiFi接続の不安定な原因を診断・記録するCLIツール。

## 機能

- **Ping 監視** — RTT、パケロス率、ジッターを計測
- **WiFi 信号強度 (RSSI)** — 接続中のWiFiのRSSI (dBm) を取得・評価
- **DNS ルックアップ計測** — 複数DNSサーバーへの応答速度をベンチマーク
- **ログ保存** — CSV形式で計測結果をタイムスタンプ付きで保存
- **レポート生成** — Markdown / HTML形式でレポートを自動生成
- **Switch 切断診断モード** — Nintendo Switch の切断原因を集中的に診断し、リスクスコア (0-100) を算出。根本原因 (ルーター/AP/ISP/DNS) を特定
- **MTU Path Discovery** — MTUの最適値を自動検出

## インストール

```bash
git clone https://github.com/your-username/wifi-audit.git
cd wifi-audit
cargo build --release
```

## 使い方

```bash
# WiFi信号強度を確認
./target/release/wifiaudit rssi

# 統合監視（60秒間）
./target/release/wifiaudit -d 60 monitor

# Nintendo Switch 切断診断（30秒間）
sudo ./target/release/wifiaudit -d 30 switch-mode

# DNS ベンチマーク（ゲーム機ドメイン含む）
./target/release/wifiaudit dns --game
```

Note: `-d` 等のグローバルオプションはサブコマンドの **前** に指定してください。
