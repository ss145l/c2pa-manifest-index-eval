# メインネットでの実験

本研究の索引のコントラクト3つ（`ManifestIndex`、`ManifestIndexLog`、`ManifestCommit`）を Ethereum メインネットに配置し、実際の C2PA マニフェストを登録・移動し、公開 RPC から読み出して回収します。誰でも、配置したアドレスを Etherscan で確かめ、`retrieve.py` で同じ回収をやり直せます。

## 何をするか

| 手順 | 内容 | 記録 |
|:--|:--|:--|
| 1 配置 | 3つのコントラクトを配置し、チェーン上のコードが `artifacts/` と同じかを確かめる | `run/deployments.json` |
| 2 登録 | 8枚の試料を3つのコントラクトに登録する（保存先 v1） | `run/txs.jsonl`、`run/entries/` |
| 3 更新 | 8枚の保存先を v2 に移す（版番号2） | 同上 |
| 4 送金 | 先回りを試す口座（攻撃者）に、手数料分のETHを送る | 同上 |
| 5 先回り | 被害者の登録が待ち行列にある間に、攻撃者が同じキーを登録しようとする（19回） | `run/race.jsonl` |
| 読み出し | 6か所の公開 RPC で、状態証明とイベントログを読み、期待どおりの項目かを確かめる | `results/mainnet_index/` |
| 回収 | 埋め込みを消した画像から、索引を引いてマニフェストを回収し、C2PA の検証を通す | `results/mainnet_index/retrieve.json` |

各手順のあと、その手順の取引を含むブロックが確定するまで待ち、確定を観測した時刻を `run/finality.jsonl` に記録します。

先回りは、次の3通りです。どちらの口座もこの実験のための自分の口座なので、他人の取引には影響しません。

- `index_high`：ソフトバインディングの値をキーとする `ManifestIndex` で、攻撃者が被害者の10倍の優先手数料を付ける（被害者の送信の0.5秒後に6回、3秒後に6回）
- `index_low`：攻撃者の優先手数料を被害者の0.2倍にする（対照、4回）
- `commit`：自己証明型のキーの `ManifestCommit` で、攻撃者が被害者と同じ salt を使う（3回）

## 試料

`samples/` の画像は `make_samples.py` が描いたもので、第三者の画像は含みません。マニフェストは c2pa-python で試験用の証明書（`../e2e/`）を使って署名しました。保存先の URL はチェーン上に残るため、`samples/` は作り直さないでください（作り直すと署名の時刻が変わり、ハッシュが変わります）。

## 実行の手順（Windows の PowerShell）

1. このリポジトリを GitHub に上げ、`samples/v1/sample01.c2pa` などがブラウザで開けることを確かめる。`kit.py` は、URL が開けて中身のハッシュが合わない限り登録しない。
2. `config.json` の `raw_base` の `USERNAME` を、自分の GitHub のユーザー名にする。
3. 準備（最初の1回）

   ```powershell
   cd mainnet
   python -m venv .venv
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\.venv\Scripts\Activate.ps1
   pip install -r ..\requirements-mainnet.txt
   ```

4. 研究用の口座を作る。パスワードを2回聞かれる。`registrant`（登録者）と `attacker`（攻撃者）のアドレスが表示される。

   ```powershell
   python kit.py setup
   ```

   鍵は `keys/` にパスワードで暗号化して保存される。`keys/` とパスワードは誰にも渡さず、GitHub にも上げない。パスワードを忘れると口座の ETH は取り出せない。

5. 取引所で ETH を買い、`registrant` のアドレスに送る（目安 0.008 ETH 以上。取引所の送付手数料は別）。`attacker` には送らない（手順4で自動で送る）。
6. 残高と見込みの費用を確かめる。

   ```powershell
   python kit.py status
   ```

7. 実行する。パスワードを聞かれ、見込みの費用が表示されるので、`yes` と打つ。全体で1時間半から2時間かかる。その間はPCをスリープさせず、ネットにつないでおく。途中で止まったら、同じコマンドをもう一度実行すれば、終わった手順を飛ばして続きから進む。

   ```powershell
   python kit.py run
   ```

8. ソースコードを Etherscan で公開する。etherscan.io で無料のアカウントを作り、API キーを作ってから、次を実行する（キーは画面に表示されず、保存もされない）。

   ```powershell
   python kit.py verify
   ```

9. `run/` フォルダを GitHub に上げる（`keys/` は上げない）。

## 安全のための決まり

- 取引を送る前に、見込みの費用を表示して `yes` を求める。
- 基本手数料が `config.json` の `max_fee_gwei`（0.5 gwei）を超えていれば、送らずに止まる。
- 配置したコードが `artifacts/` と違えば止まる。
- 登録する URL が開けない、または中身のハッシュが違えば止まる。

## 読み出しと回収（誰でも実行できる。鍵もETHも要らない）

```bash
pip install -r ../requirements.txt
python3 retrieve.py --all --deployments run/deployments.json
python3 observe_index.py --run run --duration 3600 --every 300 --gap 2 --out ../results/mainnet_index
```

読み出しでは、二つ以上の RPC が確定済みと報告した最も新しいブロックを選び、その状態ルートを二つ以上の RPC が同じ値で返したときだけ、状態証明をその状態ルートに対して確かめます。公開 RPC は短い間に多く問い合わせると断るため、`--gap` で問い合わせの間を空けます。

## 2026年12月31日の実行の記録

| 項目 | 値 |
|:--|:--|
| ManifestIndex | `0x55691316638f7e761539f9293BFc7301b526Af48`（ブロック26,744,690） |
| ManifestIndexLog | `0x5Fd2d085daaAD79c7553599e04d60E6844174a26`（ブロック26,744,691） |
| ManifestCommit | `0x83442B55Eccc6a6d73d438dbd9243EEac36584D1`（ブロック26,744,692） |
| 登録者（被害者）の口座 | `0x8A38Ff9773AD37B9b0d6aCCd29c7A6B8a47Dc732` |
| 攻撃者の口座 | `0xc0d403a05B6866e763F09063aF0421b4603199dF` |
| 期間 | 2026年12月31日2時45分〜6時8分（日本時間）、ブロック26,744,690〜26,745,694 |
| 実行した環境 | 筆者のPC（Surface Laptop Go 2、Windows）、自宅のWi-Fi。PCの時計は実行の前にインターネットの時刻に合わせた |
| 取引 | 91件（配置3、登録24、更新24、送金2、先回りの試行38）。手数料の合計0.003185 ETH |
| 読み出しと回収 | 同じ日の6時39分〜7時41分に、クラウド上の計算環境から実行（回収は確定ブロック26,745,773、読み出しは26,745,835〜26,746,090）。`results/mainnet_index/` |

三つのコントラクトは Etherscan でソースコードの検証を受けています（Verified）。例えば `https://etherscan.io/address/0x55691316638f7e761539f9293BFc7301b526Af48` で、ソースコードと取引を確かめられます。全ての取引のハッシュは `run/txs.jsonl` にあります。

`kit.py` の手数料の上限の確かめ方は、実行の途中で直しました。直す前は「基本手数料＋優先手数料」を上限と比べていたため、攻撃者の取引（優先手数料0.5 gwei）の前で止まりました。直した後は、基本手数料を上限と比べ、最大手数料を「基本手数料×2＋優先手数料」とします。直す前の版は取引を送る前に止まっただけで、記録には影響しません。直した後の版では、攻撃者の口座の残高が足りないときに 0.001 ETH を足す送金（`top up attacker`）も加えました。

`results/mainnet_index/trial1/` は、読み出しの測定の最初の試行です。一つの RPC が遅れた確定ブロックを返し、それを選んだために他の RPC が状態証明を出せなかったため、2回で止め、ブロックの選び方を上のように直してから測り直しました。
