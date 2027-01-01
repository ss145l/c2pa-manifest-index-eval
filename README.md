# C2PAマニフェストの索引：Ethereumと署名付き複製HTTP索引の比較

卒業論文「分散型コンテンツメタデータ管理の有効性の検証 ―分散型台帳が実用上の優位性を持つ条件―」（佐藤 玲愛、2026年度、指導教員 藤村 考）の実装と実験結果です。論文の表と図は、このリポジトリのコードと `results/` のデータから得たものです。

Code and data for a bachelor's thesis comparing a C2PA manifest index on Ethereum with a signed, replicated HTTP index (TUF-style) that has registrant signatures and a local cache.

## 論文の表・図との対応

| 論文 | コード | 結果 |
|:--|:--|:--|
| 表4.1 基礎実験（理論値と測定値） | `py/baseline.py` | `results/baseline.json` |
| 表4.2、図4.1 公平な条件での比較 | `py/fair.py` | `results/fair.csv`、`results/fair_time.csv` |
| 表4.3 攻撃者の力をそろえた比較 | `py/fair_honest.py` | `results/fair_honest.csv` |
| 表4.4 登録の横取りと先回り | `py/squat.py` | `results/squat.csv`、`results/squat_summary.json` |
| 表4.5 索引から検証までを通した横取り | `py/squat_e2e.py` | `results/squat_e2e.csv`、`results/squat_e2e.json` |
| 表4.6 ガス | `py/gas.py` | `results/gas.csv` |
| 表4.7 メインネットでの確認 | `py/mainnet_observe.py`、`py/mainnet_summary.py`、`py/fork_check.py` | `results/mainnet_24h/`、`results/mainnet/`、`results/fork_check.*` |
| 表4.8、表4.9 メインネットに配置した索引（登録・更新、横取り） | `mainnet/kit.py` | `mainnet/run/` |
| 表4.10、4.5.4項 公開RPCからの読み出しと回収 | `mainnet/observe_index.py`、`mainnet/retrieve.py` | `results/mainnet_index/` |
| 図5.1 障害の相関と誤回収 | `e2e/run_corr.py` | `results/corr*.csv`、`results/corr_meta.json` |
| 表5.1 動画ごとの結果 | `e2e/video_ci.py` | `results/video_ci.csv` |
| 第5章 透かしによる照合 | `e2e/wm_experiment.py` | `results/wm_matching*.csv` |
| 図3.1、図4.1、図5.1 | `tools/make_figs.py` | `figures/` |

主なモジュールは次のとおりです。

- `contracts/src/ManifestIndex.sol`：Ethereum索引（先着登録。状態に保存する版と、イベントログに出す版）
- `contracts/src/ManifestCommit.sol`：登録者のアドレスとsaltから作る自己証明型のキーの索引
- `py/eth_index.py`：Ethereumからの読み出しと、状態証明（eth_getProof）のMerkle Patricia木での検証
- `py/http_index.py`：複製HTTP索引（運営者がsnapshotとtimestampにEd25519で署名する、TUFに相当する形）
- `py/signed_entry.py`：登録者の署名（EIP-191）を付けた項目と、その検証
- `py/world.py`：マニフェスト、保存先、回収の流れ（索引から対応付けまで）
- `e2e/build_dataset.py`：実画像にc2pa-pythonで実際のC2PAマニフェストを付け、試料を作る
- `e2e/run_e2e.py`：照合から対応付けまでの5段を実際に回す通し実験

## 必要なもの

- Python 3.13（3.11以上で動きます）と `pip install -r requirements.txt`
- Foundry 1.5.1（anvil、forge）。Solidity 0.8.28
- 通し実験の試料：BSDS500と動画（下の「データの入手」）。リポジトリには含めていません
- メインネットでの読み出しと回収：インターネットへの接続（鍵もETHも要りません）。索引の配置にはETHが要ります（`mainnet/README.md`）

Windowsでは、以下の `python3` を `python` に読み替えてください。

## 再現の手順

各実験は乱数の種を固定しており、処理時間を除いて同じ表が得られます。

```bash
# 1. コントラクトのテスト
cd contracts
forge install foundry-rs/forge-std@v1.17.0
forge test -vv                         # 17 passed

# 2. 開発用チェーンでの実験（ガスの測定は、別の端末で anvil --port 8545 を起動しておく）
cd ../py
python3 gas.py
python3 chain_run.py                   # ポート8546のanvilを自分で起動・停止する
python3 experiment.py E1,E2,E3 2000
python3 analyze.py
python3 boundary.py
python3 chain_run_p.py                 # ポート8547
python3 fair.py 4000
python3 fair_honest.py 4000

# 3. 通し実験の試料と追加評価（第5章）
cd ../e2e
python3 build_dataset.py --bsds <BSDS500>/BSDS500/data/images --video <vtest.avi> --out data
python3 build_dataset.py --bsds <BSDS500>/BSDS500/data/images --video <vtest.avi> <dudek.webm> <david.webm> <faceocc2.webm> --out data2
python3 run_e2e.py --reps 50           # ポート8549
python3 run_corr.py --reps 50
python3 video_ci.py
python3 wm_experiment.py --data data2 --out wm_matching2.csv

# 4. 登録の横取りと基礎実験
cd ../py
python3 squat.py                       # ポート8550
python3 squat_e2e.py                   # ポート8551
python3 baseline.py

# 5. メインネットでの確認（外部への接続が要る）
python3 fork_check.py --fork-url https://rpc.flashbots.net
python3 mainnet_observe.py --duration 86400 --poll 12 --proof-every 600 --out ../results/mainnet_24h
python3 mainnet_summary.py ../results/mainnet_24h

# 6. 論文の図
cd .. && python3 tools/make_figs.py figures
```

`chain_run.py` などは、PATH上の `anvil`（なければ `~/.foundry/bin/anvil`）を使います。

## データの入手

試料の画像と動画は、各配布元の条件に従って各自で入手してください。このリポジトリには含めていません。

- BSDS500（論文の文献[27]）：https://github.com/BIDS/BSDS500 。訓練・検証用の300枚と、陰性対照に試験用の200枚を使います。
- vtest.avi（文献[28]）：https://github.com/opencv/opencv/tree/4.x/samples/data
- dudek.webm、david.webm、faceocc2.webm（文献[34]）：https://github.com/opencv/opencv_extra/tree/4.x/testdata/cv/tracking の `<名前>/data/<名前>.webm`

## メインネットでの確認の対象と条件

論文の4.5.1項の読み出しだけの測定では、既存のコントラクトと公開RPCを読み出しただけで、鍵もETHも使っていません。コントラクトの動作とガスは、メインネットの確定ブロックの状態を写した手元の開発用チェーン（フォーク）でも確かめました。本研究の索引をメインネットに配置した実験（4.5.2〜4.5.4項）は、下の「メインネットに配置した索引」にあります。

| 項目 | 値 |
|:--|:--|
| ネットワーク | Ethereumメインネット（chain ID 1） |
| 状態証明を取ったコントラクト | ビーコンチェーンへの預け入れ `0x00000000219ab540356cBB839Cbe05303d7705Fa`、WETH `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2`、USDC `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` |
| 読み出した保存領域 | スロット0〜3と4〜6の2回（1件の読み出しと同じ形） |
| 公開RPC | PublicNode `https://ethereum-rpc.publicnode.com`、LlamaNodes `https://eth.llamarpc.com`、dRPC `https://eth.drpc.org`、1RPC `https://1rpc.io/eth`、Flashbots `https://rpc.flashbots.net`、Tenderly `https://mainnet.gateway.tenderly.co` |
| 主な測定（PC、自宅のWi-Fi） | 2026年12月27日22時38分〜28日19時57分（日本時間）。12秒ごとに問い合わせ、10分ごとに状態証明。確定を観測したブロック26,722,010〜26,728,298（6,289ブロック）。`results/mainnet_24h/` |
| 比較の測定（クラウド上の計算環境） | 2026年12月26日19時11分〜20時11分（日本時間）。4秒ごとに問い合わせ、2分ごとに状態証明。ブロック26,713,847〜26,714,069。`results/mainnet/` |
| フォーク | 確定ブロック26,713,753から、Flashbotsの公開RPCを通して作った。`results/fork_check.json` |

## メインネットに配置した索引

`mainnet/` に、本研究の索引のコントラクト3つをメインネットに配置し、実際の C2PA マニフェストを登録・移動し、公開 RPC から読み出して回収する実験の道具と記録を置いています。手順と記録の説明は `mainnet/README.md` にあります。

| コントラクト | アドレス |
|:--|:--|
| ManifestIndex | `0x55691316638f7e761539f9293BFc7301b526Af48` |
| ManifestIndexLog | `0x5Fd2d085daaAD79c7553599e04d60E6844174a26` |
| ManifestCommit | `0x83442B55Eccc6a6d73d438dbd9243EEac36584D1` |

## 鍵について

このリポジトリに含まれる鍵は、次の試験用のものだけです。実際の運用に使う秘密鍵は含みません。

- `e2e/es256_private.key`、`e2e/es256_certs.pem`、`e2e/test_intermediate_ca.pem`：c2pa-python（https://github.com/contentauth/c2pa-python ）の tests/fixtures にある試験用の鍵と証明書
- 固定の値から作る試験用のEd25519の鍵（`py/http_index.py`、`py/world.py`）
- Anvilの既定の試験用アカウントの鍵

メインネットの実験の口座の鍵は、実行した人のPCの `mainnet/keys/` にパスワードで暗号化して置かれ、このリポジトリには含めません。

## 論文に使っていないもの

次のファイルは、研究の途中の検討で作ったもので、論文の結果には使っていません：`contracts/src/ManifestRegistry.sol`、`contracts/script/Deploy.s.sol`、`py/optimal.py`、`py/gas_registry.py`、`py/key_theft.py`、`tools/onchain_reader.py`、`tools/rpc_lag.py`（今後の課題1の長期の実測用）と、それらの結果のファイル。

## 前提と簡略化

- 第4章のマニフェストは、ラベルとソフトバインディングの値を持つ署名付きのJSONで代用しました。第5章と表4.5の通し実験は、実際のC2PAマニフェスト（c2pa-python 0.39.1、ES256、試験用の証明書）を使います。
- 指紋はPDQ（256ビット）で、C2PAの登録済みのソフトバインディング方式ではありません。透かしはDWT-DCT-SVD方式だけを評価し、TrustMarkは評価していません。
- 状態証明の読み手が信頼するブロックヘッダは、同期委員会を通さず、正しいチェーンから取りました。
- 開発用チェーンの確定は、全ての検証者が参加する場合のCasper FFGの規則（エポックNのブロックは、エポックN＋2の終わりで確定）に従って求めました。

## 生成AIの利用

このリポジトリのコードと説明の作成には、生成AI（Anthropic Claude）の支援を受けました。

## ライセンス

MIT License（`LICENSE`）。試料の画像と動画、c2pa-pythonの試験用の鍵と証明書は、それぞれの配布元の条件に従います。
