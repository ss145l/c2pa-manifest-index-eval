# contracts

論文で用いた Ethereum 索引のコントラクトと、そのテスト（Foundry）。

```bash
forge install foundry-rs/forge-std@v1.17.0   # 初回だけ。lib/forge-std に入る
forge test -vv                               # 17 passed になる
```

- `src/ManifestIndex.sol`：先着登録の索引。`ManifestIndex`（保存先URLを状態に保存）と `ManifestIndexLog`（URLはイベントログにだけ出す）
- `src/ManifestCommit.sol`：登録者のアドレスと salt から作る自己証明型のキーの索引
- `src/ManifestRegistry.sol`、`script/Deploy.s.sol`：以前の検討で作ったもの。論文の結果には使っていない
