# cert-manager-webhook-sakuracloud

※ 非公式です。

さくらのクラウドのDNSを使って、cert-managerのACME DNS-01チャレンジを処理するWebhookです。証明書の発行・更新時に必要なTXTレコードを作成し、検証後に削除します。

さくらのクラウドの公式プロダクトではありません。cert-managerのWebhookサンプルをもとに実装しています。

## 前提条件

- Kubernetesクラスタと、操作可能な`kubectl`・Helm
- CRDを含めてインストール済みのcert-manager
- さくらのクラウドで作成済みのDNSゾーンと、そのゾーンへのNS委任
- 対象DNSゾーンの参照・レコード更新ができるAPIキー（アクセストークンとアクセストークンシークレット）
- さくらのクラウドのDNSゾーンID

cert-managerの導入は[公式のHelmインストール手順](https://cert-manager.io/docs/installation/helm/)を参照してください。

以下では、cert-managerとWebhookを`cert-manager` Namespaceに配置し、`example-ns` Namespaceの`Issuer`で証明書を発行します。`example.com`、メールアドレス、APIキー、ゾーンIDは自分の環境に置き換えてください。

## インストール

リポジトリ内のHelmチャートからインストールします。

```sh
git clone https://github.com/ophum/cert-manager-webhook-sakuracloud.git
cd cert-manager-webhook-sakuracloud

helm upgrade --install cert-manager-webhook-sakuracloud \
  ./deploy/cert-manager-webhook-sakuracloud \
  --namespace cert-manager \
  --wait
```

Webhookの起動とAPIServiceの登録を確認します。

```sh
kubectl -n cert-manager rollout status deployment/cert-manager-webhook-sakuracloud
kubectl get apiservice v1alpha1.acme.t-inagaki.net
```

APIServiceの`AVAILABLE`が`True`になれば、Webhookが利用可能です。

### Helmの設定

主な設定は以下のとおりです。全項目は[values.yaml](deploy/cert-manager-webhook-sakuracloud/values.yaml)を参照してください。

| 項目 | デフォルト値 | 用途 |
| --- | --- | --- |
| `groupName` | `acme.t-inagaki.net` | Webhookを識別するAPIグループ名。Issuerの`webhook.groupName`と一致させます |
| `certManager.namespace` | `cert-manager` | cert-managerのNamespace |
| `certManager.serviceAccountName` | `cert-manager` | Webhookの呼び出しを許可するcert-managerのServiceAccount名 |
| `image.repository` | `ghcr.io/ophum/cert-manager-webhook-sakuracloud` | コンテナイメージのリポジトリ |
| `image.tag` | `""`(未設定時はチャートのappVersion) | コンテナイメージのタグ |
| `resources` | `{}` | Podのリソース要求・上限 |

変更する場合はインストールコマンドに`--set groupName=acme.example.com`などを追加するか、`-f`で設定ファイルを指定してください。`groupName`はDNSゾーン名とは別の設定です。

現在のチャートはSecret参照用の権限を`certManager.namespace`内のWebhook ServiceAccountに付与します。Webhookのインストール先Namespaceと`certManager.namespace`は一致させてください。また、この権限はクラスタ全体のSecretに対する`get`・`watch`を許可します。

## 証明書の発行

### 1. APIキーをSecretに登録する

```sh
kubectl create namespace example-ns
```

以下を`credentials.yaml`として保存します。`stringData`を使用するため、値のbase64エンコードは不要です。

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: sakuracloud-dns-credentials
  namespace: example-ns
type: Opaque
stringData:
  accessToken: "<アクセストークン>"
  accessTokenSecret: "<アクセストークンシークレット>"
```

```sh
kubectl apply -f credentials.yaml
```

APIキーを記入したファイルはGitにコミットしないでください。

### 2. Issuerを作成する

以下を`issuer.yaml`として保存します。まずはLet's Encryptのステージング環境を使用します。

```yaml
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: example-issuer
  namespace: example-ns
spec:
  acme:
    server: https://acme-staging-v02.api.letsencrypt.org/directory
    email: user@example.com
    privateKeySecretRef:
      name: example-issuer-account-key
    solvers:
      - dns01:
          webhook:
            groupName: acme.t-inagaki.net
            solverName: sakuracloud-dns-solver
            config:
              zoneID: 123456789012 # 自分のDNSゾーンIDに置き換える
              accessTokenRef:
                name: sakuracloud-dns-credentials
                key: accessToken
              accessTokenSecretRef:
                name: sakuracloud-dns-credentials
                key: accessTokenSecret
```

```sh
kubectl apply -f issuer.yaml
kubectl -n example-ns wait --for=condition=Ready issuer/example-issuer --timeout=120s
```

| 設定 | 説明 |
| --- | --- |
| `groupName` | Helmで設定した`groupName`と同じ値 |
| `solverName` | `sakuracloud-dns-solver`で固定 |
| `config.zoneID` | さくらのクラウドのDNSゾーンID。文字列ではなく整数で指定 |
| `config.accessTokenRef` | アクセストークンを格納したSecretの名前とキー |
| `config.accessTokenSecretRef` | アクセストークンシークレットを格納したSecretの名前とキー |

このIssuerの認証情報Secretは、Issuerと同じ`example-ns` Namespaceに配置します。`privateKeySecretRef`はACMEアカウント鍵の保存先で、さくらのクラウドのAPIキーとは別です。

### 3. Certificateを作成する

以下を`certificate.yaml`として保存します。

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: example-cert
  namespace: example-ns
spec:
  secretName: example-tls
  issuerRef:
    name: example-issuer
    kind: Issuer
  dnsNames:
    - app.example.com
```

```sh
kubectl apply -f certificate.yaml
kubectl -n example-ns wait --for=condition=Ready certificate/example-cert --timeout=300s
kubectl -n example-ns get secret example-tls
```

発行された証明書と秘密鍵は`example-tls` Secretに保存されます。DNSの伝播に時間がかかる場合は、後述のコマンドで進捗を確認してください。

### Ingressから発行する場合

Certificateを直接作成する代わりに、IngressのアノテーションでIssuerを指定することもできます。Ingress Controllerと転送先のServiceを用意し、以下を`ingress.yaml`として保存して適用します。`ingressClassName`とService名は環境に合わせて変更してください。

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: example-ingress
  namespace: example-ns
  annotations:
    cert-manager.io/issuer: example-issuer
spec:
  ingressClassName: nginx
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: myservice
                port:
                  number: 80
  tls:
    - hosts:
        - app.example.com
      secretName: example-ingress-tls
```

```sh
kubectl apply -f ingress.yaml
```

### 本番環境へ切り替える

ステージング環境で発行された証明書はブラウザから信頼されません。動作確認後は、Issuerの例をもとに次の値を変更して本番用Issuerを作成してください。

- `metadata.name`: `example-issuer-production`
- `spec.acme.server`: `https://acme-v02.api.letsencrypt.org/directory`
- `spec.acme.privateKeySecretRef.name`: `example-issuer-production-account-key`

Certificateの`issuerRef.name`、またはIngressの`cert-manager.io/issuer`を本番用Issuer名に変更して適用し、証明書が再発行されたことを確認します。

## トラブルシューティング

証明書の発行状況、DNSチャレンジ、Webhookのログを確認します。

```sh
kubectl -n example-ns get issuer,certificate,certificaterequest,order,challenge
kubectl -n example-ns describe certificate example-cert
kubectl -n example-ns describe challenge
kubectl -n cert-manager logs deployment/cert-manager-webhook-sakuracloud
kubectl describe apiservice v1alpha1.acme.t-inagaki.net
```

| 症状・ログ | 確認する項目 |
| --- | --- |
| APIServiceが利用できない | Webhook Podの状態、TLS証明書、cert-managerの稼働状態 |
| `failed to newClient` | SecretのNamespace・名前・キー、Secretを読むRBAC権限 |
| `failed to read zone` | ゾーンID、APIキー、対象ゾーンへの参照権限 |
| `failed to getEntry` | 証明書のドメインと指定ゾーンの対応。ログの`resolvedFQDN`と`zoneName` |
| `failed to update zone` | DNS更新権限と、ログに記録されたAPIエラー |
| DNSの検証が完了しない | NS委任、`_acme-challenge`のTXTレコード、DNSの伝播状況 |

`groupName`を変更した場合は、確認コマンドのAPIService名も`v1alpha1.<groupName>`に置き換えてください。

## 現在の実装上の制約

同じ名前のTXTレコードが存在すると、チャレンジの作成時に最初に見つかったレコードの値を上書きします。削除時は同じ名前のTXTレコードを値にかかわらず削除します。同じ`_acme-challenge`名を使う検証の並行実行や、他の仕組みとのレコード共有では干渉する可能性があります。

## 開発

Goの要求バージョンは[go.mod](go.mod)を参照してください（現在は`1.26.0`）。

```sh
go build -o /tmp/cert-manager-webhook-sakuracloud .
make test
```

`make test`はテスト用のetcd・kube-apiserver・kubectlをダウンロードして実行します。現在の[main_test.go](main_test.go)はサンプル用solverを対象としており、さくらのクラウド向けsolverや実際のAPI連携を検証するテストではありません。

Helmチャートは次のコマンドで検証・展開できます。

```sh
helm lint ./deploy/cert-manager-webhook-sakuracloud
helm template cert-manager-webhook-sakuracloud \
  ./deploy/cert-manager-webhook-sakuracloud \
  --namespace cert-manager
```

## ライセンス

[Apache License 2.0](LICENSE)
