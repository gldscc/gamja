# Gamja Docker Compose MSA 운영 매뉴얼

이 디렉터리는 Gamja의 **2-Zone / 4-Port MSA 네트워크 토폴로지**, 컴포넌트별 최소 비루트(`10001:10001`) Dockerfile, 프로파일 기반 단일 노드 Compose(`compose.yaml`), 컨트롤러 없는 단일 노드 Direct 우회 모드(`compose.direct.yaml`), 그리고 3-노드 HA 로컬 랩(`compose.ha.yaml`)을 제공한다. 모든 명령은 `deploy/docker` 디렉터리에서 최신 Docker Compose v2로 실행한다.

---

## 1. 2-Zone / 4-Port 네트워크 토폴로지

| Zone / 네트워크 | 속성 | 호스트 공개 포트 | 내부 컴포넌트 및 포트 |
| --- | --- | --- | --- |
| **Zone 1 (`gamja-public`)** | 외부 클라이언트 진입망 | **`:443` (HTTPS)** → `gamja-proxy` (Caddy)<br>**`:2049` (TCP, 선택)** → `gamja-gw-nfs` (`--profile nfs`) | `gamja-gw-s3:9000`, `gamja-console:8080`, `gamja-gw-registry:5000`, `gamja-gw-webdav:8081` (호스트 미공개) |
| **Zone 2 (`gamja-internal`)** | **`internal: true`** (외부 차단, 호스트 포트 0개) | **없음 (절대 외부 공개 금지)** | **`:7000` (mTLS)** → `gamja-agent` (단일 멀티플렉스 RPC)<br>**`:7443` (mTLS)** → `gamja-controller` (쿼럼 HA·CA·감사 로그)<br>`:9090` (내부 전용 `/livez`, `/readyz`, `/metrics`) |

- `gamja-proxy`는 `gamja-public`에만 연결되므로 `gamja-agent:7000`이나 `gamja-controller:7443`에 네트워크 경로 자체가 존재하지 않는다.
- `gamja-controller`와 `gamja-agent`는 `gamja-internal`에만 연결되며 어떠한 호스트 포트도 열지 않는다.
- 모든 컨테이너는 `user: "10001:10001"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, 메모리/PID 상한 및 `GLIBC_TUNABLES`가 적용된 최소 Debian Bookworm Slim 이미지로 동작한다.

---

## 2. 이미지 빌드 및 명시적 초기화

저장소는 시작 시 자동으로 디스크를 포맷하지 않는다. 먼저 환경 파일과 초기 관리자 비밀번호 파일을 준비하고, `--profile init`으로 스토리지 이미지와 컨트롤러 Root CA/PKI를 명시적으로 초기화한다.

```sh
# 1) 환경 설정 및 관리자 초기 비밀번호 준비
cp .env.example .env
install -d -m 0700 secrets
openssl rand -base64 32 > secrets/admin-password
chmod 0444 secrets/admin-password

# 2) Compose 구문 및 설정 렌더링 검증
docker compose --env-file .env config --quiet

# 3) 컴포넌트별 MSA 이미지 빌드 (저장소 루트에서 `mise run build docker` 사용 가능)
docker compose --env-file .env build
docker compose --env-file .env --profile init --profile nfs --profile registry --profile webdav build

# 4) 스토리지 Pool 이미지 및 컨트롤러 PKI 1회 초기화 (network_mode: none)
docker compose --env-file .env --profile init run --rm init-storage
docker compose --env-file .env --profile init run --rm init-controller
```

> **보안 참고**: `secrets/` 디렉터리는 반드시 `0700`으로 유지한다. 컨테이너 내부 UID `10001`이 `/run/secrets/bootstrap_admin`을 읽을 수 있도록 파일 모드는 `0444`(또는 Linux 호스트에서 `chown 10001:10001 && chmod 0400`)로 설정한다. 평문 비밀번호를 `.env`나 YAML에 기록하지 않는다. `GAMJA_ADMIN_BOOTSTRAP_PASSWORD`와 `GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE`은 동시에 지정할 수 없다.

`init-controller`는 `ca.crt`, `tls.crt`, `tls.key`, `ca-seed.json`을 `controller-state` 볼륨의 `/var/lib/gamja/controller/pki`에 원자적(`0600`)으로 기록하고, MITM 방지를 위한 `ca_sha256_pin`을 출력한다.

---

## 3. 컨트롤러 기동 및 Join Token 발급·폐기

기본 프로파일은 `gamja-controller`, `gamja-agent`, `gamja-console`, `gamja-gw-s3`, `gamja-proxy` 5개 서비스다. 최초 기동 시에는 컨트롤러를 먼저 띄운 뒤, 각 역할(role)별 **일회용 Join Token**을 발급하여 `.env`에 넣고 나머지 서비스를 기동한다.

```sh
# 1) 컨트롤러 기동 및 준비 확인
docker compose --env-file .env up -d gamja-controller
docker compose --env-file .env ps gamja-controller

# 2) 각 역할별 일회용 Join Token 발급 (CA SHA-256 핀 포함: gjt1.<id>.<secret>.<ca_pin>)
# 컨트롤러의 부트스트랩 PKI 또는 발급된 CliAdmin PKI로 실행한다.
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki agent gamja-agent-1 900 1

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki console gamja-console-1 900 1

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki gateway-s3 gamja-gw-s3-1 900 1
```

또는 슬림 CLI(`gamja`) 컨테이너로 발급·조회·폐기할 수 있다:

```sh
# 토큰 목록 조회
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token list https://gamja-controller:7443 /var/lib/gamja/controller/pki

# 미사용·유출 토큰 즉시 폐기 (32자리 hex token_id 지정)
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token revoke https://gamja-controller:7443 /var/lib/gamja/controller/pki <TOKEN_ID_32HEX>
```

발급된 토큰 문자열(`gjt1...`)을 `.env`의 `GAMJA_AGENT_JOIN_TOKEN`, `GAMJA_CONSOLE_JOIN_TOKEN`, `GAMJA_GW_S3_JOIN_TOKEN`에 기록한 뒤 기본 스택을 기동한다:

```sh
docker compose --env-file .env up -d
```

- 각 컴포넌트는 최초 부팅 시 로컬에서 ECDSA P-256 키쌍을 생성하고 공개키+PoP 서명만 컨트롤러로 제출해 SPIFFE URI SAN(`spiffe://gamja.local/role/<role>/id/<node_id>`)이 담긴 30일 인증서를 발급받아 자신의 `*-pki` 볼륨(`/run/gamja/pki`)에 `0600`으로 저장한다.
- 사용이 끝난 일회용 토큰은 즉시 소진(재사용 시 `401`/`409` 거부)된다. 등록 완료 후에는 `.env`의 `GAMJA_*_JOIN_TOKEN` 값을 비워 두어도 영속화된 `*-pki` 볼륨으로 재기동 및 20일 시점 백그라운드 자동 갱신이 수행된다.

---

## 4. 프로파일별 프로토콜 게이트웨이 기동 (NFS / Registry / WebDAV)

필요한 프로토콜만 선택적으로 활성화할 수 있다. 최초 활성화 전 해당 역할의 Join Token(`gateway-nfs`, `gateway-registry`, `gateway-webdav`)을 발급해 `.env`에 설정한다.

### 4.1 NFSv4 (`--profile nfs`, TCP `:2049`)

```sh
# 신뢰할 NFS 클라이언트 IP/CIDR을 .env에 명시 (기본: 172.30.94.1/32)
# GAMJA_NFS_ALLOWED_PEERS=172.30.94.1/32,10.20.30.0/24
docker compose --env-file .env --profile nfs up -d gamja-gw-nfs
```

- `:2049`는 호스트 루프백(`127.0.0.1:2049`)에만 바인딩된다. Linux NFSv4 클라이언트는 `mount -t nfs4 -o vers=4.0,proto=tcp,port=2049 127.0.0.1:/ /mnt/gamja`로 마운트한다.
- NFS `AUTH_SYS`는 OIDC와 분리되어 있으므로 반드시 신뢰할 수 있는 IP/CIDR만 `GAMJA_NFS_ALLOWED_PEERS`에 허용한다.

### 4.2 OCI 컨테이너 레지스트리 (`--profile registry`, `/v2/*`)

```sh
# .env에 역할 기반 저장소 권한 JSON 설정 (빈 배열은 기본 전체 거부)
# GAMJA_REGISTRY_ROLES_JSON='[{"name":"engineering","enabled":true,"groups_any":["engineering"],"repositories":[{"repository":"engineering/*","pull":true,"push":true}]}]'
docker compose --env-file .env --profile registry up -d gamja-gw-registry
```

- `gamja-proxy`가 `https://localhost/v2/*` 요청을 `gamja-gw-registry:5000`으로 전달한다. 호스트에 별도 포트를 열지 않는다.

### 4.3 WebDAV (`--profile webdav`, `/dav/*`)

```sh
docker compose --env-file .env --profile webdav up -d gamja-gw-webdav
```

- `gamja-proxy`가 `https://localhost/dav/*` 요청을 `gamja-gw-webdav:8081`로 전달한다. `Authorization`, `Destination`, `If`, Lock 헤더가 보존된다.

### 4.4 전체 프로파일 동시 실행

```sh
docker compose --env-file .env --profile nfs --profile registry --profile webdav up -d
```

---

## 5. Console 접속 및 S3 클라이언트 연결

`gamja-proxy`(Caddy)는 `https://localhost`(기본 포트 `443`)에서 Console, S3, Registry(`/v2/*`), WebDAV(`/dav/*`)를 단일 HTTPS 오리진으로 라우팅한다.

```sh
# Caddy 로컬 루트 CA 인증서 내보내기
docker compose --env-file .env cp gamja-proxy:/data/caddy/pki/authorities/local/root.crt ./local-ca.crt

# Console 응답 확인
curl --cacert ./local-ca.crt https://localhost/console/
```

- 브라우저에서 `./local-ca.crt`를 신뢰 저장소에 등록한 뒤 `https://localhost/console/`로 접속한다.
- 초기 복구 계정은 `admin`이며 비밀번호는 `secrets/admin-password` 파일 내용이다.
- S3 클라이언트는 `AWS_CA_BUNDLE=./local-ca.crt`, 엔드포인트 `https://localhost`(path-style)를 사용한다. 서명된 S3 요청(`Authorization: ...s3/aws4_request` 또는 presigned query)은 `/console/*`·`/v2/*`·`/dav/*`보다 우선하여 `gamja-gw-s3:9000`으로 전달된다.
- Console의 클러스터 운영 기능(Join Token 발급/폐기, 노드 Cordon/Drain, 온라인 GC, 복제 Step-Down/Promote)은 **4-Layer Guarded Admin Ops**(Admin RBAC + `Origin`/CSRF + 60초 HMAC 2-Step Preview/Confirm + 컨트롤러 BLAKE3 해시 체인 감사 로그)로 보호된다.

---

## 6. 게이트웨이 무중단 롤링 재시작

`gamja-gw-s3`, `gamja-gw-registry`, `gamja-gw-webdav`, `gamja-console`은 완전 무상태(stateless)이며, 스토리지 소유권과 영속 상태는 `gamja-agent`에 격리되어 있다.

```sh
# 예: S3 게이트웨이와 Console만 새 이미지로 롤링 재시작 (gamja-agent 미재시작)
docker compose --env-file .env build gamja-gw-s3 gamja-console
docker compose --env-file .env up -d --no-deps --force-recreate gamja-gw-s3 gamja-console
```

- `SIGTERM` 수신 시 게이트웨이는 즉시 `/readyz`를 `503`으로 내리고 `GAMJA_DRAIN_TIMEOUT_SECS`(기본 30초) 동안 진행 중인 요청을 안전하게 마무리한다.
- 이 과정에서 `gamja-agent`의 PID·저장소 세대(generation)는 전혀 변경되지 않으며, 진행 중인 `gamja-gw-nfs`의 NFSv4.0 클라이언트 리스·잠금 및 Block I/O도 중단되지 않는다.

---

## 7. Prometheus `:9090/metrics` 및 헬스 프로브 관측

모든 9개 MSA 바이너리는 `gamja-internal` 전용 `:9090` 포트에서 lock-free HTTP 엔드포인트를 제공한다.

- `GET /livez`: 프로세스 생존 응답 (`200 OK`)
- `GET /readyz`: 준비 상태 및 펜싱/유지보수 여부 반영 (`200 OK` / `503 Service Unavailable`)
- `GET /metrics`: OpenMetrics/Prometheus 0.0.4 exposition (`gamja_node_ready`, `gamja_agent_node_state`, `gamja_store_ops_total`, `gamja_store_op_latency_seconds_bucket`, `gamja_disk_bytes`, `gamja_gc_oldest_pinned_snapshot_age_seconds`, `gamja_gc_pending_free_segments`, `gamja_memory_bytes`, `gamja_cache_s3fifo_*`, `gamja_memory_elastic_*`, `gamja_repl_*`, `gamja_ec_*`, `gamja_rpc_*`)

컨테이너 내부 또는 `gamja-internal`에 연결된 내부 Prometheus에서 스크래핑한다:

```sh
# 각 서비스의 준비 상태 직접 프로브 (호스트 미공개)
docker compose --env-file .env exec gamja-agent /usr/local/bin/gamja-agent probe http://127.0.0.1:9090/readyz
docker compose --env-file .env exec gamja-controller /usr/local/bin/gamja-controller probe http://127.0.0.1:9090/readyz
```

Prometheus `scrape_configs` 예시(`gamja-internal` 네트워크에 Prometheus 컨테이너 배치 시):

```yaml
scrape_configs:
  - job_name: gamja-msa
    static_configs:
      - targets:
          - gamja-controller:9090
          - gamja-agent:9090
          - gamja-console:9090
          - gamja-gw-s3:9090
          - gamja-gw-nfs:9090
          - gamja-gw-registry:9090
          - gamja-gw-webdav:9090
```

---

## 8. 드레인, 오프라인 유지보수 및 백업

### 8.1 온라인 Cordon / Drain 및 GC

```sh
# 노드 신규 배치 차단(cordon) → 드레인(drain) → 복구(uncordon)
docker compose --env-file .env run --rm --no-deps \
  -v controller-state:/var/lib/gamja/controller:ro \
  -e GAMJA_CONTROLLER=https://gamja-controller:7443 \
  -e GAMJA_PKI_DIR=/var/lib/gamja/controller/pki \
  init-storage node drain gamja-agent-1 "planned maintenance"

# 온라인 GC 트리거 (드라이런 또는 실행)
docker compose --env-file .env run --rm --no-deps \
  -v controller-state:/var/lib/gamja/controller:ro \
  -e GAMJA_CONTROLLER=https://gamja-controller:7443 \
  -e GAMJA_PKI_DIR=/var/lib/gamja/controller/pki \
  init-storage gc gamja-agent-1 --dry-run
```

### 8.2 오프라인 GC 및 볼륨 백업

오프라인 물리 정리(`gc-physical`)·오프라인 GC(`gc-offline`)·이미지 파일 백업 전에는 `gamja-agent`를 안전하게 중지(`stop`)해 배타적 볼륨 잠금을 해제한다.

```sh
# 1) 에이전트 정상 드레인 종료 (stop_grace_period 동안 checkpoint 및 디바이스 핸들 해제)
docker compose --env-file .env stop gamja-agent

# 2) 오프라인 검사/GC 실행 (CLI 컨테이너, 네트워크 없음)
docker compose --env-file .env --profile init run --rm \
  --entrypoint /usr/local/bin/gamja init-storage \
  storage info /etc/gamja/offline.toml

# 3) Named Volume 콜드 백업 예시 (agent-data + controller-state)
docker run --rm -v gamja-msa_agent-data:/src:ro -v "$PWD/backups:/dst" \
  debian:bookworm-slim tar -czf /dst/agent-data-$(date +%Y%m%d%H%M%S).tar.gz -C /src .

# 4) 에이전트 재기동
docker compose --env-file .env start gamja-agent
```

`docker compose down`은 명명된 볼륨(`agent-data`, `controller-state`, `*-pki`, `caddy-data`)을 보존한다.

---

## 9. 단일 노드 Direct 우회 모드 (`compose.direct.yaml`)

`gamja-controller` 없이 소규모 단일 노드를 바로 운영하려면 `compose.direct.yaml` 오버레이를 결합한다. 모든 게이트웨이와 Console은 `GAMJA_AGENT=gamja-agent:7000`과 정적 mTLS 디렉터리(`GAMJA_DIRECT_TLS_DIR=./secrets/direct-tls`)로 에이전트에 직접 연결한다.

```sh
# 1) ./secrets/direct-tls/{ca.crt,tls.crt,tls.key} 준비 (SAN에 gamja-agent 및 172.30.95.10 포함)
# 2) 스토리지 초기화 (컨트롤러 초기화 불필요)
docker compose --env-file .env -f compose.yaml -f compose.direct.yaml --profile init run --rm init-storage

# 3) 컨트롤러 0대로 기동
docker compose --env-file .env -f compose.yaml -f compose.direct.yaml up -d
```

- `GAMJA_CONTROLLER`와 `GAMJA_AGENT`는 상호 배타적이며, 둘 다 설정되면 모든 바이너리가 fail-closed로 즉시 거부한다.

---

## 10. 3-노드 HA 로컬 랩 (`compose.ha.yaml`)

로컬에서 **3-노드 쿼럼 컨트롤러(`r=3 / q=2`)**와 **3-노드 스토리지 에이전트**의 리더 선출, 자동 장애 전환(< 3초), `control_outage` 데이터면 무중단 경계를 검증하려면 `compose.ha.yaml`을 사용한다.

```sh
compose_ha() { docker compose --env-file .env -f compose.yaml -f compose.ha.yaml "$@"; }

# 1) 3-노드 컨트롤러 앙상블 CA/PKI 원자적 초기화 + 3개 에이전트 이미지 생성
compose_ha --profile init run --rm init-ha-controllers
compose_ha --profile init run --rm init-ha-storage-1
compose_ha --profile init run --rm init-ha-storage-2
compose_ha --profile init run --rm init-ha-storage-3

# 2) 3-노드 컨트롤러 기동 및 쿼럼 선출 확인
compose_ha up -d gamja-controller-1 gamja-controller-2 gamja-controller-3

# 3) 각 에이전트(1~3) 및 게이트웨이용 Join Token 발급 후 .env에 기록
#    (GAMJA_AGENT_1_JOIN_TOKEN, GAMJA_AGENT_2_JOIN_TOKEN, GAMJA_AGENT_3_JOIN_TOKEN 등)
compose_ha up -d
```

### 장애 전환 및 `control_outage` 검증 시나리오

1. **컨트롤러 1대 장애 (`1 of 3` 손실)**: `compose_ha kill gamja-controller-1` 실행 시 남은 2대가 3초 이내 새 리더를 선출하며 제어면·데이터면 모두 무중단으로 유지된다.
2. **컨트롤러 2대 장애 (`2 of 3` 손실 = `control_outage`)**: `compose_ha kill gamja-controller-2` 추가 실행 시 신규 토큰 발급·등록·배치 변경은 `503`으로 fail-closed 되지만, 기존 S3/NFS/Registry/WebDAV 데이터면 I/O는 캐시된 토폴로지와 `:7000` mTLS로 100% 중단 없이 계속 동작한다.
