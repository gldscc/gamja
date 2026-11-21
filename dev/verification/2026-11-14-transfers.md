# 업로드·다운로드 메모리 경로 — 2026-11-14

S3·OCI 다운로드와 registry 업로드 조합 경로의 프레임별 payload 할당을 고정 버퍼 풀로 바꿨다. RAW 청크는 기존 버퍼를 이동·참조하고, native 범위 읽기는 encoded buffer와 Zstd 컨텍스트·출력 버퍼를 요청 안에서 재사용한다. 전체 객체를 RAM에 올리지 않는다.

[전체 JSON](2026-11-14-transfers.json) · [전송 단계 CSV](2026-11-14-transfers.csv) · [SHA256 검증 관측 원본](2026-11-14-transfers-raw.tar.gz) · [streaming 구현](../../crates/streaming/README.md) · [재현 클라이언트](../benchmarks/transfers/README.md)

## 고정 상한과 수명

버퍼 크기를 B, 개수를 N, 알려진 응답 길이를 L이라고 하면 L>0에서 다음을 사용한다.

```
b = min(B, L)
n = min(N, ceil(L / b))
payload capacity = b × n
requested admission = b × n + 4096 + 256 × n
L = 0 → payload allocation/admission = 0
```

이 개수에는 **생산 중·channel 대기·소비자/HTTP 전송 중인 데이터가 모두 포함**된다. 마지막 Bytes clone/slice가 사라져야 해당 슬롯과 메모리 예산을 돌려준다. 소비자 취소는 풀을 닫고 대기 중인 생산자를 깨운다. 이미 보낸 바이트 길이·예상 전체 길이·저장 오류를 검증하며, synchronous copy는 reader를 먼저 해제한 후 producer를 join한다.

| 설정/응답 | Payload 상한 | 요청 메모리 예약 |
| --- | ---: | ---: |
| 기본64 KiB × 2, 큰 응답 | 128 KiB | 135,680 bytes |
| 최소 메모리 프로필16 KiB × 1 | 16 KiB | 20,736 bytes |
| 기본 설정에서4 KiB Range | 4 KiB × 1 | 8,448 bytes |
| 기본 설정에서1-byte Range | 1 byte × 1 | 4,353 bytes |
| 빈 응답 | 0 | 0 |

기존의 channel depth2는 별도의 생산자·소비자 보유 버퍼까지 포함하는 상한이 아니었다. 새 구현은 실제 payload 슬롯 자체를 제한한다. 1,024프레임 시험에서 최대2개의 실제 payload 주소만 사용했다. 작은 Bytes owner 메타데이터는 프레임별 할당이 남으므로 ‘모든 할당0’이라고 주장하지 않는다.

업로드 HTTP staging은 디스크를 사용하고 CDC는 기존256 KiB 고정 창을 유지한다. Engine batch·압축 작업 공간·verified chunk·tree/cache/read view·TLS·커널 버퍼는 위 transport payload 식에 포함되지 않는다. Native S3와 registry의 bridge 예약은 기존 공통32 MiB Store 예산에 연결했다. 메모리 예산·worker 수를 늘리지 않았다.

RAW decode는 소유한 Vec를 이동하거나 빌려 읽어 중복 plaintext 할당을 제거했다. 압축 청크는 필요한 경우에만 Decoder를 초기화하고 요청 안에서 재사용한다. 입력·출력 데이터 버퍼 capacity는 각각256 KiB 이하다. 데이터 길이·codec·pack/청크 hash 검사는 유지하고, 청크 검증 전에 네트워크로 내보내지 않는다. CDC 변경 후보는 CPU 회귀가 확인되어 채택하지 않았으며 기존 경계·온디스크 형식·dedup 식별자는 바꾸지 않았다.

## 실제 비교 조건

같은4 CPU/6 GiB Linux ARM64 VM,4 GiB의 새 Pool, native32 MiB/cache2 MiB, container256 MiB, worker2와 같은 libc 프로필을 사용했다. 각 profile의 Pool은 별도로 초기화했다. 동일한 seed와 생성 규칙으로 만든 worker별64 MiB 두 파일의 SHA256이 세 프로필에서 일치한다. S3와 registry에 각각 동시2로 PUT하고 전체 GET을 스트리밍 SHA256으로 검증했다. 클라이언트도 객체 전체를 버퍼링하지 않는다.

| 프로필 | 검증 | 부하 구간 RSS peak | 로그인 후60초 idle RSS max |
| --- | --- | ---: | ---: |
| 이전 이미지 ed6f93…, 기존 bridge | 기본 전송10회·오류0 | 20.41 MB | 18.87 MB |
| 새 이미지 ff1f04…,64 KiB × 2 | 기본 전송10회·오류0 | 20.32 MB | 19.96 MB |
| 새 이미지 ff1f04…,16 KiB × 1 | 전송·Range·empty·취소33회·오류0 | 23.13 MB | 22.46 MB |

첫 두 프로필의 RSS peak 차이는 작고, 새 기본 프로필의 idle RSS는 더 높았다. **RSS가 크게 줄었다는 결과는 아니다.** 확인한 개선은 버퍼 할당 횟수·동시 생존 payload 상한·소유권 수명과 backpressure다. 마지막 프로필은 추가 경로를 수행하므로 기본 전송만 한 프로필과 RSS 개선 배수로 비교하지 않는다. 세 프로필 모두 관측한 idle30,000,000-byte 목표는 통과했다.

작은 설정은 두 slow GET을 일시 정지·강제 취소하고, Range 재요청과 worker 회복,1-byte/4 KiB Range, 빈 객체, 부분 업로드 중단 후 미공개 S3 객체·registry offset 보존/취소를 검사했다. 마지막 idle 뒤의 engine accounted/cache는 모두1,980,792 bytes로 일반 작업/bridge 예약이 남지 않았다. 최종 drain에서도 실제 worker 종료를 확인한다.

## 전송 시간과 해석

아래는128 MiB(64 MiB × 2) 한 단계의 wall time이다. 업로드 SHA256·파일 생성은 사전 수행하고, 다운로드 검증·TLS·클라이언트 I/O는 wall time에 들어간다. 표본이 두 건뿐이므로 p99·장기 처리량·하드웨어 한계로 해석하지 않는다.

| 단계 | 이전 | 새64 KiB × 2 | 새16 KiB × 1 |
| --- | ---: | ---: | ---: |
| S3 PUT | 1.266 s | 1.009 s | 1.219 s |
| S3 GET | 0.392 s | 0.202 s | 0.367 s |
| Registry PUT | 3.188 s | 2.137 s | 2.713 s |
| Registry GET | 0.227 s | 0.285 s | 0.344 s |

Registry GET은 느려졌으며 숨기지 않았다. 작은 버퍼를 무조건 최적 기본값으로 바꾸지 않는다. 기본64 KiB × 2를 유지하고, 메모리 우선 프로필16 KiB × 1은 환경에 맞춰 재측정하도록 노출했다.

```sh
GAMJA_CONFIG__S3__STREAM_BUFFER_BYTES=16384
GAMJA_CONFIG__S3__STREAM_BUFFER_COUNT=1
GAMJA_CONFIG__REGISTRY__STREAM_BUFFER_BYTES=16384
GAMJA_CONFIG__REGISTRY__STREAM_BUFFER_COUNT=1
```

범위는 buffer4–256 KiB, count1–8이다. 이 값은 프로토콜 표준이 정한 수가 아닌 검증된 운영 정책이다. Native·Compose·Helm 설정에 반영했으며 page/chunk 형식 파라미터와 구분한다.

## 회귀·범위·정리

새16 KiB × 1 프로필에서 공식 OCI Distribution v1.1.1 suite는75 specs 통과·실패0·조건부 skip4였다. upstream suite 자체의 TLS 검증 비활성화는 그대로 기록한다. 별도의 Python CA 검증과 비-loopback Docker의 CA 미신뢰 x509 거부→신뢰 후 login/pull/push·diffID 검증이 통과했다. 이전 registry 기능·drain 결과는 [registry 보고서](2026-11-14-registry.md)에 있다.

전체 workspace Rust 테스트408개, Clippy all-targets `-D warnings`, 공통 bridge7개·전송 클라이언트7개 시험, native22개 및 Helm10개 구성/52개 거부 검사가 통과했다. Payload pool·decoder 예약은 RSS나 OS page cache 상한을 증명하지 않는다. Cgroup file/socket/anon은 JSON 원본에 따로 보존한다. 실제 NVMe·대규모 장기 p99·수억 청크 검증은 수행하지 않았다.

프로필 사이에는 drain 후 이전 테스트 볼륨을 삭제하고 새 Pool을 사용했다. 최종 결과를 정제·SHA256 readback 검증한 뒤 남은 컨테이너·볼륨·네트워크·synthetic payload·JWT/개인키·Docker 인증·VM 테스트 DNS/CA도 정리한다. 최종 잔여 자원 상태는 JSON의 cleanup 기록을 따른다.

검증 종료 확인: 전용 Docker 환경의 테스트 컨테이너·볼륨·네트워크는0개이고, 전용 gamja VM은 중지했다. 테스트 DNS/CA·개인키·JWT·Docker 인증·payload를 삭제했으며 정제한 결과와 최종 빌드 이미지만 보존한다. 다른 프로젝트와 기본 Docker context는 변경하지 않았다.
