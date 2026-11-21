# Block Hot/Cold 저장

Direct COW Block owner에서 옵션으로 사용한다. 기본값은 원본 저장이다.
임베디드 서버에서는 다음 중 한 가지 정책을 설정한다. 독립
`gamja native block serve` 설정에서는 같은 필드를 `[cold]`에 둔다.

```toml
[block.cold]
frame_bytes = 65536
min_idle_seconds = 30
```

또는 `frame_bytes` 대신 `adaptive = true`를 설정한다. 고정 프레임은
4096, 16384, 65536 바이트를 지원한다. 기존 sector journal과 실험
pipeline journal에는 전환을 적용하지 않는다. 정책을 끈 최신 바이너리는
이미 게시한 Cold 프레임을 계속 읽을 수 있다. 기존 바이너리로
되돌리려면 먼저 Cold 데이터의 호환성을 확인해야 한다.

## 승인과 읽기

- 기존 섹터 키가 현재 값을 결정한다. 원본 4 KiB, 프레임을 가리키는
  참조, 없는 키에 해당하는 0의 세 가지 형태다. Hot WRITE 및 discard는
  해당 섹터 키만 바꾸므로 주변 프레임의 읽기·해제·재압축이 없다.
- 전환은 고정된 읽기 뷰에서 원본을 확인하고 기존 Zstd 코덱으로 압축한다.
  writer 트랜잭션에 들어가면 owner epoch, 섹터 지문과 참조를 다시
  검증한다. 프레임과 교체된 섹터 참조는 한 COW 루트에서 공개한다.
  기존 읽기 뷰와 복구 루트는 이전 원본에 계속 접근할 수 있다.
- Cold READ는 필요할 때 요청당 디코더 하나를 할당한다. 같은 프레임의
  다음 섹터를 읽을 때 해제 결과를 재사용한다. 읽기가 파일이나 SSD에
  원본을 쓰거나 승격시키는 작업을 만들지 않는다.
- Block의 원본 쓰기 승인과 FLUSH 계약을 유지한다. FLUSH는 Cold
  전환 완료를 기다리는 배리어를 추가하지 않는다. 기존에 시작된
  압축 트랜잭션의 물리 I/O와 전경 작업은 같은 장치에서 경합할 수 있다.

## 접근 추적과 적응형 정책

64 MiB 논리 세그먼트당 마지막 접근 세대와 접근 횟수를 작은 메모리
표에 추적한다. 한 표는 256개 슬롯으로 2 KiB이며, 적응형 읽기 패턴
표를 켜면 2 KiB가 추가된다. 한 번의 I/O는 닿은 세그먼트만 갱신한다.
갱신은 원자적 정수 연산을 사용하고 저장 장치에는 기록하지 않는다.
슬롯 충돌로 세그먼트가 더 늦게 식을 수 있다. 측정은 재시작 시
초기화되며 첫 관찰 이후 설정한 유휴 시간이 다시 지나야 압축한다.

접근 빈도가 높으면 더 긴 유휴 시간을 적용한다. 적응형 정책에서는
작은 비연속 READ가 4회 이상이고 연속 표본의 두 배 이상이면 4 KiB,
32 KiB 이상 또는 앞 요청에 이어지는 READ의 우세 표본이 같은 기준을
충족하면 64 KiB를 선택한다. 표본이 부족하거나 섞이면 16 KiB를
사용한다. 점수는 읽기가 들어오면 감쇠한다. 이미 게시한 프레임의
크기는 유지하고, 다음 Cold 전환에 새 정책을 적용한다. 패턴 변화로
인한 강제 재인코딩은 수행하지 않는다.
[ONTAP TSSE 참고](https://docs.netapp.com/us-en/ontap/volumes/enable-temperature-sensitive-efficiency-concept.html)

## 회수와 부하 제한

500 ms마다 최대 한 번만 후보를 확인하거나 전환한다. 기존 RPC
워커 한도와 Store 메모리 예약을 사용하고, 전경에 남은 워커가 없거나
writer가 대기하면 기회를 넘긴다. 압축 버퍼와 코덱 scratch는 기존
32 MiB Store 한도 안에서 예약한다.

참조가 모두 덮어써지거나 삭제된 프레임은 현재 논리 키를 두 번
확인한 뒤 정리한다. 이전 뷰의 참조는 기존 COW 루트에서 유지된다.
물리 GC는 현재 Volume 계약에 따라 drain 뒤에 수행한다. GC가 표시한
세그먼트는 다음 쓰기에 재사용할 수 있다. 희소 파일의 물리 할당을
즉시 반환하는 trim은 이 경로에 포함되지 않는다.

## 배치 엔진과의 접점

공통 배치 계층은 owner 전환의 source, destination, 다음 epoch와
게시된 경로의 해시를 같은 기록 형식으로 만든다. S3의 서명된 복사본,
NFS의 Files와 NFS 식별자 복사, Block 목적지의 복사·writer fence
검증 뒤 기존 durable route 갱신과 기록을 한 트랜잭션에서 적용한다.
재개방 시 어댑터는 게시 기록과 경로가 일치하는지 확인한다. 정상
요청은 캐시된 경로를 사용한다. 원격 이전 조정, 활성 CSI 볼륨의
전환, NFS의 단일 export 다중 원격 owner와 통합된 클러스터 소유권
저널은 후속 범위다.
[공통 배치 설계](storage-engine-placement.md)

## 2026-11-22 검증 결과

같은 Linux 게스트 SSD에 희소 이미지를 만들고 Store 32 MiB와
컨테이너 256 MiB를 유지했다. 각 구성에 같은 원본 1 MiB와 Hot 쓰기
512건을 넣었다. Cold 첫 READ는 매 표본마다 Store를 재개방하고
`POSIX_FADV_DONTNEED`로 게스트 파일 캐시를 비우도록 요청한 뒤
측정했다. macOS 호스트 캐시와 SSD 내부 캐시까지 비운 수치는 아니다.

| 구성 | GC 이후 이미지 점유 평균 | 호스트 쓰기/승인 바이트 | Hot p99 두 회 | 랜덤 4 KiB 첫 읽기 p95 평균 | 연속 64 KiB 첫 읽기 p95 평균 |
|---|---:|---:|---:|---:|---:|
| 원본 | 12.74 MiB | 6.37× | 2.21 / 8.82 ms | 162 µs | 690 µs |
| 4 KiB | 13.98 MiB | 7.89× | 4.92 / 2.50 ms | 236 µs | 404 µs |
| 16 KiB | 11.54 MiB | 6.27× | 3.04 / 2.17 ms | 175 µs | 470 µs |
| 64 KiB | 10.84 MiB | 5.80× | 2.85 / 1.57 ms | 82 µs | 165 µs |
| 적응형 | 12.38 MiB | 6.82× | 2.34 / 1.93 ms | 149 µs | 238 µs |

쓰기는 원본 준비, 전경 덮어쓰기, 압축과 GC 재작성을 모두 합한
성공 호스트 positional write 바이트다. NAND 쓰기는 계측하지 않았다.
적응형은 랜덤 구간에 4 KiB 프레임 128개, 연속 구간에 64 KiB
프레임 8개를 선택했다. 이 코퍼스에서는 고정 64 KiB가 가장 적은
호스트 쓰기와 파일 할당을 사용했다.

모든 구성에서 GC는 재사용할 64 MiB 세그먼트 하나를 확보했다.
파일 할당을 OS에 즉시 반환한 양은 0이었다. GC 전후 파일 할당은
루트 재작성으로 오히려 증가했다. 표의 점유량은 희소 이미지의
`st_blocks × 512`로, 장치 자체의 사용량을 추정한 수치와 구분한다.

실제 SigV4 S3, 커널 NFSv4 및 Block RPC를 같은 장치에 동시에
실행했다. 원본과 64 KiB 정책으로 정상 부하와 별도 detached Block
샤드 4 MiB 이전 부하를 비교하고, 모든 셀에서 강제 종료 후 승인된
데이터를 검증했다. 이전 부하에서 64 KiB 정책은 Cold 프레임을
10개 더 게시했고, 이전은 약 160 ms 동안 부하와 겹쳤다. 혼합
이전에서 Block WRITE+FLUSH p99는 3.92 ms에서 12.63 ms였다.
정상 부하도 실제 제공률에 편차가 있어 p99 유지나 개선을 결론내리지 않았다.
물리 GC와 전경 부하의 동시 실행은 드레인 제약으로 검증하지 않았다.
프로세스 내부 읽기 뷰의 보존과 GC 게시 전후 강제 종료 복구를
검증했으며, 재시작 후에도 열린 채인 사용자 Block snapshot은 검증 범위 밖이다.

재현에는 Linux에서 `cargo test --locked --release -p pool --lib block::cold`,
`cargo test --locked --release -p pool --lib -- --ignored --exact block::cold::tests::cold_frames_on_ssd --nocapture`를 실행한다.
혼합 부하는 `dev/benchmarks/mixed/cold_transition.py`를 사용하며
`GAMJA_BENCH_COLD_MOVE=1`에서 detached 샤드 이전을 함께 실행한다.
후보 셀은 `GAMJA_CONFIG__BLOCK__COLD__FRAME_BYTES=65536`과
`GAMJA_CONFIG__BLOCK__COLD__MIN_IDLE_SECONDS=1`로 실행했다.
[셀별 측정](../../dev/verification/2026-11-22-block-cold.json)

## Hot 4 KiB COW 쓰기 비용 분해

원본 1 MiB를 먼저 64 KiB 단위로 기록하고, 같은 16개 섹터에
변경된 4 KiB를 총 512번 썼다. 모든 WRITE는 기존 방식으로
영속화했다. 같은 호스트 파일시스템, 동일한 32 MiB Store 한도와
희소 이미지 형상에서 세 포맷을 비교했다. GC 후 재개방해 마지막으로
승인된 16개 섹터를 확인했다. 아래 수치는 호스트 positional write
완료 바이트이며 SSD 내부 NAND 쓰기는 포함하지 않는다.

| Hot 4 KiB 승인당 | 기본 포맷 | Banked witness | Packed tree pages |
|---|---:|---:|---:|
| 값 본문 페이지 | 8 KiB | 8 KiB | 4 KiB |
| 새 COW 루트 레코드 | 4 KiB | 4 KiB | 4 KiB |
| 복구 witness 두 페이지 | 8 KiB | 8 KiB | 8 KiB |
| 트리·할당기 잔여 쓰기 | 8 KiB | 8 KiB | 8 KiB |
| 합계 | **28 KiB** | **28 KiB** | **24 KiB** |
| 동기화 호출 | 3 | 2 | 2 |

값 본문 분해는 포맷의 실제 데이터 페이지 수를 적용했다. 루트와
witness는 실측 승인 수에 페이지 크기를 곱했고 나머지는 계측 총량에서
뺐다. 잔여 8 KiB는 이 크기의 트리에서 관찰한 평균이다. 트리가
깊어지거나 페이지가 갈라지는 부하에서는 달라질 수 있다.

기본과 banked의 전체 비용은 준비와 GC를 합해 각각
20,029,440바이트였다. Packed는 15,790,080바이트였다.
같은 승인 바이트 3 MiB로 나누면 6.37배에서 5.02배로 줄었다.
준비와 GC를 제외한 Hot 구간은 7.00배에서 6.00배로 줄었다.
Banked는 sync 수만 줄였다. Packed는 값 전체를 페이지에 담고
해시를 트리 참조에 저장해, 페이지 헤더 때문에 4 KiB 값이 두 페이지로
갈라지는 비용을 없앤다. 이 검증은 생성한 이미지에 한정했다.

더 큰 절감은 이미 실험 중인 섹터 저널을 승인 경로로 사용하는 데서
나온다. 현재 실험 포맷의 단일 승인 레코드는 4 KiB 본문과 8 KiB
증명 기록을 쓰고, 두 섹터의 동시 승인은 8 KiB 본문이 8 KiB 증명을
공유한다. 각각 3배와 2배는 **체크포인트, 재사용과 GC 전의 포맷
비용**이다. 기존 Linux 혼합 시험에서 이 저널은 Block 지연을 낮추는
대신 S3 성공 처리량을 줄였고, 롤오버의 일부 최대 지연은 280 ms
이상이었다. 따라서 Hot/Cold 지원을 저널에 연결하기 전에 본문의
재기록 비용과 구간 재사용 때의 꼬리 지연을 같은 분모에서 확인해야 한다.
[Block 저널 및 롤오버 실험](distributed-block-csi.md)

재현 명령은 다음과 같다.

```sh
cargo test --locked -p pool --lib -- --ignored --exact \
  block::cold::tests::block_cow_write_bytes_breakdown --nocapture
```
