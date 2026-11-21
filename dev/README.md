# 개발 검증과 성능 측정

사용자 설치 파일은 [deploy](../deploy/README.md)에 있다. 이 디렉터리는 배포 설정 검사, 프로토콜 재현, 성능 계측과 실행 기록을 관리한다.

| 경로 | 용도 |
| --- | --- |
| [mise 검사 명령](../.config/checks/README.md) | Helm·Compose 렌더링 및 native CLI 설정 검증 |
| [compose/tests](compose/tests/README.md) | Compose HTTPS, drain, WebDAV, 커널 NFS 검증 |
| [helm/tests](helm/tests/check.py) | 대표 values와 잘못된 설정의 거부 검증 |
| [registry/tests](registry/tests/README.md) | OCI 클라이언트 상호운용 검증 |
| [benchmarks](benchmarks/README.md) | 부하 생성기와 측정·정리 도구 |
| [verification](verification/) | 실행 기록과 원본 계측 자료 |

저장소 루트에서 실행한다. Python, Helm, Docker Compose CLI는 mise가 준비한다. Helm 검사에는 시스템 Ruby와 표준 YAML 라이브러리가 필요하다. 렌더링 검사는 로컬에서 실행된다.

```sh
mise install
mise run check deploy
```

독립 실행형 Compose는 `GAMJA_COMPOSE_BIN`으로 지정할 수 있다. Caddy 라우팅 검증은 `CADDY_BIN=/path/to/caddy node --test dev/compose/tests/proxy.mjs`로 실행한다. 실제 Compose 운영과 장애 복구 재현은 [Compose 테스트 안내](compose/tests/README.md)를 따른다.
